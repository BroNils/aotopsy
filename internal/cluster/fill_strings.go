package cluster

import (
	"encoding/binary"
	"fmt"
	"strings"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// decodeLatin1 converts Dart OneByteString bytes (ISO-8859-1 / Latin-1,
// 0x00..0xFF) to a valid UTF-8 Go string. Verified against Dart SDK
// runtime/vm/object.h:10830 (OneByteString::CharAt zero-extends uint8_t
// elements to uint16_t UTF-16 code units). Pure-ASCII strings (the common
// case) avoid any extra allocation.
func decodeLatin1(raw []byte) string {
	for _, b := range raw {
		if b >= 0x80 {
			var sb strings.Builder
			sb.Grow(len(raw) + 8)
			for _, c := range raw {
				sb.WriteRune(rune(c))
			}
			return sb.String()
		}
	}
	return string(raw)
}

// readFillStrings reads the fill data for a String cluster.
// When oldFormat is true (≤2.14), length is plain ReadUnsigned and
// isTwoByte is determined by the cluster CID (ct.TwoByteString).
// When oldFormat is false (≥2.16), length is encoded as (length<<1)|flag.
func readFillStrings(s *dartfmt.Stream, cm *ClusterMeta, oldFormat bool, ct *snapshot.CIDTable) ([]ParsedString, error) {
	count := int(cm.Count)
	if count <= 0 {
		return nil, nil
	}

	// In old format, the CID determines one-byte vs two-byte for the entire cluster.
	cidIsTwoByte := oldFormat && ct != nil && cm.CID == ct.TwoByteString

	parsed := make([]ParsedString, 0, initialCaptureCap(cm.Count, s.Remaining()))
	ref := cm.StartRef

	for i := 0; i < count; i++ {
		encoded, err := s.ReadUnsigned()
		if err != nil {
			return parsed, fmt.Errorf("string %d/%d encoded: %w", i, count, err)
		}
		if err := validateFillLength(cm, int64(i), encoded, "string"); err != nil {
			return parsed, err
		}

		var length int
		var isTwoByte bool
		if oldFormat {
			length = int(encoded)
			isTwoByte = cidIsTwoByte
		} else {
			length = int(encoded >> 1)
			isTwoByte = (encoded & 1) != 0
		}

		var value string
		if isTwoByte {
			nbytes := length * 2
			raw, err := s.ReadBytes(nbytes)
			if err != nil {
				return parsed, fmt.Errorf("string %d/%d data (%d bytes): %w", i, count, nbytes, err)
			}
			runes := make([]rune, length)
			for j := 0; j < length; j++ {
				runes[j] = rune(uint16(raw[j*2]) | uint16(raw[j*2+1])<<8)
			}
			value = string(runes)
		} else {
			raw, err := s.ReadBytes(length)
			if err != nil {
				return parsed, fmt.Errorf("string %d/%d data (%d bytes): %w", i, count, length, err)
			}
			value = decodeLatin1(raw)
		}

		parsed = append(parsed, ParsedString{
			RefID:     ref,
			Value:     value,
			IsOneByte: !isTwoByte,
		})
		ref++
	}

	return parsed, nil
}

// extractRODataStrings reads string data from the data image for ROData string clusters.
// When strings use ROData format (non-compressed-pointers), the string bytes live
// in the data image region of the snapshot, not in the fill stream.
// The alloc phase recorded offset deltas in cm.Lengths.
// dataImageObjStart is the byte offset within data[] where ROData objects begin.
//
// The alignment shift and CID tag decode are version-dependent:
//   - alignment: dataImageAlignment(profile) — 16 for ≤2.18, 64 for ≥2.19
//     (was hardcoded << 5 = 32, matching NEITHER — P0-3/D-001)
//   - CID decode: uses DecodeTags (bits 12-31, 20-bit mask) for v3.x+
//     (was hardcoded >> 16 & 0xFFFF, wrong for CIDs > 65535 — P0-4/D-002)
//
// unreadable counts the objects whose offset overflows, whose header or
// payload lies outside data, or whose length is invalid: each is dropped or
// recorded with an empty Value, and Result.RODataStringsUnreadable carries the
// total so `aotopsy verify` (G6) can report it.
func extractRODataStrings(data []byte, cm *ClusterMeta, ct *snapshot.CIDTable, dataImageObjStart int64, profile *snapshot.VersionProfile, budget *rodataBudget) (parsed []ParsedString, unreadable int, err error) {
	classIDTagPos, classIDTagSize, ok := snapshot.ClassIdTagLayout(profile.DartVersion)
	if !ok {
		return nil, 0, nil
	}
	if len(cm.Lengths) == 0 || dataImageObjStart <= 0 {
		return nil, 0, nil
	}

	// The ROData running_offset delta is encoded in units of kObjectAlignment
	// (RODataDeserializationCluster::ReadAlloc: `running_offset += ReadUnsigned()
	// << kObjectAlignmentLog2`).
	// SDK @3.12.2 runtime/vm/pointer_tagging.h:31-33:
	//   64-bit: kObjectAlignment = 16, kObjectAlignmentLog2 = 4
	//   32-bit: kObjectAlignment = 8,  kObjectAlignmentLog2 = 3
	//
	// 32-bit String header layout (!defined(HASH_IN_OBJECT_HEADER)):
	//   SDK @2.18.0 runtime/vm/raw_object.h: +0 tags(4), +4 length(4), +8 hash(4), +12 data
	//   SDK @2.19.0..3.14.0 runtime/vm/raw_object.h: +0 tags(4), +4 hash(4), +8 length(4), +12 data
	//   OneByteString_data_offset = TwoByteString_data_offset = 12 (0xc) on all 32-bit versions.
	alignShift := uint(4)
	hdrBytes := int64(16)
	lenOffset32 := int64(8) // >=2.19: hash at +4, length at +8
	if profile.Is32Bit {
		alignShift = 3
		hdrBytes = 12
		if !snapshot.VersionAtLeast(profile.DartVersion, "2.19.0") {
			lenOffset32 = 4 // <=2.18: length at +4, hash at +8
		}
	}

	headerAdjust := int64(0)

	runningOffset := int64(0)
	ref := cm.StartRef

	for i := 0; i < len(cm.Lengths); i++ {
		nextOffset, ok := advanceRODataOffset(runningOffset, cm.Lengths[i], alignShift)
		if !ok {
			unreadable += len(cm.Lengths) - i
			break
		}
		runningOffset = nextOffset
		objPos, ok := checkedAddNonnegativeInt64(dataImageObjStart, runningOffset)
		if !ok {
			unreadable += len(cm.Lengths) - i
			break
		}
		objPos, ok = checkedAddNonnegativeInt64(objPos, headerAdjust)
		if !ok {
			unreadable += len(cm.Lengths) - i
			break
		}

		// Need at least hdrBytes (16 on 64-bit, 12 on 32-bit) for object header.
		if int64(len(data)) < hdrBytes || objPos > int64(len(data))-hdrBytes {
			unreadable++
			ref++
			continue
		}

		var tags32 uint32
		if profile.Is32Bit {
			tags32 = binary.LittleEndian.Uint32(data[objPos : objPos+4])
		} else {
			tags32 = uint32(binary.LittleEndian.Uint64(data[objPos : objPos+8]))
		}
		cid := int((tags32 >> classIDTagPos) & ((1 << classIDTagSize) - 1))

		// Check if this is a string object.
		isOneByte := cid == ct.OneByteString
		isTwoByte := ct.TwoByteString != 0 && cid == ct.TwoByteString

		if !isOneByte && !isTwoByte {
			// Non-string ROData object (TypeArguments, Array, etc.). Skip it.
			ref++
			continue
		}

		var lenSmi int64
		if profile.Is32Bit {
			lenSmi = int64(int32(binary.LittleEndian.Uint32(data[objPos+lenOffset32 : objPos+lenOffset32+4])))
		} else {
			lenSmi = int64(binary.LittleEndian.Uint64(data[objPos+8 : objPos+16]))
		}
		strLen := lenSmi >> 1 // Smi decode (kSmiTagShift=1)

		if strLen < 0 || strLen > 1<<20 {
			if err := budget.charge(48); err != nil {
				return nil, 0, err
			}
			unreadable++
			parsed = append(parsed, ParsedString{RefID: ref, Value: "", IsOneByte: isOneByte})
			ref++
			continue
		}

		dataStart := objPos + hdrBytes
		var value string
		if isTwoByte {
			nbytes := strLen * 2
			if dataStart < 0 || dataStart > int64(len(data)) || nbytes > int64(len(data))-dataStart {
				if err := budget.charge(48); err != nil {
					return nil, 0, err
				}
				unreadable++
				parsed = append(parsed, ParsedString{RefID: ref, Value: "", IsOneByte: false})
				ref++
				continue
			}
			if err := budget.charge(48 + strLen*8); err != nil {
				return nil, 0, err
			}
			runes := make([]rune, strLen)
			for j := int64(0); j < strLen; j++ {
				off := dataStart + j*2
				runes[j] = rune(uint16(data[off]) | uint16(data[off+1])<<8)
			}
			value = string(runes)
		} else {
			if dataStart < 0 || dataStart > int64(len(data)) || strLen > int64(len(data))-dataStart {
				if err := budget.charge(48); err != nil {
					return nil, 0, err
				}
				unreadable++
				parsed = append(parsed, ParsedString{RefID: ref, Value: "", IsOneByte: true})
				ref++
				continue
			}
			if err := budget.charge(48 + strLen); err != nil {
				return nil, 0, err
			}
			value = decodeLatin1(data[dataStart : dataStart+strLen])
		}

		parsed = append(parsed, ParsedString{
			RefID:     ref,
			Value:     value,
			IsOneByte: isOneByte,
		})
		ref++
	}

	return parsed, unreadable, nil
}
