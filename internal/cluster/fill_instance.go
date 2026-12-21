package cluster

import (
	"fmt"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
)

// instanceCarriesUnboxedBitmap reports whether the Instance cluster writes its
// own copy of the unboxed-fields bitmap into its fill.
//
// InstanceSerializationCluster::WriteFill gained
//
//	s->WriteUnsigned64(CalculateTargetUnboxedFieldsBitmap(s, cid_).Value());
//
// after 2.10: at that tag clustered_snapshot.cc mentions the bitmap only in
// the Class cluster (write at WriteClass, read/skip in ClassDeserialization-
// Cluster::ReadFill), while 2.12.0, 2.13.0 and 2.14.0 all carry the extra
// Instance-cluster pair as well.
func instanceCarriesUnboxedBitmap(profile *snapshot.VersionProfile) bool {
	return snapshot.VersionAtLeast(profile.DartVersion, "2.12.0")
}

// readFillInstance captures Instance fill data. Per object:
//
//	[2.10 only] Read<bool>(is_canonical)
//	for each field offset from header to next_field_offset:
//	  if unboxed: ReadWordWith32BitReads (2 × ReadTagged32)
//	  else: ReadRef
//
// The unboxed bitmap says which slots are raw machine words instead of refs,
// and WHERE it comes from is version-dependent:
//
//	2.10       the Class cluster's fill, per class id -- the Instance cluster
//	           writes none of its own. Passed in via classBitmaps.
//	>= 2.12    the Instance cluster's own fill, one ReadUnsigned64 up front.
//
// Treating 2.10 like the later versions leaves the bitmap zero, so every
// unboxed slot is read as one ref instead of two 32-bit reads. That silently
// under-runs the fill -- on a real 2.10 sample by 392 bytes, identically on
// arm64 and x64 -- which lands the roots section 392 bytes early and takes the
// whole dispatch table with it.
//
// header_words: 2 for compressed pointers (tags + hash = 2 × 4 bytes = 2 compressed words).
// header_words: 1 for uncompressed (tags = 1 × 8 bytes = 1 word).
func readFillInstance(s *dartfmt.Stream, cm *ClusterMeta, profile *snapshot.VersionProfile, classBitmaps map[int32]uint64) ([]InstanceInfo, error) {
	var result []InstanceInfo
	fillRefUnsigned := profile.FillRefUnsigned
	compressedPointers := profile.CompressedPointers
	preCanonicalSplit := profile.PreCanonicalSplit

	var bitmap uint64
	if instanceCarriesUnboxedBitmap(profile) {
		v, err := s.ReadUnsigned64()
		if err != nil {
			return result, fmt.Errorf("instance(%d) bitmap: %w", cm.CID, err)
		}
		bitmap = v
	} else {
		bitmap = classBitmaps[int32(cm.CID)]
	}

	nfo := int(cm.NextFieldOffsetInWords)
	if nfo <= 0 {
		return result, nil
	}
	headerWords := 1
	wordSize := 8
	if profile.Is32Bit {
		// SDK @3.12.2 runtime/vm/object.h & datastream.h:161-168:
		// On 32-bit targets (TARGET_ARCH_ARM), sizeof(UntaggedInstance) = 4
		// (1 machine word) and kBitsPerWord / kBitsPerInt32 == 1, so
		// ReadWordWith32BitReads performs a single ReadTagged32 per unboxed slot.
		wordSize = 4
		headerWords = sdk.ARM32InstanceSize / wordSize
	} else if compressedPointers {
		headerWords = 2
		wordSize = 4
	}
	if nfo < headerWords {
		return result, fmt.Errorf("instance(%d) next_field_offset %d is inside %d-word object header", cm.CID, nfo, headerWords)
	}
	if cm.InstanceSizeInWords > 0 && nfo > int(cm.InstanceSizeInWords) {
		return result, fmt.Errorf("instance(%d) next_field_offset %d exceeds instance_size %d",
			cm.CID, nfo, cm.InstanceSizeInWords)
	}
	numFields := nfo - headerWords

	ref := cm.StartRef
	for i := int64(0); i < cm.Count; i++ {
		if preCanonicalSplit {
			if _, err := s.ReadByte(); err != nil {
				return result, fmt.Errorf("instance(%d) %d/%d is_canonical: %w", cm.CID, i, cm.Count, err)
			}
		}
		inst := InstanceInfo{
			RefID:         ref,
			CID:           cm.CID,
			HeaderWords:   headerWords,
			NumFieldSlots: numFields,
		}
		for j := 0; j < numFields; j++ {
			fieldWordIdx := headerWords + j
			isUnboxed := fieldWordIdx < 64 && (bitmap>>uint(fieldWordIdx))&1 != 0
			// Two 32-bit reads per unboxed slot on 64-bit, one 32-bit read on 32-bit.
			// SDK @3.12.2 runtime/vm/datastream.h:161-168:
			//
			//	uword ReadWordWith32BitReads() {
			//	  constexpr intptr_t kNumRead32PerWord =
			//	      kBitsPerWord / kBitsPerInt32; // 2 on 64-bit, 1 on 32-bit
			//
			// On 64-bit, compressed pointers do not change kBitsPerWord (still 64),
			// so unboxed slots always perform 2 ReadTagged32 reads. On 32-bit ARM32,
			// kBitsPerWord == 32, so each set bit in unboxed_fields_bitmap performs
			// 1 ReadTagged32 read (64-bit doubles/int64s set two consecutive bits in
			// CalculateTargetUnboxedFieldsBitmap).
			if isUnboxed {
				if _, err := s.ReadTagged32(); err != nil {
					return result, fmt.Errorf("instance(%d) %d/%d unboxed field %d lo: %w", cm.CID, i, cm.Count, j, err)
				}
				if !profile.Is32Bit {
					if _, err := s.ReadTagged32(); err != nil {
						return result, fmt.Errorf("instance(%d) %d/%d unboxed field %d hi: %w", cm.CID, i, cm.Count, j, err)
					}
				}
				continue
			}
			fieldRef, err := readRef(s, fillRefUnsigned)
			if err != nil {
				return result, fmt.Errorf("instance(%d) %d/%d ref %d: %w", cm.CID, i, cm.Count, j, err)
			}
			// Byte offset in the same coordinate system BuildClassLayouts
			// uses for FieldInfo: word index from the object start times the
			// word size (4 under compressed pointers, else 8).
			if fieldWordIdx > int(^uint32(0)>>1)/wordSize {
				return result, fmt.Errorf("instance(%d) field word index %d overflows int32 byte offset", cm.CID, fieldWordIdx)
			}
			inst.Fields = append(inst.Fields, InstanceFieldRef{
				ByteOffset: int32(fieldWordIdx * wordSize),
				Ref:        int(fieldRef),
			})
		}
		result = append(result, inst)
		ref++
	}
	return result, nil
}

// skipFillRecord skips Record fill.
// Per object: ReadRef(shape) + num_fields × ReadRef(field).
// skipFillRecord skips Record fill.
// Per object: ReadUnsigned(shape) + num_fields × ReadRef(field).
// num_fields = RecordShape.NumFieldsBitField (lower 16 bits of shape).
