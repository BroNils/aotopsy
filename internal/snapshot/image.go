// Image header and InstructionsSection parsing for Dart AOT instruction snapshots.

package snapshot

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ImageHeader represents the header at the start of a Dart AOT instructions image.
// Layout (arm64, 64-bit words):
//
//	+0x00: ImageSize (uword) — total size of image including header
//	+0x08: InstructionsSectionOffset (uword) — offset from image start to InstructionsSection object
type ImageHeader struct {
	ImageSize                 uint64
	InstructionsSectionOffset uint64
}

// InstructionsSection represents the InstructionsSection heap object.
// Layout (arm64):
//
//	+0x00: tags_ (uword) — object header tag
//	+0x08: payload_length_ (uword) — instruction bytes that follow
//	+0x10: bss_offset_ (int64) — offset to BSS section
//	+0x18: instructions_relocated_address_ (uword)
//	+0x20: build_id_offset_ (int64)
//	+0x28: data[] — actual machine code starts here
type InstructionsSection struct {
	Tags                         uint64
	PayloadLength                uint64
	BSSOffset                    int64
	InstructionsRelocatedAddress uint64
	BuildIDOffset                int64
	CodeOffset                   uint64 // file offset where actual code begins (computed)
}

const (
	imageHeaderSize              = 16 // 2 * 8 bytes (64-bit)
	imageHeaderSize32            = 8  // 2 * 4 bytes (32-bit ARM32; Image::FieldValue uses uword)
	instructionsSection210       = 16 // tags + payload_length on 64-bit Dart 2.10
	instructionsSection210_32    = 8  // tags + payload_length on 32-bit Dart 2.10
	instructionsSectionFields    = 40 // 5 * 8 bytes (tag + 4 fields, 64-bit)
	instructionsSectionFields32  = 20 // 5 * 4 bytes (tag + 4 fields, 32-bit ARM32; SDK @3.4.3 runtime_offsets_extracted.h)
	instructionsSectionAligned   = 64 // 3.5+ 64-bit: RoundUp(40, 32) = 64
	instructionsSectionAligned32 = 32 // 3.5+ 32-bit: RoundUp(20, 32) = 32 (SDK @3.12.2 runtime_offsets_extracted.h:704)
)

// InstructionsSectionHeaderSize returns the exact serialized header size for a
// supported Dart profile. The layout is a profile dimension rather than a
// version comparison so a new compatibility family cannot silently inherit the
// nearest known image format.
func InstructionsSectionHeaderSize(profile *VersionProfile) (uint64, error) {
	if !IsExactSupportedProfile(profile) {
		return 0, errors.New("image: exact supported Dart profile required")
	}
	if profile.Is32Bit {
		switch profile.InstructionsImage {
		case InstructionsImageLegacy210:
			return instructionsSection210_32, nil
		case InstructionsImageSection40:
			return instructionsSectionFields32, nil
		case InstructionsImageSection64:
			return instructionsSectionAligned32, nil
		default:
			return 0, fmt.Errorf("image: unverified 32-bit instructions image layout for %s", profile.DartVersion)
		}
	}
	switch profile.InstructionsImage {
	case InstructionsImageLegacy210:
		return instructionsSection210, nil
	case InstructionsImageSection40:
		return instructionsSectionFields, nil
	case InstructionsImageSection64:
		return instructionsSectionAligned, nil
	default:
		return 0, fmt.Errorf("image: unverified instructions image layout for %s", profile.DartVersion)
	}
}

// ParseImageHeader reads a 64-bit Image header from raw instruction section bytes.
func ParseImageHeader(data []byte) (*ImageHeader, error) {
	return ParseImageHeaderForArch(data, false)
}

// ParseImageHeaderForArch reads the Image header using 32-bit or 64-bit uword
// fields matching SDK Image::FieldValue (runtime/vm/image_snapshot.h:127-130).
func ParseImageHeaderForArch(data []byte, is32Bit bool) (*ImageHeader, error) {
	if is32Bit {
		if len(data) < imageHeaderSize32 {
			return nil, errors.New("image: data too short for 32-bit header")
		}
		return &ImageHeader{
			ImageSize:                 uint64(binary.LittleEndian.Uint32(data[0:4])),
			InstructionsSectionOffset: uint64(binary.LittleEndian.Uint32(data[4:8])),
		}, nil
	}
	if len(data) < imageHeaderSize {
		return nil, errors.New("image: data too short for header")
	}
	return &ImageHeader{
		ImageSize:                 binary.LittleEndian.Uint64(data[0:8]),
		InstructionsSectionOffset: binary.LittleEndian.Uint64(data[8:16]),
	}, nil
}

// ParseInstructionsSection reads a 64-bit InstructionsSection object from raw bytes.
func ParseInstructionsSection(data []byte, offset, headerSize uint64) (*InstructionsSection, error) {
	return ParseInstructionsSectionForArch(data, offset, headerSize, false)
}

// ParseInstructionsSectionForArch reads the InstructionsSection object using
// 32-bit or 64-bit target words (SDK @3.12.2 runtime/vm/raw_object.h:2218-2237).
func ParseInstructionsSectionForArch(data []byte, offset, headerSize uint64, is32Bit bool) (*InstructionsSection, error) {
	if is32Bit {
		if headerSize < instructionsSectionFields32 {
			return nil, fmt.Errorf("image: 32-bit InstructionsSection header size %d < %d", headerSize, instructionsSectionFields32)
		}
		if offset > uint64(len(data)) || headerSize > uint64(len(data))-offset {
			return nil, fmt.Errorf("image: data too short for 32-bit InstructionsSection at 0x%x", offset)
		}
		start := int(offset)
		d := data[start : start+instructionsSectionFields32]
		return &InstructionsSection{
			Tags:                         uint64(binary.LittleEndian.Uint32(d[0:4])),
			PayloadLength:                uint64(binary.LittleEndian.Uint32(d[4:8])),
			BSSOffset:                    int64(int32(binary.LittleEndian.Uint32(d[8:12]))),
			InstructionsRelocatedAddress: uint64(binary.LittleEndian.Uint32(d[12:16])),
			BuildIDOffset:                int64(int32(binary.LittleEndian.Uint32(d[16:20]))),
			CodeOffset:                   offset + headerSize,
		}, nil
	}
	if headerSize < instructionsSectionFields {
		return nil, fmt.Errorf("image: InstructionsSection header size %d < %d", headerSize, instructionsSectionFields)
	}
	if offset > uint64(len(data)) || headerSize > uint64(len(data))-offset {
		return nil, fmt.Errorf("image: data too short for InstructionsSection at 0x%x", offset)
	}

	start := int(offset)
	d := data[start : start+instructionsSectionFields]
	return &InstructionsSection{
		Tags:                         binary.LittleEndian.Uint64(d[0:8]),
		PayloadLength:                binary.LittleEndian.Uint64(d[8:16]),
		BSSOffset:                    int64(binary.LittleEndian.Uint64(d[16:24])),
		InstructionsRelocatedAddress: binary.LittleEndian.Uint64(d[24:32]),
		BuildIDOffset:                int64(binary.LittleEndian.Uint64(d[32:40])),
		CodeOffset:                   offset + headerSize,
	}, nil
}

// CodeRegion extracts the actual machine code bytes from an instruction image.
// Returns the code bytes, their VA offset from the image start, and the payload
// length.
func CodeRegion(imageData []byte, profile *VersionProfile) (code []byte, codeOffsetInImage uint64, payloadLen uint64, err error) {
	if !IsExactSupportedProfile(profile) {
		return nil, 0, 0, errors.New("image: exact supported Dart profile required")
	}
	hdr, err := ParseImageHeaderForArch(imageData, profile.Is32Bit)
	if err != nil {
		return nil, 0, 0, err
	}
	if profile.ImageHeaderSize == 0 {
		return nil, 0, 0, fmt.Errorf("image: unverified Image header size for %s", profile.DartVersion)
	}
	minImageHeader := profile.ImageHeaderSize
	if hdr.ImageSize < minImageHeader {
		return nil, 0, 0, fmt.Errorf("image: declared image size %d is smaller than verified header %d", hdr.ImageSize, minImageHeader)
	}
	if hdr.ImageSize > uint64(len(imageData)) {
		return nil, 0, 0, fmt.Errorf("image: declared image size %d exceeds available %d bytes", hdr.ImageSize, len(imageData))
	}
	imageData = imageData[:int(hdr.ImageSize)]

	// Dart 2.10 is the only supported format without an Image-header field that
	// points at InstructionsSection. That distinction is carried explicitly by
	// the profile rather than inferred from a version string.
	if profile.InstructionsImage == InstructionsImageLegacy210 {
		sectionOff := minImageHeader
		headerSize, err := InstructionsSectionHeaderSize(profile)
		if err != nil {
			return nil, 0, 0, err
		}
		codeStart := sectionOff + headerSize
		if hdr.ImageSize < codeStart {
			return nil, 0, 0, fmt.Errorf("image: legacy image size %d is too small for InstructionsSection header", hdr.ImageSize)
		}
		var payloadLen uint64
		if profile.Is32Bit {
			payloadLen = uint64(binary.LittleEndian.Uint32(imageData[sectionOff+4 : sectionOff+8]))
		} else {
			payloadLen = binary.LittleEndian.Uint64(imageData[sectionOff+8 : sectionOff+16])
		}
		if payloadLen > hdr.ImageSize-codeStart {
			return nil, codeStart, 0, fmt.Errorf("image: legacy payload length 0x%x exceeds image size 0x%x", payloadLen, hdr.ImageSize)
		}
		return imageData[int(codeStart):int(codeStart+payloadLen)], codeStart, payloadLen, nil
	}
	if profile.InstructionsImage != InstructionsImageSection40 && profile.InstructionsImage != InstructionsImageSection64 {
		return nil, 0, 0, fmt.Errorf("image: unverified instructions image layout for %s", profile.DartVersion)
	}
	if hdr.InstructionsSectionOffset < minImageHeader || hdr.InstructionsSectionOffset >= hdr.ImageSize {
		return nil, 0, 0, fmt.Errorf("image: invalid InstructionsSection offset 0x%x for image size 0x%x",
			hdr.InstructionsSectionOffset, hdr.ImageSize)
	}

	headerSize, err := InstructionsSectionHeaderSize(profile)
	if err != nil {
		return nil, 0, 0, err
	}
	sect, err := ParseInstructionsSectionForArch(imageData, hdr.InstructionsSectionOffset, headerSize, profile.Is32Bit)
	if err != nil {
		return nil, 0, 0, err
	}

	codeStart := sect.CodeOffset
	if codeStart > hdr.ImageSize {
		return nil, codeStart, 0, fmt.Errorf("image: code start 0x%x exceeds image size 0x%x", codeStart, hdr.ImageSize)
	}
	if sect.PayloadLength > hdr.ImageSize-codeStart {
		return nil, codeStart, 0, fmt.Errorf("image: payload length 0x%x at 0x%x exceeds image size 0x%x",
			sect.PayloadLength, codeStart, hdr.ImageSize)
	}
	codeEnd := codeStart + sect.PayloadLength

	return imageData[int(codeStart):int(codeEnd)], codeStart, sect.PayloadLength, nil
}
