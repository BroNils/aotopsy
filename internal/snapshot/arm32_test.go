package snapshot

import (
	"encoding/binary"
	"testing"
)

func TestARM32CodeRegionAndDataImageValidation(t *testing.T) {
	cases := []struct {
		version        string
		imgHdrSize     uint64
		sectHeaderSize uint64
		legacy         bool
	}{
		{"2.10.0", 16, 8, true},
		{"3.4.3", 64, 20, false},
		{"3.12.2", 64, 32, false},
	}

	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			p := ProfileForVersion(tc.version)
			if p == nil {
				t.Fatalf("missing profile %s", tc.version)
			}
			p.Is32Bit = true
			p.BuildMode = BuildProduct

			gotSectHdr, err := InstructionsSectionHeaderSize(p)
			if err != nil {
				t.Fatalf("InstructionsSectionHeaderSize: %v", err)
			}
			if gotSectHdr != tc.sectHeaderSize {
				t.Fatalf("sectHeaderSize = %d, want %d", gotSectHdr, tc.sectHeaderSize)
			}

			payload := []byte{0x1e, 0xff, 0x2f, 0xe1, 0x00, 0xf0, 0x20, 0xe3} // bx lr; nop
			imgSize := tc.imgHdrSize + tc.sectHeaderSize + uint64(len(payload))
			img := make([]byte, imgSize)
			binary.LittleEndian.PutUint32(img[0:4], uint32(imgSize))
			if tc.legacy {
				// Dart 2.10: payload_length at sectionOff + 4 (uword = 4)
				binary.LittleEndian.PutUint32(img[tc.imgHdrSize+4:tc.imgHdrSize+8], uint32(len(payload)))
			} else {
				binary.LittleEndian.PutUint32(img[4:8], uint32(tc.imgHdrSize))
				binary.LittleEndian.PutUint32(img[tc.imgHdrSize+4:tc.imgHdrSize+8], uint32(len(payload)))
			}
			copy(img[tc.imgHdrSize+tc.sectHeaderSize:], payload)

			code, codeOff, payLen, err := CodeRegion(img, p)
			if err != nil {
				t.Fatalf("CodeRegion 32-bit %s: %v", tc.version, err)
			}
			if codeOff != tc.imgHdrSize+tc.sectHeaderSize || payLen != uint64(len(payload)) {
				t.Fatalf("codeOff=%d payLen=%d, want %d/%d", codeOff, payLen, tc.imgHdrSize+tc.sectHeaderSize, len(payload))
			}
			if string(code) != string(payload) {
				t.Fatalf("code bytes mismatch: got %x, want %x", code, payload)
			}

			// Validate DataImage header (4-byte ImageSize at aligned offset).
			totalSize := int64(32)
			dataStart, _ := roundUpUint64(uint64(totalSize), uint64(p.DataImageAlignment))
			dataRegion := make([]byte, dataStart+tc.imgHdrSize+16)
			binary.LittleEndian.PutUint32(dataRegion[dataStart:dataStart+4], uint32(tc.imgHdrSize+16))
			if err := validateDataImageRegion(dataRegion, &Header{TotalSize: totalSize}, p); err != nil {
				t.Fatalf("validateDataImageRegion 32-bit %s: %v", tc.version, err)
			}
		})
	}
}
