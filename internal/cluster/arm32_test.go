package cluster

import (
	"encoding/binary"
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

func TestExtractRODataStringsARM32BothEras(t *testing.T) {
	for _, tc := range []struct {
		version  string
		lenOff   int
		wantStr1 string
		wantStr2 string
	}{
		{"2.18.0", 4, "arm32_pre219", "hé"},
		{"3.12.2", 8, "arm32_post219", "Ω!"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			p := snapshot.ProfileForVersion(tc.version)
			if p == nil {
				t.Fatalf("missing profile %s", tc.version)
			}
			p.Is32Bit = true
			p.BuildMode = snapshot.BuildProduct
			tagPos, _, ok := snapshot.ClassIdTagLayout(p.DartVersion)
			if !ok {
				t.Fatalf("missing tag layout for %s", tc.version)
			}

			// Place two objects in a synthetic DataImage starting at dataImageObjStart=64:
			// Obj 0 at delta=2 (2 << 3 = +16 bytes -> offset 80): OneByteString
			// Obj 1 at delta=4 (4 << 3 = +32 bytes -> offset 112): TwoByteString
			buf := make([]byte, 256)
			obj0 := 64 + 16
			binary.LittleEndian.PutUint32(buf[obj0:obj0+4], uint32(p.CIDs.OneByteString)<<tagPos)
			binary.LittleEndian.PutUint32(buf[obj0+tc.lenOff:obj0+tc.lenOff+4], uint32(len(tc.wantStr1)<<1))
			copy(buf[obj0+12:], []byte(tc.wantStr1))

			obj1 := obj0 + 32
			runes := []rune(tc.wantStr2)
			binary.LittleEndian.PutUint32(buf[obj1:obj1+4], uint32(p.CIDs.TwoByteString)<<tagPos)
			binary.LittleEndian.PutUint32(buf[obj1+tc.lenOff:obj1+tc.lenOff+4], uint32(len(runes)<<1))
			for i, r := range runes {
				binary.LittleEndian.PutUint16(buf[obj1+12+i*2:obj1+12+i*2+2], uint16(r))
			}

			cm := &ClusterMeta{
				StartRef: 10,
				Count:    2,
				Lengths:  []int64{2, 4},
			}
			got, _, err := extractRODataStrings(buf, cm, p.CIDs, 64, p, &rodataBudget{limit: 1 << 20})
			if err != nil {
				t.Fatalf("extractRODataStrings ARM32 %s: %v", tc.version, err)
			}
			if len(got) != 2 {
				t.Fatalf("len(got) = %d, want 2", len(got))
			}
			if got[0].Value != tc.wantStr1 || !got[0].IsOneByte {
				t.Errorf("str[0] = %+v, want %q one-byte", got[0], tc.wantStr1)
			}
			if got[1].Value != tc.wantStr2 || got[1].IsOneByte {
				t.Errorf("str[1] = %+v, want %q two-byte", got[1], tc.wantStr2)
			}
		})
	}
}

func TestReadFillInstanceARM32SingleTagged32PerUnboxedWord(t *testing.T) {
	p := snapshot.ProfileForVersion("3.12.2")
	p.Is32Bit = true
	p.BuildMode = snapshot.BuildProduct

	// 1 instance, headerWords=1, nfo=3 -> 2 fields at word indices 1 (unboxed) and 2 (ref).
	// Bitmap = 1<<1 = 0x2.
	// Stream:
	//   bitmap (Unsigned64): 0x02 | 0x80 = 0x82
	//   unboxed word 1 (single ReadTagged32, NOT two): 0x2a | 0x80 = 0xaa (value 42)
	//   ref word 2 (Unsigned): 0x07 | 0x80 = 0x87 (ref 7)
	streamBytes := []byte{0x82, 0xaa, 0x87}
	s := dartfmt.NewStream(streamBytes)
	cm := &ClusterMeta{
		CID:                    200,
		StartRef:               50,
		Count:                  1,
		NextFieldOffsetInWords: 3,
		InstanceSizeInWords:    4,
	}
	insts, err := readFillInstance(s, cm, p, nil)
	if err != nil {
		t.Fatalf("readFillInstance ARM32: %v", err)
	}
	if s.Remaining() != 0 {
		t.Fatalf("stream has %d unconsumed bytes, want 0 (single ReadTagged32 per unboxed word)", s.Remaining())
	}
	if len(insts) != 1 || len(insts[0].Fields) != 1 {
		t.Fatalf("insts = %+v, want 1 instance with 1 ref field", insts)
	}
	if insts[0].Fields[0].ByteOffset != 8 || insts[0].Fields[0].Ref != 7 {
		t.Errorf("field = %+v, want ByteOffset=8 (word 2 * 4) Ref=7", insts[0].Fields[0])
	}
}

func TestParseInstructionsTableARM32Header12Bytes(t *testing.T) {
	p := snapshot.ProfileForVersion("3.12.2")
	p.Is32Bit = true
	p.BuildMode = snapshot.BuildProduct

	isoHdr := &snapshot.Header{TotalSize: 32} // rounds up to DataImage at 64
	tableRelOff := int64(64)                  // object at byte 128
	payloadOff := 128 + 12                    // 12-byte 32-bit OneByteString header

	buf := make([]byte, payloadOff+16+2*8)
	// Data header: canon_offset=0, length=2, first_entry_with_code=1, pad=0
	binary.LittleEndian.PutUint32(buf[payloadOff+0:payloadOff+4], 0)
	binary.LittleEndian.PutUint32(buf[payloadOff+4:payloadOff+8], 2)
	binary.LittleEndian.PutUint32(buf[payloadOff+8:payloadOff+12], 1)
	// Entry 0: pc_offset=0x100
	binary.LittleEndian.PutUint32(buf[payloadOff+16:payloadOff+20], 0x100)
	// Entry 1: pc_offset=0x120
	binary.LittleEndian.PutUint32(buf[payloadOff+24:payloadOff+28], 0x120)

	tbl, err := ParseInstructionsTable(buf, &Header{InstructionTableDataOffset: tableRelOff}, p, isoHdr)
	if err != nil {
		t.Fatalf("ParseInstructionsTable ARM32: %v", err)
	}
	if tbl.Length != 2 || tbl.FirstEntryWithCode != 1 || tbl.Entries[0].PCOffset != 0x100 || tbl.Entries[1].PCOffset != 0x120 {
		t.Fatalf("unexpected ARM32 InstructionsTable: %+v", tbl)
	}
}
