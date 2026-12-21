package analysis

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"aotopsy/internal/snapshot"
)

// Hermetic container fixtures: a synthetic ARM32 ELF and a synthetic arm64 /
// x86_64 Mach-O that pass snapshot.ExtractIdentity, so the OpenInput container
// logic runs in CI without a samples/ corpus.

const (
	synthDartHash     = "ace654289f5abc240509fc941453ebc5" // Dart 3.12.2
	synthARM32Feature = "product arm android no-compressed-pointers"
)

func synthARM32ELF(t *testing.T) []byte {
	t.Helper()
	return buildSyntheticARM32DartSOBytes(t, synthDartHash, synthARM32Feature)
}

func synthSnapshotData(hash, features string) []byte {
	snap := make([]byte, 0x200)
	copy(snap[0:4], []byte{0xf5, 0xf5, 0xdc, 0xdc})
	binary.LittleEndian.PutUint64(snap[4:12], 0x7c)
	binary.LittleEndian.PutUint64(snap[12:20], uint64(snapshot.KindFullAOT))
	copy(snap[20:52], hash)
	copy(snap[52:], append([]byte(features), 0))
	return snap
}

// synthDartMachO builds a thin Mach-O whose four legacy snapshot symbols map
// into one file-backed segment. extraCmds are appended load commands.
func synthDartMachO(cpu macho.Cpu, subtype uint32, extraCmds ...[]byte) []byte {
	const (
		headerSize = 32
		segCmdSize = 72
		symCmdSize = 24
		vmaddr     = 0x4000
	)
	snap := synthSnapshotData(synthDartHash, "product arm64 ios no-compressed-pointers")
	instr := make([]byte, 0x40)
	payload := bytes.Join([][]byte{snap, snap, instr, instr}, nil)
	offsets := []int{0, len(snap), 2 * len(snap), 2*len(snap) + len(instr)}
	names := []string{snapshot.SymVmSnapshotData, snapshot.SymIsolateSnapshotData,
		snapshot.SymVmSnapshotInstructions, snapshot.SymIsolateSnapshotInstructions}

	sizeofcmds := segCmdSize + symCmdSize
	for _, c := range extraCmds {
		sizeofcmds += len(c)
	}
	payloadOff := (headerSize + sizeofcmds + 15) &^ 15
	symOff := payloadOff + len(payload)
	strOff := symOff + len(names)*16
	var strtab bytes.Buffer
	strtab.WriteByte(0)
	strx := make([]int, len(names))
	for i, n := range names {
		strx[i] = strtab.Len()
		strtab.WriteString(n)
		strtab.WriteByte(0)
	}

	var b bytes.Buffer
	le := binary.LittleEndian
	w32 := func(v uint32) { _ = binary.Write(&b, le, v) }
	w64 := func(v uint64) { _ = binary.Write(&b, le, v) }
	w32(macho.Magic64)
	w32(uint32(cpu))
	w32(subtype)
	w32(uint32(macho.TypeDylib))
	w32(uint32(2 + len(extraCmds)))
	w32(uint32(sizeofcmds))
	w32(0)
	w32(0)
	// LC_SEGMENT_64 __TEXT, no sections.
	w32(uint32(macho.LoadCmdSegment64))
	w32(segCmdSize)
	b.Write(append([]byte("__TEXT"), make([]byte, 10)...))
	w64(vmaddr)
	w64(uint64(len(payload)))
	w64(uint64(payloadOff))
	w64(uint64(len(payload)))
	w32(5)
	w32(5)
	w32(0)
	w32(0)
	// LC_SYMTAB
	w32(uint32(macho.LoadCmdSymtab))
	w32(symCmdSize)
	w32(uint32(symOff))
	w32(uint32(len(names)))
	w32(uint32(strOff))
	w32(uint32(strtab.Len()))
	for _, c := range extraCmds {
		b.Write(c)
	}
	b.Write(make([]byte, payloadOff-b.Len()))
	b.Write(payload)
	for i := range names {
		w32(uint32(strx[i]))
		b.WriteByte(0x0f) // N_SECT | N_EXT
		b.WriteByte(1)
		_ = binary.Write(&b, le, uint16(0))
		w64(uint64(vmaddr + offsets[i]))
	}
	b.Write(strtab.Bytes())
	return b.Bytes()
}

func synthEncryptionInfoCmd(cryptid uint32) []byte {
	c := make([]byte, 24)
	binary.LittleEndian.PutUint32(c[0:4], 0x2c) // LC_ENCRYPTION_INFO_64
	binary.LittleEndian.PutUint32(c[4:8], 24)
	binary.LittleEndian.PutUint32(c[8:12], 0x1000)
	binary.LittleEndian.PutUint32(c[12:16], 0x40)
	binary.LittleEndian.PutUint32(c[16:20], cryptid)
	return c
}

type synthFatEntry struct {
	cpu     macho.Cpu
	subtype uint32
	data    []byte
}

// synthFat wraps thin Mach-O images in a 32-bit-offset universal header.
func synthFat(entries ...synthFatEntry) []byte {
	buf := make([]byte, 8+20*len(entries))
	binary.BigEndian.PutUint32(buf[0:4], 0xcafebabe)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(entries)))
	for i, e := range entries {
		for len(buf)%16 != 0 {
			buf = append(buf, 0)
		}
		off := len(buf)
		buf = append(buf, e.data...)
		ent := buf[8+20*i:]
		binary.BigEndian.PutUint32(ent[0:4], uint32(e.cpu))
		binary.BigEndian.PutUint32(ent[4:8], e.subtype)
		binary.BigEndian.PutUint32(ent[8:12], uint32(off))
		binary.BigEndian.PutUint32(ent[12:16], uint32(len(e.data)))
		binary.BigEndian.PutUint32(ent[16:20], 4)
	}
	return buf
}

func writeTree(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for rel, data := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeManyFiles(t *testing.T, dir string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d", i)), []byte{1}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
