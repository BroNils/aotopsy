package elfx

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"aotopsy/internal/binfmt"
)

// buildSyntheticARM32ELF builds a minimal valid ELF32 little-endian EM_ARM
// shared library with one PT_LOAD segment, .dynstr, and .dynsym containing the
// given symbols mapped at their file offsets.
func buildSyntheticARM32ELF(t *testing.T, machine elf.Machine, syms map[string]struct {
	off  uint32
	size uint32
}, payload []byte) string {
	t.Helper()
	const (
		ehdrSize  = 52
		phdrSize  = 32
		shdrSize  = 40
		sym32Size = 16
	)
	payloadOff := uint32(0x100)
	if len(payload) == 0 {
		payload = make([]byte, 0x100)
	}
	// Build .dynstr and .dynsym
	dynstr := []byte{0}
	type symEnt struct {
		nameOff uint32
		val     uint32
		size    uint32
	}
	entries := []symEnt{{}} // STN_UNDEF
	for name, s := range syms {
		off := uint32(len(dynstr))
		dynstr = append(dynstr, []byte(name)...)
		dynstr = append(dynstr, 0)
		entries = append(entries, symEnt{nameOff: off, val: payloadOff + s.off, size: s.size})
	}
	dynstrOff := (payloadOff + uint32(len(payload)) + 15) &^ 15
	dynsymOff := (dynstrOff + uint32(len(dynstr)) + 15) &^ 15
	shstrtab := []byte("\x00.rodata\x00.dynstr\x00.dynsym\x00.shstrtab\x00")
	shstrOff := (dynsymOff + uint32(len(entries)*sym32Size) + 15) &^ 15
	shoff := (shstrOff + uint32(len(shstrtab)) + 15) &^ 15
	totalSize := shoff + 5*shdrSize

	buf := make([]byte, totalSize)
	// ELF32 header
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS32)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint32(buf[28:32], ehdrSize) // e_phoff
	binary.LittleEndian.PutUint32(buf[32:36], shoff)    // e_shoff
	binary.LittleEndian.PutUint16(buf[40:42], ehdrSize)
	binary.LittleEndian.PutUint16(buf[42:44], phdrSize)
	binary.LittleEndian.PutUint16(buf[44:46], 1) // e_phnum
	binary.LittleEndian.PutUint16(buf[46:48], shdrSize)
	binary.LittleEndian.PutUint16(buf[48:50], 5) // e_shnum
	binary.LittleEndian.PutUint16(buf[50:52], 4) // e_shstrndx

	// PT_LOAD covering the whole file (vaddr == file offset)
	ph := buf[ehdrSize : ehdrSize+phdrSize]
	binary.LittleEndian.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(ph[4:8], 0)
	binary.LittleEndian.PutUint32(ph[8:12], 0)
	binary.LittleEndian.PutUint32(ph[12:16], 0)
	binary.LittleEndian.PutUint32(ph[16:20], totalSize)
	binary.LittleEndian.PutUint32(ph[20:24], totalSize)
	binary.LittleEndian.PutUint32(ph[24:28], uint32(elf.PF_R|elf.PF_X))
	binary.LittleEndian.PutUint32(ph[28:32], 0x1000)

	copy(buf[payloadOff:], payload)
	copy(buf[dynstrOff:], dynstr)
	for i, e := range entries {
		p := buf[dynsymOff+uint32(i*sym32Size):]
		binary.LittleEndian.PutUint32(p[0:4], e.nameOff)
		binary.LittleEndian.PutUint32(p[4:8], e.val)
		binary.LittleEndian.PutUint32(p[8:12], e.size)
		if i > 0 {
			p[12] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_OBJECT)
			binary.LittleEndian.PutUint16(p[14:16], 1)
		}
	}
	copy(buf[shstrOff:], shstrtab)

	// Section 1: .rodata (SHT_PROGBITS, SHF_ALLOC)
	s1 := buf[shoff+shdrSize : shoff+2*shdrSize]
	binary.LittleEndian.PutUint32(s1[0:4], 1)
	binary.LittleEndian.PutUint32(s1[4:8], uint32(elf.SHT_PROGBITS))
	binary.LittleEndian.PutUint32(s1[8:12], uint32(elf.SHF_ALLOC|elf.SHF_EXECINSTR))
	binary.LittleEndian.PutUint32(s1[12:16], payloadOff)
	binary.LittleEndian.PutUint32(s1[16:20], payloadOff)
	binary.LittleEndian.PutUint32(s1[20:24], uint32(len(payload)))

	// Section 2: .dynstr (SHT_STRTAB)
	s2 := buf[shoff+2*shdrSize : shoff+3*shdrSize]
	binary.LittleEndian.PutUint32(s2[0:4], 9)
	binary.LittleEndian.PutUint32(s2[4:8], uint32(elf.SHT_STRTAB))
	binary.LittleEndian.PutUint32(s2[16:20], dynstrOff)
	binary.LittleEndian.PutUint32(s2[20:24], uint32(len(dynstr)))

	// Section 3: .dynsym (SHT_DYNSYM, link=2)
	s3 := buf[shoff+3*shdrSize : shoff+4*shdrSize]
	binary.LittleEndian.PutUint32(s3[0:4], 17)
	binary.LittleEndian.PutUint32(s3[4:8], uint32(elf.SHT_DYNSYM))
	binary.LittleEndian.PutUint32(s3[16:20], dynsymOff)
	binary.LittleEndian.PutUint32(s3[20:24], uint32(len(entries)*sym32Size))
	binary.LittleEndian.PutUint32(s3[24:28], 2)
	binary.LittleEndian.PutUint32(s3[36:40], sym32Size)

	// Section 4: .shstrtab (SHT_STRTAB)
	s4 := buf[shoff+4*shdrSize : shoff+5*shdrSize]
	binary.LittleEndian.PutUint32(s4[0:4], 25)
	binary.LittleEndian.PutUint32(s4[4:8], uint32(elf.SHT_STRTAB))
	binary.LittleEndian.PutUint32(s4[16:20], shstrOff)
	binary.LittleEndian.PutUint32(s4[20:24], uint32(len(shstrtab)))

	path := filepath.Join(t.TempDir(), "libapp_arm32.so")
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenELF32ARM32(t *testing.T) {
	payload := []byte("HELLO_ARM32_DART_SNAPSHOT_PAYLOAD")
	path := buildSyntheticARM32ELF(t, elf.EM_ARM, map[string]struct {
		off  uint32
		size uint32
	}{
		"_kDartVmSnapshotData": {off: 0, size: uint32(len(payload))},
	}, payload)

	ef, err := Open(path)
	if err != nil {
		t.Fatalf("Open ELF32 EM_ARM failed: %v", err)
	}
	defer func() { _ = ef.Close() }()

	if ef.Arch() != binfmt.ArchARM32 {
		t.Fatalf("Arch() = %v, want ArchARM32", ef.Arch())
	}
	if !ef.IsARM32() || ef.IsARM64() {
		t.Fatalf("IsARM32=%v IsARM64=%v, want true/false", ef.IsARM32(), ef.IsARM64())
	}
	addr, size, err := ef.DynamicSnapshotSymbol("_kDartVmSnapshotData")
	if err != nil {
		t.Fatalf("DynamicSnapshotSymbol(_kDartVmSnapshotData): %v", err)
	}
	got, err := ef.ReadBytesAtVA(addr, int(size))
	if err != nil {
		t.Fatalf("ReadBytesAtVA: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("ReadBytesAtVA = %q, want %q", got, payload)
	}
}

func TestOpenELF32RejectsUnsupportedMachineAndCorruptHeaders(t *testing.T) {
	x86Path := buildSyntheticARM32ELF(t, elf.EM_386, nil, nil)
	if _, err := Open(x86Path); !errors.Is(err, ErrUnsupportedMachine) {
		t.Fatalf("EM_386 Open err = %v, want ErrUnsupportedMachine", err)
	}

	// Corrupt ELF32 with valid header fields except absurd e_shnum must hit
	// the bounded section-count preflight check (not an earlier ident error).
	badPath := filepath.Join(t.TempDir(), "bad_arm32.so")
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = byte(elf.ELFCLASS32)
	hdr[5] = byte(elf.ELFDATA2LSB)
	hdr[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(hdr[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(hdr[18:20], uint16(elf.EM_ARM))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint32(hdr[32:36], 0x20)
	binary.LittleEndian.PutUint16(hdr[40:42], 52)
	binary.LittleEndian.PutUint16(hdr[46:48], 40)
	binary.LittleEndian.PutUint16(hdr[48:50], 0xffff)
	if err := os.WriteFile(badPath, hdr, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badPath); !errors.Is(err, ErrMalformed) {
		t.Fatalf("corrupt ELF32 Open err = %v, want ErrMalformed", err)
	}
}
