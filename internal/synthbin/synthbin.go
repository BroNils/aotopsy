// Package synthbin builds tiny synthetic Dart AOT binaries (ELF64, thin and
// universal Mach-O) for tests. Each one maps the four legacy snapshot symbols
// onto identity-valid snapshot data, so snapshot.ExtractIdentity and the
// OpenInput container logic accept it, but it holds no parsable Dart program.
// It lets container, ABI and CLI tests run in CI without a samples/ corpus.
package synthbin

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"

	"aotopsy/internal/snapshot"
)

// DartHash is the Dart 3.12.2 snapshot hash used by every fixture.
const DartHash = "ace654289f5abc240509fc941453ebc5"

// SnapshotData returns a snapshot data blob with a valid identity header.
func SnapshotData(hash, features string) []byte {
	snap := make([]byte, 0x200)
	copy(snap[0:4], []byte{0xf5, 0xf5, 0xdc, 0xdc})
	binary.LittleEndian.PutUint64(snap[4:12], 0x7c)
	binary.LittleEndian.PutUint64(snap[12:20], uint64(snapshot.KindFullAOT))
	copy(snap[20:52], hash)
	copy(snap[52:], append([]byte(features), 0))
	return snap
}

// ELF64 builds a minimal little-endian ELF64 shared object (machine is
// elf.EM_AARCH64 or elf.EM_X86_64).
func ELF64(machine elf.Machine, features string) []byte {
	const (
		ehdrSize  = 64
		phdrSize  = 56
		shdrSize  = 64
		sym64Size = 24
	)
	snap := SnapshotData(DartHash, features)
	instr := make([]byte, 0x40)
	vmDataOff := uint64(0x100)
	isoDataOff := vmDataOff + uint64(len(snap))
	vmInstrOff := isoDataOff + uint64(len(snap))
	isoInstrOff := vmInstrOff + uint64(len(instr))
	payloadEnd := isoInstrOff + uint64(len(instr))

	type symDef struct {
		name string
		off  uint64
		size uint64
	}
	defs := []symDef{
		{snapshot.SymVmSnapshotData, vmDataOff, uint64(len(snap))},
		{snapshot.SymIsolateSnapshotData, isoDataOff, uint64(len(snap))},
		{snapshot.SymVmSnapshotInstructions, vmInstrOff, uint64(len(instr))},
		{snapshot.SymIsolateSnapshotInstructions, isoInstrOff, uint64(len(instr))},
	}
	dynstr := []byte{0}
	nameOffs := make([]uint32, len(defs))
	for i, d := range defs {
		nameOffs[i] = uint32(len(dynstr))
		dynstr = append(dynstr, append([]byte(d.name), 0)...)
	}
	align16 := func(n uint64) uint64 { return (n + 15) &^ 15 }
	dynstrOff := align16(payloadEnd)
	dynsymOff := align16(dynstrOff + uint64(len(dynstr)))
	nSyms := uint64(len(defs) + 1)
	shstrtab := []byte("\x00.rodata\x00.dynstr\x00.dynsym\x00.shstrtab\x00")
	shstrOff := align16(dynsymOff + nSyms*sym64Size)
	shoff := align16(shstrOff + uint64(len(shstrtab)))
	total := shoff + 5*shdrSize

	le := binary.LittleEndian
	buf := make([]byte, total)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4], buf[5], buf[6] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	le.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	le.PutUint16(buf[18:20], uint16(machine))
	le.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(buf[32:40], ehdrSize) // e_phoff
	le.PutUint64(buf[40:48], shoff)
	le.PutUint16(buf[52:54], ehdrSize)
	le.PutUint16(buf[54:56], phdrSize)
	le.PutUint16(buf[56:58], 1)
	le.PutUint16(buf[58:60], shdrSize)
	le.PutUint16(buf[60:62], 5)
	le.PutUint16(buf[62:64], 4)

	ph := buf[ehdrSize : ehdrSize+phdrSize]
	le.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(ph[4:8], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(ph[32:40], total)
	le.PutUint64(ph[40:48], total)
	le.PutUint64(ph[48:56], 0x1000)

	copy(buf[vmDataOff:], snap)
	copy(buf[isoDataOff:], snap)
	copy(buf[vmInstrOff:], instr)
	copy(buf[isoInstrOff:], instr)
	copy(buf[dynstrOff:], dynstr)
	for i, d := range defs {
		p := buf[dynsymOff+uint64(i+1)*sym64Size:]
		le.PutUint32(p[0:4], nameOffs[i])
		p[4] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_OBJECT)
		le.PutUint16(p[6:8], 1)
		le.PutUint64(p[8:16], d.off)
		le.PutUint64(p[16:24], d.size)
	}
	copy(buf[shstrOff:], shstrtab)

	section := func(i int, name, typ uint32, flags, off, size uint64, link uint32, entsize uint64) {
		s := buf[shoff+uint64(i)*shdrSize:]
		le.PutUint32(s[0:4], name)
		le.PutUint32(s[4:8], typ)
		le.PutUint64(s[8:16], flags)
		if flags&uint64(elf.SHF_ALLOC) != 0 {
			le.PutUint64(s[16:24], off) // sh_addr == file offset
		}
		le.PutUint64(s[24:32], off)
		le.PutUint64(s[32:40], size)
		le.PutUint32(s[40:44], link)
		le.PutUint64(s[56:64], entsize)
	}
	section(1, 1, uint32(elf.SHT_PROGBITS), uint64(elf.SHF_ALLOC|elf.SHF_EXECINSTR), vmDataOff, payloadEnd-vmDataOff, 0, 0)
	section(2, 9, uint32(elf.SHT_STRTAB), 0, dynstrOff, uint64(len(dynstr)), 0, 0)
	section(3, 17, uint32(elf.SHT_DYNSYM), 0, dynsymOff, nSyms*sym64Size, 2, sym64Size)
	section(4, 25, uint32(elf.SHT_STRTAB), 0, shstrOff, uint64(len(shstrtab)), 0, 0)
	return buf
}

// MachO builds a thin 64-bit Mach-O whose four legacy snapshot symbols map into
// one file-backed segment. extraCmds are appended load commands.
func MachO(cpu macho.Cpu, subtype uint32, extraCmds ...[]byte) []byte {
	const (
		headerSize = 32
		segCmdSize = 72
		symCmdSize = 24
		vmaddr     = 0x4000
	)
	snap := SnapshotData(DartHash, "product arm64 ios no-compressed-pointers")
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

// EncryptionInfoCmd is an LC_ENCRYPTION_INFO_64 load command; cryptid != 0
// marks a FairPlay-encrypted binary.
func EncryptionInfoCmd(cryptid uint32) []byte {
	c := make([]byte, 24)
	binary.LittleEndian.PutUint32(c[0:4], 0x2c)
	binary.LittleEndian.PutUint32(c[4:8], 24)
	binary.LittleEndian.PutUint32(c[8:12], 0x1000)
	binary.LittleEndian.PutUint32(c[12:16], 0x40)
	binary.LittleEndian.PutUint32(c[16:20], cryptid)
	return c
}

// FatEntry is one slice of a universal Mach-O.
type FatEntry struct {
	CPU     macho.Cpu
	Subtype uint32
	Data    []byte
}

// Fat wraps thin Mach-O images in a 32-bit-offset universal header.
func Fat(entries ...FatEntry) []byte {
	buf := make([]byte, 8+20*len(entries))
	binary.BigEndian.PutUint32(buf[0:4], 0xcafebabe)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(entries)))
	for i, e := range entries {
		for len(buf)%16 != 0 {
			buf = append(buf, 0)
		}
		off := len(buf)
		buf = append(buf, e.Data...)
		ent := buf[8+20*i:]
		binary.BigEndian.PutUint32(ent[0:4], uint32(e.CPU))
		binary.BigEndian.PutUint32(ent[4:8], e.Subtype)
		binary.BigEndian.PutUint32(ent[8:12], uint32(off))
		binary.BigEndian.PutUint32(ent[12:16], uint32(len(e.Data)))
		binary.BigEndian.PutUint32(ent[16:20], 4)
	}
	return buf
}
