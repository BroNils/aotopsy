package machox

import (
	"debug/macho"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"

	"aotopsy/internal/binfmt"
)

const (
	fatHeaderSize = 8  // magic + nfat_arch
	fatArchSize   = 20 // struct fat_arch
	fatArch64Size = 32 // struct fat_arch_64
	// maxFatArchs bounds the arch table before it is allocated. Real universal
	// binaries carry two or three slices; a Java class file also starts with
	// 0xcafebabe and has a version number here, which this cap rejects cleanly.
	maxFatArchs = 16
)

type fatArch struct {
	cpu     macho.Cpu
	subtype uint32
	offset  uint64
	size    uint64
}

// fatHeaderLayout recognizes the four universal-binary magics: FAT_MAGIC and
// FAT_MAGIC_64 as stored on disk (big-endian) and their byte-swapped forms.
func fatHeaderLayout(magic [4]byte) (order binary.ByteOrder, is64, isFat bool) {
	be := binary.BigEndian.Uint32(magic[:])
	le := binary.LittleEndian.Uint32(magic[:])
	switch {
	case be == magicFatBE:
		return binary.BigEndian, false, true
	case be == magicFat64BE:
		return binary.BigEndian, true, true
	case le == magicFatBE:
		return binary.LittleEndian, false, true
	case le == magicFat64BE:
		return binary.LittleEndian, true, true
	}
	return nil, false, false
}

func archOfCPU(cpu macho.Cpu) binfmt.Arch {
	switch cpu {
	case macho.CpuArm64:
		return binfmt.ArchARM64
	case macho.CpuAmd64:
		return binfmt.ArchX86_64
	}
	return binfmt.ArchUnknown
}

// selectFatSlice validates the whole fat_arch table (bounds, overlap with the
// table and with each other) and returns the file range of the slice to load:
// arm64 (not arm64e) then x86_64, or only prefer when it is set.
func selectFatSlice(r io.ReaderAt, size int64, order binary.ByteOrder, is64 bool, prefer binfmt.Arch) (off, sliceSize int64, err error) {
	var hdr [fatHeaderSize]byte
	if err := readExactAt(r, hdr[:], 0); err != nil {
		return 0, 0, malformedf("read fat_header: %v", err)
	}
	nfat := uint64(order.Uint32(hdr[4:8]))
	if nfat > maxFatArchs {
		return 0, 0, malformedf("fat_header nfat_arch %d exceeds limit %d", nfat, maxFatArchs)
	}
	entSize := uint64(fatArchSize)
	if is64 {
		entSize = fatArch64Size
	}
	tableEnd := fatHeaderSize + nfat*entSize
	if tableEnd > uint64(size) {
		return 0, 0, malformedf("fat arch table [8, %d) exceeds file size %d", tableEnd, size)
	}
	table := make([]byte, nfat*entSize)
	if err := readExactAt(r, table, fatHeaderSize); err != nil {
		return 0, 0, malformedf("read fat arch table: %v", err)
	}

	archs := make([]fatArch, nfat)
	for i := range archs {
		e := table[uint64(i)*entSize:]
		a := fatArch{cpu: macho.Cpu(order.Uint32(e[0:4])), subtype: order.Uint32(e[4:8])}
		if is64 {
			a.offset, a.size = order.Uint64(e[8:16]), order.Uint64(e[16:24])
		} else {
			a.offset, a.size = uint64(order.Uint32(e[8:12])), uint64(order.Uint32(e[12:16]))
		}
		if a.size == 0 || a.offset < tableEnd || a.offset > uint64(size) || a.size > uint64(size)-a.offset {
			return 0, 0, malformedf("fat slice %d (%s) range [0x%x,+0x%x) is outside the file body (table ends at %d, file size %d)",
				i, a.cpu, a.offset, a.size, tableEnd, size)
		}
		archs[i] = a
	}
	byOffset := append([]fatArch(nil), archs...)
	sort.Slice(byOffset, func(i, j int) bool { return byOffset[i].offset < byOffset[j].offset })
	for i := 1; i < len(byOffset); i++ {
		if prev := byOffset[i-1]; byOffset[i].offset < prev.offset+prev.size {
			return 0, 0, malformedf("overlapping fat slices at 0x%x and 0x%x", prev.offset, byOffset[i].offset)
		}
	}

	candidates := []binfmt.Arch{binfmt.ArchARM64, binfmt.ArchX86_64}
	if prefer != binfmt.ArchUnknown {
		candidates = []binfmt.Arch{prefer}
	}
	sawARM64E := false
	for _, want := range candidates {
		for _, a := range archs {
			if archOfCPU(a.cpu) != want {
				continue
			}
			if want == binfmt.ArchARM64 && a.subtype&cpuSubtypeMask == cpuSubtypeARM64E {
				sawARM64E = true
				continue
			}
			return int64(a.offset), int64(a.size), nil
		}
	}
	if sawARM64E {
		return 0, 0, fmt.Errorf("%w: universal binary has only arm64e (pointer-authenticated) slices; an arm64 slice is required", binfmt.ErrARM64E)
	}
	found := make([]string, len(archs))
	for i, a := range archs {
		found[i] = a.cpu.String()
	}
	wanted := "arm64 or x86_64"
	if prefer != binfmt.ArchUnknown {
		wanted = prefer.String()
	}
	return 0, 0, fmt.Errorf("%w: no %s slice (found: %s)", binfmt.ErrFatMachO, wanted, strings.Join(found, ", "))
}
