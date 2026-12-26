// Package machox owns the trust boundary between untrusted 64-bit Mach-O
// binaries (iOS/macOS Flutter App.framework/App) and the rest of AOTopsy.
//
// All Mach-O headers, LC_SEGMENT_64 commands, and LC_SYMTAB nlist_64/string
// tables are parsed directly from bounded buffers rather than via
// debug/macho.NewFile, eliminating stdlib OOM amplification paths (LC_DYSYMTAB
// indirect symbols, section relocations, 32-bit LC_SEGMENT inside 64-bit files,
// and symbol-name string duplication) as well as double-read TOCTOU races.
package machox

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"aotopsy/internal/binfmt"
)

const (
	machHeader64Size     = uint64(32)
	maxMachOFileBytes    = int64(1 << 30) // 1 GiB
	maxLoadCommands      = uint64(4096)
	maxSizeOfCmds        = uint64(16 << 20) // 16 MiB
	maxSectionsTotal     = uint64(4096)
	maxSymbolCount       = uint64(500000)
	maxStringTableBytes  = uint64(64 << 20)  // 64 MiB
	maxSymbolNameBytes   = 4096              // per-symbol name length cap
	maxTotalSymNameBytes = 64 << 20          // aggregate materialized symbol name cap
	maxExactReadBytes    = uint64(256 << 20) // 256 MiB
	maxLoadMemoryTotal   = uint64(2 << 30)   // 2 GiB

	magicMH64LE  = uint32(0xfeedfacf) // MH_MAGIC_64 (little-endian)
	magicMH64BE  = uint32(0xcffaedfe) // MH_CIGAM_64 (big-endian)
	magicMH32LE  = uint32(0xfeedface) // MH_MAGIC (32-bit LE)
	magicMH32BE  = uint32(0xcefaedfe) // MH_CIGAM (32-bit BE)
	magicFatBE   = uint32(0xcafebabe) // FAT_MAGIC (big-endian header)
	magicFatLE   = uint32(0xbebafeca) // FAT_CIGAM (swapped magic)
	magicFat64BE = uint32(0xcafebabf) // FAT_MAGIC_64
	magicFat64LE = uint32(0xbfbafeca) // FAT_CIGAM_64

	loadCmdEncryptionInfo   = macho.LoadCmd(0x21) // LC_ENCRYPTION_INFO
	loadCmdEncryptionInfo64 = macho.LoadCmd(0x2c) // LC_ENCRYPTION_INFO_64

	cpuSubtypeMask   = uint32(0x00ffffff)
	cpuSubtypeARM64E = uint32(2) // CPU_SUBTYPE_ARM64E (PAC)

	// Mach-O nlist_64 n_type masks (mach-o/nlist.h).
	nStabMask = uint8(0xe0)
	nTypeMask = uint8(0x0e)
	nSect     = uint8(0x0e)
	nExt      = uint8(0x01)

	// Mach-O VM protection bits (mach/vm_prot.h: WRITE=2, EXECUTE=4).
	vmProtWrite   = uint32(2)
	vmProtExecute = uint32(4)
)

// Segment describes one validated file-backed LC_SEGMENT_64 region.
type Segment struct {
	Name     string
	Vaddr    uint64
	Memsz    uint64
	Offset   uint64
	Filesz   uint64
	MaxProt  uint32
	InitProt uint32
}

// IsExecutable reports whether the segment has VM_PROT_EXECUTE in InitProt.
func (s Segment) IsExecutable() bool { return s.InitProt&vmProtExecute != 0 }

// Section is one section_64 header of a file-backed LC_SEGMENT_64. Its bytes
// are read through ReadBytesAtVA, which checks them against the segment.
type Section struct {
	Name    string // sectname, e.g. __text
	Segment string // segname, e.g. __TEXT
	Addr    uint64
	Size    uint64
	Offset  uint64 // file offset; 0 for zero-fill sections
	Flags   uint32
}

// section_64 flag bits (mach-o/loader.h; the same values as Go's
// cmd/link/internal/ld/macho.go).
const (
	sectionTypeMask         = uint32(0xff)
	sectionZerofill         = uint32(0x1)
	sectionPureInstructions = uint32(0x80000000)
	sectionSomeInstructions = uint32(0x00000400)
)

// HasFileBytes reports whether the section occupies bytes in the file. Every
// zero-fill section type has file offset 0.
func (s Section) HasFileBytes() bool {
	return s.Size > 0 && s.Offset != 0 && s.Flags&sectionTypeMask != sectionZerofill
}

// HasInstructions reports S_ATTR_PURE_INSTRUCTIONS or S_ATTR_SOME_INSTRUCTIONS.
func (s Section) HasInstructions() bool {
	return s.Flags&(sectionPureInstructions|sectionSomeInstructions) != 0
}

var _ binfmt.Binary = (*File)(nil)

type fileStamp struct {
	size    int64
	modTime time.Time
	info    os.FileInfo
}

// File is one validated 64-bit little-endian Mach-O binary (ARM64 or x86_64).
// Implements binfmt.Binary.
type File struct {
	raw      io.ReaderAt
	osFile   *os.File
	closer   io.Closer
	size     int64
	stamp    fileStamp
	cpu      macho.Cpu
	segments []Segment          // sorted by Vaddr, file-backed only (Filesz > 0)
	sections []Section          // of the file-backed segments, in load-command order
	symbols  map[string]symInfo // defined N_SECT|N_EXT symbol name -> unique VA
}

type symInfo struct {
	va          uint64
	ambiguousVA bool
}

func malformedf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", binfmt.ErrMalformed, fmt.Sprintf(format, args...))
}

func changedf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", binfmt.ErrChanged, fmt.Sprintf(format, args...))
}

func (f *File) checkStable() error {
	if f == nil || f.osFile == nil {
		return nil
	}
	cur, err := f.osFile.Stat()
	if err != nil {
		return changedf("stat opened Mach-O: %v", err)
	}
	if !os.SameFile(f.stamp.info, cur) || cur.Size() != f.stamp.size || !cur.ModTime().Equal(f.stamp.modTime) {
		return changedf("backing Mach-O file changed while open (size %d->%d)", f.stamp.size, cur.Size())
	}
	return nil
}

// Open validates and opens a 64-bit little-endian Mach-O binary (ARM64 or x86_64).
// A universal (fat) binary is opened through its arm64 slice, falling back to
// x86_64. arm64e (PAC) slices are refused with an actionable error.
func Open(path string) (*File, error) {
	return OpenPreferring(path, binfmt.ArchUnknown)
}

// OpenPreferring is Open with an explicit slice choice for universal binaries:
// prefer must be ArchARM64 or ArchX86_64 to require that slice, or ArchUnknown
// for the default order. A thin Mach-O ignores prefer.
func OpenPreferring(path string, prefer binfmt.Arch) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("machox: open %s: %w", path, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("machox: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, malformedf("%s is not a regular file", path)
	}
	size := info.Size()
	if size < 4 {
		return nil, malformedf("file too small (%d bytes)", size)
	}
	if size > maxMachOFileBytes {
		return nil, malformedf("file size %d exceeds limit %d", size, maxMachOFileBytes)
	}

	parsed, err := parseFileOrSlice(f, size, prefer)
	if err != nil {
		return nil, err
	}
	parsed.osFile = f
	parsed.closer = f
	parsed.stamp = fileStamp{size: size, modTime: info.ModTime(), info: info}
	if err := parsed.checkStable(); err != nil {
		return nil, err
	}
	ok = true
	return parsed, nil
}

// parseFileOrSlice parses a thin Mach-O, or the slice chosen from a universal
// binary. Slice-relative offsets are rebased to absolute file offsets and the
// File reads, hashes and reports the size of the whole file, so provenance
// (size + SHA-256) stays that of the file the user supplied.
func parseFileOrSlice(r io.ReaderAt, size int64, prefer binfmt.Arch) (*File, error) {
	var magicBytes [4]byte
	if err := readExactAt(r, magicBytes[:], 0); err != nil {
		return nil, malformedf("read Mach-O magic: %v", err)
	}
	order, is64, isFat := fatHeaderLayout(magicBytes)
	if !isFat {
		return parseMachO64(r, size)
	}
	sliceOff, sliceSize, err := selectFatSlice(r, size, order, is64, prefer)
	if err != nil {
		return nil, err
	}
	parsed, err := parseMachO64(io.NewSectionReader(r, sliceOff, sliceSize), sliceSize)
	if err != nil {
		return nil, err
	}
	parsed.raw = r
	parsed.size = size
	for i := range parsed.segments {
		parsed.segments[i].Offset += uint64(sliceOff)
	}
	return parsed, nil
}

func parseMachO64(r io.ReaderAt, size int64) (*File, error) {
	var magicBytes [4]byte
	if err := readExactAt(r, magicBytes[:], 0); err != nil {
		return nil, malformedf("read Mach-O magic: %v", err)
	}
	magicLE := binary.LittleEndian.Uint32(magicBytes[:])
	magicBE := binary.BigEndian.Uint32(magicBytes[:])

	switch {
	case magicBE == magicFatBE || magicBE == magicFat64BE || magicLE == magicFatBE || magicLE == magicFat64BE:
		return nil, fmt.Errorf("%w: universal Mach-O nested inside a slice", binfmt.ErrFatMachO)
	case magicLE == magicMH32LE || magicBE == magicMH32BE:
		return nil, fmt.Errorf("%w: 32-bit Mach-O is not supported", binfmt.ErrNot64Bit)
	case magicLE == magicMH64BE:
		return nil, fmt.Errorf("%w: big-endian 64-bit Mach-O is not supported", binfmt.ErrNotLittleEndian)
	case magicLE != magicMH64LE:
		return nil, fmt.Errorf("%w: not a 64-bit Mach-O binary (magic 0x%08x)", binfmt.ErrNotSupportedFormat, magicLE)
	}

	if size < int64(machHeader64Size) {
		return nil, malformedf("file too small (%d bytes)", size)
	}
	var hdr [machHeader64Size]byte
	if err := readExactAt(r, hdr[:], 0); err != nil {
		return nil, malformedf("read mach_header_64: %v", err)
	}

	cpu := macho.Cpu(binary.LittleEndian.Uint32(hdr[4:8]))
	subcpu := binary.LittleEndian.Uint32(hdr[8:12]) & cpuSubtypeMask
	switch cpu {
	case macho.CpuArm64:
		if subcpu == cpuSubtypeARM64E {
			return nil, fmt.Errorf("%w: arm64e pointer-authenticated slice requires standard arm64 build", binfmt.ErrARM64E)
		}
	case macho.CpuAmd64:
		// supported
	default:
		return nil, fmt.Errorf("%w: Mach-O CPU %s (0x%x)", binfmt.ErrUnsupportedMachine, cpu.String(), uint32(cpu))
	}

	ncmds := uint64(binary.LittleEndian.Uint32(hdr[16:20]))
	sizeofcmds := uint64(binary.LittleEndian.Uint32(hdr[20:24]))
	if ncmds > maxLoadCommands {
		return nil, malformedf("load command count %d exceeds limit %d", ncmds, maxLoadCommands)
	}
	if sizeofcmds > maxSizeOfCmds {
		return nil, malformedf("sizeofcmds %d exceeds limit %d", sizeofcmds, maxSizeOfCmds)
	}
	if machHeader64Size+sizeofcmds > uint64(size) {
		return nil, malformedf("load commands [32, %d) exceed file size %d", machHeader64Size+sizeofcmds, size)
	}

	cmdBuf := make([]byte, sizeofcmds)
	if err := readExactAt(r, cmdBuf, int64(machHeader64Size)); err != nil {
		return nil, malformedf("read load commands: %v", err)
	}

	var (
		off           uint64
		totalSections uint64
		totalMem      uint64
		segs          []Segment
		sects         []Section
		symtabSeen    bool
		symoff        uint64
		nsyms         uint64
		stroff        uint64
		strsize       uint64
	)
	for i := uint64(0); i < ncmds; i++ {
		if off+8 > sizeofcmds {
			return nil, malformedf("load command %d truncated at offset %d", i, off)
		}
		cmd := macho.LoadCmd(binary.LittleEndian.Uint32(cmdBuf[off : off+4]))
		cmdSize := uint64(binary.LittleEndian.Uint32(cmdBuf[off+4 : off+8]))
		if cmdSize < 8 || cmdSize > sizeofcmds-off {
			return nil, malformedf("load command %d invalid size %d at offset %d", i, cmdSize, off)
		}
		body := cmdBuf[off : off+cmdSize]
		switch cmd {
		case macho.LoadCmdSegment:
			return nil, malformedf("32-bit LC_SEGMENT command in 64-bit Mach-O")
		case macho.LoadCmdSegment64:
			if cmdSize < 72 {
				return nil, malformedf("LC_SEGMENT_64 %d too small (%d bytes)", i, cmdSize)
			}
			segName := cstringTrim(body[8:24])
			vmaddr := binary.LittleEndian.Uint64(body[24:32])
			vmsize := binary.LittleEndian.Uint64(body[32:40])
			fileoff := binary.LittleEndian.Uint64(body[40:48])
			filesize := binary.LittleEndian.Uint64(body[48:56])
			maxProt := binary.LittleEndian.Uint32(body[56:60])
			initProt := binary.LittleEndian.Uint32(body[60:64])
			nsects := uint64(binary.LittleEndian.Uint32(body[64:68]))

			if nsects > maxSectionsTotal || totalSections > maxSectionsTotal-nsects {
				return nil, malformedf("section count exceeds limit %d", maxSectionsTotal)
			}
			totalSections += nsects
			if 72+nsects*80 > cmdSize {
				return nil, malformedf("LC_SEGMENT_64 %d nsects %d exceeds cmdsize %d", i, nsects, cmdSize)
			}
			if filesize > 0 {
				if fileoff > uint64(size) || filesize > uint64(size)-fileoff {
					return nil, malformedf("LC_SEGMENT_64 %q file range [0x%x,+0x%x) exceeds file size %d", segName, fileoff, filesize, size)
				}
				if vmsize < filesize {
					return nil, malformedf("LC_SEGMENT_64 %q vmsize 0x%x < filesize 0x%x", segName, vmsize, filesize)
				}
				if vmaddr > ^uint64(0)-vmsize {
					return nil, malformedf("LC_SEGMENT_64 %q virtual range overflows uint64", segName)
				}
				if vmsize > maxLoadMemoryTotal || totalMem > maxLoadMemoryTotal-vmsize {
					return nil, malformedf("LC_SEGMENT_64 total virtual size exceeds limit %d", maxLoadMemoryTotal)
				}
				totalMem += vmsize
				segs = append(segs, Segment{
					Name:     segName,
					Vaddr:    vmaddr,
					Memsz:    vmsize,
					Offset:   fileoff,
					Filesz:   filesize,
					MaxProt:  maxProt,
					InitProt: initProt,
				})
				// section_64: sectname[16] segname[16] addr size offset align
				// reloff nreloc flags reserved1..3 (80 bytes, debug/macho.Section64).
				for j := uint64(0); j < nsects; j++ {
					sh := body[72+j*80 : 72+(j+1)*80]
					sects = append(sects, Section{
						Name:    cstringTrim(sh[0:16]),
						Segment: cstringTrim(sh[16:32]),
						Addr:    binary.LittleEndian.Uint64(sh[32:40]),
						Size:    binary.LittleEndian.Uint64(sh[40:48]),
						Offset:  uint64(binary.LittleEndian.Uint32(sh[48:52])),
						Flags:   binary.LittleEndian.Uint32(sh[64:68]),
					})
				}
			}
		case loadCmdEncryptionInfo, loadCmdEncryptionInfo64:
			// struct encryption_info_command{,_64}: cryptoff, cryptsize, cryptid.
			// App Store binaries carry cryptid=1 and their __TEXT (which holds the
			// Dart snapshot) is ciphertext until the app is decrypted on a device.
			if cmdSize < 20 {
				return nil, malformedf("encryption info command %d too small (%d bytes)", i, cmdSize)
			}
			if cryptsize, cryptid := binary.LittleEndian.Uint32(body[12:16]), binary.LittleEndian.Uint32(body[16:20]); cryptid != 0 && cryptsize != 0 {
				return nil, binfmt.ErrEncrypted
			}
		case macho.LoadCmdSymtab:
			if symtabSeen {
				return nil, malformedf("duplicate LC_SYMTAB")
			}
			symtabSeen = true
			if cmdSize < 24 {
				return nil, malformedf("LC_SYMTAB too small (%d bytes)", cmdSize)
			}
			symoff = uint64(binary.LittleEndian.Uint32(body[8:12]))
			nsyms = uint64(binary.LittleEndian.Uint32(body[12:16]))
			stroff = uint64(binary.LittleEndian.Uint32(body[16:20]))
			strsize = uint64(binary.LittleEndian.Uint32(body[20:24]))
			if nsyms > maxSymbolCount {
				return nil, malformedf("symbol count %d exceeds limit %d", nsyms, maxSymbolCount)
			}
			symBytes := nsyms * 16 // sizeof(nlist_64) == 16
			if symBytes > 0 && (symoff > uint64(size) || symBytes > uint64(size)-symoff) {
				return nil, malformedf("LC_SYMTAB symbol table exceeds file size")
			}
			if strsize > maxStringTableBytes {
				return nil, malformedf("LC_SYMTAB string table %d exceeds limit %d", strsize, maxStringTableBytes)
			}
			if strsize > 0 && (stroff > uint64(size) || strsize > uint64(size)-stroff) {
				return nil, malformedf("LC_SYMTAB string table exceeds file size")
			}
		}
		off += cmdSize
	}

	if len(segs) == 0 {
		return nil, malformedf("Mach-O has no file-backed LC_SEGMENT_64 segments")
	}
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].Vaddr != segs[j].Vaddr {
			return segs[i].Vaddr < segs[j].Vaddr
		}
		return segs[i].Offset < segs[j].Offset
	})
	for i := 1; i < len(segs); i++ {
		prev := segs[i-1]
		cur := segs[i]
		if cur.Vaddr < prev.Vaddr+prev.Memsz {
			return nil, malformedf("overlapping LC_SEGMENT_64 virtual ranges: %q [0x%x,0x%x) and %q [0x%x,0x%x)",
				prev.Name, prev.Vaddr, prev.Vaddr+prev.Memsz, cur.Name, cur.Vaddr, cur.Vaddr+cur.Memsz)
		}
	}

	// Parse LC_SYMTAB directly from bounded buffers. Only defined non-STAB
	// external symbols (N_SECT|N_EXT, matching Darwin dlsym / Dart SDK
	// runtime/bin/macho_loader.cc:484-509) are indexed, with strict per-name
	// and aggregate materialized byte caps so crafted n_strx entries cannot
	// trigger string-table amplification OOM.
	syms := make(map[string]symInfo)
	if symtabSeen && nsyms > 0 && strsize > 0 {
		symBuf := make([]byte, nsyms*16)
		if err := readExactAt(r, symBuf, int64(symoff)); err != nil {
			return nil, malformedf("read LC_SYMTAB nlist_64 table: %v", err)
		}
		strBuf := make([]byte, strsize)
		if err := readExactAt(r, strBuf, int64(stroff)); err != nil {
			return nil, malformedf("read LC_SYMTAB string table: %v", err)
		}
		var totalSymBytes int
		for i := uint64(0); i < nsyms; i++ {
			ent := symBuf[i*16 : i*16+16]
			nStrx := binary.LittleEndian.Uint32(ent[0:4])
			nType := ent[4]
			nSectIdx := ent[5]
			nValue := binary.LittleEndian.Uint64(ent[8:16])

			if nType&nStabMask != 0 {
				continue
			}
			if nType&nTypeMask != nSect || nType&nExt == 0 || nSectIdx == 0 {
				continue
			}
			if uint64(nStrx) >= strsize {
				return nil, malformedf("LC_SYMTAB symbol %d n_strx %d exceeds strsize %d", i, nStrx, strsize)
			}
			tail := strBuf[nStrx:]
			nul := bytes.IndexByte(tail, 0)
			if nul < 0 {
				return nil, malformedf("LC_SYMTAB symbol %d name at offset %d is not NUL-terminated", i, nStrx)
			}
			if nul == 0 {
				continue
			}
			if nul > maxSymbolNameBytes {
				return nil, malformedf("LC_SYMTAB symbol %d name length %d exceeds limit %d", i, nul, maxSymbolNameBytes)
			}
			totalSymBytes += nul
			if totalSymBytes > maxTotalSymNameBytes {
				return nil, malformedf("LC_SYMTAB aggregate symbol name bytes exceed limit %d", maxTotalSymNameBytes)
			}
			name := string(tail[:nul])
			if prev, exists := syms[name]; exists {
				if prev.va != nValue {
					prev.ambiguousVA = true
					syms[name] = prev
				}
				continue
			}
			syms[name] = symInfo{va: nValue}
		}
	}

	return &File{
		raw:      r,
		size:     size,
		cpu:      cpu,
		segments: segs,
		sections: sects,
		symbols:  syms,
	}, nil
}

func cstringTrim(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func readExactAt(r io.ReaderAt, dst []byte, off int64) error {
	if len(dst) == 0 {
		return nil
	}
	n, err := r.ReadAt(dst, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if n != len(dst) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// Format implements binfmt.Binary.
func (f *File) Format() binfmt.Format { return binfmt.FormatMachO }

// Arch implements binfmt.Binary.
func (f *File) Arch() binfmt.Arch {
	if f == nil {
		return binfmt.ArchUnknown
	}
	switch f.cpu {
	case macho.CpuArm64:
		return binfmt.ArchARM64
	case macho.CpuAmd64:
		return binfmt.ArchX86_64
	default:
		return binfmt.ArchUnknown
	}
}

// IsARM64 implements binfmt.Binary.
func (f *File) IsARM64() bool { return f != nil && f.cpu == macho.CpuArm64 }

// MachineName implements binfmt.Binary.
func (f *File) MachineName() string {
	if f == nil {
		return "unknown"
	}
	return f.cpu.String()
}

// FileSize implements binfmt.Binary.
func (f *File) FileSize() int64 {
	if f == nil {
		return 0
	}
	return f.size
}

// Close implements binfmt.Binary.
func (f *File) Close() error {
	if f == nil || f.closer == nil {
		return nil
	}
	err := f.closer.Close()
	f.closer = nil
	f.osFile = nil
	f.raw = nil
	return err
}

// SHA256 implements binfmt.Binary.
func (f *File) SHA256() (string, error) {
	if f == nil || f.raw == nil {
		return "", malformedf("closed Mach-O file")
	}
	if err := f.checkStable(); err != nil {
		return "", err
	}
	h := sha256.New()
	sr := io.NewSectionReader(f.raw, 0, f.size)
	n, err := io.Copy(h, sr)
	if err != nil {
		return "", fmt.Errorf("machox: sha256: %w", err)
	}
	if n != f.size {
		return "", changedf("sha256 short read: got %d bytes, want %d", n, f.size)
	}
	if err := f.checkStable(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Segments returns a defensive copy of validated file-backed segments.
func (f *File) Segments() []Segment {
	if f == nil {
		return nil
	}
	out := make([]Segment, len(f.segments))
	copy(out, f.segments)
	return out
}

// Sections returns a defensive copy of the file-backed segments' sections.
func (f *File) Sections() []Section {
	if f == nil {
		return nil
	}
	out := make([]Section, len(f.sections))
	copy(out, f.sections)
	return out
}

// ImmutableSegments returns non-writable file-backed segments for runtime identity hashing.
func (f *File) ImmutableSegments() []Segment {
	if f == nil {
		return nil
	}
	var out []Segment
	for _, s := range f.segments {
		if s.InitProt&vmProtWrite == 0 && s.Filesz > 0 {
			out = append(out, s)
		}
	}
	return out
}

// HashSegment streams the file-backed bytes of seg into SHA-256 without
// materializing the full segment in memory.
func (f *File) HashSegment(seg Segment) (string, error) {
	if f == nil || f.raw == nil {
		return "", malformedf("closed Mach-O file")
	}
	if err := f.checkStable(); err != nil {
		return "", err
	}
	if seg.Filesz == 0 {
		return "", malformedf("segment %q has zero file size", seg.Name)
	}
	if seg.Offset > uint64(f.size) || seg.Filesz > uint64(f.size)-seg.Offset {
		return "", malformedf("segment %q file range [0x%x,+0x%x) exceeds file size %d", seg.Name, seg.Offset, seg.Filesz, f.size)
	}
	h := sha256.New()
	sr := io.NewSectionReader(f.raw, int64(seg.Offset), int64(seg.Filesz))
	n, err := io.Copy(h, sr)
	if err != nil {
		return "", fmt.Errorf("machox: hash segment %q: %w", seg.Name, err)
	}
	if uint64(n) != seg.Filesz {
		return "", changedf("segment %q short read: got %d, want %d", seg.Name, n, seg.Filesz)
	}
	if err := f.checkStable(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DynamicSnapshotSymbol implements binfmt.Binary.
// Mach-O nlist_64 records have no symbol size field (SDK @3.12.2
// runtime/vm/image_snapshot.cc:1546), so size is returned as 0 and snapshot
// extraction computes exact region sizes from the Dart Image/Snapshot headers.
func (f *File) DynamicSnapshotSymbol(name string) (va, size uint64, err error) {
	if f == nil {
		return 0, 0, malformedf("nil Mach-O file")
	}
	si, ok := f.symbols[name]
	if !ok {
		return 0, 0, binfmt.ErrNoSymbol
	}
	if si.ambiguousVA {
		return 0, 0, malformedf("ambiguous duplicate Mach-O symbol %q at multiple VAs", name)
	}
	if _, err := f.findSegment(si.va); err != nil {
		return 0, 0, malformedf("symbol %q at 0x%x not covered by file-backed segment", name, si.va)
	}
	return si.va, 0, nil
}

func (f *File) findSegment(va uint64) (*Segment, error) {
	for i := range f.segments {
		s := &f.segments[i]
		if va >= s.Vaddr && va-s.Vaddr < s.Filesz {
			return s, nil
		}
	}
	return nil, fmt.Errorf("%w: 0x%x", binfmt.ErrNoSegment, va)
}

// VAToFileOffset implements binfmt.Binary.
func (f *File) VAToFileOffset(va uint64) (uint64, error) {
	if f == nil {
		return 0, malformedf("nil Mach-O file")
	}
	seg, err := f.findSegment(va)
	if err != nil {
		return 0, err
	}
	return seg.Offset + (va - seg.Vaddr), nil
}

// FileBackedRemaining implements binfmt.Binary.
func (f *File) FileBackedRemaining(va uint64) (uint64, error) {
	if f == nil {
		return 0, malformedf("nil Mach-O file")
	}
	seg, err := f.findSegment(va)
	if err != nil {
		return 0, err
	}
	return seg.Filesz - (va - seg.Vaddr), nil
}

// ReadBytesAtVA implements binfmt.Binary.
func (f *File) ReadBytesAtVA(va uint64, n int) ([]byte, error) {
	if f == nil || f.raw == nil {
		return nil, malformedf("nil Mach-O file")
	}
	if err := f.checkStable(); err != nil {
		return nil, err
	}
	if n < 0 {
		return nil, malformedf("negative read length %d", n)
	}
	if uint64(n) > maxExactReadBytes {
		return nil, malformedf("read length %d exceeds limit %d", n, maxExactReadBytes)
	}
	if n == 0 {
		return []byte{}, nil
	}
	seg, err := f.findSegment(va)
	if err != nil {
		return nil, err
	}
	delta := va - seg.Vaddr
	if uint64(n) > seg.Filesz-delta {
		return nil, malformedf("read [0x%x,+0x%x) exceeds segment %q file-backed extent", va, n, seg.Name)
	}
	off := seg.Offset + delta
	if off > uint64(f.size) || uint64(n) > uint64(f.size)-off {
		return nil, malformedf("read at file offset 0x%x exceeds file size", off)
	}
	buf := make([]byte, n)
	if err := readExactAt(f.raw, buf, int64(off)); err != nil {
		return nil, fmt.Errorf("machox: read VA 0x%x: %w", va, err)
	}
	if err := f.checkStable(); err != nil {
		return nil, err
	}
	return buf, nil
}
