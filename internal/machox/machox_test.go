package machox_test

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/elfx"
	"aotopsy/internal/machox"
	"aotopsy/internal/samplecorpus"
	"aotopsy/internal/signal"
	"aotopsy/internal/snapshot"
)

type synthMachOSymbol struct {
	name  string
	sect  uint8
	value uint64
}

type synthMachOSegment struct {
	name     string
	sectName string
	vaddr    uint64
	initProt uint32
	maxProt  uint32
	data     []byte
	// sectFlags is the section_64 flags word (type and attributes).
	sectFlags uint32
}

// buildSyntheticMachO64 builds a minimal valid 64-bit little-endian Mach-O
// binary with one section per segment plus an LC_SYMTAB containing nlist_64
// entries (zero-size symbols, matching real Darwin Mach-O binaries).
func buildSyntheticMachO64(cpu macho.Cpu, subtype uint32, segs []synthMachOSegment, syms []synthMachOSymbol, extraCmds ...[]byte) []byte {
	const headerSize = 32
	const segCmdSize = 72 + 80 // segment_command_64 + 1 section_64
	const symtabCmdSize = 24
	ncmds := uint32(len(segs) + 1 + len(extraCmds))
	sizeofcmds := uint32(len(segs)*segCmdSize + symtabCmdSize)
	for _, c := range extraCmds {
		sizeofcmds += uint32(len(c))
	}

	align8 := func(n uint64) uint64 { return (n + 7) &^ 7 }
	curOff := align8(uint64(headerSize) + uint64(sizeofcmds))
	segOffsets := make([]uint64, len(segs))
	for i, s := range segs {
		segOffsets[i] = curOff
		curOff = align8(curOff + uint64(len(s.data)))
	}
	symOff := curOff
	symBytes := uint64(len(syms)) * 16
	strOff := align8(symOff + symBytes)

	var strTab bytes.Buffer
	strTab.WriteByte(0) // index 0 is empty string
	strOffsets := make([]uint32, len(syms))
	for i, sym := range syms {
		strOffsets[i] = uint32(strTab.Len())
		strTab.WriteString(sym.name)
		strTab.WriteByte(0)
	}
	totalSize := strOff + uint64(strTab.Len())
	buf := make([]byte, totalSize)

	// mach_header_64
	binary.LittleEndian.PutUint32(buf[0:4], macho.Magic64)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(cpu))
	binary.LittleEndian.PutUint32(buf[8:12], subtype)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(macho.TypeDylib))
	binary.LittleEndian.PutUint32(buf[16:20], ncmds)
	binary.LittleEndian.PutUint32(buf[20:24], sizeofcmds)

	off := headerSize
	for i, s := range segs {
		// segment_command_64 (72 bytes)
		binary.LittleEndian.PutUint32(buf[off:off+4], uint32(macho.LoadCmdSegment64))
		binary.LittleEndian.PutUint32(buf[off+4:off+8], segCmdSize)
		copy(buf[off+8:off+24], s.name)
		binary.LittleEndian.PutUint64(buf[off+24:off+32], s.vaddr)
		binary.LittleEndian.PutUint64(buf[off+32:off+40], uint64(len(s.data)))
		binary.LittleEndian.PutUint64(buf[off+40:off+48], segOffsets[i])
		binary.LittleEndian.PutUint64(buf[off+48:off+56], uint64(len(s.data)))
		binary.LittleEndian.PutUint32(buf[off+56:off+60], s.maxProt)
		binary.LittleEndian.PutUint32(buf[off+60:off+64], s.initProt)
		binary.LittleEndian.PutUint32(buf[off+64:off+68], 1) // nsects
		off += 72

		// section_64 (80 bytes)
		copy(buf[off:off+16], s.sectName)
		copy(buf[off+16:off+32], s.name)
		binary.LittleEndian.PutUint64(buf[off+32:off+40], s.vaddr)
		binary.LittleEndian.PutUint64(buf[off+40:off+48], uint64(len(s.data)))
		binary.LittleEndian.PutUint32(buf[off+48:off+52], uint32(segOffsets[i]))
		binary.LittleEndian.PutUint32(buf[off+64:off+68], s.sectFlags)
		off += 80

		copy(buf[segOffsets[i]:], s.data)
	}

	// LC_SYMTAB (24 bytes)
	binary.LittleEndian.PutUint32(buf[off:off+4], uint32(macho.LoadCmdSymtab))
	binary.LittleEndian.PutUint32(buf[off+4:off+8], symtabCmdSize)
	binary.LittleEndian.PutUint32(buf[off+8:off+12], uint32(symOff))
	binary.LittleEndian.PutUint32(buf[off+12:off+16], uint32(len(syms)))
	binary.LittleEndian.PutUint32(buf[off+16:off+20], uint32(strOff))
	binary.LittleEndian.PutUint32(buf[off+20:off+24], uint32(strTab.Len()))
	off += symtabCmdSize
	for _, c := range extraCmds {
		copy(buf[off:], c)
		off += len(c)
	}

	// nlist_64 entries (16 bytes each)
	for i, sym := range syms {
		so := symOff + uint64(i)*16
		binary.LittleEndian.PutUint32(buf[so:so+4], strOffsets[i])
		buf[so+4] = 0x0f // N_SECT | N_EXT
		buf[so+5] = sym.sect
		binary.LittleEndian.PutUint64(buf[so+8:so+16], sym.value)
	}
	copy(buf[strOff:], strTab.Bytes())
	return buf
}

func TestMachOXRefusalsAndPreflightBounds(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Universal binaries are now loaded by slice selection (see
	// TestFatMachOSliceSelection); a fat header whose arch table is cut off is
	// malformed rather than "refused".
	fat := write("fat", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2, 0, 0, 0, 0})
	if _, err := machox.Open(fat); !errors.Is(err, binfmt.ErrMalformed) {
		t.Fatalf("expected ErrMalformed for truncated fat arch table, got %v", err)
	}

	// 32-bit Mach-O -> ErrNot64Bit.
	m32 := write("m32", []byte{0xce, 0xfa, 0xed, 0xfe, 0, 0, 0, 0})
	if _, err := machox.Open(m32); !errors.Is(err, binfmt.ErrNot64Bit) {
		t.Fatalf("expected ErrNot64Bit, got %v", err)
	}

	// arm64e (PAC) -> ErrARM64E.
	arm64e := write("arm64e", buildSyntheticMachO64(macho.CpuArm64, 2, nil, nil))
	if _, err := machox.Open(arm64e); !errors.Is(err, binfmt.ErrARM64E) {
		t.Fatalf("expected ErrARM64E, got %v", err)
	}

	// Huge ncmds -> ErrMalformed before debug/macho allocates.
	badCmds := buildSyntheticMachO64(macho.CpuArm64, 0, nil, nil)
	binary.LittleEndian.PutUint32(badCmds[16:20], 999999)
	if _, err := machox.Open(write("badcmds", badCmds)); !errors.Is(err, binfmt.ErrMalformed) {
		t.Fatalf("expected ErrMalformed for huge ncmds, got %v", err)
	}

	// Conflicting duplicate symbol -> fails closed on DynamicSnapshotSymbol.
	dupConflict := buildSyntheticMachO64(
		macho.CpuArm64, 0,
		[]synthMachOSegment{{name: "__DATA", sectName: "__const", vaddr: 0x10000, initProt: 1, maxProt: 1, data: make([]byte, 64)}},
		[]synthMachOSymbol{
			{name: "_kDartSnapshotData", sect: 1, value: 0x10000},
			{name: "_kDartSnapshotData", sect: 1, value: 0x10010},
		},
	)
	mf, err := machox.Open(write("dupconflict", dupConflict))
	if err != nil {
		t.Fatalf("Open(dupconflict): %v", err)
	}
	defer func() { _ = mf.Close() }()
	if _, _, err := mf.DynamicSnapshotSymbol("_kDartSnapshotData"); !errors.Is(err, binfmt.ErrMalformed) {
		t.Fatalf("expected ErrMalformed on conflicting duplicate symbol, got %v", err)
	}

	// Identical duplicate symbol (same name & VA) -> cleanly deduplicated.
	dupSame := buildSyntheticMachO64(
		macho.CpuArm64, 0,
		[]synthMachOSegment{{name: "__DATA", sectName: "__const", vaddr: 0x20000, initProt: 1, maxProt: 1, data: make([]byte, 64)}},
		[]synthMachOSymbol{
			{name: "_kDartSnapshotData", sect: 1, value: 0x20000},
			{name: "_kDartSnapshotData", sect: 1, value: 0x20000},
		},
	)
	mf2, err := machox.Open(write("dupsame", dupSame))
	if err != nil {
		t.Fatalf("Open(dupsame): %v", err)
	}
	defer func() { _ = mf2.Close() }()
	if va, sz, err := mf2.DynamicSnapshotSymbol("_kDartSnapshotData"); err != nil || va != 0x20000 || sz != 0 {
		t.Fatalf("DynamicSnapshotSymbol(dupsame) = (0x%x, %d, %v), want (0x20000, 0, nil)", va, sz, err)
	}
}

// patchSnapshotFeatureOS rewrites the space-delimited target OS token in a
// snapshot header features string in-place (preserving exact byte length so
// TotalSize and cluster offsets remain untouched).
func patchSnapshotFeatureOS(data []byte, fromOS, toOS string) []byte {
	out := append([]byte(nil), data...)
	from := []byte(" " + fromOS + " ")
	to := []byte(" " + toOS + strings.Repeat(" ", len(fromOS)-len(toOS)) + " ")
	if len(from) != len(to) || len(out) < 0x34 {
		return out
	}
	end := len(out)
	if end > 0x34+1024 {
		end = 0x34 + 1024
	}
	hdr := out[0x34:end]
	if nul := bytes.IndexByte(hdr, 0); nul >= 0 {
		hdr = hdr[:nul]
	}
	if idx := bytes.Index(hdr, from); idx >= 0 {
		copy(out[0x34+idx:], to)
	}
	return out
}

// TestMachO64RealSnapshotRoundTrip wraps real Dart 3.12.2 (split 4-symbol) and
// Dart 3.13.0 (unified 2-symbol) snapshot payloads into valid 64-bit ARM64
// Mach-O binaries and proves end-to-end machox.Open -> snapshot.Extract ->
// cluster.ScanClusters + ReadFill succeeds identically to ELF.
func TestMachO64RealSnapshotRoundTrip(t *testing.T) {
	for _, sampleName := range []string{"dart-3.12.2-arm64.so", "dart-3.13.0-arm64.so"} {
		t.Run(sampleName, func(t *testing.T) {
			path := samplecorpus.RequireSampleForTest(t, sampleName)
			ef, err := elfx.Open(path)
			if err != nil {
				t.Fatalf("elfx.Open: %v", err)
			}
			defer func() { _ = ef.Close() }()
			opts := dartfmt.Options{Mode: dartfmt.ModeBestEffort}
			elfInfo, err := snapshot.Extract(ef, opts)
			if err != nil {
				t.Fatalf("snapshot.Extract(ELF): %v", err)
			}

			var segs []synthMachOSegment
			var syms []synthMachOSymbol
			if elfInfo.UnifiedSnapshot {
				iosData := patchSnapshotFeatureOS(elfInfo.IsolateData.Data, "android", "ios")
				segs = []synthMachOSegment{
					{name: "__TEXT", sectName: "__text", vaddr: 0x4000, initProt: 5, maxProt: 5, data: elfInfo.IsolateInstructions.Data},
					{name: "__DATA_CONST", sectName: "__const", vaddr: 0x10000000, initProt: 1, maxProt: 1, data: iosData},
				}
				syms = []synthMachOSymbol{
					{name: snapshot.SymUnifiedSnapshotText, sect: 1, value: 0x4000},
					{name: snapshot.SymUnifiedSnapshotData, sect: 2, value: 0x10000000},
				}
			} else {
				textBlob := append([]byte(nil), elfInfo.VmInstructions.Data...)
				isoTextOff := (uint64(len(textBlob)) + 63) &^ 63
				textBlob = append(textBlob, make([]byte, isoTextOff-uint64(len(textBlob)))...)
				textBlob = append(textBlob, elfInfo.IsolateInstructions.Data...)

				vmData := patchSnapshotFeatureOS(elfInfo.VmData.Data, "android", "ios")
				isoData := patchSnapshotFeatureOS(elfInfo.IsolateData.Data, "android", "ios")
				dataBlob := append([]byte(nil), vmData...)
				isoDataOff := (uint64(len(dataBlob)) + 63) &^ 63
				dataBlob = append(dataBlob, make([]byte, isoDataOff-uint64(len(dataBlob)))...)
				dataBlob = append(dataBlob, isoData...)

				segs = []synthMachOSegment{
					{name: "__TEXT", sectName: "__text", vaddr: 0x4000, initProt: 5, maxProt: 5, data: textBlob},
					{name: "__DATA_CONST", sectName: "__const", vaddr: 0x10000000, initProt: 1, maxProt: 1, data: dataBlob},
				}
				syms = []synthMachOSymbol{
					{name: snapshot.SymVmSnapshotInstructions, sect: 1, value: 0x4000},
					{name: snapshot.SymIsolateSnapshotInstructions, sect: 1, value: 0x4000 + isoTextOff},
					{name: snapshot.SymVmSnapshotData, sect: 2, value: 0x10000000},
					{name: snapshot.SymIsolateSnapshotData, sect: 2, value: 0x10000000 + isoDataOff},
				}
			}

			machoPath := filepath.Join(t.TempDir(), "App")
			if err := os.WriteFile(machoPath, buildSyntheticMachO64(macho.CpuArm64, 0, segs, syms), 0o600); err != nil {
				t.Fatal(err)
			}
			mf, err := machox.Open(machoPath)
			if err != nil {
				t.Fatalf("machox.Open: %v", err)
			}
			defer func() { _ = mf.Close() }()
			if mf.Format() != binfmt.FormatMachO || !mf.IsARM64() {
				t.Fatalf("unexpected Mach-O metadata: format=%v arm64=%v", mf.Format(), mf.IsARM64())
			}

			mInfo, err := snapshot.Extract(mf, opts)
			if err != nil {
				t.Fatalf("snapshot.Extract(Mach-O): %v", err)
			}
			if mInfo.SnapshotHash() != elfInfo.SnapshotHash() {
				t.Fatalf("hash mismatch: Mach-O=%s ELF=%s", mInfo.SnapshotHash(), elfInfo.SnapshotHash())
			}
			if mInfo.Version == nil || !mInfo.Version.Supported || mInfo.Version.DartVersion != elfInfo.Version.DartVersion {
				t.Fatalf("version mismatch: Mach-O=%+v ELF=%+v diags=%+v", mInfo.Version, elfInfo.Version, mInfo.Diags)
			}

			start, err := snapshot.FindClusterDataStart(mInfo.IsolateData.Data)
			if err != nil {
				t.Fatalf("FindClusterDataStart: %v", err)
			}
			res, err := cluster.ScanClusters(mInfo.IsolateData.Data, start, mInfo.Version, false, opts)
			if err != nil {
				t.Fatalf("ScanClusters: %v", err)
			}
			var isoSize int64
			if mInfo.IsolateHeader != nil {
				isoSize = mInfo.IsolateHeader.TotalSize
			}
			if err := cluster.ReadFill(mInfo.IsolateData.Data, res, mInfo.Version, false, isoSize, opts); err != nil {
				t.Fatalf("ReadFill: %v", err)
			}
			if len(res.Classes) < 100 || len(res.Strings) < 500 {
				t.Fatalf("unexpectedly small parsed Mach-O snapshot: classes=%d strings=%d", len(res.Classes), len(res.Strings))
			}
		})
	}
}

func TestMachOXHardeningAndTOCTOU(t *testing.T) {
	dir := t.TempDir()

	// 1. FAT_CIGAM (be ba fe ca) must return ErrFatMachO.
	fatCigam := make([]byte, 64)
	copy(fatCigam[:4], []byte{0xbe, 0xba, 0xfe, 0xca})
	pFat := filepath.Join(dir, "fat_cigam")
	if err := os.WriteFile(pFat, fatCigam, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := machox.Open(pFat); !errors.Is(err, binfmt.ErrFatMachO) {
		t.Fatalf("Open(FAT_CIGAM) = %v, want ErrFatMachO", err)
	}

	// 2. 32-bit LC_SEGMENT inside 64-bit Mach-O must be rejected.
	seg32 := make([]byte, 32+56)
	binary.LittleEndian.PutUint32(seg32[0:4], 0xfeedfacf)
	binary.LittleEndian.PutUint32(seg32[4:8], uint32(macho.CpuArm64))
	binary.LittleEndian.PutUint32(seg32[16:20], 1)
	binary.LittleEndian.PutUint32(seg32[20:24], 56)
	binary.LittleEndian.PutUint32(seg32[32:36], uint32(macho.LoadCmdSegment))
	binary.LittleEndian.PutUint32(seg32[36:40], 56)
	pSeg32 := filepath.Join(dir, "seg32")
	if err := os.WriteFile(pSeg32, seg32, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := machox.Open(pSeg32); !errors.Is(err, binfmt.ErrMalformed) {
		t.Fatalf("Open(32-bit LC_SEGMENT in 64-bit Mach-O) = %v, want ErrMalformed", err)
	}

	// 3. Unterminated / oversized symbol name in LC_SYMTAB must be rejected without OOM.
	longName := strings.Repeat("A", 5000)
	oversizeSym := buildSyntheticMachO64(macho.CpuArm64, 0, []synthMachOSegment{
		{name: "__TEXT", sectName: "__text", vaddr: 0x10000, initProt: 5, maxProt: 5, data: make([]byte, 64)},
	}, []synthMachOSymbol{
		{name: longName, sect: 1, value: 0x10000},
	})
	pOversize := filepath.Join(dir, "oversize_sym")
	if err := os.WriteFile(pOversize, oversizeSym, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := machox.Open(pOversize); !errors.Is(err, binfmt.ErrMalformed) {
		t.Fatalf("Open(oversize sym name) = %v, want ErrMalformed", err)
	}

	// 4. Truncating an open Mach-O file must cause SHA256 and ReadBytesAtVA to fail with ErrChanged.
	valid := buildSyntheticMachO64(macho.CpuArm64, 0, []synthMachOSegment{
		{name: "__TEXT", sectName: "__text", vaddr: 0x10000, initProt: 5, maxProt: 5, data: make([]byte, 128)},
	}, []synthMachOSymbol{
		{name: "_kDartSnapshotData", sect: 1, value: 0x10000},
	})
	pMut := filepath.Join(dir, "mutable")
	if err := os.WriteFile(pMut, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	mf, err := machox.Open(pMut)
	if err != nil {
		t.Fatalf("Open(mutable): %v", err)
	}
	defer func() { _ = mf.Close() }()
	if err := os.Truncate(pMut, 64); err != nil {
		t.Fatal(err)
	}
	if _, err := mf.SHA256(); !errors.Is(err, binfmt.ErrChanged) {
		t.Fatalf("SHA256(truncated open Mach-O) = %v, want ErrChanged", err)
	}
	if _, err := mf.ReadBytesAtVA(0x10000, 16); !errors.Is(err, binfmt.ErrChanged) {
		t.Fatalf("ReadBytesAtVA(truncated open Mach-O) = %v, want ErrChanged", err)
	}
}

type synthFatSlice struct {
	cpu     macho.Cpu
	subtype uint32
	data    []byte
}

// buildFatMachO wraps thin Mach-O images into a universal binary. Slices are
// placed on 16-byte boundaries after the arch table, like lipo does.
func buildFatMachO(is64 bool, slices []synthFatSlice) []byte {
	archSize := 20
	magic := uint32(0xcafebabe)
	if is64 {
		archSize = 32
		magic = 0xcafebabf
	}
	hdrEnd := 8 + len(slices)*archSize
	buf := make([]byte, hdrEnd)
	binary.BigEndian.PutUint32(buf[0:4], magic)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(slices)))
	for i, s := range slices {
		for len(buf)%16 != 0 {
			buf = append(buf, 0)
		}
		off := len(buf)
		buf = append(buf, s.data...)
		e := buf[8+i*archSize:]
		binary.BigEndian.PutUint32(e[0:4], uint32(s.cpu))
		binary.BigEndian.PutUint32(e[4:8], s.subtype)
		if is64 {
			binary.BigEndian.PutUint64(e[8:16], uint64(off))
			binary.BigEndian.PutUint64(e[16:24], uint64(len(s.data)))
			binary.BigEndian.PutUint32(e[24:28], 4)
		} else {
			binary.BigEndian.PutUint32(e[8:12], uint32(off))
			binary.BigEndian.PutUint32(e[12:16], uint32(len(s.data)))
			binary.BigEndian.PutUint32(e[16:20], 4)
		}
	}
	return buf
}

func thinMachO(cpu macho.Cpu, subtype uint32, payload byte) []byte {
	data := bytes.Repeat([]byte{payload}, 64)
	return buildSyntheticMachO64(cpu, subtype,
		[]synthMachOSegment{{name: "__TEXT", sectName: "__text", vaddr: 0x4000, initProt: 5, maxProt: 5, data: data}},
		[]synthMachOSymbol{{name: "_kDartIsolateSnapshotData", sect: 1, value: 0x4000}})
}

func TestFatMachOSliceSelection(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	arm := synthFatSlice{macho.CpuArm64, 0, thinMachO(macho.CpuArm64, 0, 0xaa)}
	x64 := synthFatSlice{macho.CpuAmd64, 3, thinMachO(macho.CpuAmd64, 3, 0xbb)}
	arm64e := synthFatSlice{macho.CpuArm64, 2, thinMachO(macho.CpuArm64, 2, 0xcc)}

	for _, is64 := range []bool{false, true} {
		name := "fat32"
		if is64 {
			name = "fat64"
		}
		t.Run(name+"_default_prefers_arm64_over_arm64e_and_x64", func(t *testing.T) {
			whole := buildFatMachO(is64, []synthFatSlice{x64, arm64e, arm})
			mf, err := machox.Open(write(name, whole))
			if err != nil {
				t.Fatalf("Open(fat): %v", err)
			}
			defer func() { _ = mf.Close() }()
			if mf.Arch() != binfmt.ArchARM64 {
				t.Fatalf("Arch = %v, want arm64", mf.Arch())
			}
			if mf.FileSize() != int64(len(whole)) {
				t.Fatalf("FileSize = %d, want whole-file size %d", mf.FileSize(), len(whole))
			}
			want := sha256.Sum256(whole)
			if got, err := mf.SHA256(); err != nil || got != hex.EncodeToString(want[:]) {
				t.Fatalf("SHA256 = (%s, %v), want whole-file digest", got, err)
			}
			va, _, err := mf.DynamicSnapshotSymbol("_kDartIsolateSnapshotData")
			if err != nil {
				t.Fatalf("DynamicSnapshotSymbol: %v", err)
			}
			b, err := mf.ReadBytesAtVA(va, 4)
			if err != nil || !bytes.Equal(b, []byte{0xaa, 0xaa, 0xaa, 0xaa}) {
				t.Fatalf("ReadBytesAtVA = (%x, %v), want the arm64 slice payload", b, err)
			}
			off, err := mf.VAToFileOffset(va)
			if err != nil || !bytes.Equal(whole[off:off+4], []byte{0xaa, 0xaa, 0xaa, 0xaa}) {
				t.Fatalf("VAToFileOffset = (%d, %v), want an offset into the whole file", off, err)
			}
			seg := mf.Segments()[0]
			digest, err := mf.HashSegment(seg)
			wantSeg := sha256.Sum256(bytes.Repeat([]byte{0xaa}, 64))
			if err != nil || digest != hex.EncodeToString(wantSeg[:]) {
				t.Fatalf("HashSegment = (%s, %v), want digest of the slice segment bytes", digest, err)
			}
		})
	}

	t.Run("preference_selects_x86_64", func(t *testing.T) {
		mf, err := machox.OpenPreferring(write("fatpref", buildFatMachO(false, []synthFatSlice{arm, x64})), binfmt.ArchX86_64)
		if err != nil {
			t.Fatalf("OpenPreferring(x64): %v", err)
		}
		defer func() { _ = mf.Close() }()
		if mf.Arch() != binfmt.ArchX86_64 {
			t.Fatalf("Arch = %v, want x64", mf.Arch())
		}
	})

	t.Run("preferred_slice_missing_is_ErrFatMachO", func(t *testing.T) {
		_, err := machox.OpenPreferring(write("fatmissing", buildFatMachO(false, []synthFatSlice{arm})), binfmt.ArchX86_64)
		if !errors.Is(err, binfmt.ErrFatMachO) {
			t.Fatalf("OpenPreferring(x64) on arm64-only fat = %v, want ErrFatMachO", err)
		}
	})

	t.Run("arm64e_only_is_ErrARM64E", func(t *testing.T) {
		_, err := machox.Open(write("fate", buildFatMachO(false, []synthFatSlice{arm64e})))
		if !errors.Is(err, binfmt.ErrARM64E) {
			t.Fatalf("Open(arm64e-only fat) = %v, want ErrARM64E", err)
		}
	})

	t.Run("no_supported_slice_is_ErrFatMachO", func(t *testing.T) {
		armv7 := synthFatSlice{macho.Cpu386, 3, []byte("not parsed")}
		_, err := machox.Open(write("fatnone", buildFatMachO(false, []synthFatSlice{armv7})))
		if !errors.Is(err, binfmt.ErrFatMachO) {
			t.Fatalf("Open(i386-only fat) = %v, want ErrFatMachO", err)
		}
	})

	t.Run("slice_out_of_bounds_is_ErrMalformed", func(t *testing.T) {
		whole := buildFatMachO(false, []synthFatSlice{arm})
		binary.BigEndian.PutUint32(whole[8+12:8+16], uint32(len(whole))) // size > remaining bytes
		if _, err := machox.Open(write("fatoob", whole)); !errors.Is(err, binfmt.ErrMalformed) {
			t.Fatalf("Open(out-of-bounds slice) = %v, want ErrMalformed", err)
		}
	})

	t.Run("overlapping_slices_are_ErrMalformed", func(t *testing.T) {
		whole := buildFatMachO(false, []synthFatSlice{arm, x64})
		// Point the second slice at the first one's bytes.
		copy(whole[8+20+8:8+20+12], whole[8+8:8+12])
		if _, err := machox.Open(write("fatoverlap", whole)); !errors.Is(err, binfmt.ErrMalformed) {
			t.Fatalf("Open(overlapping slices) = %v, want ErrMalformed", err)
		}
	})

	t.Run("slice_overlapping_arch_table_is_ErrMalformed", func(t *testing.T) {
		whole := buildFatMachO(false, []synthFatSlice{arm})
		binary.BigEndian.PutUint32(whole[8+8:8+12], 0)
		if _, err := machox.Open(write("fathdr", whole)); !errors.Is(err, binfmt.ErrMalformed) {
			t.Fatalf("Open(slice at offset 0) = %v, want ErrMalformed", err)
		}
	})

	t.Run("too_many_archs_is_ErrMalformed", func(t *testing.T) {
		whole := make([]byte, 64)
		copy(whole, []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 200})
		if _, err := machox.Open(write("fatmany", whole)); !errors.Is(err, binfmt.ErrMalformed) {
			t.Fatalf("Open(200-arch fat) = %v, want ErrMalformed", err)
		}
	})
}

func encryptionInfoCmd(cmd macho.LoadCmd, size int, cryptid uint32) []byte {
	c := make([]byte, size)
	binary.LittleEndian.PutUint32(c[0:4], uint32(cmd))
	binary.LittleEndian.PutUint32(c[4:8], uint32(size))
	binary.LittleEndian.PutUint32(c[8:12], 0x1000) // cryptoff
	binary.LittleEndian.PutUint32(c[12:16], 0x40)  // cryptsize
	binary.LittleEndian.PutUint32(c[16:20], cryptid)
	return c
}

func TestFairPlayEncryptedMachORefused(t *testing.T) {
	segs := []synthMachOSegment{{name: "__TEXT", sectName: "__text", vaddr: 0x4000, initProt: 5, maxProt: 5, data: make([]byte, 64)}}
	for _, tc := range []struct {
		name string
		cmd  macho.LoadCmd
		size int
	}{
		{"LC_ENCRYPTION_INFO", 0x21, 20},
		{"LC_ENCRYPTION_INFO_64", 0x2c, 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			enc := filepath.Join(dir, "enc")
			if err := os.WriteFile(enc, buildSyntheticMachO64(macho.CpuArm64, 0, segs, nil, encryptionInfoCmd(tc.cmd, tc.size, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := machox.Open(enc); !errors.Is(err, binfmt.ErrEncrypted) {
				t.Fatalf("Open(cryptid=1) = %v, want ErrEncrypted", err)
			}
			dec := filepath.Join(dir, "dec")
			if err := os.WriteFile(dec, buildSyntheticMachO64(macho.CpuArm64, 0, segs, nil, encryptionInfoCmd(tc.cmd, tc.size, 0)), 0o600); err != nil {
				t.Fatal(err)
			}
			mf, err := machox.Open(dec)
			if err != nil {
				t.Fatalf("Open(cryptid=0): %v", err)
			}
			_ = mf.Close()
		})
	}
}

// D-F-09: a Mach-O input gets the same section scans an ELF does: entropy
// over every section with file bytes, crypto constants over instruction
// sections in an executable segment.
func TestMachOSectionScans(t *testing.T) {
	const pureAndSomeInstructions = 0x80000400 // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
	// SHA-256 K[0] = 0x428a2f98 as AArch64 builds it: movz w3, #0x2f98;
	// movk w3, #0x428a, lsl #16.
	code := make([]byte, 8)
	binary.LittleEndian.PutUint32(code[0:4], 0x52800000|0x2f98<<5|3)
	binary.LittleEndian.PutUint32(code[4:8], 0x72800000|1<<21|0x428a<<5|3)
	// 4 KiB of SHA-256 chained output: entropy close to 8 bits per byte.
	random := make([]byte, 0, 4096)
	for h := sha256.Sum256([]byte("seed")); len(random) < 4096; h = sha256.Sum256(h[:]) {
		random = append(random, h[:]...)
	}
	bin := buildSyntheticMachO64(macho.CpuArm64, 0, []synthMachOSegment{
		// Claims to hold instructions, but its segment is not executable. It
		// comes first: the scan keeps the first offset of each constant.
		{name: "__DATA", sectName: "__fake", vaddr: 0x8000, initProt: 3, maxProt: 3, data: code, sectFlags: pureAndSomeInstructions},
		{name: "__TEXT", sectName: "__text", vaddr: 0x10000, initProt: 5, maxProt: 5, data: code, sectFlags: pureAndSomeInstructions},
		{name: "__RAND", sectName: "__const", vaddr: 0x20000, initProt: 1, maxProt: 1, data: random},
	}, nil)
	p := filepath.Join(t.TempDir(), "scan")
	if err := os.WriteFile(p, bin, 0o600); err != nil {
		t.Fatal(err)
	}
	mf, err := machox.Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = mf.Close() }()

	sects := mf.Sections()
	if len(sects) != 3 || sects[1].Name != "__text" || sects[1].Segment != "__TEXT" || sects[1].Addr != 0x10000 ||
		sects[1].Size != 8 || !sects[1].HasInstructions() || !sects[1].HasFileBytes() || sects[2].HasInstructions() {
		t.Fatalf("Sections() = %+v", sects)
	}
	textOff, err := mf.VAToFileOffset(0x10000)
	if err != nil {
		t.Fatal(err)
	}
	randOff, err := mf.VAToFileOffset(0x20000)
	if err != nil {
		t.Fatal(err)
	}

	entropy, err := signal.AnalyzeEntropyMachO(mf)
	if err != nil {
		t.Fatalf("AnalyzeEntropyMachO: %v", err)
	}
	if len(entropy) != 1 || entropy[0].Section != "__RAND,__const" || entropy[0].Offset != randOff || entropy[0].Size != 4096 {
		t.Fatalf("entropy findings = %+v, want one for __RAND,__const at file offset 0x%x", entropy, randOff)
	}

	crypto, err := signal.IdentifyCryptoFromMachO(mf)
	if err != nil {
		t.Fatalf("IdentifyCryptoFromMachO: %v", err)
	}
	want := fmt.Sprintf("binary_offset=0x%x", textOff)
	var hits []string
	for _, f := range crypto {
		if f.Constant == "0x428a2f98" {
			hits = append(hits, f.Value)
		}
	}
	if len(hits) != 1 || hits[0] != want {
		t.Fatalf("SHA-256 K[0] findings at %v, want exactly %s (the __text section only): %+v", hits, want, crypto)
	}
}
