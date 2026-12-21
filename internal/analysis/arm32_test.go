package analysis

import (
	"archive/zip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/disasm"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

func buildSyntheticARM32DartSOBytes(t *testing.T, versionHash, features string) []byte {
	t.Helper()
	// Build minimal valid Dart snapshot data blob:
	// +0x00 magic 0xf5f5dcdc, +0x04 size(int64), +0x0c kind=2(int64), +0x14 hash[32], +0x34 features\0
	snap := make([]byte, 0x200)
	copy(snap[0:4], []byte{0xf5, 0xf5, 0xdc, 0xdc})
	binary.LittleEndian.PutUint64(snap[4:12], 0x7c) // TotalSize = 0x80 (aligned to 64)
	binary.LittleEndian.PutUint64(snap[12:20], uint64(snapshot.KindFullAOT))
	copy(snap[20:52], []byte(versionHash))
	copy(snap[52:], append([]byte(features), 0))
	// 32-bit DataImage at offset 0x80: ImageSize = 0x80 (u32)
	binary.LittleEndian.PutUint32(snap[0x80:0x84], 0x80)

	// Minimal 32-bit Instructions image (Dart 3.12.2: ImageHeader=64, Section=32, payload=8)
	instr := make([]byte, 64+32+8)
	binary.LittleEndian.PutUint32(instr[0:4], uint32(len(instr)))
	binary.LittleEndian.PutUint32(instr[4:8], 64)
	binary.LittleEndian.PutUint32(instr[64+4:64+8], 8)
	binary.LittleEndian.PutUint32(instr[96:100], 0xe12fff1e) // bx lr
	binary.LittleEndian.PutUint32(instr[100:104], 0xe320f000)

	const (
		ehdrSize  = 52
		phdrSize  = 32
		shdrSize  = 40
		sym32Size = 16
	)
	vmDataOff := uint32(0x100)
	isoDataOff := vmDataOff + uint32(len(snap))
	vmInstrOff := isoDataOff + uint32(len(snap))
	isoInstrOff := vmInstrOff + uint32(len(instr))

	dynstr := []byte{0}
	type symDef struct {
		name string
		off  uint32
		size uint32
	}
	defs := []symDef{
		{"_kDartVmSnapshotData", vmDataOff, uint32(len(snap))},
		{"_kDartIsolateSnapshotData", isoDataOff, uint32(len(snap))},
		{"_kDartVmSnapshotInstructions", vmInstrOff, uint32(len(instr))},
		{"_kDartIsolateSnapshotInstructions", isoInstrOff, uint32(len(instr))},
	}
	type symEnt struct {
		nameOff, val, size uint32
	}
	entries := []symEnt{{}}
	for _, d := range defs {
		off := uint32(len(dynstr))
		dynstr = append(dynstr, []byte(d.name)...)
		dynstr = append(dynstr, 0)
		entries = append(entries, symEnt{nameOff: off, val: d.off, size: d.size})
	}
	payloadSpan := (isoInstrOff + uint32(len(instr))) - vmDataOff
	dynstrOff := (isoInstrOff + uint32(len(instr)) + 15) &^ 15
	dynsymOff := (dynstrOff + uint32(len(dynstr)) + 15) &^ 15
	shstrtab := []byte("\x00.rodata\x00.dynstr\x00.dynsym\x00.shstrtab\x00")
	shstrOff := (dynsymOff + uint32(len(entries)*sym32Size) + 15) &^ 15
	shoff := (shstrOff + uint32(len(shstrtab)) + 15) &^ 15
	totalSize := shoff + 5*shdrSize

	buf := make([]byte, totalSize)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS32)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_ARM))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint32(buf[28:32], ehdrSize)
	binary.LittleEndian.PutUint32(buf[32:36], shoff)
	binary.LittleEndian.PutUint16(buf[40:42], ehdrSize)
	binary.LittleEndian.PutUint16(buf[42:44], phdrSize)
	binary.LittleEndian.PutUint16(buf[44:46], 1)
	binary.LittleEndian.PutUint16(buf[46:48], shdrSize)
	binary.LittleEndian.PutUint16(buf[48:50], 5)
	binary.LittleEndian.PutUint16(buf[50:52], 4)

	ph := buf[ehdrSize : ehdrSize+phdrSize]
	binary.LittleEndian.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(ph[16:20], totalSize)
	binary.LittleEndian.PutUint32(ph[20:24], totalSize)
	binary.LittleEndian.PutUint32(ph[24:28], uint32(elf.PF_R|elf.PF_X))
	binary.LittleEndian.PutUint32(ph[28:32], 0x1000)

	copy(buf[vmDataOff:], snap)
	copy(buf[isoDataOff:], snap)
	copy(buf[vmInstrOff:], instr)
	copy(buf[isoInstrOff:], instr)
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

	s1 := buf[shoff+shdrSize : shoff+2*shdrSize]
	binary.LittleEndian.PutUint32(s1[0:4], 1)
	binary.LittleEndian.PutUint32(s1[4:8], uint32(elf.SHT_PROGBITS))
	binary.LittleEndian.PutUint32(s1[8:12], uint32(elf.SHF_ALLOC|elf.SHF_EXECINSTR))
	binary.LittleEndian.PutUint32(s1[12:16], vmDataOff)
	binary.LittleEndian.PutUint32(s1[16:20], vmDataOff)
	binary.LittleEndian.PutUint32(s1[20:24], payloadSpan)

	s2 := buf[shoff+2*shdrSize : shoff+3*shdrSize]
	binary.LittleEndian.PutUint32(s2[0:4], 9)
	binary.LittleEndian.PutUint32(s2[4:8], uint32(elf.SHT_STRTAB))
	binary.LittleEndian.PutUint32(s2[16:20], dynstrOff)
	binary.LittleEndian.PutUint32(s2[20:24], uint32(len(dynstr)))

	s3 := buf[shoff+3*shdrSize : shoff+4*shdrSize]
	binary.LittleEndian.PutUint32(s3[0:4], 17)
	binary.LittleEndian.PutUint32(s3[4:8], uint32(elf.SHT_DYNSYM))
	binary.LittleEndian.PutUint32(s3[16:20], dynsymOff)
	binary.LittleEndian.PutUint32(s3[20:24], uint32(len(entries)*sym32Size))
	binary.LittleEndian.PutUint32(s3[24:28], 2)
	binary.LittleEndian.PutUint32(s3[36:40], sym32Size)

	s4 := buf[shoff+4*shdrSize : shoff+5*shdrSize]
	binary.LittleEndian.PutUint32(s4[0:4], 25)
	binary.LittleEndian.PutUint32(s4[4:8], uint32(elf.SHT_STRTAB))
	binary.LittleEndian.PutUint32(s4[16:20], shstrOff)
	binary.LittleEndian.PutUint32(s4[20:24], uint32(len(shstrtab)))

	return buf
}

func writeZipFiles(t *testing.T, zipPath string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenInputAndFindLibappARM32APK(t *testing.T) {
	// Dart 3.12.2 known snapshot hash from internal/snapshot/version.go.
	const hash3122 = "ace654289f5abc240509fc941453ebc5"
	p := snapshot.DetectVersion(hash3122)
	if p == nil {
		// Fall back to any known 3.12.2 hash dynamically via ProfileForVersion check.
		t.Fatalf("expected known hash %s", hash3122)
	}
	soBytes := buildSyntheticARM32DartSOBytes(t, hash3122, "product arm android no-compressed-pointers")

	apkPath := filepath.Join(t.TempDir(), "arm32.apk")
	writeZipFiles(t, apkPath, map[string][]byte{
		"lib/armeabi-v7a/libapp.so": soBytes,
	})

	opened, err := OpenInput(apkPath, OpenInputOptions{})
	if err != nil {
		t.Fatalf("OpenInput ARM32 APK: %v", err)
	}
	defer func() { _ = opened.Close() }()
	if opened.Meta.ABI != "armeabi-v7a" || opened.Meta.InnerPath != "lib/armeabi-v7a/libapp.so" {
		t.Fatalf("unexpected ARM32 container meta: %+v", opened.Meta)
	}

	fr, err := FindLibappInZip(apkPath)
	if err != nil {
		t.Fatalf("FindLibappInZip ARM32 APK: %v", err)
	}
	if !fr.Found || fr.Best == nil || fr.Best.PathInAPK != "lib/armeabi-v7a/libapp.so" || fr.Best.DartVersion != p.DartVersion {
		t.Fatalf("unexpected FindLibappInZip result: %+v", fr)
	}

	// Spoofing an ARM32 binary under lib/x86_64/ must fail closed!
	spoofPath := filepath.Join(t.TempDir(), "spoof.apk")
	writeZipFiles(t, spoofPath, map[string][]byte{
		"lib/x86_64/libapp.so": soBytes,
	})
	if _, err := OpenInput(spoofPath, OpenInputOptions{}); err == nil {
		t.Fatal("expected ABI contradiction error for ARM32 ELF under lib/x86_64/")
	}
}

func TestRunDisasmStageARM32AndHonestDecompileRefusal(t *testing.T) {
	// Function 0 at 0x1000:
	//   ldr r0, [r5, #7]  (PP[0] = "https://arm32.example")
	//   bl 0x1010         (callee)
	//   cmp r0, #0
	//   beq 0x100c
	//   bx lr
	// Function 1 at 0x1010:
	//   bx lr
	code := make([]byte, 20)
	binary.LittleEndian.PutUint32(code[0:4], 0xe5950007)  // ldr r0, [r5, #7]
	binary.LittleEndian.PutUint32(code[4:8], 0xeb000001)  // bl 0x1010 (0x1004+8+4=0x1010)
	binary.LittleEndian.PutUint32(code[8:12], 0x0a000000) // beq 0x1010
	binary.LittleEndian.PutUint32(code[12:16], 0xe12fff1e)
	binary.LittleEndian.PutUint32(code[16:20], 0xe12fff1e)

	p := snapshot.ProfileForVersion("3.12.2")
	p.Is32Bit = true
	p.BuildMode = snapshot.BuildProduct

	ranges := []cluster.CodeRange{
		{RefID: 1, PCOffset: 0, Size: 16},
		{RefID: 2, PCOffset: 16, Size: 4},
	}
	pl := &naming.PoolLookups{
		CodeNames: map[int]naming.CodeNameInfo{
			1: {FuncName: "main", OwnerName: "App"},
			2: {FuncName: "helper", OwnerName: "App"},
		},
	}
	poolDisp := map[int]string{0: `"https://arm32.example"`}
	outDir := t.TempDir()
	opts := &Opts{OutDir: outDir, Graph: true, Quiet: true}

	dr, err := RunDisasmStageARM32(opts, pl, poolDisp, &cluster.Result{}, ranges, code, 0, 0x1000,
		&snapshot.Info{Version: p}, nil, dartfmt.Options{Mode: dartfmt.ModeBestEffort}, nil)
	if err != nil {
		t.Fatalf("RunDisasmStageARM32: %v", err)
	}
	if dr.Written != 2 || dr.TotalEdges != 1 || dr.TotalStringRefs != 1 {
		t.Fatalf("unexpected ARM32 disasm stats: %+v", dr)
	}

	edges, err := jsonutil.ReadJSONL[disasm.CallEdgeRecord](filepath.Join(outDir, "call_edges.jsonl"), jsonutil.StandardLimits)
	if err != nil || len(edges) != 1 || edges[0].Target != "App.helper_10" {
		t.Fatalf("call_edges.jsonl = %+v, err=%v (want 1 edge to App.helper_10)", edges, err)
	}
	srefs, err := jsonutil.ReadJSONL[disasm.StringRefRecord](filepath.Join(outDir, "string_refs.jsonl"), jsonutil.StandardLimits)
	if err != nil || len(srefs) != 1 || srefs[0].Value != "https://arm32.example" {
		t.Fatalf("string_refs.jsonl = %+v, err=%v", srefs, err)
	}

	// Verify honest Tier-3 decompile refusal on ARM32 context.
	ctx := &AnalysisContext{
		Arch:        binfmt.ArchARM32,
		Code:        code,
		CodeVA:      0x1000,
		PoolDisplay: poolDisp,
		SymbolNames: map[uint64]string{0x1000: "App.main", 0x1010: "App.helper"},
		Info:        &snapshot.Info{Version: p},
		DartVersion: "3.12.2",
	}
	if _, err := ctx.FuncIRFor(ranges[0]); !errors.Is(err, ErrARM32DecompileUnsupported) {
		t.Fatalf("FuncIRFor ARM32 err = %v, want ErrARM32DecompileUnsupported", err)
	}
	deps := &DecompileNativeDeps{
		Ctx:         ctx,
		SymbolNames: ctx.SymbolNames,
	}
	inspDisasm, err := InspectRange(deps, ranges[0], true, false, true)
	if err != nil {
		t.Fatalf("InspectRange ARM32 disasm+xrefs: %v", err)
	}
	if !strings.Contains(inspDisasm.Disasm, `PP[0] = "https://arm32.example"`) || len(inspDisasm.Callees) != 1 || inspDisasm.Callees[0] != "App.helper" {
		t.Fatalf("unexpected ARM32 InspectRange result: %+v", inspDisasm)
	}
	if _, err := InspectRange(deps, ranges[0], false, true, false); !errors.Is(err, ErrARM32DecompileUnsupported) {
		t.Fatalf("InspectRange ARM32 decompile err = %v, want ErrARM32DecompileUnsupported", err)
	}
}

func TestARM32ProvenanceRoundTripAndCompressedPointersRefusal(t *testing.T) {
	const hash3122 = "ace654289f5abc240509fc941453ebc5"
	soBytes := buildSyntheticARM32DartSOBytes(t, hash3122, "product arm android no-compressed-pointers")
	soPath := filepath.Join(t.TempDir(), "libapp.so")
	if err := os.WriteFile(soPath, soBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	bin, err := OpenBinary(soPath)
	if err != nil {
		t.Fatalf("OpenBinary: %v", err)
	}
	defer func() { _ = bin.Close() }()

	outDir := t.TempDir()
	prov, err := WriteProvenance(outDir, soPath, bin, nil, "3.12.2", false, false, BuildMode{})
	if err != nil {
		t.Fatalf("WriteProvenance ARM32: %v", err)
	}
	if prov.Arch != "arm32" {
		t.Fatalf("prov.Arch = %q, want arm32", prov.Arch)
	}
	verified, err := VerifyProvenanceBinary(outDir, soPath)
	if err != nil {
		t.Fatalf("VerifyProvenanceBinary ARM32 failed: %v", err)
	}
	if verified.Arch != "arm32" {
		t.Fatalf("verified.Arch = %q, want arm32", verified.Arch)
	}

	// Crafted ARM32 snapshot claiming compressed-pointers must fail closed in Strict mode.
	badBytes := buildSyntheticARM32DartSOBytes(t, hash3122, "product arm android compressed-pointers")
	badPath := filepath.Join(t.TempDir(), "bad_compressed_arm32.so")
	if err := os.WriteFile(badPath, badBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	badBin, err := OpenBinary(badPath)
	if err != nil {
		t.Fatalf("OpenBinary bad: %v", err)
	}
	defer func() { _ = badBin.Close() }()
	if _, err := snapshot.Extract(badBin, dartfmt.Options{Mode: dartfmt.ModeStrict}); err == nil {
		t.Fatal("expected snapshot.Extract to reject compressed-pointers on 32-bit ARM32")
	}
}

// D-F-08: `run --decompile` on ARM32 reaches Step 12 after the Tier 0-2
// outputs are staged. Failing there aborted the run's transaction and
// published nothing; the step must instead skip with a warning on the log and
// in the result's diagnostics, and let the run succeed.
func TestDecompileStepSkipsARM32WithWarning(t *testing.T) {
	var log strings.Builder
	outDir := t.TempDir()
	opts := &Opts{OutDir: outDir, Decompile: true, Quiet: true, Log: &log}
	result := &Result{}
	if err := runDecompileStep(opts, result, &SnapshotContext{Arch: binfmt.ArchARM32}, nil); err != nil {
		t.Fatalf("ARM32 --decompile must not fail the run: %v", err)
	}
	if result.DecompiledCount != 0 {
		t.Fatalf("DecompiledCount = %d, want 0", result.DecompiledCount)
	}
	if len(result.Diags) != 1 || !strings.Contains(result.Diags[0], "ARM32") {
		t.Fatalf("result diagnostics = %q, want one ARM32 decompile warning", result.Diags)
	}
	if !strings.Contains(log.String(), "warning:") || !strings.Contains(log.String(), "ARM32") {
		t.Fatalf("log = %q, want an ARM32 decompile warning", log.String())
	}
	if _, err := os.Stat(filepath.Join(outDir, "dart")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ARM32 skip must not create %s/dart (stat err = %v)", outDir, err)
	}
}

// x86 bytes that carry call-site evidence: mov rdi,rax ; call rel32.
var x86CallSiteCode = []byte{0x48, 0x89, 0xc7, 0xe8, 0xf8, 0xff, 0xff, 0xff}

func callSiteEvidenceFor(arch binfmt.Arch) *CallSiteEvidence {
	ctx := &AnalysisContext{
		Arch:        arch,
		IsARM64:     arch == binfmt.ArchARM64,
		Code:        x86CallSiteCode,
		CodeVA:      0x1000,
		DartVersion: "3.12.2",
		Ranges:      []cluster.CodeRange{{RefID: -1, PCOffset: 0, Size: uint32(len(x86CallSiteCode))}},
	}
	ctx.BuildCallSiteEvidence()
	return ctx.callSiteEvidence.Load()
}

// The call-site scan only knows ARM64 and x86_64. ARM32 has no A32 scan, so it
// must produce no evidence instead of decoding A32 words as x86.
func TestBuildCallSiteEvidenceDoesNotRunX86ScanOnARM32(t *testing.T) {
	if ev := callSiteEvidenceFor(binfmt.ArchX86_64); ev == nil || len(ev.ArgRegMasks) == 0 {
		t.Fatalf("x86_64 control produced no call-site evidence, the fixture proves nothing: %+v", ev)
	}
	ev := callSiteEvidenceFor(binfmt.ArchARM32)
	if ev == nil {
		t.Fatal("ARM32 left callSiteEvidence unset; consumers expect an empty, non-nil evidence")
	}
	if len(ev.ArgRegMasks) != 0 || len(ev.PairReturns) != 0 {
		t.Fatalf("ARM32 reached the x86 call-site scan: %+v", ev)
	}
}

// ARM32 asm listings carry the same `; THR.<field>` comments as ARM64, both in
// the asm/*.txt files and in the inspect view.
func TestARM32ListingsNameThreadSlots(t *testing.T) {
	p := snapshot.ProfileForVersion("3.12.2")
	p.Is32Bit = true
	p.BuildMode = snapshot.BuildProduct
	target, ok := vmtables.TargetProfileFromVersion(p, false)
	if !ok {
		t.Fatal("no ARM32 THR target profile")
	}
	limit := -1
	for off, name := range vmtables.THRFields(target) {
		if name == "stack_limit" {
			limit = off
		}
	}
	if limit < 0 {
		t.Fatal("ARM32 THR table has no stack_limit")
	}
	code := make([]byte, 12)
	binary.LittleEndian.PutUint32(code[0:4], 0xe59ac000|uint32(limit)) // ldr ip, [r10, #stack_limit]
	binary.LittleEndian.PutUint32(code[4:8], 0xe15d000c)               // cmp sp, ip
	binary.LittleEndian.PutUint32(code[8:12], 0xe12fff1e)              // bx lr
	ranges := []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: 12}}
	pl := &naming.PoolLookups{CodeNames: map[int]naming.CodeNameInfo{1: {FuncName: "main", OwnerName: "App"}}}
	info := &snapshot.Info{Version: p}

	outDir := t.TempDir()
	opts := &Opts{OutDir: outDir, Quiet: true}
	if _, err := RunDisasmStageARM32(opts, pl, nil, &cluster.Result{}, ranges, code, 0, 0x1000, info, nil,
		dartfmt.Options{Mode: dartfmt.ModeBestEffort}, nil); err != nil {
		t.Fatalf("RunDisasmStageARM32: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(outDir, "asm", "*", "*.txt"))
	if err != nil || len(files) != 1 {
		t.Fatalf("asm listing files = %v, err=%v", files, err)
	}
	listing, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(listing), "; THR.stack_limit\n") {
		t.Errorf("asm listing lacks the THR comment:\n%s", listing)
	}

	ctx := &AnalysisContext{
		Arch: binfmt.ArchARM32, Code: code, CodeVA: 0x1000, Info: info, DartVersion: "3.12.2",
		SymbolNames: map[uint64]string{0x1000: "App.main"},
	}
	got, err := InspectRange(&DecompileNativeDeps{Ctx: ctx, SymbolNames: ctx.SymbolNames}, ranges[0], true, false, false)
	if err != nil {
		t.Fatalf("InspectRange: %v", err)
	}
	if got.Disasm != string(listing) {
		t.Errorf("inspect listing differs from the asm file:\n%s\nvs\n%s", got.Disasm, listing)
	}
}
