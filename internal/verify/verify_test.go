package verify

import (
	"encoding/binary"
	"runtime"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/samplecorpus"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

func findGate(t *testing.T, rep *Report, id string) GateResult {
	t.Helper()
	for _, g := range rep.Gates {
		if g.ID == id {
			return g
		}
	}
	t.Fatalf("gate %s missing from report", id)
	return GateResult{}
}

func TestVerifyRealCorpusBinariesARM64AndX64(t *testing.T) {
	samples := []string{
		"dart-3.12.2-arm64.so",
		"dart-3.12.2-x64.so",
		"dart-3.9.2-arm64.so",
		"dart-3.13.0-arm64.so",
		"dart-2.12.0-arm64.so",
	}
	for _, name := range samples {
		t.Run(name, func(t *testing.T) {
			path := samplecorpus.RequireSampleForTest(t, name)
			rep, err := VerifyFile(path, Options{MaxDecompile: 25})
			if err != nil {
				t.Fatalf("VerifyFile(%s): %v", name, err)
			}
			for _, g := range rep.Gates {
				t.Logf("%s %-4s [%-4s] %-34s %s", name, g.ID, g.Status, g.Name, g.Detail)
				for _, ev := range g.Evidence {
					t.Logf("    ! %s", ev)
				}
			}
			if !rep.Passed {
				t.Fatalf("VerifyFile(%s) failed: pass=%d fail=%d skip=%d", name, rep.PassCount, rep.FailCount, rep.SkipCount)
			}
			// On Dart 3.12.2 / 3.9.2 / 3.13.0, G14 ImplicitGetter machine-code
			// cross-check must actually inspect real getters and pass with 0 mismatches.
			// 2.12.0 is exempt because G14 checks no getter there, and why is not
			// traced: no SDK fact establishes that 2.12 getters are uncheckable.
			// The G14 Detail now says where its candidates went
			// (no_code/unmapped/const_folded/undecoded); read it before removing
			// this exemption or claiming G14 coverage for 2.12.
			if name != "dart-2.12.0-arm64.so" {
				g14 := findGate(t, rep, "G14")
				if g14.Status != StatusPass || g14.Checked == 0 || g14.Failed != 0 {
					t.Errorf("%s: G14 expected pass with Checked>0, got %+v", name, g14)
				}
			}
		})
	}
}

// TestVerifyGrammarPerturbations proves that gates G5, G6, G7, G8, G9, G12,
// G14, G15, G16, and G17 genuinely FAIL when their underlying invariant is
// perturbed rather than passing vacuously.
func TestVerifyGrammarPerturbations(t *testing.T) {
	for _, sample := range []string{"dart-3.12.2-arm64.so", "dart-3.12.2-x64.so"} {
		t.Run(sample, func(t *testing.T) {
			path := samplecorpus.RequireSampleForTest(t, sample)
			ctx, err := analysis.LoadContext(path)
			if err != nil {
				t.Fatalf("LoadContext: %v", err)
			}
			defer func() { _ = ctx.Close() }()

			base := VerifyContext(ctx, Options{MaxDecompile: -1})
			if !base.Passed {
				t.Fatalf("baseline VerifyContext(%s) unexpectedly failed: %+v", sample, base)
			}

			// 1. Perturb G5: AllocComplete = false -> MUST FAIL.
			origAlloc := ctx.Result.AllocComplete
			ctx.Result.AllocComplete = false
			if g := gateG5ClusterAlloc(ctx, false); g.Status != StatusFail {
				t.Errorf("G5 failed to detect AllocComplete=false: %+v", g)
			}
			ctx.Result.AllocComplete = origAlloc

			// 2. Perturb G6: duplicate string RefID -> MUST FAIL.
			if len(ctx.Result.Strings) >= 2 {
				origRef := ctx.Result.Strings[1].RefID
				ctx.Result.Strings[1].RefID = ctx.Result.Strings[0].RefID
				if g := gateG6RODataStrings(ctx); g.Status != StatusFail {
					t.Errorf("G6 failed to detect duplicate string RefID: %+v", g)
				}
				ctx.Result.Strings[1].RefID = origRef
			}

			// 3. Perturb G7: break InstructionsTable PCOffset monotonicity -> MUST FAIL.
			if ctx.InstrTable != nil && len(ctx.InstrTable.Entries) >= 2 {
				origPC0 := ctx.InstrTable.Entries[0].PCOffset
				origPC1 := ctx.InstrTable.Entries[1].PCOffset
				ctx.InstrTable.Entries[1].PCOffset = 0
				if ctx.InstrTable.Entries[0].PCOffset == 0 {
					ctx.InstrTable.Entries[0].PCOffset = 0x100
				}
				if g := gateG7InstructionsTable(ctx); g.Status != StatusFail {
					t.Errorf("G7 failed to detect non-monotonic PCOffset: %+v", g)
				}
				ctx.InstrTable.Entries[0].PCOffset = origPC0
				ctx.InstrTable.Entries[1].PCOffset = origPC1
			}

			// 4. Perturb G8: class NextFieldOff > InstanceSize AND corrupted FieldInfo.HostOffset inside header -> MUST FAIL.
			if len(ctx.Result.Classes) > 0 {
				origNext := ctx.Result.Classes[0].NextFieldOff
				origSize := ctx.Result.Classes[0].InstanceSize
				ctx.Result.Classes[0].InstanceSize = 4
				ctx.Result.Classes[0].NextFieldOff = 8
				if g := gateG8ClassLayouts(ctx, nil); g.Status != StatusFail {
					t.Errorf("G8 failed to detect NextFieldOff > InstanceSize: %+v", g)
				}
				ctx.Result.Classes[0].NextFieldOff = origNext
				ctx.Result.Classes[0].InstanceSize = origSize
			}
			for _, fi := range ctx.Result.Fields {
				if fi.HostOffset >= 0 {
					if origOff, ok := ctx.Result.MintValues[int(fi.HostOffset)]; ok && origOff > 0 {
						ctx.Result.MintValues[int(fi.HostOffset)] = 999999
						if g := gateG8ClassLayouts(ctx, nil); g.Status != StatusFail {
							t.Errorf("G8 failed to detect FieldInfo.HostOffset past owner InstanceSize: %+v", g)
						}
						ctx.Result.MintValues[int(fi.HostOffset)] = origOff
						break
					}
				}
			}

			// 5. Perturb G9: ObjectPool RefID past NumObjects AND RefID == 0 -> MUST FAIL.
			for i := range ctx.Result.Pool {
				if ctx.Result.Pool[i].Kind == cluster.PoolTagged {
					origRef := ctx.Result.Pool[i].RefID
					ctx.Result.Pool[i].RefID = int(ctx.Result.Header.NumObjects) + 999
					if g := gateG9ObjectPoolClosure(ctx); g.Status != StatusFail {
						t.Errorf("G9 failed to detect OOB PoolTagged RefID: %+v", g)
					}
					ctx.Result.Pool[i].RefID = 0
					if g := gateG9ObjectPoolClosure(ctx); g.Status != StatusFail {
						t.Errorf("G9 failed to detect invalid PoolTagged RefID=0: %+v", g)
					}
					ctx.Result.Pool[i].RefID = origRef
					break
				}
			}

			// 5b. Perturb G10: a CodeRange whose Code ref is not a parsed Code -> MUST FAIL.
			for i := range ctx.Ranges {
				if ctx.Ranges[i].RefID >= 0 {
					origRef := ctx.Ranges[i].RefID
					ctx.Ranges[i].RefID = int(ctx.Result.Header.NumObjects) + 999
					if g := gateG10CodeAndFunctionRefs(ctx); g.Status != StatusFail {
						t.Errorf("G10 failed to detect a CodeRange with no Code object: %+v", g)
					}
					ctx.Ranges[i].RefID = origRef
					break
				}
			}

			// 5c. Perturb G11: the InstructionsTable shrinks below the slots the
			// dispatch table references -> MUST FAIL.
			if g := gateG11DispatchTable(ctx); ctx.InstrTable == nil || g.Status != StatusPass || g.Checked == 0 {
				t.Errorf("G11 baseline = %+v (InstructionsTable present: %v), want pass with entries checked", g, ctx.InstrTable != nil)
			} else {
				origLen := ctx.InstrTable.Length
				ctx.InstrTable.Length = ctx.InstrTable.FirstEntryWithCode + 1
				if g := gateG11DispatchTable(ctx); g.Status != StatusFail {
					t.Errorf("G11 failed to detect dispatch ClusterIndex past the InstructionsTable: %+v", g)
				}
				ctx.InstrTable.Length = origLen
			}

			// 6. Perturb G12: alias duplicates canonical symbol name -> MUST FAIL.
			for va, name := range ctx.SymbolNames {
				if name != "" {
					origAliases := ctx.SymbolAliases[va]
					ctx.SymbolAliases[va] = append([]string{name}, origAliases...)
					if g := gateG12SymbolUniqueness(ctx); g.Status != StatusFail {
						t.Errorf("G12 failed to detect alias duplicating canonical name: %+v", g)
					}
					ctx.SymbolAliases[va] = origAliases
					break
				}
			}

			// 7. Perturb G14: shift every FieldInfo's MintValues HostOffset by +1 word ->
			// ImplicitGetter machine-code disassembly cross-check MUST FAIL!
			savedMint := make(map[int]int64, len(ctx.Result.Fields))
			for _, fi := range ctx.Result.Fields {
				if fi.HostOffset >= 0 {
					if v, ok := ctx.Result.MintValues[int(fi.HostOffset)]; ok && v > 0 {
						if _, already := savedMint[int(fi.HostOffset)]; !already {
							savedMint[int(fi.HostOffset)] = v
							ctx.Result.MintValues[int(fi.HostOffset)] = v + 1
						}
					}
				}
			}
			perturbedLayouts := analysis.BuildClassLayouts(ctx.Result, ctx.Pool, ctx.Info.Version.CompressedPointers, ctx.Arch.Is32Bit())
			g14Perturbed := gateG14ImplicitGetters(ctx, perturbedLayouts)
			g15Perturbed := gateG15ImplicitSetters(ctx, perturbedLayouts)
			for k, v := range savedMint {
				ctx.Result.MintValues[k] = v
			}
			if g14Perturbed.Status != StatusFail || g14Perturbed.Failed == 0 {
				t.Errorf("%s: G14 failed to detect +1 word field offset perturbation: %+v", sample, g14Perturbed)
			}
			if g15Perturbed.Status != StatusFail || g15Perturbed.Failed == 0 {
				t.Errorf("%s: G15 failed to detect +1 word field offset perturbation: %+v", sample, g15Perturbed)
			}
		})
	}

	// 8. Perturb G16 & G17 directly on synthetic artifacts.
	badBrace := []sampledArtifact{{
		Name: "broken",
		VA:   0x1000,
		Art:  decompiler.Artifact{FunctionName: "broken", Source: "void broken() { if (a) { return; }"},
	}}
	if g16, _ := verifyArtifacts(badBrace, newPoolStrings(nil), nil, nil); g16.Status != StatusFail {
		t.Errorf("G16 failed to detect unbalanced braces: %+v", g16)
	}

	// Single-block function with 0% coverage (no blocks emitted) must fail G16.
	zeroCovFIR := &decompiler.FuncIR{
		Name:   "empty_emit",
		Blocks: []decompiler.Block{{ID: 0, StartVA: 0x1000}},
	}
	zeroCov := []sampledArtifact{{
		Name: "empty_emit",
		VA:   0x1000,
		FIR:  zeroCovFIR,
		Art:  decompiler.Artifact{FunctionName: "empty_emit", Source: "void empty_emit() {}"},
	}}
	if g16, _ := verifyArtifacts(zeroCov, newPoolStrings(nil), nil, nil); g16.Status != StatusFail {
		t.Errorf("G16 failed to detect 0%% block coverage on single-block function: %+v", g16)
	}

	// G17 now checks string literal provenance (D-D-01); a literal the object
	// pool does not hold is the fabrication it must catch.
	badFab := []sampledArtifact{{
		Name: "fab",
		VA:   0x2000,
		Art:  decompiler.Artifact{FunctionName: "fab", Source: `String fab() { return "invented"; }`},
	}}
	if _, g17 := verifyArtifacts(badFab, newPoolStrings(map[int]string{0: `"real"`}), nil, nil); g17.Status != StatusFail {
		t.Errorf("G17 failed to detect a string literal absent from the object pool: %+v", g17)
	}
}

// syntheticCtx is the smallest context every gate accepts without a binary:
// most gates fail or skip on it, which is what the strict-mode tests need.
func syntheticCtx() *analysis.AnalysisContext {
	return &analysis.AnalysisContext{
		Arch:    binfmt.ArchARM64,
		IsARM64: true,
		Result:  &cluster.Result{},
		Info:    &snapshot.Info{Version: &snapshot.VersionProfile{DartVersion: "3.12.2"}},
	}
}

// TestStrictFailsDataSkipsButNotUserSkips pins the --strict contract: a gate
// that skipped because the input lacked the data to check fails, a gate the
// user switched off (negative MaxDecompile) stays a skip.
func TestStrictFailsDataSkipsButNotUserSkips(t *testing.T) {
	lax := VerifyContext(syntheticCtx(), Options{})
	strict := VerifyContext(syntheticCtx(), Options{Strict: true})
	for _, id := range []string{"G11", "G14", "G15", "G16", "G17"} {
		if g := findGate(t, lax, id); g.Status != StatusSkip {
			t.Fatalf("non-strict %s = %+v, want skip (precondition)", id, g)
		}
		if g := findGate(t, strict, id); g.Status != StatusFail || g.Failed == 0 {
			t.Errorf("strict %s = %+v, want fail", id, g)
		}
	}
	if strict.SkipCount != 0 {
		t.Errorf("strict report still counts %d skips", strict.SkipCount)
	}

	chosen := VerifyContext(syntheticCtx(), Options{Strict: true, MaxDecompile: -1})
	for _, id := range []string{"G16", "G17"} {
		if g := findGate(t, chosen, id); g.Status != StatusSkip {
			t.Errorf("strict with MaxDecompile<0: %s = %+v, want skip (user's choice)", id, g)
		}
	}
}

// TestMaxDecompileIsNotAnAllocationHint: G16 used MaxDecompile as a map size
// hint, so a huge value allocated before a single function was decompiled
// (fatal OOM under the repo's ulimit). With no code ranges nothing may be
// allocated in proportion to it.
func TestMaxDecompileIsNotAnAllocationHint(t *testing.T) {
	ctx := syntheticCtx()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	VerifyContext(ctx, Options{MaxDecompile: 1 << 22})
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
		t.Fatalf("VerifyContext allocated %d bytes for MaxDecompile=1<<22 on an empty context", grew)
	}
}

func armWords(ws ...uint32) []byte {
	b := make([]byte, 4*len(ws))
	for i, w := range ws {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	return b
}

// accessorCtx is a one-getter snapshot: Field 20 sits at word 2 (byte 16,
// uncompressed) and the ImplicitGetter's code_index is codeIndex (1-based
// InstructionsTable slot; the only code range is slot 1).
func accessorCtx(code []byte, codeIndex int) *analysis.AnalysisContext {
	ctx := syntheticCtx()
	ctx.Info.Version.CIDs = &snapshot.CIDTable{Function: 7}
	ctx.Info.Version.CodeIndexOneBased = true
	ctx.InstrTable = &cluster.InstructionsTable{Length: 1}
	ctx.Code, ctx.CodeVA = code, 0x10000
	ctx.Ranges = []cluster.CodeRange{{RefID: 1, Index: 0, Size: uint32(len(code))}}
	ctx.Result.Fields = []cluster.FieldInfo{{RefID: 20, HostOffset: 30}}
	ctx.Result.MintValues = map[int]int64{30: 2}
	ctx.Result.Named = []cluster.NamedObject{{
		CID: 7, RefID: 10, NameRefID: -1, OwnerRefID: -1, DataRefID: 20, CodeIndex: codeIndex,
		HasKindTag: true, FuncKind: cluster.FunctionKindImplicitGetter,
	}}
	return ctx
}

// TestG14AccountsForEveryCandidate: a getter whose code cannot be located or
// decoded used to vanish (no range) or be called "const-folded" (any load the
// extractors do not know), so a broken mapping read as "nothing to check".
func TestG14AccountsForEveryCandidate(t *testing.T) {
	const ret = 0xD65F03C0
	ldur := uint32(0xF8400000) | 15<<12 | 1<<5 // ldur x0, [x1, #15] -> untagged 16
	ldrScaled := uint32(0xF9400820)            // ldr x0, [x1, #16]: an access the extractor does not decode
	ppLoad := ldrPP(3)                         // ldr x0, [x27, #..]: constant from the pool, no receiver access

	cases := []struct {
		name       string
		code       []byte
		codeIndex  int
		wantStatus GateStatus
		wantDetail string
	}{
		{"matched", armWords(ldur, ret), 1, StatusPass, "candidates=1 "},
		{"no_code", armWords(ldur, ret), 0, StatusSkip, "no_code=1 "},
		{"unmapped", armWords(ldur, ret), 9, StatusSkip, "unmapped=1 "},
		{"undecoded", armWords(ldrScaled, ret), 1, StatusSkip, "undecoded=1"},
		{"const_folded", armWords(ppLoad, ret), 1, StatusSkip, "const_folded=1 "},
	}
	for _, c := range cases {
		g := gateG14ImplicitGetters(accessorCtx(c.code, c.codeIndex), nil)
		if g.Status != c.wantStatus || !strings.Contains(g.Detail, c.wantDetail) {
			t.Errorf("%s: G14 = %+v, want status %s with %q in detail", c.name, g, c.wantStatus, c.wantDetail)
		}
		strict := VerifyContext(accessorCtx(c.code, c.codeIndex), Options{Strict: true, MaxDecompile: -1})
		if g14 := findGate(t, strict, "G14"); c.wantStatus == StatusSkip && g14.Status != StatusFail {
			t.Errorf("%s: strict G14 = %+v, want fail (candidates but nothing checked)", c.name, g14)
		}
	}
}

// thrCtx is a 3.12.2 product context whose single function is code.
func thrCtx(t *testing.T, code []byte, isARM64, compressed bool) (*analysis.AnalysisContext, map[int]string) {
	t.Helper()
	p := snapshot.ProfileForVersion("3.12.2")
	p.BuildMode = snapshot.BuildProduct
	p.CompressedPointers = compressed
	ctx := syntheticCtx()
	ctx.Info.Version = p
	ctx.IsARM64 = isARM64
	if !isARM64 {
		ctx.Arch = binfmt.ArchX86_64
	}
	ctx.Code, ctx.CodeVA = code, 0x10000
	ctx.Ranges = []cluster.CodeRange{{RefID: 1, Size: uint32(len(code))}}
	target, ok := vmtables.TargetProfileFromVersion(p, isARM64)
	if !ok {
		t.Fatal("no 3.12.2 THR target profile")
	}
	return ctx, vmtables.THRFields(target)
}

func offsetOf(t *testing.T, fields map[int]string, name string) int {
	t.Helper()
	for off, n := range fields {
		if n == name {
			return off
		}
	}
	t.Fatalf("THR table has no %q", name)
	return 0
}

func shifted(fields map[int]string, by int) map[int]string {
	out := make(map[int]string, len(fields))
	for off, n := range fields {
		out[off+by] = n
	}
	return out
}

// TestG13ChecksTHRTableAgainstPrologueStackChecks: CheckStackOverflowInstr
// (SDK @3.12.2 il_arm64.cc:3036-3039, il_x64.cc:3006-3007) reads
// Thread::stack_limit_offset() and compares the Dart SP with it, so the
// offset real code uses there must be the one the THR table names
// stack_limit. A table shifted by one slot, or code reading another field,
// must fail; the gate used to pass on the table's size alone.
func TestG13ChecksTHRTableAgainstPrologueStackChecks(t *testing.T) {
	const ret = 0xD65F03C0
	ldrTHR := func(off int) uint32 { return 0xF9400000 | uint32(off/8)<<10 | 26<<5 | 16 } // ldr x16, [x26, #off]
	const cmpSPx16 = 0xEB1001FF                                                           // cmp x15, x16
	const bls = 0x54000049                                                                // b.ls +8

	_, armFields := thrCtx(t, nil, true, true)
	limit := offsetOf(t, armFields, "stack_limit")
	armCode := armWords(ldrTHR(limit), cmpSPx16, bls, ret, ret)
	ctx, fields := thrCtx(t, armCode, true, true)
	if g := checkTHRStackLimit(ctx, fields); g.Status != StatusPass || g.Checked != 1 {
		t.Errorf("ARM64 real table: G13 = %+v, want pass with 1 check", g)
	}
	if g := gateG13THROffsets(ctx); g.Status != StatusPass {
		t.Errorf("ARM64 gate: G13 = %+v, want pass", g)
	}
	if g := checkTHRStackLimit(ctx, shifted(fields, 8)); g.Status != StatusFail {
		t.Errorf("ARM64 table shifted by 8: G13 = %+v, want fail", g)
	}
	wrong, _ := thrCtx(t, armWords(ldrTHR(limit+8), cmpSPx16, bls, ret, ret), true, true)
	if g := checkTHRStackLimit(wrong, fields); g.Status != StatusFail {
		t.Errorf("ARM64 code reading THR+0x%x: G13 = %+v, want fail", limit+8, g)
	}
	none, _ := thrCtx(t, armWords(ret), true, true)
	if g := checkTHRStackLimit(none, fields); g.Status != StatusSkip {
		t.Errorf("no stack check: G13 = %+v, want skip", g)
	}

	_, x64Fields := thrCtx(t, nil, false, true)
	xLimit := offsetOf(t, x64Fields, "stack_limit")
	// cmp rsp, [r14 + disp8] (49 3b 66 disp8); jbe +1 (76 01); ret; ret
	x64Code := []byte{0x49, 0x3b, 0x66, byte(xLimit), 0x76, 0x01, 0xc3, 0xc3}
	xctx, xfields := thrCtx(t, x64Code, false, true)
	if g := checkTHRStackLimit(xctx, xfields); g.Status != StatusPass || g.Checked != 1 {
		t.Errorf("x64 real table: G13 = %+v, want pass with 1 check", g)
	}
	if g := checkTHRStackLimit(xctx, shifted(xfields, 8)); g.Status != StatusFail {
		t.Errorf("x64 table shifted by 8: G13 = %+v, want fail", g)
	}
}

// arm32THRCtx is a 3.12.2 product ARM32 context whose single function is code.
func arm32THRCtx(t *testing.T, code []byte) (*analysis.AnalysisContext, map[int]string) {
	t.Helper()
	p := snapshot.ProfileForVersion("3.12.2")
	p.BuildMode = snapshot.BuildProduct
	p.Is32Bit = true
	ctx := syntheticCtx()
	ctx.Info.Version = p
	ctx.Arch, ctx.IsARM64 = binfmt.ArchARM32, false
	ctx.Code, ctx.CodeVA = code, 0x10000
	ctx.Ranges = []cluster.CodeRange{{RefID: 1, Size: uint32(len(code))}}
	target, ok := vmtables.TargetProfileFromVersion(p, false)
	if !ok {
		t.Fatal("no 3.12.2 ARM32 THR target profile")
	}
	return ctx, vmtables.THRFields(target)
}

// TestG13ChecksARM32THRTableAgainstPrologueStackChecks: on ARM32
// CheckStackOverflowInstr is `ldr IP, [THR, #stack_limit_offset]; cmp SP, IP;
// bls slow` (SDK @3.12.2 il_arm.cc:3402-3404,3431; THR=R10, IP=R12, SP=R13 in
// constants_arm.h). The words below are llvm-mc encodings of exactly that.
func TestG13ChecksARM32THRTableAgainstPrologueStackChecks(t *testing.T) {
	const (
		cmpSPip = 0xE15D000C // cmp sp, ip
		bls     = 0x9A000002 // bls +8
		bxLR    = 0xE12FFF1E
	)
	ldrIPTHR := func(off int) uint32 { return 0xE59AC000 | uint32(off) } // ldr ip, [r10, #off]

	_, fields := arm32THRCtx(t, nil)
	limit := offsetOf(t, fields, "stack_limit")
	ctx, fields := arm32THRCtx(t, armWords(ldrIPTHR(limit), cmpSPip, bls, bxLR))
	if g := checkTHRStackLimit(ctx, fields); g.Status != StatusPass || g.Checked != 1 {
		t.Errorf("ARM32 real table: G13 = %+v, want pass with 1 check", g)
	}
	if g := gateG13THROffsets(ctx); g.Status != StatusPass || g.Checked != 1 {
		t.Errorf("ARM32 gate: G13 = %+v, want pass with 1 check", g)
	}
	if g := checkTHRStackLimit(ctx, shifted(fields, 4)); g.Status != StatusFail {
		t.Errorf("ARM32 table shifted by 4: G13 = %+v, want fail", g)
	}
	wrong, _ := arm32THRCtx(t, armWords(ldrIPTHR(limit+4), cmpSPip, bls, bxLR))
	if g := checkTHRStackLimit(wrong, fields); g.Status != StatusFail {
		t.Errorf("ARM32 code reading THR+0x%x: G13 = %+v, want fail", limit+4, g)
	}
	// The same load without the following cmp sp is not a stack check.
	other, _ := arm32THRCtx(t, armWords(ldrIPTHR(limit+4), 0xE1500000|0xC<<16|0xD, bxLR))
	if g := checkTHRStackLimit(other, fields); g.Status != StatusSkip {
		t.Errorf("ldr without cmp sp: G13 = %+v, want skip", g)
	}
}

// TestStrictKeepsARM32UnsupportedTierSkipsVisibleButNotFailed: ARM32 has no
// implicit-accessor cross-check and no Tier-3 decompiler. Those skips say the
// tool cannot check, not that the input gave nothing to check, so --strict
// must not turn them into failures (it made every ARM32 input fail). A data
// skip on the same context (G11 here) still fails.
func TestStrictKeepsARM32UnsupportedTierSkipsVisibleButNotFailed(t *testing.T) {
	const (
		cmpSPip = 0xE15D000C
		bxLR    = 0xE12FFF1E
	)
	_, fields := arm32THRCtx(t, nil)
	ctx, _ := arm32THRCtx(t, armWords(0xE59AC000|uint32(offsetOf(t, fields, "stack_limit")), cmpSPip, bxLR))

	rep := VerifyContext(ctx, Options{Strict: true})
	if g := findGate(t, rep, "G13"); g.Status != StatusPass {
		t.Errorf("strict ARM32 G13 = %+v, want pass", g)
	}
	for _, id := range []string{"G14", "G15", "G16", "G17"} {
		g := findGate(t, rep, id)
		if g.Status != StatusSkip || g.Failed != 0 || strings.Contains(g.Detail, "--strict") {
			t.Errorf("strict ARM32 %s = %+v, want a plain skip", id, g)
		}
	}
	if g := findGate(t, rep, "G11"); g.Status != StatusFail {
		t.Errorf("strict ARM32 G11 data skip = %+v, want fail", g)
	}
}

// TestG6FailsOnUnreadableRODataStrings: G6 is named for RO-data string
// bounds, so a string the parser could not read inside the data image must
// fail it (it passed before: such strings became "" and were counted as
// verified).
func TestG6FailsOnUnreadableRODataStrings(t *testing.T) {
	ctx := syntheticCtx()
	ctx.Result.Header.NumObjects = 10
	ctx.Result.Strings = []cluster.ParsedString{{RefID: 1, Value: "a"}, {RefID: 2, Value: ""}}
	if g := gateG6RODataStrings(ctx); g.Status != StatusPass {
		t.Fatalf("clean strings: G6 = %+v, want pass", g)
	}
	ctx.Result.RODataStringsUnreadable = 1
	if g := gateG6RODataStrings(ctx); g.Status != StatusFail || g.Failed == 0 {
		t.Errorf("one unreadable RO-data string: G6 = %+v, want fail", g)
	}
}

// emitARM64 lifts real ARM64 machine code and emits it the way G16 does.
func emitARM64(t *testing.T, words []uint32, pool decompiler.PoolLookup) sampledArtifact {
	t.Helper()
	code := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(code[4*i:], w)
	}
	cc, _ := sdk.DartRegisterCallingConvention("3.12.2", true)
	fir := decompiler.BuildARM64IR("lit", "3.12.2", true, disasm.Disassemble(code, disasm.Options{BaseAddr: 0x1000}), cc)
	art := decompiler.EmitPseudocode(fir, nil, pool)
	return sampledArtifact{Name: "lit", VA: 0x1000, FIR: fir, Art: art}
}

// ldrPP encodes `ldr x0, [x27, #off]` (PP is untagged on ARM64) for pool slot idx.
func ldrPP(idx int) uint32 {
	off := uint32(sdk.PoolElementsStartOffset + idx*sdk.PoolElementSize)
	return 0xF9400000 | (off/8)<<10 | 27<<5
}

// TestG17StringLiteralsMustComeFromTheObjectPool: the emitter takes every
// string literal from the object pool (dartPoolDisplay; interpolation joins
// pool strings), so G17 checks each rendered literal run against the binary's
// pool strings. It must pass on real emitter output and fail once the pool
// it is checked against no longer holds the rendered text.
func TestG17StringLiteralsMustComeFromTheObjectPool(t *testing.T) {
	const ret = 0xD65F03C0
	display := map[int]string{5: `"my_secret_token"`, 6: `"cost: $5"`}
	pool := func(i int) (string, bool) { s, ok := display[i]; return s, ok }

	for _, idx := range []int{5, 6} {
		s := emitARM64(t, []uint32{ldrPP(idx), ret}, pool)
		if !strings.Contains(s.Art.Source, display[idx][:4]) {
			t.Fatalf("emitter did not render pool slot %d as a literal:\n%s", idx, s.Art.Source)
		}
		_, g17 := verifyArtifacts([]sampledArtifact{s}, newPoolStrings(display), nil, pool)
		if g17.Status != StatusPass || g17.Checked == 0 {
			t.Errorf("slot %d: G17 = %+v, want pass with literals checked\n%s", idx, g17, s.Art.Source)
		}

		// Perturb the binary side: the pool no longer holds what was rendered.
		perturbed := map[int]string{idx: `"my_secret_tokeN"`}
		if _, g17 := verifyArtifacts([]sampledArtifact{s}, newPoolStrings(perturbed), nil, pool); g17.Status != StatusFail || g17.Failed == 0 {
			t.Errorf("slot %d: G17 against a pool without the literal = %+v, want fail", idx, g17)
		}
	}

	// Interpolation joins adjacent pool strings into one literal run.
	joined := sampledArtifact{Name: "j", VA: 0x2000, Art: decompiler.Artifact{Source: "String j(dynamic x) {\n  return \"ab${x}c\";\n}"}}
	if _, g17 := verifyArtifacts([]sampledArtifact{joined}, newPoolStrings(map[int]string{1: `"a"`, 2: `"b"`, 3: `"c"`}), nil, nil); g17.Status != StatusPass || g17.Checked != 2 {
		t.Errorf("joined pool strings: G17 = %+v, want pass with 2 runs checked", g17)
	}
	if _, g17 := verifyArtifacts([]sampledArtifact{joined}, newPoolStrings(map[int]string{1: `"a"`, 3: `"c"`}), nil, nil); g17.Status != StatusFail {
		t.Errorf("run \"ab\" without pool string \"b\": G17 = %+v, want fail", g17)
	}

	// Functions with no string literal give G17 nothing to check.
	none := sampledArtifact{Name: "n", VA: 0x3000, Art: decompiler.Artifact{Source: "int n() {\n  return 1; // \"not a literal\"\n}"}}
	if _, g17 := verifyArtifacts([]sampledArtifact{none}, newPoolStrings(nil), nil, nil); g17.Status != StatusSkip {
		t.Errorf("no literals: G17 = %+v, want skip", g17)
	}
}

// TestG12EvidenceIsDeterministic: with more violations than the evidence cap,
// map iteration used to pick a different subset (and order) on every run.
func TestG12EvidenceIsDeterministic(t *testing.T) {
	ctx := &analysis.AnalysisContext{SymbolNames: map[uint64]string{}, SymbolAliases: map[uint64][]string{}}
	for i := uint64(0); i < 12; i++ {
		va := 0x1000 + i*0x10
		ctx.SymbolNames[va] = "f"
		ctx.SymbolAliases[va] = []string{"f"}
	}
	first := gateG12SymbolUniqueness(ctx)
	if first.Status != StatusFail || len(first.Evidence) != 10 || first.Evidence[0] != `VA 0x1000 duplicate/empty alias "f" (canonical="f")` {
		t.Fatalf("G12 = %+v, want fail with the 10 lowest VAs first", first)
	}
	for i := 0; i < 20; i++ {
		if g := gateG12SymbolUniqueness(ctx); strings.Join(g.Evidence, "\n") != strings.Join(first.Evidence, "\n") {
			t.Fatalf("run %d evidence differs:\n%v\nvs\n%v", i, g.Evidence, first.Evidence)
		}
	}
}

// TestG16FailsOnUnreferencedLabelAndDeadReturn: the two source-level defects
// VerifySourceAST claims to detect must fail the gate. (The IR path goes
// through CFGVerification.HasASTDefects, covered in the decompiler package;
// with IR a hand-written source would fail the determinism re-emit first.)
func TestG16FailsOnUnreferencedLabelAndDeadReturn(t *testing.T) {
	for name, src := range map[string]string{
		"unreferenced_label": "void g() {\n  block_4:;\n  return;\n}",
		"dead_after_return":  "void g() {\n  return;\n  return;\n}",
	} {
		s := sampledArtifact{Name: "g", VA: 0x1000, Art: decompiler.Artifact{FunctionName: "g", Source: src}}
		if g, _ := verifyArtifacts([]sampledArtifact{s}, newPoolStrings(nil), nil, nil); g.Status != StatusFail {
			t.Errorf("%s: G16 = %+v, want fail", name, g)
		}
	}
	clean := sampledArtifact{Name: "g", VA: 0x1000, Art: decompiler.Artifact{FunctionName: "g", Source: "void g() {\n  return;\n}"}}
	if g, _ := verifyArtifacts([]sampledArtifact{clean}, newPoolStrings(nil), nil, nil); g.Status != StatusPass {
		t.Errorf("clean artifact: G16 = %+v, want pass", g)
	}
}

// TestG10FailsOnDanglingCodeRange is the corpus-free counterpart of the G10
// perturbation above.
func TestG10FailsOnDanglingCodeRange(t *testing.T) {
	ctx := syntheticCtx()
	ctx.Info.Version.CIDs = &snapshot.CIDTable{Function: 7}
	ctx.Result.Header.NumObjects = 10
	ctx.Result.Codes = []cluster.CodeEntry{{RefID: 3}}
	ctx.Ranges = []cluster.CodeRange{{RefID: 3, Size: 4}}
	if g := gateG10CodeAndFunctionRefs(ctx); g.Status != StatusPass {
		t.Fatalf("G10 baseline = %+v, want pass", g)
	}
	ctx.Ranges[0].RefID = 4
	if g := gateG10CodeAndFunctionRefs(ctx); g.Status != StatusFail {
		t.Errorf("G10 with a CodeRange naming no Code = %+v, want fail", g)
	}
}

// TestAccessorExtractorsOtherSDKForms covers the forms
// TestARM64LargeOffsetAndPRFUMDecoding does not: PrepareLargeOffset's ADD
// path (SDK @3.12.2 assembler_arm64.cc:1038-1044, `add TMP2, base, #upper;
// ldur [TMP2, #lower]`) and the x86_64 load/store forms.
func TestAccessorExtractorsOtherSDKForms(t *testing.T) {
	addHi := uint32(0x91400000) | 1<<10 | 1<<5 | 17 // add x17, x1, #0x1, lsl #12
	ldur := uint32(0xF8400000) | 7<<12 | 17<<5      // ldur x0, [x17, #7]  -> tagged 0x1007
	if got := extractARM64FieldOffsets(armWords(addHi, ldur), false); len(got) != 1 || got[0] != 0x1008 {
		t.Errorf("ARM64 ADD+LDUR large offset = %v, want [0x1008]", got)
	}
	for _, c := range []struct {
		name     string
		code     []byte
		isSetter bool
	}{
		{"mov rax, [rdi+0xf]", []byte{0x48, 0x8b, 0x47, 0x0f, 0xc3}, false},
		{"mov [rdi+0xf], rsi", []byte{0x48, 0x89, 0x77, 0x0f, 0xc3}, true},
		{"mov qword [rdi+0xf], 0", []byte{0x48, 0xc7, 0x47, 0x0f, 0, 0, 0, 0, 0xc3}, true},
	} {
		if got := extractX64FieldOffsets(c.code, 0x1000, c.isSetter); len(got) != 1 || got[0] != 16 {
			t.Errorf("x64 %s = %v, want [16]", c.name, got)
		}
	}
	// A load through the pool register is not a receiver field access.
	if got := extractX64FieldOffsets([]byte{0x49, 0x8b, 0x47, 0x0f, 0xc3}, 0x1000, false); len(got) != 0 {
		t.Errorf("x64 mov rax, [r15+0xf] = %v, want none (PP base)", got)
	}
}

func TestARM64LargeOffsetAndPRFUMDecoding(t *testing.T) {
	// SDK @3.12.2 assembler_arm64.cc:1046-1048 PrepareLargeOffset:
	//   MOVZ X17, #0x137  (field offset 0x138 - kHeapObjectTag(1) = 0x137)
	//   LDR  W0, [X1, X17]  (32-bit compressed load, size=10, V=0, opc=01, Rm=17, option=011, S=0, Rn=1, Rt=0)
	//   STR  W2, [X1, X17]  (32-bit compressed store, size=10, V=0, opc=00, Rm=17, option=011, S=0, Rn=1, Rt=2)
	movzX17 := uint32(0xD2800000) | (0x137 << 5) | 17
	ldrW0X1X17 := uint32(0xB8606800) | (17 << 16) | (1 << 5)
	strW2X1X17 := uint32(0xB8206800) | (17 << 16) | (1 << 5) | 2

	code := make([]byte, 12)
	for i, w := range []uint32{movzX17, ldrW0X1X17, strW2X1X17} {
		code[i*4+0] = byte(w)
		code[i*4+1] = byte(w >> 8)
		code[i*4+2] = byte(w >> 16)
		code[i*4+3] = byte(w >> 24)
	}
	loads := extractARM64FieldOffsets(code, false)
	if len(loads) != 1 || loads[0] != 0x138 {
		t.Fatalf("large-offset ARM64 load offsets = %v, want [0x138]", loads)
	}
	stores := extractARM64FieldOffsets(code, true)
	if len(stores) != 1 || stores[0] != 0x138 {
		t.Fatalf("large-offset ARM64 store offsets = %v, want [0x138]", stores)
	}

	// PRFUM (size=11, V=0, opc=10, imm9=0x17, Rn=1, Rt=0) must be rejected as not a load.
	prfum := uint32(0xF8800000) | (0x17 << 12) | (1 << 5)
	if _, _, _, ok := decodeARM64UnscaledLoadStore(prfum); ok {
		t.Fatalf("decodeARM64UnscaledLoadStore erroneously accepted PRFUM encoding 0x%08x", prfum)
	}
}
