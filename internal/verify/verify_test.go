package verify

import (
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/samplecorpus"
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
	if g16 := VerifyArtifactsG16(badBrace, nil, nil); g16.Status != StatusFail {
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
	if g16 := VerifyArtifactsG16(zeroCov, nil, nil); g16.Status != StatusFail {
		t.Errorf("G16 failed to detect 0%% block coverage on single-block function: %+v", g16)
	}

	badFab := []sampledArtifact{{
		Name: "fab",
		VA:   0x2000,
		Art:  decompiler.Artifact{FunctionName: "fab", Source: "void fab() { list.map((item) => item); }"},
	}}
	if g17 := VerifyArtifactsG17(badFab); g17.Status != StatusFail {
		t.Errorf("G17 failed to detect fabrication marker: %+v", g17)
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
		if g := VerifyArtifactsG16([]sampledArtifact{s}, nil, nil); g.Status != StatusFail {
			t.Errorf("%s: G16 = %+v, want fail", name, g)
		}
	}
	clean := sampledArtifact{Name: "g", VA: 0x1000, Art: decompiler.Artifact{FunctionName: "g", Source: "void g() {\n  return;\n}"}}
	if g := VerifyArtifactsG16([]sampledArtifact{clean}, nil, nil); g.Status != StatusPass {
		t.Errorf("clean artifact: G16 = %+v, want pass", g)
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
