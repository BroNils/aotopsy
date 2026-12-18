package analysis

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/naming"
	"aotopsy/internal/signal"
	"aotopsy/internal/snapshot"
)

func TestBuildAccessorFieldNamesDeduplicatedCodeUsesPerRefIDOwner(t *testing.T) {
	// Two distinct classes (CID 100 and CID 200) share ONE deduplicated ARM64
	// getter payload (LDR X0, [X1, #0x17]; RET -> layout offset 0x18).
	// Before OM3, buildAccessorFieldNames looked up c.SymbolNames[funcVA] (the
	// winning alias) instead of c.Pool.CodeNames[r.RefID], corrupting the other
	// class's field table with the wrong getter name.
	// LDUR X0, [X1, #0x17]: 1111 1000 010 imm9(0x17) 00 Rn(1) Rt(0)
	code := make([]byte, 8)
	binary.LittleEndian.PutUint32(code[0:4], 0xF8400000|(0x17<<12)|(1<<5))
	binary.LittleEndian.PutUint32(code[4:8], 0xD65F03C0) // RET

	ctx := &AnalysisContext{
		IsARM64:     true,
		DartVersion: "3.9.2",
		Code:        code,
		CodeVA:      0x1000,
		CodeOff:     0,
		Ranges: []cluster.CodeRange{
			{RefID: 10, OwnerRef: 101, PCOffset: 0, Size: 8},
			{RefID: 20, OwnerRef: 201, PCOffset: 0, Size: 8},
		},
		SymbolNames: map[uint64]string{0x1000: "ClassB.get:beta_0"},
		Pool: &naming.PoolLookups{
			CodeNames: map[int]naming.CodeNameInfo{
				10: {OwnerName: "ClassA", FuncName: "get:alpha", MayUseRegisterCC: true, ReceiverKnown: true, HasImplicitReceiver: true},
				20: {OwnerName: "ClassB", FuncName: "get:beta", MayUseRegisterCC: true, ReceiverKnown: true, HasImplicitReceiver: true},
			},
		},
		PoolDisplay: map[int]string{},
		Info:        &snapshot.Info{Version: snapshot.ProfileForVersion("3.9.2")},
		Enrichment: &DecompileEnrichment{
			ReceiverClassByCode: map[int]int{10: 100, 20: 200},
		},
	}

	ctx.buildAccessorFieldNames()
	got := ctx.Enrichment.AccessorFieldNames
	if got[100][0x18] != "alpha" {
		t.Fatalf("CID 100 offset 0x18 = %q, want %q (all=%v)", got[100][0x18], "alpha", got)
	}
	if got[200][0x18] != "beta" {
		t.Fatalf("CID 200 offset 0x18 = %q, want %q (all=%v)", got[200][0x18], "beta", got)
	}
}

func TestFindRunAppVAIsDeterministicAndMatchesSuffixedNames(t *testing.T) {
	syms := map[uint64]string{
		0x3000: "runApp_3000",
		0x1000: "runApp_1000",
		0x2000: "otherRunApp",
	}
	for i := 0; i < 20; i++ {
		va, ok := FindRunAppVA(syms)
		if !ok || va != 0x1000 {
			t.Fatalf("FindRunAppVA = (0x%x, %v), want deterministic (0x1000, true)", va, ok)
		}
	}
	// Exact "runApp" takes precedence over suffixed variants.
	syms[0x4000] = "runApp"
	if va, ok := FindRunAppVA(syms); !ok || va != 0x4000 {
		t.Fatalf("FindRunAppVA with exact match = (0x%x, %v), want (0x4000, true)", va, ok)
	}
}

func TestRunFromMainSupportsSuffixedMainAndEntryAliases(t *testing.T) {
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	deps := FromMainDeps{
		CodeVA: 0x1000,
		Ranges: []cluster.CodeRange{
			{RefID: -1, PCOffset: 0, Size: 8},    // main_1000 (--split-debug-info negative RefID)
			{RefID: 2, PCOffset: 0x10, Size: 16}, // helper called via unchecked alias 0x1018
		},
		SymbolNames: map[uint64]string{
			0x1000: "main_1000",
			0x1010: "AppHelper.work_1010",
		},
		EntryAliases: map[uint64]uint64{
			0x1018: 0x1010,
		},
		BuildFuncIR: func(r cluster.CodeRange) (*decompiler.FuncIR, error) {
			if r.PCOffset == 0 {
				return &decompiler.FuncIR{
					Name:   "main_1000",
					Blocks: []decompiler.Block{{ID: 0, Instrs: []decompiler.Instr{{Addr: 0x1000, Op: decompiler.OpReturn}}}},
				}, nil
			}
			return &decompiler.FuncIR{
				Name:   "AppHelper.work_1010",
				Blocks: []decompiler.Block{{ID: 0, Instrs: []decompiler.Instr{{Addr: 0x1010, Op: decompiler.OpReturn}}}},
			}, nil
		},
		CallTargetsOf: func(fir *decompiler.FuncIR) []uint64 {
			if fir.Name == "main_1000" {
				return []uint64{0x1018} // unchecked entrypoint alias
			}
			return nil
		},
		W: w,
	}
	if err := RunFromMain(deps); err != nil {
		t.Fatalf("RunFromMain: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "main_1000") || !strings.Contains(out, "AppHelper.work_1010") {
		t.Fatalf("RunFromMain output missing main or alias-reached helper:\n%s", out)
	}
}

func TestCollectExtendedSARIFReadsCryptoFindingsFromDiskWhenNil(t *testing.T) {
	dir := t.TempDir()
	w, err := jsonutil.NewJSONLWriter[signal.CryptoFinding](filepath.Join(dir, "crypto_findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(&signal.CryptoFinding{
		Algorithm: "AES",
		Constant:  "AES S-box",
		PoolIndex: 42,
		Value:     "0x637c777b",
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	ext, err := collectExtendedSARIF(dir, nil)
	if err != nil {
		t.Fatalf("collectExtendedSARIF: %v", err)
	}
	if len(ext) != 1 || ext[0].Category != signal.CatCryptoConst || !strings.Contains(ext[0].StringValue, "AES S-box") {
		t.Fatalf("disk fallback crypto findings = %+v, want 1 crypto_const AES S-box finding", ext)
	}
}
