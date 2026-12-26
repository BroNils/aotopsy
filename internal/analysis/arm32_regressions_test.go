package analysis

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/disasm"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/naming"
	"aotopsy/internal/signal"
	"aotopsy/internal/snapshot"
)

func arm32Words(ws ...uint32) []byte {
	b := make([]byte, 4*len(ws))
	for i, w := range ws {
		binary.LittleEndian.PutUint32(b[i*4:], w)
	}
	return b
}

func runSyntheticARM32Stage(t *testing.T, code []byte, ranges []cluster.CodeRange, pl *naming.PoolLookups, clResult *cluster.Result) (*DisasmResult, string) {
	t.Helper()
	p := snapshot.ProfileForVersion("3.12.2")
	p.Is32Bit = true
	p.BuildMode = snapshot.BuildProduct
	outDir := t.TempDir()
	opts := &Opts{OutDir: outDir, Graph: true, Quiet: true}
	dr, err := RunDisasmStageARM32(opts, pl, nil, clResult, ranges, code, 0, 0x1000,
		&snapshot.Info{Version: p}, nil, dartfmt.Options{Mode: dartfmt.ModeBestEffort}, nil)
	if err != nil {
		t.Fatalf("RunDisasmStageARM32: %v", err)
	}
	return dr, outDir
}

// D-C-01: an A32 `blx ip` is an indirect call like ARM64 `blr`. Emitted under
// its mnemonic it was a kind no consumer knew, so callgraph.dot and every
// cfg/*.dot drew it as "unsupported call kind".
func TestARM32IndirectCallIsSharedIndirectKind(t *testing.T) {
	// 0x1000: cmp r0, #0 ; beq 0x100c ; blx ip ; bx lr
	code := arm32Words(0xe3500000, 0x0a000000, 0xe12fff3c, 0xe12fff1e)
	ranges := []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: uint32(len(code))}}
	pl := &naming.PoolLookups{CodeNames: map[int]naming.CodeNameInfo{1: {FuncName: "run", OwnerName: "App"}}}

	dr, outDir := runSyntheticARM32Stage(t, code, ranges, pl, &cluster.Result{})
	if dr.TotalBLR != 1 || dr.BLRUnannotated != 1 {
		t.Fatalf("TotalBLR=%d BLRUnannotated=%d, want 1/1", dr.TotalBLR, dr.BLRUnannotated)
	}
	edges, err := jsonutil.ReadJSONL[disasm.CallEdgeRecord](filepath.Join(outDir, "call_edges.jsonl"), jsonutil.StandardLimits)
	if err != nil || len(edges) != 1 || edges[0].Kind != "blr" || edges[0].Reg != "ip" {
		t.Fatalf("call_edges.jsonl = %+v, err=%v; want one blr edge via ip", edges, err)
	}
	cfgDots, err := filepath.Glob(filepath.Join(outDir, "cfg", "*", "*.dot"))
	if err != nil || len(cfgDots) != 1 {
		t.Fatalf("cfg dots = %v, err=%v; want one", cfgDots, err)
	}
	for _, path := range []string{filepath.Join(outDir, "callgraph.dot"), cfgDots[0]} {
		dot, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if strings.Contains(string(dot), "unsupported") {
			t.Fatalf("%s renders the ARM32 indirect call as unsupported:\n%s", path, dot)
		}
	}
}

// D-C-05: call_edges.jsonl carries the provenance of ARM32 indirect calls and
// the stage counts them as annotated.
func TestARM32StageIndirectCallProvenance(t *testing.T) {
	// ldr lr, [r10, #0x1a4] ; blx lr ; ldr lr, [r7, r0, lsl #2] ; blx lr ; bx lr
	code := arm32Words(0xe59ae1a4, 0xe12fff3e, 0xe797e100, 0xe12fff3e, 0xe12fff1e)
	ranges := []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: uint32(len(code))}}
	pl := &naming.PoolLookups{CodeNames: map[int]naming.CodeNameInfo{1: {FuncName: "run", OwnerName: "App"}}}
	dr, outDir := runSyntheticARM32Stage(t, code, ranges, pl, &cluster.Result{})
	if dr.TotalBLR != 2 || dr.BLRAnnotated != 2 || dr.BLRUnannotated != 0 {
		t.Fatalf("TotalBLR=%d annotated=%d unannotated=%d, want 2/2/0", dr.TotalBLR, dr.BLRAnnotated, dr.BLRUnannotated)
	}
	edges, err := jsonutil.ReadJSONL[disasm.CallEdgeRecord](filepath.Join(outDir, "call_edges.jsonl"), jsonutil.StandardLimits)
	// 0x1a4 is AllocateSuspendState_entry_point in the 3.12.2 PRODUCT ARM
	// Thread table.
	if err != nil || len(edges) != 2 || edges[0].Via != "THR.AllocateSuspendState_entry_point" || edges[1].Via != "dispatch_table" {
		t.Fatalf("call_edges.jsonl = %+v, err=%v", edges, err)
	}
}

// D-C-05: the ARM32 stage names Thread slots from the ARM32 table like the
// ARM64/x86_64 stages, and writes every THR access the table cannot name to
// unresolved_thr.jsonl instead of committing it empty.
func TestARM32StageNamesTHRFieldsAndWritesUnresolvedTHR(t *testing.T) {
	code := arm32Words(
		0xe59ae104, // 0x1000 ldr lr, [r10, #0x104]  call_to_runtime_entry_point @3.12.2
		0xe12fff3e, // 0x1004 blx lr
		0xe59a17fc, // 0x1008 ldr r1, [r10, #0x7fc]  past the end of the Thread table
		0xe58a0024, // 0x100c str r0, [r10, #0x24]   stack_limit
		0xe12fff1e, // 0x1010 bx lr
	)
	ranges := []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: uint32(len(code))}}
	pl := &naming.PoolLookups{CodeNames: map[int]naming.CodeNameInfo{1: {FuncName: "run", OwnerName: "App"}}}
	_, outDir := runSyntheticARM32Stage(t, code, ranges, pl, &cluster.Result{})

	edges, err := jsonutil.ReadJSONL[disasm.CallEdgeRecord](filepath.Join(outDir, "call_edges.jsonl"), jsonutil.StandardLimits)
	if err != nil || len(edges) != 1 || edges[0].Via != "THR.call_to_runtime_entry_point" {
		t.Fatalf("call_edges.jsonl = %+v, err=%v; want one blr via THR.call_to_runtime_entry_point", edges, err)
	}
	unres, err := jsonutil.ReadJSONL[disasm.UnresolvedTHRRecord](filepath.Join(outDir, "unresolved_thr.jsonl"), jsonutil.StandardLimits)
	if err != nil || len(unres) != 1 {
		t.Fatalf("unresolved_thr.jsonl = %+v, err=%v; want exactly the 0x7fc load", unres, err)
	}
	if u := unres[0]; u.PC != "0x1008" || u.THROffset != 0x7fc || u.Width != 4 || u.Access != "read" || u.FuncName == "" {
		t.Fatalf("unresolved record = %+v, want read of THR+0x7fc at 0x1008", u)
	}
}

// D-C-04: with --graph, the ARM32 stage wires an IndirectGotoInstr switch to
// its case blocks from the captured Int32Array the pool load names.
func TestARM32StageWiresJumpTableCases(t *testing.T) {
	code := arm32Words(
		0xe595200b, // 0x1000 ldr r2, [r5, #0xb]   PP[1] = offsets_
		0xe0822080, // add r2, r2, r0, lsl #1
		0xe5922007, // ldr r2, [r2, #7]
		0xe1a0100f, // mov r1, pc
		0xe2411014, // sub r1, r1, #0x14
		0xe0811002, // add r1, r1, r2
		0xe12fff11, // bx r1
		0xe3a00000, // 0x101c case 0
		0xe12fff1e,
		0xe3a00001, // 0x1024 case 1
		0xe12fff1e,
	)
	ranges := []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: uint32(len(code))}}
	pl := &naming.PoolLookups{CodeNames: map[int]naming.CodeNameInfo{1: {FuncName: "sw", OwnerName: "App"}}}
	clResult := &cluster.Result{
		Pool:        []cluster.PoolEntry{{Index: 1, Kind: cluster.PoolTagged, RefID: 42}},
		Int32Arrays: map[int][]byte{42: arm32Words(0x1c, 0x24)},
	}
	_, outDir := runSyntheticARM32Stage(t, code, ranges, pl, clResult)
	cfgDots, err := filepath.Glob(filepath.Join(outDir, "cfg", "*", "*.dot"))
	if err != nil || len(cfgDots) != 1 {
		t.Fatalf("cfg dots = %v, err=%v; want one", cfgDots, err)
	}
	dot, err := os.ReadFile(cfgDots[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, edge := range []string{"bb0 -> bb1 ", "bb0 -> bb2 "} {
		if !strings.Contains(string(dot), edge) {
			t.Fatalf("cfg dot lacks case edge %q:\n%s", edge, dot)
		}
	}
}

// Handoff (EntryAliases on ARM32): a Code with a monomorphic entry is entered
// at payload start + kPolymorphicEntryOffsetAOT, which is 16 on ARM from
// 2.19.0 (object.h). Without the alias a call landing there names nothing.
func TestBuildCodeEntriesARM32(t *testing.T) {
	img := cluster.CodeImage{Code: make([]byte, 0x100), CodeVA: 0x1000}
	ranges := []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: 0x40}}
	result := &cluster.Result{Codes: []cluster.CodeEntry{{RefID: 1, PayloadInfo: 0x8<<1 | 1}}}
	offsets, aliases := buildCodeEntries(ranges, img, result, "3.14.0", binfmt.ArchARM32)
	if offsets[0x1000] != 16 || aliases[0x1010] != 0x1000 || aliases[0x1018] != 0x1000 {
		t.Fatalf("offsets=%v aliases=%v; want entry 16, aliases 0x1010 and 0x1018 -> 0x1000", offsets, aliases)
	}
}

// D-C-02: spill slot i sits at fp + (kFirstLocalSlotFromFp - i) * kWordSize,
// with kFirstLocalSlotFromFp = -3 on ARM as on ARM64/x64
// (stack_frame_arm.h:43 @3.14.0) but kWordSize = 4.
func TestBuildStackMapsUsesTargetWordSize(t *testing.T) {
	decoded := map[int][]cluster.StackMapEntry{
		1: {{PCOffset: 0x10, SpillSlotCount: 2, Bits: []byte{0x03}}},
	}
	for _, tc := range []struct {
		wordSize int64
		want     []int64
	}{
		{4, []int64{-12, -16}},
		{8, []int64{-24, -32}},
	} {
		recs := BuildStackMaps(decoded, tc.wordSize)
		if len(recs) != 1 || len(recs[0].Entries) != 1 || !slices.Equal(recs[0].Entries[0].ObjectSpillSlots, tc.want) {
			t.Fatalf("word size %d: records = %+v, want spill offsets %v", tc.wordSize, recs, tc.want)
		}
	}
}

// The connected signal CFG refused ARM32, so `aotopsy <arm32 libapp.so>` ended
// with exit 1 and no output directory on any app with one signal function.
func TestBuildSignalContentARM32(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "asm"), 0o755); err != nil {
		t.Fatal(err)
	}
	code := arm32Words(0xe320f000, 0xeb000000, 0xe12fff1e) // nop; bl; bx lr
	if err := os.WriteFile(filepath.Join(dir, "asm", "F.bin"), code, 0o644); err != nil {
		t.Fatal(err)
	}
	g := &signal.SignalGraph{Funcs: []signal.SignalFunc{{Name: "F", Role: "signal"}}}
	content, err := BuildSignalContent(g, dir,
		[]disasm.FuncRecord{{PC: "0x1000", Size: len(code), Name: "F"}},
		[]disasm.CallEdgeRecord{{FromFunc: "F", FromPC: "0x1004", Kind: "bl", Target: "HttpClient.open"}},
		map[string]string{"F": "asm/F.txt"}, "arm32")
	if err != nil {
		t.Fatal(err)
	}
	if got := content["F"]; got == nil || !slices.Equal(got.Calls, []string{"HttpClient.open"}) {
		t.Errorf("signal content of F = %+v, want the call to HttpClient.open", got)
	}
}
