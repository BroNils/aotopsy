package analysis

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/disasm"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
)

func arm32Words(ws ...uint32) []byte {
	b := make([]byte, 4*len(ws))
	for i, w := range ws {
		binary.LittleEndian.PutUint32(b[i*4:], w)
	}
	return b
}

func runSyntheticARM32Stage(t *testing.T, code []byte, ranges []cluster.CodeRange, pl *naming.PoolLookups) (*DisasmResult, string) {
	t.Helper()
	p := snapshot.ProfileForVersion("3.12.2")
	p.Is32Bit = true
	p.BuildMode = snapshot.BuildProduct
	outDir := t.TempDir()
	opts := &Opts{OutDir: outDir, Graph: true, Quiet: true}
	dr, err := RunDisasmStageARM32(opts, pl, nil, &cluster.Result{}, ranges, code, 0, 0x1000,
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

	dr, outDir := runSyntheticARM32Stage(t, code, ranges, pl)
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
