package decompiler

import (
	"strings"
	"testing"
)

// TestSwitchJumpTableStateAndScrutinee replays bigSwitch's ARM64 jump-table
// dispatch (F-017): case 1 writes x0 = toString() and returns, case 2 reads
// x0 (= arg0, loaded before the switch) and computes x0 * 2. Before F-017:
//   - dispatch block had succs=[] and cases had preds=[]
//   - switch header printed the target address register `switch (x3)`
//   - case 2 inherited case 1's stale x0 (`t1`) instead of `arg0`
//   - adr x3 leaked `.+0xffffff...` into LiftState
func TestSwitchJumpTableStateAndScrutinee(t *testing.T) {
	fir := &FuncIR{
		Name:           "bigSwitch",
		EntryVA:        0x1000,
		ReturnReg:      "x0",
		ArgRegs:        []string{"x1", "x2", "x3"},
		ArgRegIndices:  []int{0},
		ParamTypeNames: []string{"int"},
		ThreadReg:      "x26",
		PoolReg:        "x27",
		StackReg:       "x15",
		NullReg:        "x22",
		DartVersion:    "3.9.2",
		Blocks: []Block{
			{
				// Block 0: lower bound arg0 < 0 -> block 5 (default)
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpOther, Src: "mov x0, x1"},
					{Addr: 0x1004, Op: OpBranch, CondKind: "bittest1", CondReg: "x0", CondBit: 63, Target: "0x1060"},
				},
				Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 1, Cond: "F"}},
			},
			{
				// Block 1: upper bound arg0 > 2 -> block 5 (default)
				ID: 1, StartVA: 0x1008,
				Instrs: []Instr{
					{Addr: 0x1008, Op: OpOther, Src: "cmp x0, #0x2"},
					{Addr: 0x100c, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x1060"},
				},
				Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				// Block 2: IndirectGotoInstr jump table dispatch
				ID: 2, StartVA: 0x1010,
				Instrs: []Instr{
					{Addr: 0x1010, Op: OpOther, Src: "lsl x1, x0, #1"},
					{Addr: 0x1014, Op: OpLoadPool, Target: "x2", PoolIndex: 10, Src: "ldr x2, [x27,#80]"},
					{Addr: 0x1018, Op: OpOther, Src: "add x16, x2, w1, sxtw #1"},
					{Addr: 0x101c, Op: OpOther, Src: "ldursw x2, [x16,#23]"},
					{Addr: 0x1020, Op: OpOther, Src: "adr x3, .+0xffffffffffffffe0"},
					{Addr: 0x1024, Op: OpOther, Src: "add x3, x3, x2"},
					{Addr: 0x1028, Op: OpJump, Target: "x3", Src: "br x3"},
				},
			},
			{
				// Block 3: case 0 -> calls helper(), returns t1 (clobbers x0!)
				ID: 3, StartVA: 0x1030,
				Instrs: []Instr{
					{Addr: 0x1030, Op: OpCall, Target: "0x9000", Src: "bl 0x9000"},
					{Addr: 0x1034, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				// Block 4: case 1 -> loads "one" into x0 (clobbers x0!)
				ID: 4, StartVA: 0x1040,
				Instrs: []Instr{
					{Addr: 0x1040, Op: OpLoadPool, Target: "x0", PoolIndex: 11, Src: "ldr x0, [x27,#88]"},
					{Addr: 0x1044, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				// Block 5: default -> returns "unknown"
				ID: 5, StartVA: 0x1060,
				Instrs: []Instr{
					{Addr: 0x1060, Op: OpLoadPool, Target: "x0", PoolIndex: 12, Src: "ldr x0, [x27,#96]"},
					{Addr: 0x1064, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				// Block 6: case 2 -> computes x0 + 100 and returns it (reads x0 from dispatch block!)
				ID: 6, StartVA: 0x1050,
				Instrs: []Instr{
					{Addr: 0x1050, Op: OpOther, Src: "add x0, x0, #0x64"},
					{Addr: 0x1054, Op: OpReturn, Src: "ret x30"},
				},
			},
		},
	}
	fir.AddSwitchDispatch(&SwitchDispatch{
		BlockID:      2,
		IndexReg:     "x1",
		TableLoadIdx: 1,
		Cases: []SwitchCase{
			{Index: 0, BlockID: 3},
			{Index: 1, BlockID: 4},
			{Index: 2, BlockID: 6},
		},
	})

	pool := func(idx int) (string, bool) {
		switch idx {
		case 10:
			return "<Int32List>", true
		case 11:
			return `"one"`, true
		case 12:
			return `"unknown"`, true
		}
		return "", false
	}
	syms := func(va uint64) (string, bool) {
		if va == 0x9000 {
			return "makeLabel", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, pool)
	src := art.Source
	if !strings.Contains(src, "switch (arg0)") {
		t.Errorf("want switch (arg0), got:\n%s", src)
	}
	if strings.Contains(src, "switch (x3)") {
		t.Errorf("switch header still prints branch target register x3:\n%s", src)
	}
	if !strings.Contains(src, "return arg0 + 100;") {
		t.Errorf("case 2 lost arg0 (stale state from prior case?):\n%s", src)
	}
	if strings.Contains(src, `"one" + 100`) || strings.Contains(src, "t1 + 100") {
		t.Errorf("case 2 inherited stale state from case 0/1:\n%s", src)
	}
	if strings.Contains(src, "ffffff") {
		t.Errorf("adr offset leaked into pseudocode:\n%s", src)
	}
	if !strings.Contains(src, `return "unknown";`) {
		t.Errorf("default arm missing:\n%s", src)
	}
	if vs := ValidateSource(src); len(vs) > 0 {
		t.Errorf("ValidateSource violations: %v\n%s", vs, src)
	}
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 {
		t.Errorf("VerifyCFG mismatched edges = %d (%s)\n%s", v.MismatchedEdges, v.Summary(), src)
	}
}

// TestSwitchBinarySearchReconstruction replays Dart 2.19+ BuildBinarySearchSwitch
// (bwSwitchSparse: cases 1, 10, 100, 1000, 10000, default -1) and verifies it
// collapses into a clean switch (arg0) with exact case constants and 0 CFG mismatch.
func TestSwitchBinarySearchReconstruction(t *testing.T) {
	fir := &FuncIR{
		Name:           "bwSwitchSparse",
		EntryVA:        0x2000,
		ReturnReg:      "x0",
		ArgRegs:        []string{"x1"},
		ArgRegIndices:  []int{0},
		ParamTypeNames: []string{"int"},
		ThreadReg:      "x26",
		PoolReg:        "x27",
		StackReg:       "x15",
		NullReg:        "x22",
		DartVersion:    "3.9.2",
		Blocks: []Block{
			{ID: 0, StartVA: 0x2000, Instrs: []Instr{
				{Addr: 0x2000, Op: OpOther, Src: "cmp x1, #0x64"},
				{Addr: 0x2004, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x2048"},
			}, Succs: []Succ{{BlockID: 9, Cond: "T"}, {BlockID: 1, Cond: "F"}}},
			{ID: 1, StartVA: 0x2008, Instrs: []Instr{
				{Addr: 0x2008, Op: OpOther, Src: "cmp x1, #0xa"},
				{Addr: 0x200c, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x2038"},
			}, Succs: []Succ{{BlockID: 7, Cond: "T"}, {BlockID: 2, Cond: "F"}}},
			{ID: 2, StartVA: 0x2010, Instrs: []Instr{
				{Addr: 0x2010, Op: OpOther, Src: "cmp x1, #0x1"},
				{Addr: 0x2014, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x2028"},
			}, Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 3, Cond: "F"}}},
			{ID: 3, StartVA: 0x2018, Instrs: []Instr{
				{Addr: 0x2018, Op: OpOther, Src: "lsl x2, x1, #1"},
				{Addr: 0x201c, Op: OpOther, Src: "cmp w2, #0x2"},
				{Addr: 0x2020, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x2080"},
			}, Succs: []Succ{{BlockID: 15, Cond: "T"}, {BlockID: 4, Cond: "F"}}},
			{ID: 4, StartVA: 0x2024, Instrs: []Instr{
				{Addr: 0x2024, Op: OpOther, Src: "mov x0, #0xa"},
				{Addr: 0x2026, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 5, StartVA: 0x2028, Instrs: []Instr{
				{Addr: 0x2028, Op: OpOther, Src: "cmp x1, #0xa"},
				{Addr: 0x202c, Op: OpBranch, CondKind: "cmp", CondCode: "lt", Target: "0x2080"},
			}, Succs: []Succ{{BlockID: 15, Cond: "T"}, {BlockID: 6, Cond: "F"}}},
			{ID: 6, StartVA: 0x2030, Instrs: []Instr{
				{Addr: 0x2030, Op: OpOther, Src: "mov x0, #0x14"},
				{Addr: 0x2034, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 7, StartVA: 0x2038, Instrs: []Instr{
				{Addr: 0x2038, Op: OpOther, Src: "cmp x1, #0x64"},
				{Addr: 0x203c, Op: OpBranch, CondKind: "cmp", CondCode: "lt", Target: "0x2080"},
			}, Succs: []Succ{{BlockID: 15, Cond: "T"}, {BlockID: 8, Cond: "F"}}},
			{ID: 8, StartVA: 0x2040, Instrs: []Instr{
				{Addr: 0x2040, Op: OpOther, Src: "mov x0, #0x1e"},
				{Addr: 0x2044, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 9, StartVA: 0x2048, Instrs: []Instr{
				{Addr: 0x2048, Op: OpOther, Src: "cmp x1, #0x3e8"},
				{Addr: 0x204c, Op: OpBranch, CondKind: "cmp", CondCode: "lt", Target: "0x2080"},
			}, Succs: []Succ{{BlockID: 15, Cond: "T"}, {BlockID: 10, Cond: "F"}}},
			{ID: 10, StartVA: 0x2050, Instrs: []Instr{
				{Addr: 0x2050, Op: OpOther, Src: "cmp x1, #0x3e8"},
				{Addr: 0x2054, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x2060"},
			}, Succs: []Succ{{BlockID: 12, Cond: "T"}, {BlockID: 11, Cond: "F"}}},
			{ID: 11, StartVA: 0x2058, Instrs: []Instr{
				{Addr: 0x2058, Op: OpOther, Src: "mov x0, #0x28"},
				{Addr: 0x205c, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 12, StartVA: 0x2060, Instrs: []Instr{
				{Addr: 0x2060, Op: OpOther, Src: "mov x17, #0x2710"},
				{Addr: 0x2064, Op: OpOther, Src: "cmp x1, x17"},
				{Addr: 0x2068, Op: OpBranch, CondKind: "cmp", CondCode: "lt", Target: "0x2080"},
			}, Succs: []Succ{{BlockID: 15, Cond: "T"}, {BlockID: 13, Cond: "F"}}},
			{ID: 13, StartVA: 0x206c, Instrs: []Instr{
				{Addr: 0x206c, Op: OpOther, Src: "lsl x2, x1, #1"},
				{Addr: 0x2070, Op: OpOther, Src: "mov x17, #0x4e20"},
				{Addr: 0x2074, Op: OpOther, Src: "cmp w2, w17"},
				{Addr: 0x2078, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x2080"},
			}, Succs: []Succ{{BlockID: 15, Cond: "T"}, {BlockID: 14, Cond: "F"}}},
			{ID: 14, StartVA: 0x207c, Instrs: []Instr{
				{Addr: 0x207c, Op: OpOther, Src: "mov x0, #0x32"},
				{Addr: 0x207e, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 15, StartVA: 0x2080, Instrs: []Instr{
				{Addr: 0x2080, Op: OpOther, Src: "mov x0, #0xffffffffffffffff"},
				{Addr: 0x2084, Op: OpReturn, Src: "ret x30"},
			}},
		},
	}

	art := EmitPseudocode(fir, nil, nil)
	src := art.Source
	for _, want := range []string{
		"switch (arg0)",
		"case 1:", "return 10;",
		"case 10:", "return 20;",
		"case 100:", "return 30;",
		"case 1000:", "return 40;",
		"case 10000:", "return 50;",
		"default:", "return -1;",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in:\n%s", want, src)
		}
	}
	if vs := ValidateSource(src); len(vs) > 0 {
		t.Errorf("ValidateSource violations: %v\n%s", vs, src)
	}
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 || v.CoveragePct < 99.9 {
		t.Errorf("VerifyCFG mismatch: %s (mismatchedEdges=%d)\n%s", v.Summary(), v.MismatchedEdges, src)
	}
}

// TestSwitchLinearScanReconstruction replays pre-2.19 linear-scan switches
// (chained `!= k` tests against the same scrutinee).
func TestSwitchLinearScanReconstruction(t *testing.T) {
	fir := &FuncIR{
		Name:           "linearSwitch",
		EntryVA:        0x3000,
		ReturnReg:      "x0",
		ArgRegs:        []string{"x1"},
		ArgRegIndices:  []int{0},
		ParamTypeNames: []string{"int"},
		ThreadReg:      "x26",
		PoolReg:        "x27",
		StackReg:       "x15",
		NullReg:        "x22",
		DartVersion:    "2.15.0",
		Blocks: []Block{
			{ID: 0, StartVA: 0x3000, Instrs: []Instr{
				{Addr: 0x3000, Op: OpOther, Src: "cmp x1, #0x0"},
				{Addr: 0x3004, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x3010"},
			}, Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}}},
			{ID: 1, StartVA: 0x3008, Instrs: []Instr{
				{Addr: 0x3008, Op: OpOther, Src: "mov x0, #0xa"},
				{Addr: 0x300c, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 2, StartVA: 0x3010, Instrs: []Instr{
				{Addr: 0x3010, Op: OpOther, Src: "cmp x1, #0x1"},
				{Addr: 0x3014, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x3020"},
			}, Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 3, Cond: "F"}}},
			{ID: 3, StartVA: 0x3018, Instrs: []Instr{
				{Addr: 0x3018, Op: OpOther, Src: "mov x0, #0x14"},
				{Addr: 0x301c, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 4, StartVA: 0x3020, Instrs: []Instr{
				{Addr: 0x3020, Op: OpOther, Src: "cmp x1, #0x2"},
				{Addr: 0x3024, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x3030"},
			}, Succs: []Succ{{BlockID: 6, Cond: "T"}, {BlockID: 5, Cond: "F"}}},
			{ID: 5, StartVA: 0x3028, Instrs: []Instr{
				{Addr: 0x3028, Op: OpOther, Src: "mov x0, #0x1e"},
				{Addr: 0x302c, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 6, StartVA: 0x3030, Instrs: []Instr{
				{Addr: 0x3030, Op: OpOther, Src: "mov x0, #0x0"},
				{Addr: 0x3034, Op: OpReturn, Src: "ret x30"},
			}},
		},
	}

	art := EmitPseudocode(fir, nil, nil)
	src := art.Source
	for _, want := range []string{
		"switch (arg0)",
		"case 0:", "return 10;",
		"case 1:", "return 20;",
		"case 2:", "return 30;",
		"default:", "return 0;",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in:\n%s", want, src)
		}
	}
	if vs := ValidateSource(src); len(vs) > 0 {
		t.Errorf("ValidateSource violations: %v\n%s", vs, src)
	}
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 || v.CoveragePct < 99.9 {
		t.Errorf("VerifyCFG mismatch: %s (mismatchedEdges=%d)\n%s", v.Summary(), v.MismatchedEdges, src)
	}
}

// TestSwitchSharedJoinDoesNotDuplicateBody verifies that when case arms and
// default share a post-switch join block J, J is emitted once and subsequent
// arms reference it via `goto block_J;` rather than duplicating J's body.
func TestSwitchSharedJoinDoesNotDuplicateBody(t *testing.T) {
	fir := &FuncIR{
		Name:           "joinSwitch",
		EntryVA:        0x4000,
		ReturnReg:      "x0",
		ArgRegs:        []string{"x1"},
		ArgRegIndices:  []int{0},
		ParamTypeNames: []string{"int"},
		ThreadReg:      "x26",
		PoolReg:        "x27",
		StackReg:       "x15",
		NullReg:        "x22",
		DartVersion:    "3.9.2",
		Blocks: []Block{
			{ID: 0, StartVA: 0x4000, Instrs: []Instr{
				{Addr: 0x4000, Op: OpOther, Src: "cmp x1, #0x0"},
				{Addr: 0x4004, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x4010"},
			}, Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}}},
			{ID: 1, StartVA: 0x4008, Instrs: []Instr{
				{Addr: 0x4008, Op: OpOther, Src: "mov x0, #0x1"},
				{Addr: 0x400c, Op: OpJump, Target: "0x4040", Src: "b 0x4040"},
			}, Succs: []Succ{{BlockID: 6}}},
			{ID: 2, StartVA: 0x4010, Instrs: []Instr{
				{Addr: 0x4010, Op: OpOther, Src: "cmp x1, #0x1"},
				{Addr: 0x4014, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x4020"},
			}, Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 3, Cond: "F"}}},
			{ID: 3, StartVA: 0x4018, Instrs: []Instr{
				{Addr: 0x4018, Op: OpOther, Src: "mov x0, #0x2"},
				{Addr: 0x401c, Op: OpJump, Target: "0x4040", Src: "b 0x4040"},
			}, Succs: []Succ{{BlockID: 6}}},
			{ID: 4, StartVA: 0x4020, Instrs: []Instr{
				{Addr: 0x4020, Op: OpOther, Src: "cmp x1, #0x2"},
				{Addr: 0x4024, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x4040"},
			}, Succs: []Succ{{BlockID: 6, Cond: "T"}, {BlockID: 5, Cond: "F"}}},
			{ID: 5, StartVA: 0x4028, Instrs: []Instr{
				{Addr: 0x4028, Op: OpOther, Src: "mov x0, #0x3"},
				{Addr: 0x402c, Op: OpJump, Target: "0x4040", Src: "b 0x4040"},
			}, Succs: []Succ{{BlockID: 6}}},
			{ID: 6, StartVA: 0x4040, Instrs: []Instr{
				{Addr: 0x4040, Op: OpCall, Target: "0x9100", Src: "bl 0x9100"},
				{Addr: 0x4044, Op: OpReturn, Src: "ret x30"},
			}},
		},
	}
	syms := func(va uint64) (string, bool) {
		if va == 0x9100 {
			return "finishJoin", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, nil)
	src := art.Source
	if got := strings.Count(src, "finishJoin("); got != 1 {
		t.Errorf("expected join block call finishJoin() once, got %d:\n%s", got, src)
	}
	if vs := ValidateSource(src); len(vs) > 0 {
		t.Errorf("ValidateSource violations: %v\n%s", vs, src)
	}
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 {
		t.Errorf("VerifyCFG mismatched edges = %d (%s)\n%s", v.MismatchedEdges, v.Summary(), src)
	}
}

// TestSwitchDoesNotHijackUnrelatedIndirectJump verifies that wiring one
// SwitchDispatch in a function does not cause a second unrelated register-
// indirect OpJump to reuse the first switch's cases via FuncIR.SwitchCases.
func TestSwitchDoesNotHijackUnrelatedIndirectJump(t *testing.T) {
	fir := &FuncIR{
		Name:           "switchAndTailJump",
		EntryVA:        0x5000,
		ReturnReg:      "x0",
		ArgRegs:        []string{"x1"},
		ArgRegIndices:  []int{0},
		ParamTypeNames: []string{"int"},
		ThreadReg:      "x26",
		PoolReg:        "x27",
		StackReg:       "x15",
		NullReg:        "x22",
		DartVersion:    "3.9.2",
		Blocks: []Block{
			{ID: 0, StartVA: 0x5000, Instrs: []Instr{
				{Addr: 0x5000, Op: OpOther, Src: "lsl x2, x1, #1"},
				{Addr: 0x5004, Op: OpLoadPool, Target: "x3", PoolIndex: 1, Src: "ldr x3, [x27,#8]"},
				{Addr: 0x5008, Op: OpOther, Src: "adr x4, .+0xfffffffffffffff8"},
				{Addr: 0x500c, Op: OpOther, Src: "add x4, x4, x3"},
				{Addr: 0x5010, Op: OpJump, Target: "x4", Src: "br x4"},
			}},
			{ID: 1, StartVA: 0x5020, Instrs: []Instr{
				{Addr: 0x5020, Op: OpOther, Src: "mov x0, #0x1"},
				{Addr: 0x5024, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 2, StartVA: 0x5030, Instrs: []Instr{
				{Addr: 0x5030, Op: OpJump, Target: "x9", Src: "br x9"},
			}},
		},
	}
	fir.AddSwitchDispatch(&SwitchDispatch{
		BlockID:      0,
		IndexReg:     "x2",
		TableLoadIdx: 1,
		Cases:        []SwitchCase{{Index: 0, BlockID: 1}, {Index: 1, BlockID: 2}},
	})
	art := EmitPseudocode(fir, nil, nil)
	src := art.Source
	if got := strings.Count(src, "switch ("); got != 1 {
		t.Errorf("expected exactly 1 switch, got %d:\n%s", got, src)
	}
	if !strings.Contains(src, "// indirect jump via x9") {
		t.Errorf("expected unrelated indirect jump comment for x9, got:\n%s", src)
	}
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 {
		t.Errorf("VerifyCFG mismatched edges = %d (%s)\n%s", v.MismatchedEdges, v.Summary(), src)
	}
}

// TestSwitchJumpTableDefaultUsesDefaultState verifies that when the jump-table
// dispatch block clobbers a register live into default (e.g. x2 = (arg0-10)<<1),
// the default arm still sees its own pre-dispatch defaultState (arg1).
func TestSwitchJumpTableDefaultUsesDefaultState(t *testing.T) {
	fir := &FuncIR{
		Name:           "biasedSwitch",
		EntryVA:        0x6000,
		ReturnReg:      "x0",
		ArgRegs:        []string{"x1", "x2"},
		ArgRegIndices:  []int{0, 1},
		ParamTypeNames: []string{"int", "int"},
		ThreadReg:      "x26",
		PoolReg:        "x27",
		StackReg:       "x15",
		NullReg:        "x22",
		DartVersion:    "3.9.2",
		Blocks: []Block{
			{ID: 0, StartVA: 0x6000, Instrs: []Instr{
				{Addr: 0x6000, Op: OpOther, Src: "cmp x1, #0xa"},
				{Addr: 0x6004, Op: OpBranch, CondKind: "cmp", CondCode: "lt", Target: "0x6050"},
			}, Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 1, Cond: "F"}}},
			{ID: 1, StartVA: 0x6008, Instrs: []Instr{
				{Addr: 0x6008, Op: OpOther, Src: "cmp x1, #0xb"},
				{Addr: 0x600c, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x6050"},
			}, Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 2, Cond: "F"}}},
			{ID: 2, StartVA: 0x6010, Instrs: []Instr{
				// Clobbers x2 (which holds arg1 for default!) before the jump table.
				{Addr: 0x6010, Op: OpOther, Src: "sub x2, x1, #0xa"},
				{Addr: 0x6014, Op: OpOther, Src: "lsl x2, x2, #1"},
				{Addr: 0x6018, Op: OpLoadPool, Target: "x3", PoolIndex: 1, Src: "ldr x3, [x27,#8]"},
				{Addr: 0x601c, Op: OpOther, Src: "adr x4, .+0xffffffffffffffe4"},
				{Addr: 0x6020, Op: OpOther, Src: "add x4, x4, x3"},
				{Addr: 0x6024, Op: OpJump, Target: "x4", Src: "br x4"},
			}},
			{ID: 3, StartVA: 0x6030, Instrs: []Instr{
				{Addr: 0x6030, Op: OpOther, Src: "mov x0, #0x1"},
				{Addr: 0x6034, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 4, StartVA: 0x6040, Instrs: []Instr{
				{Addr: 0x6040, Op: OpOther, Src: "mov x0, #0x2"},
				{Addr: 0x6044, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 5, StartVA: 0x6050, Instrs: []Instr{
				{Addr: 0x6050, Op: OpOther, Src: "mov x0, x2"},
				{Addr: 0x6054, Op: OpReturn, Src: "ret x30"},
			}},
		},
	}
	fir.AddSwitchDispatch(&SwitchDispatch{
		BlockID:      2,
		IndexReg:     "x2",
		TableLoadIdx: 2,
		Cases:        []SwitchCase{{Index: 0, BlockID: 3}, {Index: 1, BlockID: 4}},
	})
	art := EmitPseudocode(fir, nil, nil)
	src := art.Source
	if !strings.Contains(src, "case 10:") || !strings.Contains(src, "case 11:") {
		t.Errorf("expected biased cases 10 and 11, got:\n%s", src)
	}
	_, defBody, ok := strings.Cut(src, "default:")
	if !ok || !strings.Contains(defBody, "return arg1;") {
		t.Errorf("default arm should return arg1 (defaultState), got:\n%s", src)
	}
}

// TestSwitchEnumUpperBoundOnlyJumpTable verifies enum jump-table switches where
// SDK SwitchHelper::RequiresLowerBoundCheck() omits the lower bound check
// because _Enum.index >= 0.
func TestSwitchEnumUpperBoundOnlyJumpTable(t *testing.T) {
	fir := &FuncIR{
		Name:           "enumJumpTable",
		EntryVA:        0x7000,
		ReturnReg:      "x0",
		ArgRegs:        []string{"x1"},
		ArgRegIndices:  []int{0},
		ParamTypeNames: []string{"int"},
		ThreadReg:      "x26",
		PoolReg:        "x27",
		StackReg:       "x15",
		NullReg:        "x22",
		DartVersion:    "3.9.2",
		Blocks: []Block{
			{ID: 0, StartVA: 0x7000, Instrs: []Instr{
				{Addr: 0x7000, Op: OpOther, Src: "cmp x1, #0x1"},
				{Addr: 0x7004, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x7040"},
			}, Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 1, Cond: "F"}}},
			{ID: 1, StartVA: 0x7008, Instrs: []Instr{
				{Addr: 0x7008, Op: OpOther, Src: "lsl x2, x1, #1"},
				{Addr: 0x700c, Op: OpLoadPool, Target: "x3", PoolIndex: 1, Src: "ldr x3, [x27,#8]"},
				{Addr: 0x7010, Op: OpOther, Src: "adr x4, .+0xfffffffffffffff0"},
				{Addr: 0x7014, Op: OpOther, Src: "add x4, x4, x3"},
				{Addr: 0x7018, Op: OpJump, Target: "x4", Src: "br x4"},
			}},
			{ID: 2, StartVA: 0x7020, Instrs: []Instr{
				{Addr: 0x7020, Op: OpOther, Src: "mov x0, #0xa"},
				{Addr: 0x7024, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 3, StartVA: 0x7030, Instrs: []Instr{
				{Addr: 0x7030, Op: OpOther, Src: "mov x0, #0x14"},
				{Addr: 0x7034, Op: OpReturn, Src: "ret x30"},
			}},
			{ID: 4, StartVA: 0x7040, Instrs: []Instr{
				{Addr: 0x7040, Op: OpOther, Src: "mov x0, #0x63"},
				{Addr: 0x7044, Op: OpReturn, Src: "ret x30"},
			}},
		},
	}
	fir.AddSwitchDispatch(&SwitchDispatch{
		BlockID:      1,
		IndexReg:     "x2",
		TableLoadIdx: 1,
		Cases:        []SwitchCase{{Index: 0, BlockID: 2}, {Index: 1, BlockID: 3}},
	})
	art := EmitPseudocode(fir, nil, nil)
	src := art.Source
	for _, want := range []string{"switch (arg0)", "case 0:", "return 10;", "case 1:", "return 20;", "default:", "return 99;"} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in:\n%s", want, src)
		}
	}
	if strings.Contains(src, "if (arg0 > 1)") {
		t.Errorf("upper-bound check was not merged into enum jump-table switch:\n%s", src)
	}
}

func TestSwitchDomainAndPurityHelpers(t *testing.T) {
	// intDomain normalization across excluded boundaries.
	d := intDomain{}.tightenLo(0).tightenHi(1).exclude(0)
	if v, ok := d.singleton(); !ok || v != 1 {
		t.Errorf("expected singleton 1, got (%d, %v)", v, ok)
	}
	if !d.exclude(1).empty() {
		t.Errorf("expected empty domain after excluding 0 and 1 from [0,1]")
	}

	// Double 32-bit masked Smi untagging.
	if got, ok := untagSmiExpr("(((arg0 & 0xffffffff) << 1) & 0xffffffff)"); !ok || got != "arg0" {
		t.Errorf("untagSmiExpr double mask = (%q, %v), want (arg0, true)", got, ok)
	}

	// Size-prefixed x64 memory store and ARM64 stnp must be rejected as impure.
	if isPureDecisionInstr(&FuncIR{}, Instr{Op: OpOther, Src: "mov dword ptr [rax+0x7], 0x1"}) {
		t.Errorf("x64 size-prefixed memory store should not be pure")
	}
	if isPureDecisionInstr(&FuncIR{}, Instr{Op: OpOther, Src: "stnp x0, x1, [x2, #16]"}) {
		t.Errorf("ARM64 stnp should not be pure")
	}
}
