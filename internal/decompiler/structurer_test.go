package decompiler

import (
	"strings"
	"testing"
)

func makeARM64FuncIR(name string, blocks []Block) *FuncIR {
	fir := &FuncIR{
		Name:               name,
		EntryVA:            blocks[0].StartVA,
		ArgRegs:            []string{"x0", "x1", "x2"},
		CallArgRegs:        []string{"x0", "x1", "x2"},
		ArgRegIndices:      []int{0, 1},
		ReturnReg:          "x0",
		ThreadReg:          "x26",
		PoolReg:            "x27",
		NullReg:            "x22",
		StackReg:           "x15",
		FrameReg:           "x29",
		LinkReg:            "x30",
		DartVersion:        "3.9.2",
		CompressedPointers: true,
		Blocks:             blocks,
	}
	return fir
}

func assertNoGotoAndCleanCFG(t *testing.T, fir *FuncIR, art Artifact) {
	t.Helper()
	if strings.Contains(art.Source, "goto block_") {
		t.Fatalf("unexpected goto leak in structured output:\n%s", art.Source)
	}
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 || v.MismatchedBranches != 0 || v.MismatchedReturns != 0 {
		t.Fatalf("CFG verification mismatch: %s\nsource:\n%s", v.Summary(), art.Source)
	}
	if v.CoveragePct < 99.9 {
		t.Fatalf("expected 100%% block coverage, got %.1f%%:\n%s", v.CoveragePct, art.Source)
	}
}

func TestStructurerDiamondNoGoto(t *testing.T) {
	// b0: if (arg0 == 0) -> b1 else b2; b1 -> b3; b2 -> b3; b3: ret
	fir := makeARM64FuncIR("diamond", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1004, Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Addr: 0x1014, Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
				{Addr: 0x1024, Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpCall, Src: "bl 0x2020", Target: "0x2020"},
				{Addr: 0x1034, Op: OpReturn, Src: "ret"},
			},
		},
	})
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x2000:
			return "onTrue", true
		case 0x2010:
			return "onFalse", true
		case 0x2020:
			return "afterMerge", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	assertNoGotoAndCleanCFG(t, fir, art)
	if strings.Count(art.Source, "afterMerge(") != 1 {
		t.Fatalf("expected merge block emitted exactly once, got:\n%s", art.Source)
	}
}

func TestStructurerEarlyExitHammock(t *testing.T) {
	// b0: if (arg0 == 0) -> b1 else b3
	// b1: if (arg1 == 0) -> b2 (early return) else b4 (merge)
	// b3: call other -> b4 (merge)
	// b4: call join; ret
	fir := makeARM64FuncIR("earlyExitHammock", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1004, Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "cmp x1, #0"},
				{Addr: 0x1014, Op: OpBranch, Src: "b.eq 0x1020", CondKind: "cmp", CondCode: "eq", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 4, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpOther, Src: "mov x0, #7"},
				{Addr: 0x1024, Op: OpReturn, Src: "ret"},
			},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
				{Addr: 0x1034, Op: OpJump, Src: "b 0x1040", Target: "0x1040"},
			},
			Succs: []Succ{{BlockID: 4}},
		},
		{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{
				{Addr: 0x1040, Op: OpCall, Src: "bl 0x2020", Target: "0x2020"},
				{Addr: 0x1044, Op: OpReturn, Src: "ret"},
			},
		},
	})
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x2010:
			return "elseWork", true
		case 0x2020:
			return "mergeWork", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	assertNoGotoAndCleanCFG(t, fir, art)
	if strings.Count(art.Source, "mergeWork(") != 1 {
		t.Fatalf("expected mergeWork emitted once after early-exit hammock:\n%s", art.Source)
	}
}

func TestStructurerOneSidedIfPreservesPhiMoves(t *testing.T) {
	// b0: mov x2, #10; cmp x0, #0; b.eq b1 else b2
	// b1: mov x2, #20; b b2
	// b2: mov x0, x2; ret
	// Because b2 reads x2 as a phi across b0 and b1, the false edge from b0 -> b2
	// must NOT drop `phi_b2_x2 = 10;`.
	fir := makeARM64FuncIR("oneSidedPhi", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x2, #10"},
				{Addr: 0x1004, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1008, Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "mov x2, #20"},
				{Addr: 0x1014, Op: OpJump, Src: "b 0x1020", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 2}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpOther, Src: "mov x0, x2"},
				{Addr: 0x1024, Op: OpReturn, Src: "ret"},
			},
		},
	})
	art := EmitPseudocode(fir, nil, nil)
	assertNoGotoAndCleanCFG(t, fir, art)
	if !strings.Contains(art.Source, "10") || !strings.Contains(art.Source, "20") {
		t.Fatalf("expected both phi values (10 and 20) preserved:\n%s", art.Source)
	}
}

func TestStructurerShortCircuitAndOr(t *testing.T) {
	// b0: if (arg0 != 0) -> b1 else b3
	// b1: if (arg1 != 0) -> b2 else b3
	// b2: call bothTrue; ret
	// b3: call eitherFalse; ret
	fir := makeARM64FuncIR("shortCircuitAnd", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1004, Op: OpBranch, Src: "b.ne 0x1010", CondKind: "cmp", CondCode: "ne", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "cmp x1, #0"},
				{Addr: 0x1014, Op: OpBranch, Src: "b.ne 0x1020", CondKind: "cmp", CondCode: "ne", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Addr: 0x1024, Op: OpReturn, Src: "ret"},
			},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
				{Addr: 0x1034, Op: OpReturn, Src: "ret"},
			},
		},
	})
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "bothTrue", true
		}
		if va == 0x2010 {
			return "eitherFalse", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	assertNoGotoAndCleanCFG(t, fir, art)
	if !strings.Contains(art.Source, "&&") && !strings.Contains(art.Source, "||") {
		t.Fatalf("expected short-circuit && / || folding, got:\n%s", art.Source)
	}
}

func TestStructurerHeaderWhileAndDoWhileLoops(t *testing.T) {
	t.Run("header_while", func(t *testing.T) {
		// b0 -> b1 (header: cmp x0, #0; b.le b3 else b2); b2: call step; b b1; b3: call done; ret
		fir := makeARM64FuncIR("headerWhile", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{{Addr: 0x1000, Op: OpJump, Src: "b 0x1010", Target: "0x1010"}},
				Succs:  []Succ{{BlockID: 1}},
			},
			{
				ID: 1, StartVA: 0x1010,
				Instrs: []Instr{
					{Addr: 0x1010, Op: OpOther, Src: "cmp x0, #0"},
					{Addr: 0x1014, Op: OpBranch, Src: "b.le 0x1030", CondKind: "cmp", CondCode: "le", Target: "0x1030"},
				},
				Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				ID: 2, StartVA: 0x1020,
				Instrs: []Instr{
					{Addr: 0x1020, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
					{Addr: 0x1024, Op: OpJump, Src: "b 0x1010", Target: "0x1010"},
				},
				Succs: []Succ{{BlockID: 1}},
			},
			{
				ID: 3, StartVA: 0x1030,
				Instrs: []Instr{
					{Addr: 0x1030, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
					{Addr: 0x1034, Op: OpReturn, Src: "ret"},
				},
			},
		})
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "step", true
			}
			if va == 0x2010 {
				return "done", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		assertNoGotoAndCleanCFG(t, fir, art)
		if !strings.Contains(art.Source, "while (") || strings.Contains(art.Source, "while (true)") {
			t.Fatalf("expected header-tested `while (cond)`, got:\n%s", art.Source)
		}
	})

	t.Run("do_while", func(t *testing.T) {
		// b0 -> b1 (header: call work [no args]; b b2); b2 (latch: cmp x0, #0; b.ne b1 else b3); b3: ret
		fir := makeARM64FuncIR("doWhile", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{{Addr: 0x1000, Op: OpJump, Src: "b 0x1010", Target: "0x1010"}},
				Succs:  []Succ{{BlockID: 1}},
			},
			{
				ID: 1, StartVA: 0x1010,
				Instrs: []Instr{
					{Addr: 0x1010, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
					{Addr: 0x1014, Op: OpJump, Src: "b 0x1020", Target: "0x1020"},
				},
				Succs: []Succ{{BlockID: 2}},
			},
			{
				ID: 2, StartVA: 0x1020,
				Instrs: []Instr{
					{Addr: 0x1020, Op: OpOther, Src: "cmp x0, #0"},
					{Addr: 0x1024, Op: OpBranch, Src: "b.ne 0x1010", CondKind: "cmp", CondCode: "ne", Target: "0x1010"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 3, Cond: "F"}},
			},
			{
				ID: 3, StartVA: 0x1030,
				Instrs: []Instr{
					{Addr: 0x1030, Op: OpReturn, Src: "ret"},
				},
			},
		})
		fir.ArgRegIndices = nil
		fir.CalleeAt = func(va uint64) (CalleeInfo, bool) {
			if va == 0x2000 {
				return CalleeInfo{FixedParams: 0}, true
			}
			return CalleeInfo{}, false
		}
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "work", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		assertNoGotoAndCleanCFG(t, fir, art)
		if !strings.Contains(art.Source, "do {") || !strings.Contains(art.Source, "} while (") {
			t.Fatalf("expected `do { ... } while (...)`, got:\n%s", art.Source)
		}
	})
}

func TestStructurerNestedLoopLabeledBreakAndInfiniteLoopPostDom(t *testing.T) {
	t.Run("nested_labeled_break", func(t *testing.T) {
		// b0 -> b1 (outer header) -> b2 (inner header: if x0 == 0 -> b4 [outer exit] else b3)
		// b3 (inner body: call tick; if x1 == 0 -> b1 [outer back] else b2 [inner back])
		// b4: ret
		fir := makeARM64FuncIR("nestedBreak", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{{Addr: 0x1000, Op: OpJump, Src: "b 0x1010", Target: "0x1010"}},
				Succs:  []Succ{{BlockID: 1}},
			},
			{
				ID: 1, StartVA: 0x1010,
				Instrs: []Instr{
					{Addr: 0x1010, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
					{Addr: 0x1014, Op: OpJump, Src: "b 0x1020", Target: "0x1020"},
				},
				Succs: []Succ{{BlockID: 2}},
			},
			{
				ID: 2, StartVA: 0x1020,
				Instrs: []Instr{
					{Addr: 0x1020, Op: OpOther, Src: "cmp x0, #0"},
					{Addr: 0x1024, Op: OpBranch, Src: "b.eq 0x1040", CondKind: "cmp", CondCode: "eq", Target: "0x1040"},
				},
				Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 3, Cond: "F"}},
			},
			{
				ID: 3, StartVA: 0x1030,
				Instrs: []Instr{
					{Addr: 0x1030, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
					{Addr: 0x1034, Op: OpOther, Src: "cmp x1, #0"},
					{Addr: 0x1038, Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				ID: 4, StartVA: 0x1040,
				Instrs: []Instr{{Addr: 0x1040, Op: OpReturn, Src: "ret"}},
			},
		})
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "outerWork", true
			}
			if va == 0x2010 {
				return "innerWork", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		assertNoGotoAndCleanCFG(t, fir, art)
		if !strings.Contains(art.Source, "loop_1:") || !strings.Contains(art.Source, "continue loop_1;") {
			t.Fatalf("expected lazy labeled outer loop `loop_1:` + `continue loop_1;`, got:\n%s", art.Source)
		}
	})

	t.Run("infinite_sink_scc_converges", func(t *testing.T) {
		// Sink SCC b1 <-> b2 with no exit edge must not hang computePostDom.
		fir := makeARM64FuncIR("infiniteLoop", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{{Addr: 0x1000, Op: OpJump, Src: "b 0x1010", Target: "0x1010"}},
				Succs:  []Succ{{BlockID: 1}},
			},
			{
				ID: 1, StartVA: 0x1010,
				Instrs: []Instr{
					{Addr: 0x1010, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
					{Addr: 0x1014, Op: OpJump, Src: "b 0x1020", Target: "0x1020"},
				},
				Succs: []Succ{{BlockID: 2}},
			},
			{
				ID: 2, StartVA: 0x1020,
				Instrs: []Instr{
					{Addr: 0x1020, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
					{Addr: 0x1024, Op: OpJump, Src: "b 0x1010", Target: "0x1010"},
				},
				Succs: []Succ{{BlockID: 1}},
			},
		})
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "ping", true
			}
			if va == 0x2010 {
				return "pong", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		assertNoGotoAndCleanCFG(t, fir, art)
		if !strings.Contains(art.Source, "while (true)") {
			t.Fatalf("expected structured infinite loop, got:\n%s", art.Source)
		}
	})
}

func TestStructurerTHRStubTailJumpAndSharedReturnTail(t *testing.T) {
	// b0: if (arg0 == 0) -> b1 else b2
	// b1: if (arg1 == 0) -> b3 (THR stub tail-jump) else b4 (ret 1)
	// b2: call work; b b3
	// b3: ldr x16, [x26, #0x250]; br x16  (slow_type_test_entry_point)
	// b4: mov x0, #1; ret
	fir := makeARM64FuncIR("thrTailJump", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1004, Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "cmp x1, #0"},
				{Addr: 0x1014, Op: OpBranch, Src: "b.eq 0x1030", CondKind: "cmp", CondCode: "eq", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 4, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Addr: 0x1024, Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpOther, Src: "ldr x16, [x26, #0x250]"},
				{Addr: 0x1034, Op: OpJump, Src: "br x16", Target: "x16"},
			},
		},
		{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{
				{Addr: 0x1040, Op: OpOther, Src: "mov x0, #1"},
				{Addr: 0x1044, Op: OpReturn, Src: "ret"},
			},
		},
	})
	fir.ThreadStubOffsets = map[int64]string{0x250: "slow_type_test_entry_point"}
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "work", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	if strings.Contains(art.Source, "goto block_") {
		t.Fatalf("expected THR tail-jump duplicated cleanly without goto:\n%s", art.Source)
	}
	if art.Stats.UnresolvedCF != 0 {
		t.Fatalf("expected UnresolvedCF == 0 for resolved THR tail-jump, got %d:\n%s", art.Stats.UnresolvedCF, art.Source)
	}
	if !strings.Contains(art.Source, "slow_type_test_entry_point()") {
		t.Fatalf("expected slow_type_test_entry_point() in output:\n%s", art.Source)
	}
}

func TestStructurerCatchSubgraphDiamondNoGoto(t *testing.T) {
	// b0 (try #0): call risky; ret
	// b1 (catch handler, unreachable from entry): cmp x0, #0; b.eq b2 else b3
	// b2: call logA; b b4
	// b3: call logB; b b4
	// b4: call rethrowStub; ret
	fir := makeARM64FuncIR("catchDiamond", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Addr: 0x1004, Op: OpReturn, Src: "ret"},
			},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1014, Op: OpBranch, Src: "b.eq 0x1020", CondKind: "cmp", CondCode: "eq", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
				{Addr: 0x1024, Op: OpJump, Src: "b 0x1040", Target: "0x1040"},
			},
			Succs: []Succ{{BlockID: 4}},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpCall, Src: "bl 0x2020", Target: "0x2020"},
				{Addr: 0x1034, Op: OpJump, Src: "b 0x1040", Target: "0x1040"},
			},
			Succs: []Succ{{BlockID: 4}},
		},
		{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{
				{Addr: 0x1040, Op: OpCall, Src: "bl 0x2030", Target: "0x2030"},
				{Addr: 0x1044, Op: OpReturn, Src: "ret"},
			},
		},
	})
	fir.ExceptionHandlers = []ExceptionHandlerEntry{
		{PCOffset: 0x10, HandlerVA: 0x1010, OuterTryIndex: -1, HasCatchAll: true},
	}
	fir.PcTryPoints = []PcTryPoint{{ReturnVA: 0x1004, TryIndex: 0}}
	fir.TryRegions = []TryRegionEntry{{StartVA: 0x1000, EndVA: 0x1010, TryIndex: 0, HandlerVA: 0x1010, Handler: fir.ExceptionHandlers[0]}}
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x2000:
			return "risky", true
		case 0x2010:
			return "logA", true
		case 0x2020:
			return "logB", true
		case 0x2030:
			return "cleanup", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	if strings.Contains(art.Source, "goto block_") {
		t.Fatalf("expected catch-handler diamond structured without goto:\n%s", art.Source)
	}
	if strings.Count(art.Source, "cleanup(") != 1 {
		t.Fatalf("expected cleanup emitted once inside catch after diamond merge:\n%s", art.Source)
	}
}

func TestStripRedundantFallthroughGotosPreservesLoopGotos(t *testing.T) {
	in := []string{
		"dynamic f() {",
		"  try {",
		"    a();",
		"    goto block_9;",
		"  } catch (e) {",
		"    b();",
		"    goto block_9;",
		"  }",
		"  // comment before label",
		"  block_9:;",
		"  while (cond) {",
		"    c();",
		"    goto block_10;",
		"  }",
		"  block_10:;",
		"}",
	}
	got := strings.Join(stripRedundantFallthroughGotos(in), "\n")
	if strings.Contains(got, "goto block_9;") {
		t.Fatalf("expected fallthrough goto block_9 inside try/catch to be stripped:\n%s", got)
	}
	if !strings.Contains(got, "goto block_10;") {
		t.Fatalf("must NOT strip goto block_10 at end of while loop:\n%s", got)
	}
}

func TestStripRedundantFallthroughGotosHandlesTrailingComments(t *testing.T) {
	in := []string{
		"dynamic f() {",
		"  try {",
		"    a();",
		"    goto block_9;",
		"  } catch (e) { // compiler-generated unwind",
		"    b();",
		"    goto block_9;",
		"  }",
		"  block_9:;",
		"  while (cond) {",
		"    c();",
		"    goto block_10;",
		"  }",
		"  block_10:;",
		"}",
	}
	got := strings.Join(stripRedundantFallthroughGotos(in), "\n")
	if strings.Contains(got, "goto block_9;") {
		t.Fatalf("expected fallthrough goto block_9 inside commented catch to be stripped:\n%s", got)
	}
	if !strings.Contains(got, "goto block_10;") {
		t.Fatalf("trailing comment on catch must not corrupt brace stack and strip loop goto:\n%s", got)
	}
}

func TestStructurerSwitchAllReturnArmsNotStolenAsMerge(t *testing.T) {
	// Jump-table switch where all 4 arms return independently (arm 3 has a two-block
	// chain b4 -> b5 -> ret). findSwitchMerge MUST return -1 and never steal b4.
	fir := makeARM64FuncIR("allReturnSwitch", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpJump, Src: "br x3", Target: "x3"},
			},
			Succs: []Succ{{BlockID: 1}, {BlockID: 2}, {BlockID: 3}, {BlockID: 4}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "mov x0, #10"},
				{Addr: 0x1014, Op: OpReturn, Src: "ret"},
			},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpOther, Src: "mov x0, #20"},
				{Addr: 0x1024, Op: OpReturn, Src: "ret"},
			},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpOther, Src: "mov x0, #30"},
				{Addr: 0x1034, Op: OpReturn, Src: "ret"},
			},
		},
		{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{
				{Addr: 0x1040, Op: OpOther, Src: "add x0, x0, #100"},
				{Addr: 0x1044, Op: OpJump, Src: "b 0x1050", Target: "0x1050"},
			},
			Succs: []Succ{{BlockID: 5}},
		},
		{
			ID: 5, StartVA: 0x1050,
			Instrs: []Instr{
				{Addr: 0x1050, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Addr: 0x1054, Op: OpReturn, Src: "ret"},
			},
		},
	})
	fir.SwitchDispatches = map[int]*SwitchDispatch{
		0: {
			BlockID:  0,
			IndexReg: "x0",
			Cases: []SwitchCase{
				{Index: 0, BlockID: 1},
				{Index: 1, BlockID: 2},
				{Index: 2, BlockID: 3},
				{Index: 3, BlockID: 4},
			},
		},
	}
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "finishCase3", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	_, afterCase3, ok := strings.Cut(art.Source, "case 3:")
	if !ok {
		t.Fatalf("missing case 3 in switch:\n%s", art.Source)
	}
	case3Body, _, _ := strings.Cut(afterCase3, "default:")
	if !strings.Contains(case3Body, "finishCase3") {
		t.Fatalf("case 3 body was stolen out of switch:\n%s", art.Source)
	}
}

func TestStructurerShortCircuitPreservesDifferingJoinPhis(t *testing.T) {
	// b0: mov x2, #1; cmp x0, #0; b.eq b1 else b3 (shared join)
	// b1: mov x2, #2; cmp x1, #0; b.eq b2 else b3 (shared join, x2 differs!)
	// b2: call work; b b3
	// b3: mov x0, x2; ret
	// Folding b0 && b1 would merge x2=1 and x2=2 into a raw reg on the edge to b3.
	fir := makeARM64FuncIR("scJoinPhi", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x2, #1"},
				{Addr: 0x1004, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1008, Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "mov x2, #2"},
				{Addr: 0x1014, Op: OpOther, Src: "cmp x1, #0"},
				{Addr: 0x1018, Op: OpBranch, Src: "b.eq 0x1020", CondKind: "cmp", CondCode: "eq", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Addr: 0x1024, Op: OpOther, Src: "mov x2, #3"},
				{Addr: 0x1028, Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpOther, Src: "mov x0, x2"},
				{Addr: 0x1034, Op: OpReturn, Src: "ret"},
			},
		},
	})
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "work", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	if strings.Contains(art.Source, "&&") {
		t.Fatalf("must NOT fold short-circuit when cand mutates a join phi on the shared target:\n%s", art.Source)
	}
	if strings.Contains(art.Source, "= x2;") {
		t.Fatalf("join phi reg x2 leaked as raw register:\n%s", art.Source)
	}
}

func TestStructurerInnerLoopNonPrimaryOuterExitNotDropped(t *testing.T) {
	// Outer loop b1 (exits to b5 on x0==0 and b6 on inner loop exit).
	// Inner loop b2 exits to b6 (outside outer loop, not outer's primary exit b5).
	// emitAfterLoop must transfer control to b6 (not silently fall through to outer).
	fir := makeARM64FuncIR("nestedNonPrimaryExit", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{{Addr: 0x1000, Op: OpJump, Src: "b 0x1010", Target: "0x1010"}},
			Succs:  []Succ{{BlockID: 1}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Addr: 0x1014, Op: OpOther, Src: "cmp x0, #0"},
				{Addr: 0x1018, Op: OpBranch, Src: "b.eq 0x1050", CondKind: "cmp", CondCode: "eq", Target: "0x1050"},
			},
			Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpOther, Src: "cmp x1, #0"},
				{Addr: 0x1024, Op: OpBranch, Src: "b.eq 0x1060", CondKind: "cmp", CondCode: "eq", Target: "0x1060"},
			},
			Succs: []Succ{{BlockID: 6, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
				{Addr: 0x1034, Op: OpOther, Src: "cmp x2, #0"},
				{Addr: 0x1038, Op: OpBranch, Src: "b.eq 0x1020", CondKind: "cmp", CondCode: "eq", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 4, Cond: "F"}},
		},
		{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{
				{Addr: 0x1040, Op: OpCall, Src: "bl 0x2020", Target: "0x2020"},
				{Addr: 0x1044, Op: OpJump, Src: "b 0x1010", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1}},
		},
		{
			ID: 5, StartVA: 0x1050,
			Instrs: []Instr{
				{Addr: 0x1050, Op: OpCall, Src: "bl 0x2030", Target: "0x2030"},
				{Addr: 0x1054, Op: OpReturn, Src: "ret"},
			},
		},
		{
			ID: 6, StartVA: 0x1060,
			Instrs: []Instr{
				{Addr: 0x1060, Op: OpCall, Src: "bl 0x2040", Target: "0x2040"},
				{Addr: 0x1064, Op: OpReturn, Src: "ret"},
			},
		},
	})
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x2000:
			return "outerStep", true
		case 0x2010:
			return "innerStep", true
		case 0x2020:
			return "outerTail", true
		case 0x2030:
			return "exitFive", true
		case 0x2040:
			return "exitSix", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	if !strings.Contains(art.Source, "exitSix(") || !strings.Contains(art.Source, "exitFive(") {
		t.Fatalf("both outer exits must be preserved:\n%s", art.Source)
	}
	// After inner while closes, control must transfer to exitSix (via break/goto/call),
	// NOT fall straight into outerTail().
	if !strings.Contains(art.Source, "goto block_6;") && !strings.Contains(art.Source, "break") {
		t.Fatalf("expected explicit exit transfer from inner loop to exitSix:\n%s", art.Source)
	}
}

func TestStructurerHeaderWhileSelfLoopEmitsPhiMoves(t *testing.T) {
	// b0: mov x2, #0; b b1
	// b1: add x2, x2, #1; cmp x2, x0; b.lt b1 else b2  (1-block pure self-loop)
	// b2: mov x0, x2; ret
	fir := makeARM64FuncIR("selfLoopWhile", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x2, #0"},
				{Addr: 0x1004, Op: OpJump, Src: "b 0x1010", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1}},
		},
		{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "add x2, x2, #1"},
				{Addr: 0x1014, Op: OpOther, Src: "cmp x2, x0"},
				{Addr: 0x1018, Op: OpBranch, Src: "b.lt 0x1010", CondKind: "cmp", CondCode: "lt", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpOther, Src: "mov x0, x2"},
				{Addr: 0x1024, Op: OpReturn, Src: "ret"},
			},
		},
	})
	art := EmitPseudocode(fir, nil, nil)
	assertNoGotoAndCleanCFG(t, fir, art)
	if !strings.Contains(art.Source, "while (") {
		t.Fatalf("expected structured while loop for 1-block self-loop:\n%s", art.Source)
	}
	if !strings.Contains(art.Source, "+ 1") {
		t.Fatalf("expected self-loop body to preserve phi increment (+ 1):\n%s", art.Source)
	}
}
