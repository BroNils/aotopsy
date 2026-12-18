package decompiler

import (
	"strings"
	"testing"
)

func blk(id int, start uint64, addrs ...uint64) Block {
	b := Block{ID: id, StartVA: start}
	for _, a := range addrs {
		b.Instrs = append(b.Instrs, Instr{Addr: a})
	}
	return b
}

func TestBuildBlockTryIndexRequiresWholeBlockProof(t *testing.T) {
	fir := &FuncIR{
		Blocks: []Block{
			blk(0, 0x100, 0x100, 0x104, 0x108, 0x10c),
			blk(1, 0x110, 0x110, 0x114, 0x118, 0x11c),
			blk(2, 0x120, 0x120, 0x124, 0x128, 0x12c),
		},
	}
	// Sparse PcDescriptor evidence in the middle of block 1 must NOT widen to
	// claim the whole block.
	fir.TryRegions = []TryRegionEntry{{StartVA: 0x118, EndVA: 0x11c, TryIndex: 0}}
	e := &emitter{fir: fir}
	e.buildBlockTryIndex()
	if _, ok := e.blockTryRegion[1]; ok {
		t.Fatal("mid-block try evidence was widened to the whole block")
	}

	// Exact [block1.start, block2.start) evidence may structure block 1.
	fir.TryRegions = []TryRegionEntry{{StartVA: 0x110, EndVA: 0x120, TryIndex: 0}}
	e = &emitter{fir: fir}
	e.buildBlockTryIndex()
	if got, ok := e.blockTryRegion[1]; !ok || got != 0 {
		t.Fatalf("exact protected block was not indexed: got=%d ok=%v", got, ok)
	}
}

func TestTryEmissionDoesNotInlineSuccessorOutsideRegion(t *testing.T) {
	fir := &FuncIR{
		Name:    "f",
		EntryVA: 0x100,
		Blocks: []Block{
			{ID: 0, StartVA: 0x100, Instrs: []Instr{{Addr: 0x100, Op: OpOther, Src: "mov x0, #1"}}, Succs: []Succ{{BlockID: 1}}},
			{ID: 1, StartVA: 0x110, Instrs: []Instr{{Addr: 0x110, Op: OpReturn, Src: "ret"}}},
		},
		TryRegions: []TryRegionEntry{{StartVA: 0x100, EndVA: 0x110, TryIndex: 0, HandlerVA: 0x999}},
	}
	fir.ComputePreds()
	e := &emitter{fir: fir, state: newLiftState(""), active: map[int]bool{}, visits: map[int]int{}, omittedSet: map[int]bool{}, emittedAnywhere: map[int]bool{}, tryOpened: map[int]bool{}, handlerBlocks: map[int]bool{}}
	e.buildBlockTryIndex()
	e.emitBlock(0, 0, 0)
	src := strings.Join(e.lines, "\n")
	closeIdx := strings.Index(src, "} catch")
	gotoIdx := strings.Index(src, "goto block_1;")
	if closeIdx < 0 || gotoIdx < 0 || gotoIdx > closeIdx {
		t.Fatalf("outside successor escaped try boundary handling:\n%s", src)
	}
}

// TestCatchClause pins that the catch binding follows the handler's
// needs_stacktrace flag rather than being hardcoded. A source-level `catch (e)`
// clears the flag; `catch (e, s)` sets it. The previous emitter always printed
// `catch (e, st)` and so mis-rendered every single-binding catch, including
// compare_sample's AntiInlineTools.safeDivide.
func TestCatchClause(t *testing.T) {
	noTrace := TryRegionEntry{Handler: ExceptionHandlerEntry{NeedsStacktrace: false}}
	if got := noTrace.CatchClause(); got != "catch (e)" {
		t.Errorf("needs_stacktrace=false -> %q, want %q", got, "catch (e)")
	}
	withTrace := TryRegionEntry{Handler: ExceptionHandlerEntry{NeedsStacktrace: true}}
	if got := withTrace.CatchClause(); got != "catch (e, st)" {
		t.Errorf("needs_stacktrace=true -> %q, want %q", got, "catch (e, st)")
	}
}

// TestTryCatchPcTryPointsAndTypedOnClauses replays a Dart AOT try/catch with
// exact PcTryPoints, LoadClassIdMayBeSmi, single-CID and CID-range `on T`
// checks, and catch-all handler (F-018).
func TestTryCatchPcTryPointsAndTypedOnClauses(t *testing.T) {
	fir := &FuncIR{
		Name:          "typedCatch",
		EntryVA:       0x1000,
		ReturnReg:     "x0",
		ArgRegs:       []string{"x1"},
		ArgRegIndices: []int{0},
		ThreadReg:     "x26",
		PoolReg:       "x27",
		StackReg:      "x15",
		NullReg:       "x22",
		ExceptionReg:  "x0",
		StackTraceReg: "x1",
		DartVersion:   "3.9.2",
		ClassNameForCID: func(cid int) string {
			switch cid {
			case 60:
				return "_Smi"
			case 2238:
				return "FormatException"
			case 2262:
				return "IndexError"
			case 2263:
				return "RangeError"
			}
			return ""
		},
		ClassRangeTypeForCID: func(lo, hi int) string {
			if lo == 2262 && hi == 2263 {
				return "RangeError"
			}
			return ""
		},
		ExceptionHandlers: []ExceptionHandlerEntry{
			{PCOffset: 0x20, OuterTryIndex: -1, HasCatchAll: true, HandlerVA: 0x1020},
		},
		PcTryPoints: []PcTryPoint{
			// Return PC of `bl int.parse` at 0x1004 is 0x1008 (mid-block in block 0!).
			{ReturnVA: 0x1008, TryIndex: 0},
		},
		Blocks: []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpOther, Src: "mov x1, x1"},
					{Addr: 0x1004, Op: OpCall, Target: "0x9000", Src: "bl 0x9000"},
					{Addr: 0x1008, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Handler block 1 @0x1020: SP restore, local spill, LoadClassIdMayBeSmi
			{
				ID: 1, StartVA: 0x1020,
				Instrs: []Instr{
					{Addr: 0x1020, Op: OpOther, Src: "sub x15, x29, #0x40"},
					{Addr: 0x1024, Op: OpOther, Src: "stur x0, [x29,#-32]"},
					{Addr: 0x1028, Op: OpOther, Src: "mov x2, #0x3c"},
					{Addr: 0x102c, Op: OpBranch, CondKind: "bittest0", CondReg: "w0", CondBit: 0, Target: "0x1038"},
				},
				Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				ID: 2, StartVA: 0x1030,
				Instrs: []Instr{
					{Addr: 0x1030, Op: OpOther, Src: "ldur x2, [x0,#-1]"},
					{Addr: 0x1034, Op: OpOther, Src: "ubfx x2, x2, #12, #20"},
				},
				Succs: []Succ{{BlockID: 3}},
			},
			{
				ID: 3, StartVA: 0x1038,
				Instrs: []Instr{
					{Addr: 0x1038, Op: OpOther, Src: "cmp x2, #0x8be"},
					{Addr: 0x103c, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x1048"},
				},
				Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 4, Cond: "F"}},
			},
			{
				ID: 4, StartVA: 0x1040,
				Instrs: []Instr{
					{Addr: 0x1040, Op: OpOther, Src: "mov x0, #0xfffffffffffffffe"},
					{Addr: 0x1044, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				ID: 5, StartVA: 0x1048,
				Instrs: []Instr{
					{Addr: 0x1048, Op: OpOther, Src: "sub x2, x2, #0x8d6"},
					{Addr: 0x104c, Op: OpOther, Src: "cmp x2, #0x1"},
					{Addr: 0x1050, Op: OpBranch, CondKind: "cmp", CondCode: "hi", Target: "0x1060"},
				},
				Succs: []Succ{{BlockID: 7, Cond: "T"}, {BlockID: 6, Cond: "F"}},
			},
			{
				ID: 6, StartVA: 0x1054,
				Instrs: []Instr{
					{Addr: 0x1054, Op: OpOther, Src: "ldur x0, [x0,#23]"},
					{Addr: 0x1058, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				ID: 7, StartVA: 0x1060,
				Instrs: []Instr{
					{Addr: 0x1060, Op: OpOther, Src: "mov x0, #0xfffffffffffffffc"},
					{Addr: 0x1064, Op: OpReturn, Src: "ret x30"},
				},
			},
		},
	}
	syms := func(va uint64) (string, bool) {
		if va == 0x9000 {
			return "int.parse", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, nil)
	src := art.Source
	for _, want := range []string{
		"try {",
		"return int.parse(",
		"} on FormatException catch (e) {",
		"return -2;",
		"} on RangeError catch (e) {",
		"return e.f23;",
		"} catch (e) {",
		"return -4;",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in:\n%s", want, src)
		}
	}
	if art.Stats.OrphanBlocks != 0 {
		t.Errorf("expected 0 orphan blocks, got %d:\n%s", art.Stats.OrphanBlocks, src)
	}
	if vs := ValidateSource(src); len(vs) > 0 {
		t.Errorf("ValidateSource violations: %v\n%s", vs, src)
	}
	v := VerifyCFG(fir, art)
	if v.MismatchedEdges != 0 || v.CoveragePct < 99.9 {
		t.Errorf("VerifyCFG mismatch: %s (mismatchedEdges=%d)\n%s", v.Summary(), v.MismatchedEdges, src)
	}
}

// TestTryCatchElidesImplicitRethrowWhenNoCatchAll verifies that when
// HasCatchAll is false and the handler's fallthrough block is only a
// compiler-generated ReThrow(), no spurious bare `catch (e)` clause is emitted.
func TestTryCatchElidesImplicitRethrowWhenNoCatchAll(t *testing.T) {
	fir := &FuncIR{
		Name:          "onlyFormatCatch",
		EntryVA:       0x2000,
		ReturnReg:     "x0",
		ThreadReg:     "x26",
		PoolReg:       "x27",
		StackReg:      "x15",
		NullReg:       "x22",
		ExceptionReg:  "x0",
		StackTraceReg: "x1",
		DartVersion:   "3.9.2",
		ClassNameForCID: func(cid int) string {
			if cid == 2238 {
				return "FormatException"
			}
			return ""
		},
		ExceptionHandlers: []ExceptionHandlerEntry{
			{PCOffset: 0x20, OuterTryIndex: -1, HasCatchAll: false, HandlerVA: 0x2020},
		},
		PcTryPoints: []PcTryPoint{
			{ReturnVA: 0x2004, TryIndex: 0},
		},
		Blocks: []Block{
			{
				ID: 0, StartVA: 0x2000,
				Instrs: []Instr{
					{Addr: 0x2000, Op: OpCall, Target: "0x9000", Src: "bl 0x9000"},
					{Addr: 0x2004, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				ID: 1, StartVA: 0x2020,
				Instrs: []Instr{
					{Addr: 0x2020, Op: OpOther, Src: "ldur x2, [x0,#-1]"},
					{Addr: 0x2024, Op: OpOther, Src: "ubfx x2, x2, #12, #20"},
					{Addr: 0x2028, Op: OpOther, Src: "cmp x2, #0x8be"},
					{Addr: 0x202c, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x2040"},
				},
				Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				ID: 2, StartVA: 0x2030,
				Instrs: []Instr{
					{Addr: 0x2030, Op: OpOther, Src: "mov x0, #0x0"},
					{Addr: 0x2034, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				ID: 3, StartVA: 0x2040,
				Instrs: []Instr{
					{Addr: 0x2040, Op: OpCall, Target: "0x9004", Src: "bl 0x9004"},
					{Addr: 0x2044, Op: OpOther, Src: "brk #0x0"},
				},
			},
		},
	}
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x9000:
			return "int.parse", true
		case 0x9004:
			return "ReThrow", true
		}
		return "", false
	}
	art := EmitPseudocode(fir, syms, nil)
	src := art.Source
	if !strings.Contains(src, "} on FormatException catch (e) {") {
		t.Errorf("missing on FormatException clause:\n%s", src)
	}
	if strings.Contains(src, "} catch (e)") || strings.Contains(src, "ReThrow") {
		t.Errorf("implicit compiler ReThrow should be elided when HasCatchAll=false:\n%s", src)
	}
	if art.Stats.OrphanBlocks != 0 {
		t.Errorf("expected 0 orphan blocks, got %d:\n%s", art.Stats.OrphanBlocks, src)
	}
}

// TestTryCatchPostTryContinuationNotSwallowedAndNestedOuterTryNotOrphaned pins
// that a post-try join block is emitted AFTER `} catch ... }` (not swallowed
// inside the catch arm) and that an inner try's continuation in an outer try
// is emitted inside the outer try rather than orphaned.
func TestTryCatchPostTryContinuationNotSwallowedAndNestedOuterTryNotOrphaned(t *testing.T) {
	fir := &FuncIR{
		Name:          "nestedContinuations",
		EntryVA:       0x3000,
		ReturnReg:     "x0",
		ThreadReg:     "x26",
		PoolReg:       "x27",
		StackReg:      "x15",
		NullReg:       "x22",
		ExceptionReg:  "x0",
		StackTraceReg: "x1",
		DartVersion:   "3.9.2",
		ExceptionHandlers: []ExceptionHandlerEntry{
			{PCOffset: 0x40, OuterTryIndex: -1, HasCatchAll: true, HandlerVA: 0x3040},
			{PCOffset: 0x30, OuterTryIndex: 0, HasCatchAll: true, HandlerVA: 0x3030},
		},
		PcTryPoints: []PcTryPoint{
			{ReturnVA: 0x3004, TryIndex: 1}, // inner call in block 0
			{ReturnVA: 0x3014, TryIndex: 0}, // outer continuation call in block 1
		},
		Blocks: []Block{
			// Block 0: inner try #1 calls innerWork(), then jumps to block 1 (outer try #0).
			{
				ID: 0, StartVA: 0x3000,
				Instrs: []Instr{
					{Addr: 0x3000, Op: OpCall, Target: "0x9100", Src: "bl 0x9100"},
					{Addr: 0x3004, Op: OpJump, Target: "0x3010", Src: "b 0x3010"},
				},
				Succs: []Succ{{BlockID: 1}},
			},
			// Block 1: outer try #0 continuation after inner try, exits to block 2 (post-outer).
			{
				ID: 1, StartVA: 0x3010,
				Instrs: []Instr{
					{Addr: 0x3010, Op: OpCall, Target: "0x9200", Src: "bl 0x9200"},
					{Addr: 0x3014, Op: OpJump, Target: "0x3020", Src: "b 0x3020"},
				},
				Succs: []Succ{{BlockID: 2}},
			},
			// Block 2: post-outer-try continuation.
			{
				ID: 2, StartVA: 0x3020,
				Instrs: []Instr{
					{Addr: 0x3020, Op: OpCall, Target: "0x9300", Src: "bl 0x9300"},
					{Addr: 0x3024, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Block 3: inner catch #1 -> returns directly (so block 1 is ONLY exited from inner try!).
			{
				ID: 3, StartVA: 0x3030,
				Instrs: []Instr{
					{Addr: 0x3030, Op: OpOther, Src: "mov x0, #0x1"},
					{Addr: 0x3034, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Block 4: outer catch #0 -> also jumps to block 2 (post-outer join).
			{
				ID: 4, StartVA: 0x3040,
				Instrs: []Instr{
					{Addr: 0x3040, Op: OpCall, Target: "0x9400", Src: "bl 0x9400"},
					{Addr: 0x3044, Op: OpJump, Target: "0x3020", Src: "b 0x3020"},
				},
				Succs: []Succ{{BlockID: 2}},
			},
		},
	}
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x9100:
			return "innerWork", true
		case 0x9200:
			return "outerCont", true
		case 0x9300:
			return "afterAll", true
		case 0x9400:
			return "onOuterErr", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, nil)
	src := art.Source
	if art.Stats.OrphanBlocks != 0 {
		t.Fatalf("expected 0 orphans, got %d:\n%s", art.Stats.OrphanBlocks, src)
	}
	outerContIdx := strings.Index(src, "outerCont(")
	outerErrIdx := strings.Index(src, "onOuterErr(")
	afterAllIdx := strings.Index(src, "afterAll(")
	if outerContIdx < 0 || outerErrIdx < 0 || afterAllIdx < 0 {
		t.Fatalf("missing expected calls in:\n%s", src)
	}
	// outerCont must appear inside outer try (BEFORE outer catch's onOuterErr),
	// and afterAll must appear AFTER outer catch closes (AFTER onOuterErr).
	if !(outerContIdx < outerErrIdx && outerErrIdx < afterAllIdx) {
		t.Errorf("wrong nesting order (outerCont=%d, onOuterErr=%d, afterAll=%d):\n%s",
			outerContIdx, outerErrIdx, afterAllIdx, src)
	}
	if vs := ValidateSource(src); len(vs) > 0 {
		t.Errorf("ValidateSource violations: %v\n%s", vs, src)
	}
}

// TestTryCatchPreservesLiveLocalSpillAndDropsDeadStacktraceSpill verifies that:
//   - a catch-entry local spill of `e` read inside an `on T` clause is materialized
//     at the top of that clause body, while dead spills are omitted;
//   - when NeedsStacktrace == false, `st` is never emitted even if the handler
//     spills the stacktrace register;
//   - an empty HandledTypes slot does not shift later clauses onto the wrong type.
func TestTryCatchPreservesLiveLocalSpillAndDropsDeadStacktraceSpill(t *testing.T) {
	fir := &FuncIR{
		Name:          "liveSpillAndHandledSlots",
		EntryVA:       0x4000,
		FrameReg:      "x29",
		ReturnReg:     "x0",
		ThreadReg:     "x26",
		PoolReg:       "x27",
		StackReg:      "x15",
		NullReg:       "x22",
		ExceptionReg:  "x0",
		StackTraceReg: "x1",
		DartVersion:   "2.12.0",
		ClassNameForCID: func(cid int) string {
			switch cid {
			case 500:
				return "FormatException"
			case 501:
				return "StateError"
			}
			return ""
		},
		ExceptionHandlers: []ExceptionHandlerEntry{
			{
				PCOffset:        0x20,
				OuterTryIndex:   -1,
				NeedsStacktrace: false,
				HasCatchAll:     true,
				HandlerVA:       0x4020,
				// First slot unresolvable (""), second slot "StateError":
				// clause 0 must fall back to CID 500 (FormatException), NOT shift to StateError!
				HandledTypes: []string{"", "StateError", "dynamic"},
			},
		},
		PcTryPoints: []PcTryPoint{
			{ReturnVA: 0x4004, TryIndex: 0},
		},
		Blocks: []Block{
			{
				ID: 0, StartVA: 0x4000,
				Instrs: []Instr{
					{Addr: 0x4000, Op: OpCall, Target: "0x9100", Src: "bl 0x9100"},
					{Addr: 0x4004, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Handler entry: spills e -> [x29,#-40], spills unused st (x1) -> [x29,#-48], checks cid==500.
			{
				ID: 1, StartVA: 0x4020,
				Instrs: []Instr{
					{Addr: 0x4020, Op: OpOther, Src: "sub x15, x29, #0x40"},
					{Addr: 0x4024, Op: OpOther, Src: "stur x0, [x29,#-40]"},
					{Addr: 0x4028, Op: OpOther, Src: "stur x1, [x29,#-48]"},
					{Addr: 0x402c, Op: OpOther, Src: "ldurh w2, [x0,#1]"},
					{Addr: 0x4034, Op: OpOther, Src: "cmp x2, #0x1f4"},
					{Addr: 0x4038, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x4050"},
				},
				Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			// FormatException arm: reads local_m40 (must preserve `local_m40 = e;`).
			{
				ID: 2, StartVA: 0x4040,
				Instrs: []Instr{
					{Addr: 0x4040, Op: OpOther, Src: "ldur x0, [x29,#-40]"},
					{Addr: 0x4044, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Second check: cid == 501 (StateError).
			{
				ID: 3, StartVA: 0x4050,
				Instrs: []Instr{
					{Addr: 0x4050, Op: OpOther, Src: "cmp x2, #0x1f5"},
					{Addr: 0x4054, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x4070"},
				},
				Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 4, Cond: "F"}},
			},
			// StateError arm: does NOT read local_m40 (must NOT emit dead `local_m40 = e;`).
			{
				ID: 4, StartVA: 0x4060,
				Instrs: []Instr{
					{Addr: 0x4060, Op: OpOther, Src: "mov x0, #0x7"},
					{Addr: 0x4064, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Catch-all arm.
			{
				ID: 5, StartVA: 0x4070,
				Instrs: []Instr{
					{Addr: 0x4070, Op: OpOther, Src: "mov x0, #0x9"},
					{Addr: 0x4074, Op: OpReturn, Src: "ret x30"},
				},
			},
		},
	}
	syms := func(va uint64) (string, bool) {
		if va == 0x9100 {
			return "work", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, nil)
	src := art.Source
	if !strings.Contains(src, "} on FormatException catch (e) {") {
		t.Errorf("clause 0 shifted or missing FormatException:\n%s", src)
	}
	if !strings.Contains(src, "} on StateError catch (e) {") {
		t.Errorf("clause 1 missing StateError:\n%s", src)
	}
	if !strings.Contains(src, "local_m40 = e;") {
		t.Errorf("live local_m40 = e; spill was dropped:\n%s", src)
	}
	if strings.Contains(src, "local_m48") || strings.Contains(src, " st;") || strings.Contains(src, ", st)") {
		t.Errorf("dead stacktrace spill leaked when NeedsStacktrace=false:\n%s", src)
	}
}

// TestTryCatchBackwardPropagationAndUntriedGuard verifies that a pure decision
// split whose both arms enter try #0 is pulled inside try #0 (so `try {` wraps
// the whole `if`), while a preceding block with an untried call (TryIndex=-1)
// stays outside try #0.
func TestTryCatchBackwardPropagationAndUntriedGuard(t *testing.T) {
	fir := &FuncIR{
		Name:          "branchInsideTry",
		EntryVA:       0x5000,
		FrameReg:      "x29",
		ReturnReg:     "x0",
		ArgRegs:       []string{"x1"},
		ArgRegIndices: []int{0},
		ThreadReg:     "x26",
		PoolReg:       "x27",
		StackReg:      "x15",
		NullReg:       "x22",
		ExceptionReg:  "x0",
		StackTraceReg: "x1",
		DartVersion:   "3.9.2",
		ExceptionHandlers: []ExceptionHandlerEntry{
			{PCOffset: 0x50, OuterTryIndex: -1, HasCatchAll: true, HandlerVA: 0x5050},
		},
		PcTryPoints: []PcTryPoint{
			{ReturnVA: 0x5004, TryIndex: -1}, // untried call in block 0
			{ReturnVA: 0x5024, TryIndex: 0},  // branch A in try #0
			{ReturnVA: 0x5034, TryIndex: 0},  // branch B in try #0
		},
		Blocks: []Block{
			// Block 0: untried call before try.
			{
				ID: 0, StartVA: 0x5000,
				Instrs: []Instr{
					{Addr: 0x5000, Op: OpCall, Target: "0x9000", Src: "bl 0x9000"},
					{Addr: 0x5004, Op: OpJump, Target: "0x5010", Src: "b 0x5010"},
				},
				Succs: []Succ{{BlockID: 1}},
			},
			// Block 1: pure `if` split whose both arms are in try #0.
			{
				ID: 1, StartVA: 0x5010,
				Instrs: []Instr{
					{Addr: 0x5010, Op: OpOther, Src: "cmp x0, #0x0"},
					{Addr: 0x5014, Op: OpBranch, CondKind: "cmp", CondCode: "eq", Target: "0x5030"},
				},
				Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				ID: 2, StartVA: 0x5020,
				Instrs: []Instr{
					{Addr: 0x5020, Op: OpCall, Target: "0x9100", Src: "bl 0x9100"},
					{Addr: 0x5024, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				ID: 3, StartVA: 0x5030,
				Instrs: []Instr{
					{Addr: 0x5030, Op: OpCall, Target: "0x9200", Src: "bl 0x9200"},
					{Addr: 0x5034, Op: OpReturn, Src: "ret x30"},
				},
			},
			{
				ID: 4, StartVA: 0x5050,
				Instrs: []Instr{
					{Addr: 0x5050, Op: OpOther, Src: "mov x0, #0x0"},
					{Addr: 0x5054, Op: OpReturn, Src: "ret x30"},
				},
			},
		},
	}
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x9000:
			return "beforeTry", true
		case 0x9100:
			return "armA", true
		case 0x9200:
			return "armB", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, nil)
	src := art.Source
	beforeIdx := strings.Index(src, "beforeTry(")
	tryIdx := strings.Index(src, "try {")
	ifIdx := strings.Index(src, "if (")
	if !(beforeIdx >= 0 && beforeIdx < tryIdx && tryIdx < ifIdx) {
		t.Errorf("expected beforeTry < try < if (before=%d, try=%d, if=%d):\n%s", beforeIdx, tryIdx, ifIdx, src)
	}
	if strings.Contains(src, "still in try") {
		t.Errorf("unexpected 'still in try' marker:\n%s", src)
	}
}

// TestTryCatchTwoBranchRangeThroughTrampolines verifies Dart <= 2.18 two-branch
// `< lo` / `> hi` CID range checks whose fallthrough edges pass through
// parallel-move trampoline blocks before joining at ReThrow().
func TestTryCatchTwoBranchRangeThroughTrampolines(t *testing.T) {
	fir := &FuncIR{
		Name:          "trampolineRange",
		EntryVA:       0x6000,
		FrameReg:      "x29",
		ReturnReg:     "x0",
		ThreadReg:     "x26",
		PoolReg:       "x27",
		StackReg:      "x15",
		NullReg:       "x22",
		ExceptionReg:  "x0",
		StackTraceReg: "x1",
		DartVersion:   "2.17.6",
		ClassRangeTypeForCID: func(lo, hi int) string {
			if lo == 100 && hi == 102 {
				return "ArgumentError"
			}
			return ""
		},
		ExceptionHandlers: []ExceptionHandlerEntry{
			{PCOffset: 0x20, OuterTryIndex: -1, HasCatchAll: false, HandlerVA: 0x6020},
		},
		PcTryPoints: []PcTryPoint{
			{ReturnVA: 0x6004, TryIndex: 0},
		},
		Blocks: []Block{
			{
				ID: 0, StartVA: 0x6000,
				Instrs: []Instr{
					{Addr: 0x6000, Op: OpCall, Target: "0x9100", Src: "bl 0x9100"},
					{Addr: 0x6004, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Handler: classId(e) < 100 -> tramp1 (block 3), else block 2.
			{
				ID: 1, StartVA: 0x6020,
				Instrs: []Instr{
					{Addr: 0x6020, Op: OpOther, Src: "ldurh w2, [x0,#1]"},
					{Addr: 0x6028, Op: OpOther, Src: "cmp x2, #100"},
					{Addr: 0x602c, Op: OpBranch, CondKind: "cmp", CondCode: "lt", Target: "0x6040"},
				},
				Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			// Second half: classId(e) > 102 -> tramp2 (block 4), else match (block 5).
			{
				ID: 2, StartVA: 0x6030,
				Instrs: []Instr{
					{Addr: 0x6030, Op: OpOther, Src: "cmp x2, #102"},
					{Addr: 0x6034, Op: OpBranch, CondKind: "cmp", CondCode: "gt", Target: "0x6050"},
				},
				Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 5, Cond: "F"}},
			},
			// Trampoline 1 -> block 6 (ReThrow).
			{
				ID: 3, StartVA: 0x6040,
				Instrs: []Instr{
					{Addr: 0x6040, Op: OpOther, Src: "mov x3, x0"},
					{Addr: 0x6044, Op: OpJump, Target: "0x6070", Src: "b 0x6070"},
				},
				Succs: []Succ{{BlockID: 6}},
			},
			// Trampoline 2 -> block 6 (ReThrow).
			{
				ID: 4, StartVA: 0x6050,
				Instrs: []Instr{
					{Addr: 0x6050, Op: OpOther, Src: "mov x3, x0"},
					{Addr: 0x6054, Op: OpJump, Target: "0x6070", Src: "b 0x6070"},
				},
				Succs: []Succ{{BlockID: 6}},
			},
			// Match arm: ArgumentError.
			{
				ID: 5, StartVA: 0x6060,
				Instrs: []Instr{
					{Addr: 0x6060, Op: OpOther, Src: "mov x0, #0x2"},
					{Addr: 0x6064, Op: OpReturn, Src: "ret x30"},
				},
			},
			// Implicit ReThrow block.
			{
				ID: 6, StartVA: 0x6070,
				Instrs: []Instr{
					{Addr: 0x6070, Op: OpCall, Target: "0x9999", Src: "bl 0x9999"},
					{Addr: 0x6074, Op: OpOther, Src: "brk #0x0"},
				},
			},
		},
	}
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x9100:
			return "work", true
		case 0x9999:
			return "ReThrow", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, nil)
	src := art.Source
	if !strings.Contains(src, "} on ArgumentError catch (e) {") {
		t.Errorf("trampoline two-branch range did not recover on ArgumentError:\n%s", src)
	}
	if strings.Contains(src, "ReThrow") {
		t.Errorf("implicit ReThrow after trampoline should be elided:\n%s", src)
	}
	if art.Stats.OrphanBlocks != 0 {
		t.Errorf("expected 0 orphans, got %d:\n%s", art.Stats.OrphanBlocks, src)
	}
}
