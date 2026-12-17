package decompiler

import (
	"strings"
	"testing"
)

func TestPre218AsyncContinuationInlining(t *testing.T) {
	const (
		allocCtxVA  = 0x9000
		newFutureVA = 0x9010
		thenWrapVA  = 0x9020
		errWrapVA   = 0x9030
		awaitHelpVA = 0x9040
		completeVA  = 0x9050
	)
	syms := func(va uint64) (string, bool) {
		switch va {
		case allocCtxVA:
			return "AllocateContext", true
		case newFutureVA:
			return "new _Future", true
		case thenWrapVA:
			return "_asyncThenWrapperHelper", true
		case errWrapVA:
			return "_asyncErrorWrapperHelper", true
		case awaitHelpVA:
			return "_awaitHelper", true
		case completeVA:
			return "_completeOnAsyncReturn", true
		}
		return "", false
	}

	contIR := &FuncIR{
		Name:                   "bwAwaitTry.:async_op",
		DartVersion:            "2.12.0",
		EntryVA:                0x2000,
		ThreadReg:              "x26",
		PoolReg:                "x27",
		NullReg:                "x22",
		FrameReg:               "x29",
		LinkReg:                "x30",
		StackReg:               "x15",
		ReturnReg:              "x0",
		IsClosure:              true,
		Pre218ContinuationKind: "async",
		Blocks: []Block{
			{
				ID:      0,
				StartVA: 0x2000,
				Instrs: []Instr{
					{Addr: 0x2000, Op: OpOther, Src: "str x1, [x15, #-8]!"},
					{Addr: 0x2004, Op: OpOther, Src: "str x2, [x15, #-8]!"},
					{Addr: 0x2008, Op: OpOther, Src: "str x3, [x15, #-8]!"},
					{Addr: 0x200c, Op: OpCall, Src: "bl 0x9040", Target: "0x9040"},
					{Addr: 0x2010, Op: OpOther, Src: "add x15, x15, #24"},
					{Addr: 0x2014, Op: OpOther, Src: "str x1, [x15, #-8]!"},
					{Addr: 0x2018, Op: OpOther, Src: "str x4, [x15, #-8]!"},
					{Addr: 0x201c, Op: OpOther, Src: "str x5, [x15, #-8]!"},
					{Addr: 0x2020, Op: OpCall, Src: "bl 0x9050", Target: "0x9050"},
					{Addr: 0x2024, Op: OpOther, Src: "add x15, x15, #24"},
					{Addr: 0x2028, Op: OpOther, Src: "mov x0, x22"},
					{Addr: 0x202c, Op: OpReturn, Src: "ret"},
				},
			},
		},
	}

	outerIR := &FuncIR{
		Name:                 "bwAwaitTry",
		DartVersion:          "2.12.0",
		EntryVA:              0x1000,
		ThreadReg:            "x26",
		PoolReg:              "x27",
		NullReg:              "x22",
		FrameReg:             "x29",
		LinkReg:              "x30",
		StackReg:             "x15",
		ReturnReg:            "x0",
		ArgRegs:              []string{"x0"},
		ArgRegIndices:        []int{0},
		ReturnType:           "Future<int>",
		IsAsync:              true,
		SuspendModifierKnown: true,
		Pre218ContinuationIR: contIR,
		Blocks: []Block{
			{
				ID:      0,
				StartVA: 0x1000,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpOther, Src: "stur x0, [x29, #-8]"},
					{Addr: 0x1004, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					{Addr: 0x1008, Op: OpOther, Src: "ldur x1, [x29, #-8]"},
					{Addr: 0x100c, Op: OpOther, Src: "stur x1, [x0, #0x27]"},
					{Addr: 0x1010, Op: OpCall, Src: "bl 0x9010", Target: "0x9010"},
					{Addr: 0x1014, Op: OpCall, Src: "bl 0x9020", Target: "0x9020"},
					{Addr: 0x1018, Op: OpCall, Src: "bl 0x9030", Target: "0x9030"},
					{Addr: 0x101c, Op: OpReturn, Src: "ret"},
				},
			},
		},
	}

	art := EmitPseudocode(outerIR, syms, nil)
	for _, want := range []string{
		"Future<int> bwAwaitTry(dynamic arg0) async {",
		"// pre-2.18 async body inlined from bwAwaitTry.:async_op (0x2000)",
		"await x1;",
		"return x4;",
	} {
		if !strings.Contains(art.Source, want) {
			t.Fatalf("expected %q in inlined pre-2.18 async output, got:\n%s", want, art.Source)
		}
	}
	for _, forbidden := range []string{"_asyncThenWrapperHelper", "_asyncErrorWrapperHelper", "_awaitHelper", "_completeOnAsyncReturn"} {
		if strings.Contains(art.Source, forbidden) {
			t.Fatalf("pre-2.18 async scaffolding %q should be replaced by inlined continuation body, got:\n%s", forbidden, art.Source)
		}
	}
	if !art.VisitedBlocks[0] {
		t.Fatalf("expected continuation CFG VisitedBlocks[0] to be recorded")
	}
	if art.Stats.TotalCalls != 2 {
		t.Fatalf("expected Stats.TotalCalls=2 from contArt (not outer wrapper's 4 + cont's 2), got %d", art.Stats.TotalCalls)
	}
	v := VerifyCFG(outerIR, art)
	if v.MismatchedBranches != 0 || v.MismatchedReturns != 0 {
		t.Fatalf("expected clean VerifyCFG on inlined pre-2.18 continuation, got %s", v.Summary())
	}
}

func TestPre218HelpersRegressions(t *testing.T) {
	t.Run("compactLines preserves multi-arg await call emitted by pre-2.18 linearizer", func(t *testing.T) {
		src := "dynamic f() async {\n  final t8 = _awaitHelper(dynamicCall(indirectTarget_x2, [t6]), ctx.f1, ctx.f2);\n  return null;\n}"
		got := compactLines(src, "async", true)
		if !strings.Contains(got, "await dynamicCall(indirectTarget_x2, [t6]);") {
			t.Fatalf("expected preserved await dynamicCall, got:\n%s", got)
		}
		if strings.Contains(got, "final dynamicCall = await") {
			t.Fatalf("LinearizeAsyncStmt corrupted await call:\n%s", got)
		}
	})

	t.Run("extractPre218CapturedParams rejects arg0 + arg1 and comment lines", func(t *testing.T) {
		lines := []string{
			"  // captured_9 = arg9;",
			"  ctx.captured_0 = arg0 + arg1;",
			"  ctx.captured_1 = arg1 + arg1;",
			"  ctx.captured_2 = arg2.toSigned(31) << 1;",
			"  ctx.captured_3 = arg3;",
		}
		got := extractPre218CapturedParams(lines)
		joined := strings.Join(got, ", ")
		want := "captured_1 = arg1, captured_2 = arg2, captured_3 = arg3"
		if joined != want {
			t.Fatalf("extractPre218CapturedParams = %q, want %q", joined, want)
		}
	})

	t.Run("sync* wrapper detection requires new _SyncIterable, not bare AllocateClosure", func(t *testing.T) {
		if isPre218WrapperBody([]string{"  return AllocateClosure();"}, "sync*") {
			t.Fatalf("bare AllocateClosure without new _SyncIterable must not match sync* wrapper")
		}
		if !isPre218WrapperBody([]string{"  return new _SyncIterable();"}, "sync*") {
			t.Fatalf("new _SyncIterable must match sync* wrapper")
		}
		if isPre218WrapperBody([]string{"  // new _SyncIterable"}, "sync*") {
			t.Fatalf("comment-only new _SyncIterable must not match sync* wrapper")
		}
	})

	t.Run("localTypeInference places // local types: after signature brace on closures", func(t *testing.T) {
		src := strings.Join([]string{
			"// closure declared in: outer",
			"dynamic f(int arg0) {",
			"  local_m8 = arg0;",
			"  return local_m8;",
			"}",
		}, "\n")
		got := localTypeInference(src, []string{"int"}, nil)
		lines := strings.Split(got, "\n")
		if len(lines) < 3 || lines[0] != "// closure declared in: outer" || lines[1] != "dynamic f(int arg0) {" || strings.TrimSpace(lines[2]) != "// local types: local_m8: int" {
			t.Fatalf("expected // local types: immediately inside function body, got:\n%s", got)
		}
	})
}
