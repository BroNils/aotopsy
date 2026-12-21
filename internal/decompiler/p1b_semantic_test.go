package decompiler

import (
	"strings"
	"testing"
)

func TestARM64DispatchAddImmediateAllForms(t *testing.T) {
	// SDK @3.12.2 assembler_arm64.cc:865-893:
	//   imm == 0         -> mov x30, x0
	//   shifted 12-bit   -> add x30, x0, #0x2, lsl #12
	//   16-bit LoadImm   -> mov x17, #0x18a2; add x30, x0, x17
	//   32-bit LoadImm   -> mov x17, #0x1234; movk x17, #0x1, lsl #16; add x30, x0, x17
	//   negative LoadImm -> movn x17, #0x0fff; add x30, x0, x17  (~0xfff = -4096 -> selector 0)
	const origin = 4096
	cases := []struct {
		name   string
		instrs []Instr
		want   int
	}{
		{
			name: "mov_zero_offset",
			instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x30, x0", DefRegs: []string{"x30"}},
				{Addr: 0x1004, Op: OpOther, Src: "ldr x30, [x21,x30,lsl #3]", DefRegs: []string{"x30"}},
				{Addr: 0x1008, Op: OpCall, Src: "blr x30", Target: "x30"},
			},
			want: origin,
		},
		{
			name: "add_lsl_12",
			instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "add x30, x0, #0x2, lsl #12", DefRegs: []string{"x30"}},
				{Addr: 0x1004, Op: OpOther, Src: "ldr x30, [x21,x30,lsl #3]", DefRegs: []string{"x30"}},
				{Addr: 0x1008, Op: OpCall, Src: "blr x30", Target: "x30"},
			},
			want: 0x2000 + origin,
		},
		{
			name: "mov_x17_imm",
			instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x17, #0x18a2", DefRegs: []string{"x17"}},
				{Addr: 0x1004, Op: OpOther, Src: "add x30, x0, x17", DefRegs: []string{"x30"}},
				{Addr: 0x1008, Op: OpOther, Src: "ldr x30, [x21,x30,lsl #3]", DefRegs: []string{"x30"}},
				{Addr: 0x100c, Op: OpCall, Src: "blr x30", Target: "x30"},
			},
			want: 0x18a2 + origin,
		},
		{
			name: "mov_movk_x17",
			instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x17, #0x1234", DefRegs: []string{"x17"}},
				{Addr: 0x1004, Op: OpOther, Src: "movk x17, #0x1, lsl #16", DefRegs: []string{"x17"}},
				{Addr: 0x1008, Op: OpOther, Src: "add x30, x0, x17", DefRegs: []string{"x30"}},
				{Addr: 0x100c, Op: OpOther, Src: "ldr x30, [x21,x30,lsl #3]", DefRegs: []string{"x30"}},
				{Addr: 0x1010, Op: OpCall, Src: "blr x30", Target: "x30"},
			},
			want: 0x11234 + origin,
		},
		{
			name: "movn_x17_negative",
			instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "movn x17, #0xfff", DefRegs: []string{"x17"}},
				{Addr: 0x1004, Op: OpOther, Src: "add x30, x0, x17", DefRegs: []string{"x30"}},
				{Addr: 0x1008, Op: OpOther, Src: "ldr x30, [x21,x30,lsl #3]", DefRegs: []string{"x30"}},
				{Addr: 0x100c, Op: OpCall, Src: "blr x30", Target: "x30"},
			},
			want: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fir := newFuncIR("test_"+tc.name, 0x1000)
			fir.DartVersion = "3.12.2"
			fir.LinkReg = "x30"
			fir.addBlock(Block{ID: 0, StartVA: 0x1000, IsTerm: true, Instrs: tc.instrs})
			annotateDispatchCalls(fir)
			call := fir.Blocks[0].Instrs[len(tc.instrs)-1]
			if !call.IsDispatchCall {
				t.Fatalf("expected IsDispatchCall=true")
			}
			if call.DispatchSelector != tc.want {
				t.Fatalf("DispatchSelector = %d, want %d", call.DispatchSelector, tc.want)
			}
		})
	}
}

func TestDispatchSelectorSemanticFormatting(t *testing.T) {
	fir := newFuncIR("callHashCode", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.LinkReg = "x30"
	fir.ArgRegs = []string{"x1"}
	fir.CallArgRegs = []string{"x1"}
	fir.ArgRegIndices = []int{0}
	fir.DispatchSelectorAt = func(sel, recvCID int) (DispatchSelectorInfo, bool) {
		if sel == 0x18a2+4096 {
			return DispatchSelectorInfo{Name: "hashCode", IsGetter: true}, true
		}
		return DispatchSelectorInfo{}, false
	}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "str x1, [x15]"},
			{Addr: 0x1004, Op: OpOther, Src: "mov x17, #0x18a2", DefRegs: []string{"x17"}},
			{Addr: 0x1008, Op: OpOther, Src: "add x30, x0, x17", DefRegs: []string{"x30"}},
			{Addr: 0x100c, Op: OpOther, Src: "ldr x30, [x21,x30,lsl #3]", DefRegs: []string{"x30"}},
			{Addr: 0x1010, Op: OpCall, Src: "blr x30", Target: "x30"},
			{Addr: 0x1014, Op: OpReturn, Src: "ret"},
		},
	})
	src := EmitPseudocode(fir, nil, nil).Source
	if !strings.Contains(src, "return arg0.hashCode;") {
		t.Fatalf("expected `return arg0.hashCode;`, got:\n%s", src)
	}
}

func TestDuplicateShortTailBlocksEliminatesGoto(t *testing.T) {
	// Diamond-of-diamonds where 3 arms all jump to a shared 2-instruction terminal
	// block (`mov x0, #0x2a; ret`). Pre-walk short-tail duplication must clone the
	// tiny return tail so no `goto block_N;` or `block_N:` label is emitted.
	fir := newFuncIR("multiExitTail", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.ArgRegs = []string{"x1", "x2"}
	fir.ArgRegIndices = []int{0, 1}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "cmp x1, #0"},
			{Addr: 0x1004, Op: OpBranch, Src: "b.eq 0x1020", CondKind: "cmp", CondCode: "eq"},
		},
		Succs: []Succ{{BlockID: 1, Cond: "F"}, {BlockID: 2, Cond: "T"}},
	})
	fir.addBlock(Block{
		ID: 1, StartVA: 0x1008,
		Instrs: []Instr{
			{Addr: 0x1008, Op: OpOther, Src: "cmp x2, #1"},
			{Addr: 0x100c, Op: OpBranch, Src: "b.eq 0x1040", CondKind: "cmp", CondCode: "eq"},
		},
		Succs: []Succ{{BlockID: 3, Cond: "F"}, {BlockID: 4, Cond: "T"}},
	})
	fir.addBlock(Block{
		ID: 2, StartVA: 0x1020,
		Instrs: []Instr{
			{Addr: 0x1020, Op: OpOther, Src: "cmp x2, #2"},
			{Addr: 0x1024, Op: OpBranch, Src: "b.eq 0x1040", CondKind: "cmp", CondCode: "eq"},
		},
		Succs: []Succ{{BlockID: 5, Cond: "F"}, {BlockID: 4, Cond: "T"}},
	})
	fir.addBlock(Block{
		ID: 3, StartVA: 0x1030, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1030, Op: OpOther, Src: "mov x0, #0x1", DefRegs: []string{"x0"}},
			{Addr: 0x1034, Op: OpReturn, Src: "ret"},
		},
	})
	fir.addBlock(Block{
		ID: 4, StartVA: 0x1040, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1040, Op: OpOther, Src: "mov x0, #0x2a", DefRegs: []string{"x0"}},
			{Addr: 0x1044, Op: OpReturn, Src: "ret"},
		},
	})
	fir.addBlock(Block{
		ID: 5, StartVA: 0x1050, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1050, Op: OpOther, Src: "mov x0, #0x2", DefRegs: []string{"x0"}},
			{Addr: 0x1054, Op: OpReturn, Src: "ret"},
		},
	})

	art := EmitPseudocode(fir, nil, nil)
	src := art.Source
	if strings.Contains(src, "goto ") {
		t.Fatalf("expected short-tail duplication to eliminate goto, got:\n%s", src)
	}
	if strings.Count(src, "return 42;") < 2 {
		t.Fatalf("expected duplicated `return 42;` in both branches, got:\n%s", src)
	}
	if v := VerifyCFG(fir, art); v.MismatchedEdges != 0 || v.MismatchedBranches != 0 {
		t.Fatalf("VerifyCFG failed after tail duplication: %+v", v)
	}
}

// D-F-03: EmitPseudocode restores the stack-parameter naming state it set on
// the caller's FuncIR. Tail duplication swaps in a copy mid-emission; the
// restore must still land on the caller's FuncIR, or a second emission of the
// same FuncIR (verify, funcdiff --body, inspect --dart) starts from stale
// state.
func TestEmitPseudocodeRestoresStackParamStateAfterTailDuplication(t *testing.T) {
	fir := newBoolTestARM64IR("stackParamTail")
	fir.DartVersion = "2.19.0"
	fir.FirstFramedParamOff = 16
	fir.HasFramedParamOff = true
	fir.KnownFixedParams = 1
	fir.ArgRegs = nil
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, Instrs: []Instr{
		{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
		{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
		{Op: OpOther, Src: "ldr x1, [x29, #16]", DefRegs: []string{"x1"}},
		{Op: OpOther, Src: "cmp x1, #0"},
		{Op: OpBranch, Src: "b.eq 0x1020", CondKind: "cmp", CondCode: "eq"},
	}, Succs: []Succ{{BlockID: 1, Cond: "F"}, {BlockID: 2, Cond: "T"}}})
	fir.addBlock(Block{ID: 1, StartVA: 0x1014, Instrs: []Instr{
		{Op: OpOther, Src: "cmp x1, #1"},
		{Op: OpBranch, Src: "b.eq 0x1040", CondKind: "cmp", CondCode: "eq"},
	}, Succs: []Succ{{BlockID: 3, Cond: "F"}, {BlockID: 4, Cond: "T"}}})
	fir.addBlock(Block{ID: 2, StartVA: 0x1020, Instrs: []Instr{
		{Op: OpOther, Src: "cmp x1, #2"},
		{Op: OpBranch, Src: "b.eq 0x1040", CondKind: "cmp", CondCode: "eq"},
	}, Succs: []Succ{{BlockID: 5, Cond: "F"}, {BlockID: 4, Cond: "T"}}})
	fir.addBlock(Block{ID: 3, StartVA: 0x1030, IsTerm: true, Instrs: []Instr{
		{Op: OpOther, Src: "mov x0, #0x1", DefRegs: []string{"x0"}}, {Op: OpReturn, Src: "ret"}}})
	fir.addBlock(Block{ID: 4, StartVA: 0x1040, IsTerm: true, Instrs: []Instr{
		{Op: OpOther, Src: "mov x0, #0x2a", DefRegs: []string{"x0"}}, {Op: OpReturn, Src: "ret"}}})
	fir.addBlock(Block{ID: 5, StartVA: 0x1050, IsTerm: true, Instrs: []Instr{
		{Op: OpOther, Src: "mov x0, #0x2", DefRegs: []string{"x0"}}, {Op: OpReturn, Src: "ret"}}})

	art := EmitPseudocode(fir, nil, nil)
	if art.VerifiedIR == nil {
		t.Fatalf("fixture no longer triggers tail duplication; the test does not exercise the swap:\n%s", art.Source)
	}
	if !strings.Contains(art.Source, "arg0") {
		t.Fatalf("fixture no longer names the stack parameter:\n%s", art.Source)
	}
	if fir.stackParamBase != "" || fir.stackParamSlots != nil {
		t.Fatalf("caller FuncIR kept emission state: stackParamBase=%q stackParamSlots=%v", fir.stackParamBase, fir.stackParamSlots)
	}
}

func TestFormatDispatchSelectorCallFailsClosedOnBadArityAndInvalidIdent(t *testing.T) {
	if _, ok := formatDispatchSelectorCall(DispatchSelectorInfo{Name: "[]"}, []string{"a"}); ok {
		t.Fatalf("expected [] with 1 arg to fail closed")
	}
	if _, ok := formatDispatchSelectorCall(DispatchSelectorInfo{Name: "=="}, []string{"a"}); ok {
		t.Fatalf("expected == with 1 arg to fail closed")
	}
	if _, ok := formatDispatchSelectorCall(DispatchSelectorInfo{Name: "+"}, []string{"a", "b", "c"}); ok {
		t.Fatalf("expected + with 3 args to fail closed")
	}
	if got, ok := formatDispatchSelectorCall(DispatchSelectorInfo{Name: "dyn:foo"}, []string{"a", "b"}); !ok || got != "a.foo(b)" {
		t.Fatalf("expected dyn:foo -> a.foo(b), got (%q, %v)", got, ok)
	}
	if _, ok := formatDispatchSelectorCall(DispatchSelectorInfo{Name: "bad:name"}, []string{"a"}); ok {
		t.Fatalf("expected non-identifier selector to fail closed")
	}
}

// D-F-02: operand texts arrive already rendered, so a compound operand must be
// parenthesised by Dart precedence or the printed expression computes
// something else (`a.*(b + c)` printed as `a * b + c`).
func TestFormatDispatchSelectorBinaryOperandPrecedence(t *testing.T) {
	cases := []struct {
		op   string
		args []string
		want string
	}{
		{"*", []string{"a", "b + c"}, "a * (b + c)"},
		{"-", []string{"a", "b - c"}, "a - (b - c)"},
		{"+", []string{"a", "x ?? y"}, "a + (x ?? y)"},
		{"==", []string{"a", "b == c"}, "a == (b == c)"},
		{"+", []string{"a", "b * c"}, "a + b * c"},
		{"*", []string{"a + b", "c"}, "(a + b) * c"},
		{"+", []string{"a * b", "c"}, "a * b + c"},
		{"-", []string{"a - b", "c"}, "a - b - c"},
		{"<<", []string{"a", "cond ? b : c"}, "a << (cond ? b : c)"},
		{"+", []string{"a.f7[0]", "t1.length"}, "a.f7[0] + t1.length"},
	}
	for _, tc := range cases {
		got, ok := formatDispatchSelectorCall(DispatchSelectorInfo{Name: tc.op}, tc.args)
		if !ok || got != tc.want {
			t.Errorf("%s %q: got (%q, %v), want %q", tc.op, tc.args, got, ok, tc.want)
		}
	}
}
