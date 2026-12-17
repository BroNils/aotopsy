package decompiler

import (
	"testing"

	"aotopsy/internal/decompiler/ir"
)

func TestAnnotateClassIDCondition(t *testing.T) {
	names := map[int]string{116: "_Uint8Array", 119: "_Uint8ArrayView", 94: "_Smi", 193: "BwRect", 194: "BwSquare", 195: "BwCircle"}
	f := &FuncIR{ClassNameForCID: func(cid int) string { return names[cid] }}
	x1 := ir.RawRegVar("x1", ir.ValType{})
	x2 := ir.RawRegVar("x2", ir.ValType{})
	arg0 := ir.ParamVar("arg0", ir.ValType{})
	localM8 := ir.LocalVar("local_m8", -8, ir.ValType{})
	localM16 := ir.LocalVar("local_m16", -16, ir.ValType{})
	mask64 := ir.HexConst(0xffffffffffffffff)
	mask32 := ir.HexConst(0xffffffff)
	rangeExpr := func(subj ir.Expr, lo, span int64, mask ir.Expr, op ir.BinOp) ir.Expr {
		sub := &ir.Binary{Op: ir.BinSub, L: subj, R: ir.IntConst(lo)}
		return &ir.Binary{
			Op: op,
			L:  &ir.Binary{Op: ir.BinBitAnd, L: sub, R: mask},
			R:  &ir.Binary{Op: ir.BinBitAnd, L: ir.IntConst(span), R: mask},
		}
	}
	arg0F75Masked := &ir.Binary{Op: ir.BinBitAnd, L: &ir.Field{Base: arg0, Name: "f75", Offset: 75}, R: mask32}
	x1F87Masked := &ir.Binary{Op: ir.BinBitAnd, L: &ir.Field{Base: x1, Name: "f87", Offset: 87}, R: mask32}

	for _, tc := range []struct {
		cmpCID   bool
		expr     ir.Expr
		in, want string
	}{
		// printed form and raw lifter form of the same unsigned range test
		{false, rangeExpr(ir.NewClassID(x1), 116, 3, mask64, ir.BinGt),
			"(classId(x1) - 116 & 0xffffffffffffffff) > (3 & 0xffffffffffffffff)",
			"(classId(x1) - 116 & 0xffffffffffffffff) > (3 & 0xffffffffffffffff) /* x1 outside cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		{false, rangeExpr(ir.NewClassID(x1), 116, 3, mask64, ir.BinLe),
			"(classId(x1) - 116 & 0xffffffffffffffff) <= (3 & 0xffffffffffffffff)",
			"(classId(x1) - 116 & 0xffffffffffffffff) <= (3 & 0xffffffffffffffff) /* x1 in cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		{false, rangeExpr(ir.NewClassID(x1), 116, 3, mask32, ir.BinGt),
			"((classId(x1) - 116) & 0xffffffff) > ((3) & 0xffffffff)",
			"((classId(x1) - 116) & 0xffffffff) > ((3) & 0xffffffff) /* x1 outside cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		// real 3.9.2 shape: operand is a field expression
		{false, rangeExpr(ir.NewClassID(arg0F75Masked), 116, 3, mask64, ir.BinGt),
			"(((classId((arg0.f75 & 0xffffffff)) - 116)) & 0xffffffffffffffff) > ((3) & 0xffffffffffffffff)",
			"(((classId((arg0.f75 & 0xffffffff)) - 116)) & 0xffffffffffffffff) > ((3) & 0xffffffffffffffff) /* arg0.f75 & 0xffffffff outside cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		// spilled classId in local_m8 when snapshotted at compare time
		{true, rangeExpr(localM8, 193, 1, mask64, ir.BinGt),
			"(local_m8 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff)",
			"(local_m8 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff) /* local_m8 outside cid 193..194: BwRect..BwSquare */"},
		{true, rangeExpr(localM8, 193, 2, mask64, ir.BinLe),
			"(local_m8 - 193 & 0xffffffffffffffff) <= (2 & 0xffffffffffffffff)",
			"(local_m8 - 193 & 0xffffffffffffffff) <= (2 & 0xffffffffffffffff) /* local_m8 in cid 193..195: BwRect..BwCircle */"},
		// non-classId local slot stays unannotated when cmpCID is false
		{false, rangeExpr(localM16, 193, 1, mask64, ir.BinGt),
			"(local_m16 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff)",
			"(local_m16 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff)"},
		{false, &ir.Binary{Op: ir.BinNe, L: ir.NewClassID(x1F87Masked), R: ir.IntConst(94)},
			"classId((x1.f87 & 0xffffffff)) != 94", "classId((x1.f87 & 0xffffffff)) != 94 /* cid 94 = _Smi */"},
		{false, &ir.Binary{Op: ir.BinEq, L: ir.NewClassID(x2), R: ir.IntConst(94)},
			"classId(x2) == 94", "classId(x2) == 94 /* cid 94 = _Smi */"},
		{false, &ir.Binary{Op: ir.BinNe, L: ir.NewClassID(x2), R: ir.IntConst(94)},
			"classId(x2) != 94", "classId(x2) != 94 /* cid 94 = _Smi */"},
		{false, &ir.Binary{Op: ir.BinLt, L: ir.NewClassID(arg0), R: ir.IntConst(94)},
			"classId(arg0) < 94", "classId(arg0) < 94 /* cid 94 = _Smi */"},
		{true, &ir.Binary{Op: ir.BinGe, L: localM8, R: ir.IntConst(193)},
			"local_m8 >= 193", "local_m8 >= 193 /* cid 193 = BwRect */"},
		{false, &ir.Binary{Op: ir.BinGe, L: localM8, R: ir.IntConst(193)},
			"local_m8 >= 193", "local_m8 >= 193"},
		// an end of the range has no known class: unchanged
		{false, &ir.Binary{Op: ir.BinEq, L: ir.NewClassID(x2), R: ir.IntConst(95)},
			"classId(x2) == 95", "classId(x2) == 95"},
		{false, rangeExpr(ir.NewClassID(x1), 116, 5, mask32, ir.BinGt),
			"(classId(x1) - 116 & 0xffffffff) > (5 & 0xffffffff)", "(classId(x1) - 116 & 0xffffffff) > (5 & 0xffffffff)"},
		{false, &ir.Binary{Op: ir.BinEq, L: x1, R: ir.NullConst()},
			"x1 == null", "x1 == null"},
	} {
		if got := annotateClassIDCondition(f, tc.cmpCID, tc.expr, tc.in); got != tc.want {
			t.Errorf("annotate(%v, %q)\n got %q\nwant %q", tc.cmpCID, tc.in, got, tc.want)
		}
	}
	if got := annotateClassIDCondition(&FuncIR{}, true, &ir.Binary{Op: ir.BinEq, L: ir.NewClassID(x2), R: ir.IntConst(94)}, "classId(x2) == 94"); got != "classId(x2) == 94" {
		t.Errorf("nil resolver changed the condition: %q", got)
	}
}

func TestAnnotateClassIDConditionIsTypeFolding(t *testing.T) {
	names := map[int]string{
		60: "_Smi@0150898", 61: "_Mint@0150898",
		184: "BwRCircle", 192: "BwRect", 193: "BwSquare", 194: "BwCircle",
	}
	ranges := map[[2]int]string{
		{60, 61}:   "int",
		{60, 60}:   "_Smi@0150898",
		{184, 184}: "BwRCircle",
		{192, 193}: "BwRect",
		{192, 194}: "BwShape",
	}
	f := &FuncIR{
		ClassNameForCID:      func(cid int) string { return names[cid] },
		ClassRangeTypeForCID: func(lo, hi int) string { return ranges[[2]int{lo, hi}] },
	}
	arg0 := ir.ParamVar("arg0", ir.ValType{})
	localM8 := ir.LocalVar("local_m8", -8, ir.ValType{})
	mask64 := ir.HexConst(0xffffffffffffffff)
	rangeExpr := func(subj ir.Expr, lo, span int64, op ir.BinOp) ir.Expr {
		sub := &ir.Binary{Op: ir.BinSub, L: subj, R: ir.IntConst(lo)}
		return &ir.Binary{
			Op: op,
			L:  &ir.Binary{Op: ir.BinBitAnd, L: sub, R: mask64},
			R:  &ir.Binary{Op: ir.BinBitAnd, L: ir.IntConst(span), R: mask64},
		}
	}
	for _, tc := range []struct {
		cmpCID bool
		expr   ir.Expr
		in     string
		want   string
	}{
		{false, rangeExpr(ir.NewClassID(arg0), 60, 1, ir.BinLe), "classId(arg0) - 60 <= 1", "arg0 is int"},
		{false, rangeExpr(ir.NewClassID(arg0), 60, 1, ir.BinGt), "classId(arg0) - 60 > 1", "arg0 is! int"},
		{false, rangeExpr(ir.NewClassID(arg0), 192, 1, ir.BinLe), "classId(arg0) - 192 <= 1", "arg0 is BwRect"},
		{false, rangeExpr(ir.NewClassID(arg0), 192, 2, ir.BinGt), "classId(arg0) - 192 > 2", "arg0 is! BwShape"},
		{false, &ir.Binary{Op: ir.BinEq, L: ir.NewClassID(arg0), R: ir.IntConst(184)}, "classId(arg0) == 184", "arg0 is BwRCircle"},
		{false, &ir.Binary{Op: ir.BinNe, L: ir.NewClassID(arg0), R: ir.IntConst(184)}, "classId(arg0) != 184", "arg0 is! BwRCircle"},
		// Private VM class `_Smi@0150898` must NOT fold to `arg0 is _Smi@0150898`.
		{false, &ir.Binary{Op: ir.BinEq, L: ir.NewClassID(arg0), R: ir.IntConst(60)}, "classId(arg0) == 60", "classId(arg0) == 60 /* cid 60 = _Smi@0150898 */"},
		// Spilled integer classId in local_m8 must NOT fold to `local_m8 is BwRect`.
		{true, rangeExpr(localM8, 192, 1, ir.BinLe), "local_m8 - 192 <= 1", "local_m8 - 192 <= 1 /* local_m8 in cid 192..193: BwRect..BwSquare */"},
		// Signed subtraction comparison (no unsigned flag or 32/64-bit word mask) must NOT fold.
		{false, &ir.Binary{Op: ir.BinLe, L: &ir.Binary{Op: ir.BinSub, L: ir.NewClassID(arg0), R: ir.IntConst(60)}, R: ir.IntConst(1)}, "classId(arg0) - 60 <= 1", "classId(arg0) - 60 <= 1"},
		// Narrow bitmask `& 0xff` is NOT a 32/64-bit unsigned range test.
		{false, &ir.Binary{Op: ir.BinLe,
			L: &ir.Binary{Op: ir.BinBitAnd, L: &ir.Binary{Op: ir.BinSub, L: ir.NewClassID(arg0), R: ir.IntConst(60)}, R: ir.HexConst(0xff)},
			R: &ir.Binary{Op: ir.BinBitAnd, L: ir.IntConst(1), R: ir.HexConst(0xff)}},
			"(classId(arg0) - 60 & 0xff) <= (1 & 0xff)", "(classId(arg0) - 60 & 0xff) <= (1 & 0xff)"},
	} {
		if got := annotateClassIDCondition(f, tc.cmpCID, tc.expr, tc.in); got != tc.want {
			t.Errorf("annotate(%v, %q)\n got %q\nwant %q", tc.cmpCID, tc.in, got, tc.want)
		}
	}
	// Mixin application names (`A&B`) must not fold as public Dart types.
	fMixin := &FuncIR{ClassRangeTypeForCID: func(lo, hi int) string { return "ListMixin&Object" }}
	if got := annotateClassIDCondition(fMixin, false, &ir.Binary{Op: ir.BinEq, L: ir.NewClassID(arg0), R: ir.IntConst(184)}, "classId(arg0) == 184"); got != "classId(arg0) == 184" {
		t.Errorf("mixin name folded: %q", got)
	}
	// Compound subject `(a) + (b)` starts with `(` and ends with `)` but is NOT parenthesised as a whole.
	if got := formatIsTypeExpr("(a) + (b)", false, "int"); got != "((a) + (b)) is int" {
		t.Errorf("formatIsTypeExpr((a) + (b)) = %q, want %q", got, "((a) + (b)) is int")
	}
	// Overflow span (`lo=10, span=MaxInt64`) must not wrap negative and call resolvers.
	overflowCalled := false
	fOver := &FuncIR{
		ClassRangeTypeForCID: func(lo, hi int) string { overflowCalled = true; return "Bad" },
		ClassNameForCID:      func(cid int) string { overflowCalled = true; return "Bad" },
	}
	gotOver := annotateClassIDCondition(fOver, false, rangeExpr(ir.NewClassID(arg0), 10, 1<<63-1, ir.BinLe), "overflow")
	if overflowCalled || gotOver != "overflow" {
		t.Errorf("int64 overflow CID span was not rejected: called=%v got=%q", overflowCalled, gotOver)
	}
}

func TestUntagClassIDExpr(t *testing.T) {
	arg0 := ir.ParamVar("arg0", ir.ValType{})
	cidArg0 := ir.NewClassID(arg0)
	a := ir.TempVar("a", ir.ValType{})
	b := ir.TempVar("b", ir.ValType{})
	x := ir.TempVar("x", ir.ValType{})
	for _, tc := range []struct {
		in   ir.Expr
		want string
		ok   bool
	}{
		{&ir.Binary{Op: ir.BinShl, L: cidArg0, R: ir.IntConst(1)}, "classId(arg0)", true},
		{&ir.Binary{Op: ir.BinAdd, L: cidArg0, R: cidArg0}, "classId(arg0)", true},
		{&ir.Unary{Op: ir.UnToSigned, Bits: 32, X: &ir.Binary{Op: ir.BinAdd, L: cidArg0, R: cidArg0}}, "classId(arg0)", true},
		{&ir.Binary{Op: ir.BinBitAnd, L: &ir.Binary{Op: ir.BinShl, L: cidArg0, R: ir.IntConst(1)}, R: ir.HexConst(0xffffffff)}, "classId(arg0)", true},
		{&ir.Binary{Op: ir.BinAdd, L: ir.NewClassID(a), R: ir.NewClassID(b)}, "", false},
		{&ir.Binary{Op: ir.BinAdd, L: x, R: x}, "", false},
	} {
		got, ok := ir.UntagClassID(tc.in)
		gotStr := ""
		if ok {
			gotStr = ir.Render(got)
		}
		if ok != tc.ok || gotStr != tc.want {
			t.Errorf("UntagClassID(%q) = (%q, %v), want (%q, %v)", ir.Render(tc.in), gotStr, ok, tc.want, tc.ok)
		}
	}
}

func TestSpilledClassIDSoundnessAndEndToEnd(t *testing.T) {
	names := map[int]string{94: "_Smi", 193: "BwRect", 194: "BwSquare"}
	nameOf := func(cid int) string { return names[cid] }

	// 1. Positive end-to-end: spill classId(rdi) to [rbp-0x8], reload, lea [rax-193], cmp 1 -> annotated!
	pos := &FuncIR{
		Name:            "spilledRangeOK",
		DartVersion:     "3.13.0",
		FrameReg:        "rbp",
		StackReg:        "rsp",
		ReturnReg:       "rax",
		ClassNameForCID: nameOf,
		Blocks: []Block{
			{
				ID: 0,
				Instrs: []Instr{
					{Op: OpOther, Src: "mov eax, [rdi-0x1]", DefRegs: []string{"rax"}},
					{Op: OpOther, Src: "shr eax, 0xc", DefRegs: []string{"rax"}},
					{Op: OpOther, Src: "mov [rbp-0x8], rax"},
					{Op: OpOther, Src: "mov rcx, [rbp-0x8]", DefRegs: []string{"rcx"}},
					{Op: OpOther, Src: "lea rdx, [rcx-0xc1]", DefRegs: []string{"rdx"}},
					{Op: OpOther, Src: "cmp rdx, 0x1"},
					{Op: OpBranch, Src: "ja 0x1020", CondKind: "cmp", CondCode: "hi"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{ID: 1, IsTerm: true, Instrs: []Instr{{Op: OpOther, Src: "mov rax, 0x1", DefRegs: []string{"rax"}}, {Op: OpReturn, Src: "ret"}}},
			{ID: 2, IsTerm: true, Instrs: []Instr{{Op: OpOther, Src: "mov rax, 0x2", DefRegs: []string{"rax"}}, {Op: OpReturn, Src: "ret"}}},
		},
	}
	gotPos := EmitPseudocode(pos, nil, nil).Source
	wantIn(t, "spilled classId range", gotPos, "/* local_m8 outside cid 193..194: BwRect..BwSquare */")

	// 2. Soundness: local_m8 holds an integer loaded into rcx BEFORE [rbp-0x8] is reused for classId(rdi);
	// comparing rcx against 94 must NOT fabricate `/* cid 94 = _Smi */`.
	reuse := &FuncIR{
		Name:            "spillReuseNoFalseAnnotation",
		DartVersion:     "3.13.0",
		FrameReg:        "rbp",
		StackReg:        "rsp",
		ReturnReg:       "rax",
		ClassNameForCID: nameOf,
		Blocks: []Block{
			{
				ID: 0,
				Instrs: []Instr{
					{Op: OpOther, Src: "mov rcx, [rbp-0x8]", DefRegs: []string{"rcx"}},
					{Op: OpOther, Src: "mov eax, [rdi-0x1]", DefRegs: []string{"rax"}},
					{Op: OpOther, Src: "shr eax, 0xc", DefRegs: []string{"rax"}},
					{Op: OpOther, Src: "mov [rbp-0x8], rax"},
					{Op: OpOther, Src: "cmp rcx, 0x5e"},
					{Op: OpBranch, Src: "je 0x1020", CondKind: "cmp", CondCode: "eq"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{ID: 1, IsTerm: true, Instrs: []Instr{{Op: OpOther, Src: "mov rax, 0x1", DefRegs: []string{"rax"}}, {Op: OpReturn, Src: "ret"}}},
			{ID: 2, IsTerm: true, Instrs: []Instr{{Op: OpOther, Src: "mov rax, 0x2", DefRegs: []string{"rax"}}, {Op: OpReturn, Src: "ret"}}},
		},
	}
	gotReuse := EmitPseudocode(reuse, nil, nil).Source
	if gotReuse == "" || containsAny(gotReuse, "cid 94", "_Smi") {
		t.Fatalf("spill-slot reuse fabricated false classId annotation:\n%s", gotReuse)
	}

	// 3. Soundness: overwrite [rbp-0x8] with classId BETWEEN cmp and branch must NOT taint the prior compare.
	between := &FuncIR{
		Name:            "overwriteAfterCmpNoFalseAnnotation",
		DartVersion:     "3.13.0",
		FrameReg:        "rbp",
		StackReg:        "rsp",
		ReturnReg:       "rax",
		ClassNameForCID: nameOf,
		Blocks: []Block{
			{
				ID: 0,
				Instrs: []Instr{
					{Op: OpOther, Src: "mov eax, [rdi-0x1]", DefRegs: []string{"rax"}},
					{Op: OpOther, Src: "shr eax, 0xc", DefRegs: []string{"rax"}},
					{Op: OpOther, Src: "mov rcx, [rbp-0x8]", DefRegs: []string{"rcx"}},
					{Op: OpOther, Src: "cmp rcx, 0x5e"},
					{Op: OpOther, Src: "mov [rbp-0x8], rax"},
					{Op: OpBranch, Src: "je 0x1020", CondKind: "cmp", CondCode: "eq"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{ID: 1, IsTerm: true, Instrs: []Instr{{Op: OpOther, Src: "mov rax, 0x1", DefRegs: []string{"rax"}}, {Op: OpReturn, Src: "ret"}}},
			{ID: 2, IsTerm: true, Instrs: []Instr{{Op: OpOther, Src: "mov rax, 0x2", DefRegs: []string{"rax"}}, {Op: OpReturn, Src: "ret"}}},
		},
	}
	gotBetween := EmitPseudocode(between, nil, nil).Source
	if containsAny(gotBetween, "cid 94", "_Smi") {
		t.Fatalf("post-cmp overwrite fabricated false classId annotation:\n%s", gotBetween)
	}

	// 4. Stable classId(arg0) forwards across reload while unstable classId(rdi) stays local_m8.
	stable := &FuncIR{
		Name:                "stableVsUnstableClassID",
		DartVersion:         "3.13.0",
		FrameReg:            "rbp",
		StackReg:            "rsp",
		ReturnReg:           "rax",
		FirstFramedParamOff: 16,
		HasFramedParamOff:   true,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "push rbp", DefRegs: []string{"rsp"}},
				{Op: OpOther, Src: "mov rbp, rsp", DefRegs: []string{"rbp"}},
				{Op: OpOther, Src: "mov rcx, [rbp+0x10]", DefRegs: []string{"rcx"}},
				{Op: OpOther, Src: "mov eax, [rcx-0x1]", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "shr eax, 0xc", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "mov [rbp-0x8], rax"},
				{Op: OpOther, Src: "mov rax, [rbp-0x8]", DefRegs: []string{"rax"}},
				{Op: OpReturn, Src: "ret", DefRegs: []string{"rsp"}},
			},
		}},
	}
	gotStable := EmitPseudocode(stable, nil, nil).Source
	wantIn(t, "stable classId(arg0)", gotStable, "return classId(arg0);")

	// 5. Shift-right untagging (sar #1) and ARM64 sbfx width boundary (21 vs 20).
	sarUntag := &FuncIR{
		Name:        "sarUntagClassID",
		DartVersion: "2.15.0",
		FrameReg:    "rbp",
		ReturnReg:   "rax",
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "movzxw eax, [rdi+0x1]", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "add eax, eax", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "movsxd rax, eax", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "sar rax, 0x1", DefRegs: []string{"rax"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	wantIn(t, "sar #1 untag", EmitPseudocode(sarUntag, nil, nil).Source, "return classId(rdi);")

	sbfx21 := &FuncIR{
		Name:        "sbfx21Untag",
		DartVersion: "2.19.0",
		FrameReg:    "x29",
		ReturnReg:   "x0",
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldur x1, [x2, #-1]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ubfx x1, x1, #12, #20", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "lsl x1, x1, #1", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "sbfx x0, x1, #1, #21", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	wantIn(t, "sbfx width 21 untags", EmitPseudocode(sbfx21, nil, nil).Source, "return classId(x2);")

	sbfx20 := &FuncIR{
		Name:        "sbfx20NoUntag",
		DartVersion: "2.19.0",
		FrameReg:    "x29",
		ReturnReg:   "x0",
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldur x1, [x2, #-1]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ubfx x1, x1, #12, #20", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "lsl x1, x1, #1", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "sbfx x0, x1, #1, #20", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	got20 := EmitPseudocode(sbfx20, nil, nil).Source
	if containsAny(got20, "return classId(x2);") {
		t.Fatalf("sbfx width 20 (signed 20-bit loses MSB of 20-bit CID) must not fold to plain classId:\n%s", got20)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && indexString(s, sub) >= 0 {
			return true
		}
	}
	return false
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestTruncateRegExprDropsMeaninglessMasks(t *testing.T) {
	x := ir.TempVar("x", ir.ValType{})
	a := ir.TempVar("a", ir.ValType{})
	b := ir.TempVar("b", ir.ValType{})
	arg0 := ir.ParamVar("arg0", ir.ValType{})
	for _, tc := range []struct {
		in    ir.Expr
		width uint
		want  string
	}{
		{ir.StringConst(`"abc"`), 32, `"abc"`},
		{ir.NullConst(), 32, "null"},
		{ir.BoolConst(true), 32, "true"},
		{&ir.Binary{Op: ir.BinBitAnd, L: x, R: ir.HexConst(0xffffffff)}, 32, "x & 0xffffffff"},          // already masked: identity
		{&ir.Binary{Op: ir.BinBitAnd, L: x, R: ir.HexConst(0xff)}, 32, "x & 0xff"},                      // narrower mask is within
		{&ir.Binary{Op: ir.BinBitAnd, L: x, R: ir.HexConst(0xffffffff)}, 16, "x & 0xffffffff & 0xffff"}, // wider mask is not within
		{&ir.Binary{Op: ir.BinBitOr, L: a, R: &ir.Binary{Op: ir.BinBitAnd, L: b, R: ir.HexConst(0xffffffff)}}, 32, "(a | b & 0xffffffff) & 0xffffffff"},
		{&ir.Field{Base: arg0, Name: "f7", Offset: 7}, 32, "arg0.f7 & 0xffffffff"},
		{ir.IntConst(300), 8, "44"},
	} {
		if got := ir.Render(ir.Truncate(tc.in, tc.width)); got != tc.want {
			t.Errorf("ir.Truncate(%q,%d) = %q, want %q", ir.Render(tc.in), tc.width, got, tc.want)
		}
	}
}
