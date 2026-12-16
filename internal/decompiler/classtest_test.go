package decompiler

import "testing"

func TestAnnotateClassIDCondition(t *testing.T) {
	names := map[int]string{116: "_Uint8Array", 119: "_Uint8ArrayView", 94: "_Smi", 193: "BwRect", 194: "BwSquare", 195: "BwCircle"}
	f := &FuncIR{ClassNameForCID: func(cid int) string { return names[cid] }}
	for _, tc := range []struct {
		cmpCID   bool
		in, want string
	}{
		// printed form and raw lifter form of the same unsigned range test
		{false, "(classId(x1) - 116 & 0xffffffffffffffff) > (3 & 0xffffffffffffffff)",
			"(classId(x1) - 116 & 0xffffffffffffffff) > (3 & 0xffffffffffffffff) /* x1 outside cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		{false, "(classId(x1) - 116 & 0xffffffffffffffff) <= (3 & 0xffffffffffffffff)",
			"(classId(x1) - 116 & 0xffffffffffffffff) <= (3 & 0xffffffffffffffff) /* x1 in cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		{false, "((classId(x1) - 116) & 0xffffffff) > ((3) & 0xffffffff)",
			"((classId(x1) - 116) & 0xffffffff) > ((3) & 0xffffffff) /* x1 outside cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		// real 3.9.2 shape: operand is a field expression, triple parens
		{false, "(((classId((arg0.f75 & 0xffffffff)) - 116)) & 0xffffffffffffffff) > ((3) & 0xffffffffffffffff)",
			"(((classId((arg0.f75 & 0xffffffff)) - 116)) & 0xffffffffffffffff) > ((3) & 0xffffffffffffffff) /* (arg0.f75 & 0xffffffff) outside cid 116..119: _Uint8Array.._Uint8ArrayView */"},
		// spilled classId in local_m8 when snapshotted at compare time
		{true, "(local_m8 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff)",
			"(local_m8 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff) /* local_m8 outside cid 193..194: BwRect..BwSquare */"},
		{true, "(local_m8 - 193 & 0xffffffffffffffff) <= (2 & 0xffffffffffffffff)",
			"(local_m8 - 193 & 0xffffffffffffffff) <= (2 & 0xffffffffffffffff) /* local_m8 in cid 193..195: BwRect..BwCircle */"},
		// non-classId local slot stays unannotated when cmpCID is false
		{false, "(local_m16 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff)",
			"(local_m16 - 193 & 0xffffffffffffffff) > (1 & 0xffffffffffffffff)"},
		{false, "classId((x1.f87 & 0xffffffff)) != 94", "classId((x1.f87 & 0xffffffff)) != 94 /* cid 94 = _Smi */"},
		{false, "classId(x2) == 94", "classId(x2) == 94 /* cid 94 = _Smi */"},
		{false, "classId(x2) != 94", "classId(x2) != 94 /* cid 94 = _Smi */"},
		{false, "classId(arg0) < 94", "classId(arg0) < 94 /* cid 94 = _Smi */"},
		{true, "local_m8 >= 193", "local_m8 >= 193 /* cid 193 = BwRect */"},
		{false, "local_m8 >= 193", "local_m8 >= 193"},
		// an end of the range has no known class: unchanged
		{false, "classId(x2) == 95", "classId(x2) == 95"},
		{false, "(classId(x1) - 116 & 0xffffffff) > (5 & 0xffffffff)", "(classId(x1) - 116 & 0xffffffff) > (5 & 0xffffffff)"},
		{false, "x1 == null", "x1 == null"},
	} {
		if got := annotateClassIDCondition(f, tc.cmpCID, tc.in); got != tc.want {
			t.Errorf("annotate(%v, %q)\n got %q\nwant %q", tc.cmpCID, tc.in, got, tc.want)
		}
	}
	if got := annotateClassIDCondition(&FuncIR{}, true, "classId(x2) == 94"); got != "classId(x2) == 94" {
		t.Errorf("nil resolver changed the condition: %q", got)
	}
}

func TestUntagClassIDExpr(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"(classId(arg0) << 1)", "classId(arg0)", true},
		{"(classId(arg0) + classId(arg0))", "classId(arg0)", true},
		{"((classId(arg0) + classId(arg0)).toSigned(32))", "classId(arg0)", true},
		{"((classId(arg0) << 1) & 0xffffffff)", "classId(arg0)", true},
		{"(classId(a) + classId(b))", "", false},
		{"(x + x)", "", false},
	} {
		got, ok := untagClassIDExpr(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("untagClassIDExpr(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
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
	for _, tc := range []struct {
		in    string
		width uint
		want  string
	}{
		{`"abc"`, 32, `"abc"`},
		{"null", 32, "null"},
		{"true", 32, "true"},
		{"(x & 0xffffffff)", 32, "(x & 0xffffffff)"},            // already masked: identity
		{"(x & 0xff)", 32, "(x & 0xff)"},                        // narrower mask is within
		{"(x & 0xffffffff)", 16, "((x & 0xffffffff) & 0xffff)"}, // wider mask is not within
		{"(a | b & 0xffffffff)", 32, "((a | b & 0xffffffff) & 0xffffffff)"},
		{"arg0.f7", 32, "(arg0.f7 & 0xffffffff)"},
		{"300", 8, "44"},
	} {
		if got := truncateRegExpr(tc.in, tc.width); got != tc.want {
			t.Errorf("truncateRegExpr(%q,%d) = %q, want %q", tc.in, tc.width, got, tc.want)
		}
	}
}
