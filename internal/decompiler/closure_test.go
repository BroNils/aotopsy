package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/ir"
)

func TestClosureCapturedVarsCompressedAndUncompressed(t *testing.T) {
	t.Run("dart_3_9_2_compressed_frameless_closure", func(t *testing.T) {
		fir := newFuncIR("makeMultiplier.<anonymous closure>", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.FirstFramelessParamOff = 0
		fir.HasFramelessParamOff = true
		fir.KnownFixedParams = 2
		fir.IsClosure = true
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldr x1, [x15, #8]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ldur w2, [x1, #23]", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "add x2, x2, x28, lsl #32", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "ldur w0, [x2, #15]", DefRegs: []string{"x0"}},
				{Op: OpOther, Src: "add x0, x0, x28, lsl #32", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "return arg0.context.captured_0;") {
			t.Fatalf("expected `return arg0.context.captured_0;`, got:\n%s", src)
		}
	})

	t.Run("dart_2_12_uncompressed_framed_nested_parent_context", func(t *testing.T) {
		fir := newFuncIR("outer.<anonymous closure>", 0x1000)
		fir.DartVersion = "2.12.0"
		fir.CompressedPointers = false
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.FirstFramedParamOff = 16
		fir.HasFramedParamOff = true
		fir.KnownFixedParams = 1
		fir.IsClosure = true
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
				{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
				{Op: OpOther, Src: "ldr x1, [x29, #16]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ldur x2, [x1, #39]", DefRegs: []string{"x2"}}, // Closure.context (40-1)
				{Op: OpOther, Src: "ldur x2, [x2, #15]", DefRegs: []string{"x2"}}, // Context.parent (16-1)
				{Op: OpOther, Src: "ldur x0, [x2, #31]", DefRegs: []string{"x0"}}, // Context.captured_1 (24+8-1)
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "return arg0.context.parent.captured_1;") {
			t.Fatalf("expected `return arg0.context.parent.captured_1;`, got:\n%s", src)
		}
	})

	t.Run("dart_3_13_0_compressed_inline_data_context", func(t *testing.T) {
		fir := newFuncIR("makeMultiplier.<anonymous closure>", 0x1000)
		fir.DartVersion = "3.13.0"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.FirstFramelessParamOff = 0
		fir.HasFramelessParamOff = true
		fir.KnownFixedParams = 2
		fir.IsClosure = true
		fir.ClosureContextOffset = 32 // ElementsStart=32, ContextIndex=0
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldr x1, [x15, #8]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ldur w2, [x1, #31]", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "add x2, x2, x28, lsl #32", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "ldur w0, [x2, #15]", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "return arg0.context.captured_0;") {
			t.Fatalf("expected `return arg0.context.captured_0;` on 3.13, got:\n%s", src)
		}
	})

	t.Run("dart_3_13_0_fails_closed_without_proven_context_offset", func(t *testing.T) {
		fir := newFuncIR("genericClosure.<anonymous closure>", 0x1000)
		fir.DartVersion = "3.13.0"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.FirstFramelessParamOff = 0
		fir.HasFramelessParamOff = true
		fir.KnownFixedParams = 1
		fir.IsClosure = true
		// ClosureContextOffset left 0 (unproven): f31 could be a TypeArguments slot.
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldr x1, [x15, #0]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ldur w0, [x1, #31]", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if strings.Contains(src, ".context") {
			t.Fatalf("unproven 3.13 closure slot MUST NOT be labeled .context:\n%s", src)
		}
	})

	t.Run("dart_3_13_0_inner_AllocateClosure_does_not_inherit_outer_ClosureContextOffset", func(t *testing.T) {
		fir := newFuncIR("outer.<anonymous closure>", 0x1000)
		fir.DartVersion = "3.13.0"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.FirstFramelessParamOff = 0
		fir.HasFramelessParamOff = true
		fir.KnownFixedParams = 1
		fir.IsClosure = true
		fir.ClosureContextOffset = 32
		syms := func(va uint64) (string, bool) {
			if va == 0x3000 {
				return "AllocateClosure2", true
			}
			return "", false
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpCall, Src: "bl 0x3000", Target: "0x3000"},
				{Op: OpOther, Src: "stur w1, [x0, #31]"}, // inner closure data_[0] — may be type args, not context
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, syms, nil).Source
		if strings.Contains(src, ".context") {
			t.Fatalf("3.13 inner AllocateClosure2 MUST NOT inherit outer ClosureContextOffset:\n%s", src)
		}
	})
}

func TestClosureAllocateContextStoresAndSpilledContext(t *testing.T) {
	fir := newFuncIR("enclosing", 0x1000)
	fir.DartVersion = "3.9.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.ArgRegs = []string{"x1", "x2"}
	fir.ArgRegIndices = []int{0, 1}
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "AllocateContext", true
		}
		if va == 0x3000 {
			return "AllocateClosure", true
		}
		return "", false
	}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
			{Op: OpOther, Src: "stur x0, [x29, #-8]"},        // spill Context to local_m8
			{Op: OpOther, Src: "stur w1, [x0, #15]"},         // captured_0
			{Op: OpOther, Src: "stur w2, [x0, #19]"},         // captured_1
			{Op: OpCall, Src: "bl 0x3000", Target: "0x3000"}, // AllocateClosure
			{Op: OpOther, Src: "ldur x3, [x29, #-8]"},        // reload Context
			{Op: OpOther, Src: "stur w3, [x0, #23]"},         // Closure.context
			{Op: OpReturn, Src: "ret"},
		},
	})
	src := EmitPseudocode(fir, syms, nil).Source
	for _, want := range []string{".captured_0", ".captured_1", ".context"} {
		if !strings.Contains(src, want) {
			t.Fatalf("expected %q in enclosing function output, got:\n%s", want, src)
		}
	}
}

func TestTearOffReceiverResolutionDart343Plus(t *testing.T) {
	fir := newFuncIR("Foo.bar", 0x1000)
	fir.DartVersion = "3.9.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.FirstFramelessParamOff = 0
	fir.HasFramelessParamOff = true
	fir.KnownFixedParams = 1
	fir.IsTearOff = true
	fir.ReceiverClassID = 77
	fir.FieldNameResolver = func(cid int, off int64) string {
		if cid == 77 && off == 16 {
			return "count"
		}
		return ""
	}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Op: OpOther, Src: "ldr x1, [x15, #8]", DefRegs: []string{"x1"}},
			{Op: OpOther, Src: "ldr x3, [x15, #0]", DefRegs: []string{"x3"}},  // user arg1 (NOT receiver)
			{Op: OpOther, Src: "ldur w2, [x1, #23]", DefRegs: []string{"x2"}}, // tear-off receiver `this`
			{Op: OpOther, Src: "add x2, x2, x28, lsl #32", DefRegs: []string{"x2"}},
			{Op: OpOther, Src: "ldur w4, [x2, #15]", DefRegs: []string{"x4"}}, // this.count (via RegClass!)
			{Op: OpOther, Src: "ldur w5, [x3, #15]", DefRegs: []string{"x5"}}, // arg1.f15 (must NOT become arg1.count)
			{Op: OpOther, Src: "add x0, x4, x5", DefRegs: []string{"x0"}},
			{Op: OpReturn, Src: "ret"},
		},
	})
	fir.KnownFixedParams = 2
	src := EmitPseudocode(fir, nil, nil).Source
	if !strings.Contains(src, "arg0.receiver.count") {
		t.Fatalf("expected `arg0.receiver.count` via RegClass across decompression, got:\n%s", src)
	}
	if strings.Contains(src, "arg1.count") {
		t.Fatalf("tear-off ReceiverClassID fallback MUST NOT pollute arg1:\n%s", src)
	}
	if strings.Contains(src, "captured_0") {
		t.Fatalf("3.9.2 tear-off receiver MUST NOT be treated as Context:\n%s", src)
	}
}

func TestClosureFailsClosedWhenKnownFixedParamsUnknown(t *testing.T) {
	fir := newFuncIR("noCapture.<anonymous closure>", 0x1000)
	fir.DartVersion = "3.9.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.FirstFramelessParamOff = 0
	fir.HasFramelessParamOff = true
	fir.KnownFixedParams = 0 // signature dropped: slot 0 could be user arg1 if closure arg was DCE'd
	fir.IsClosure = true
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Op: OpOther, Src: "ldr x1, [x15, #0]", DefRegs: []string{"x1"}},
			{Op: OpOther, Src: "ldur w0, [x1, #23]", DefRegs: []string{"x0"}},
			{Op: OpReturn, Src: "ret"},
		},
	})
	src := EmitPseudocode(fir, nil, nil).Source
	if strings.Contains(src, ".context") {
		t.Fatalf("closure with unknown KnownFixedParams MUST NOT label slot 0 as Closure.context:\n%s", src)
	}
}

func TestAllocVMObjStubVariants(t *testing.T) {
	cases := []struct {
		sym  string
		want ir.VMObjKind
	}{
		{"AllocateContext", ir.VMObjContext},
		{"AllocateContext4", ir.VMObjContext},
		{"stub _iso_stub_AllocateContextStub", ir.VMObjContext},
		{"Stub_AllocateContext1", ir.VMObjContext},
		{"CloneContext", ir.VMObjContext},
		{"AllocateClosure", ir.VMObjClosure},
		{"AllocateClosure3", ir.VMObjClosure},
		{"AllocateClosureGeneric", ir.VMObjClosure},
		{"AllocateClosureTA", ir.VMObjClosure},
		{"AllocateClosureTAGeneric", ir.VMObjClosure},
		{"new _Closure", ir.VMObjClosure},
		{"stub _iso_stub_AllocationStub__Closure", ir.VMObjClosure},
		{"AllocateArray", ir.VMObjArray},
		{"AllocateObject", ir.VMObjNone},
	}
	for _, tc := range cases {
		if got := allocVMObjForStub(tc.sym); got != tc.want {
			t.Errorf("allocVMObjForStub(%q) = %v, want %v", tc.sym, got, tc.want)
		}
	}
}

func TestLdpAliasingAnd32BitStrideOnContext(t *testing.T) {
	fir := newFuncIR("ldpContext", 0x1000)
	fir.DartVersion = "2.12.0"
	fir.CompressedPointers = false
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "AllocateContext", true
		}
		return "", false
	}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
			{Op: OpOther, Src: "mov x1, x0", DefRegs: []string{"x1"}},
			// dst1 == base: x1 is overwritten by captured_0 while x2 reads captured_1.
			{Op: OpOther, Src: "ldp x1, x2, [x1, #23]", DefRegs: []string{"x1", "x2"}},
			{Op: OpOther, Src: "add x0, x1, x2", DefRegs: []string{"x0"}},
			{Op: OpReturn, Src: "ret"},
		},
	})
	src := EmitPseudocode(fir, syms, nil).Source
	if !strings.Contains(src, ".captured_0") || !strings.Contains(src, ".captured_1") {
		t.Fatalf("expected both .captured_0 and .captured_1 from aliased ldp, got:\n%s", src)
	}
	if strings.Contains(src, ".captured_0.f") {
		t.Fatalf("aliased ldp dst1 clobbered base for dst2:\n%s", src)
	}
}

func TestSeedFromFixpointPreservesVMObjWithRegs(t *testing.T) {
	fir := newFuncIR("loopContext", 0x1000)
	fir.DartVersion = "3.9.2"
	fir.CompressedPointers = true
	e := &emitter{
		fir:   fir,
		state: newLiftState(fir.NullReg),
		blockEntryState: []*LiftState{
			{
				Regs: map[string]ir.Expr{
					"x2": ir.RawExpr("arg0.context", ir.PrecSelector, ir.ValType{VMKind: ir.VMObjContext}),
					"x3": ir.TempVar("flag", ir.ValType{IsBool: true}),
					"x4": ir.TempVar("cid", ir.ValType{IsClassID: true}),
				},
			},
		},
	}
	e.seedFromFixpoint(0)
	if got := e.state.vmObjAt("x2"); got != ir.VMObjContext {
		t.Fatalf("seedFromFixpoint dropped VMObj for x2: got %v, want VMObjContext", got)
	}
	if !e.state.isBoolReg("x3") {
		t.Fatal("seedFromFixpoint dropped IsBool for x3")
	}
	if !e.state.isClassIDReg("x4") {
		t.Fatal("seedFromFixpoint dropped IsClassID for x4")
	}

	// Walk-proven IsBool on a bare RawRegVar must survive when fixpoint seeds a tracked expression.
	e.state.Regs["x5"] = ir.RawRegVar("x5", ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true})
	e.blockEntryState[0].Regs["x5"] = ir.ParamVar("arg1", ir.ValType{})
	e.seedFromFixpoint(0)
	if !e.state.isBoolReg("x5") || ir.Render(e.state.Regs["x5"]) != "arg1" {
		t.Fatalf("seedFromFixpoint lost walk-proven IsBool when seeding tracked expr: expr=%q bool=%v",
			ir.Render(e.state.Regs["x5"]), e.state.isBoolReg("x5"))
	}

	// Clearing volatile bool/VMObj flags on bare RawRegVar placeholders must delete dead entries.
	st := newLiftState("")
	st.setBoolReg("x6")
	st.setVMObj("x7", ir.VMObjContext)
	st.clearVolatileBoolRegs()
	st.clearVolatileVMObjs()
	if _, ok := st.Regs["x6"]; ok {
		t.Fatalf("clearVolatileBoolRegs left dead RawRegVar placeholder for x6: %#v", st.Regs["x6"])
	}
	if _, ok := st.Regs["x7"]; ok {
		t.Fatalf("clearVolatileVMObjs left dead RawRegVar placeholder for x7: %#v", st.Regs["x7"])
	}
}
