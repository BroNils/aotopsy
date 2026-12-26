package decompiler

import (
	"strings"
	"testing"
)

// D-F-07: every place that turns a declared/proven class into the class of a
// register must skip a class some other class implements as an interface:
// the object at runtime may be the implementing class, with a different field
// layout. Each test runs the same IR with the class unimplemented (the field
// name resolves) and implemented (it must not).

const (
	guardIfaceCID = 200
	guardHostCID  = 300
)

// guardIR is a 3.12.2 ARM64 compressed-pointer function with x1..x3 as
// argument registers, whose field resolver names (200, +8) `secretField` and
// whose field-type resolver says field (300, +8) is declared as class 200.
func guardIR(name string, implemented bool, instrs []Instr) *FuncIR {
	fir := newFuncIR(name, 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.FpuReturnReg = "v0"
	fir.LinkReg = "x30"
	fir.ArgRegs = []string{"x1", "x2", "x3"}
	fir.CallArgRegs = []string{"x1", "x2", "x3"}
	fir.ClassNameToID = map[string]int{"MyIface": guardIfaceCID, "Host": guardHostCID}
	fir.ClassIsImplemented = map[int]bool{guardIfaceCID: implemented}
	fir.FieldNameResolver = func(classID int, byteOff int64) string {
		if classID == guardIfaceCID && byteOff == 8 {
			return "secretField"
		}
		return ""
	}
	fir.FieldTypeResolver = func(classID int, byteOff int64) int {
		if classID == guardHostCID && byteOff == 8 {
			return guardIfaceCID
		}
		return 0
	}
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, IsTerm: true, Instrs: instrs})
	return fir
}

func checkImplementedGuard(t *testing.T, build func(implemented bool) *FuncIR, syms SymbolLookup) {
	t.Helper()
	if src := EmitPseudocode(build(false), syms, nil).Source; !strings.Contains(src, ".secretField") {
		t.Fatalf("unimplemented class: expected .secretField (fixture check), got:\n%s", src)
	}
	if src := EmitPseudocode(build(true), syms, nil).Source; strings.Contains(src, ".secretField") {
		t.Fatalf("implemented interface must not lend its field layout, got:\n%s", src)
	}
}

// emit.go: a register parameter typed by its declared class.
func TestImplementedGuardParamType(t *testing.T) {
	checkImplementedGuard(t, func(impl bool) *FuncIR {
		fir := guardIR("paramType", impl, []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "ldr x0, [x1, #7]", DefRegs: []string{"x0"}},
			{Addr: 0x1004, Op: OpReturn, Src: "ret"},
		})
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"MyIface"}
		return fir
	}, nil)
}

// emit.go: the same, for a CPU parameter of an FPU-interleaved signature.
func TestImplementedGuardInterleavedParamType(t *testing.T) {
	checkImplementedGuard(t, func(impl bool) *FuncIR {
		fir := guardIR("interleavedParamType", impl, []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "fadd d1, d0, d0", DefRegs: []string{"v1"}},
			{Addr: 0x1004, Op: OpOther, Src: "ldr x0, [x1, #7]", DefRegs: []string{"x0"}},
			{Addr: 0x1008, Op: OpReturn, Src: "ret"},
		})
		fir.FpuArgRegs = []string{"v0", "v1"}
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"MyIface", "double"}
		fir.ParamIsDouble = []bool{false, true}
		return fir
	}, nil)
}

// lift.go: a loaded field typed by the field's declared class.
func TestImplementedGuardFieldType(t *testing.T) {
	checkImplementedGuard(t, func(impl bool) *FuncIR {
		fir := guardIR("fieldType", impl, []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "ldr x2, [x1, #7]", DefRegs: []string{"x2"}},
			{Addr: 0x1004, Op: OpOther, Src: "ldr x0, [x2, #7]", DefRegs: []string{"x0"}},
			{Addr: 0x1008, Op: OpReturn, Src: "ret"},
		})
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"Host"}
		return fir
	}, nil)
}

// call.go: a dispatch-table call typed by its selector's return class.
func TestImplementedGuardDispatchReturnClass(t *testing.T) {
	checkImplementedGuard(t, func(impl bool) *FuncIR {
		fir := guardIR("dispatchReturn", impl, []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "mov x17, #0x18a2", DefRegs: []string{"x17"}},
			{Addr: 0x1004, Op: OpOther, Src: "add x30, x0, x17", DefRegs: []string{"x30"}},
			{Addr: 0x1008, Op: OpOther, Src: "ldr x30, [x21,x30,lsl #3]", DefRegs: []string{"x30"}},
			{Addr: 0x100c, Op: OpCall, Src: "blr x30", Target: "x30"},
			{Addr: 0x1010, Op: OpOther, Src: "ldr x0, [x0, #7]", DefRegs: []string{"x0"}},
			{Addr: 0x1014, Op: OpReturn, Src: "ret"},
		})
		fir.ArgRegIndices = []int{0}
		fir.DispatchSelectorAt = func(sel, recvCID int) (DispatchSelectorInfo, bool) {
			if sel == 0x18a2+4096 {
				return DispatchSelectorInfo{Name: "child", IsGetter: true, ReturnClassID: guardIfaceCID}, true
			}
			return DispatchSelectorInfo{}, false
		}
		return fir
	}, nil)
}

// D-F-07: the FPU interleave with an implicit receiver in slot 0 -- the usual
// shape of an instance method with a double parameter. The receiver takes the
// first CPU register, the double the first FPU register, the int the next CPU
// register, in declared order.
func TestFPUInterleavedSignatureWithImplicitReceiver(t *testing.T) {
	fir := guardIR("instanceMix", false, []Instr{
		{Addr: 0x1000, Op: OpOther, Src: "fadd d1, d0, d0", DefRegs: []string{"v1"}},
		{Addr: 0x1004, Op: OpOther, Src: "add x0, x1, x2", DefRegs: []string{"x0"}},
		{Addr: 0x1008, Op: OpReturn, Src: "ret"},
	})
	fir.FpuArgRegs = []string{"v0", "v1"}
	fir.ArgRegIndices = []int{0, 1}
	fir.ParamTypesDroppedImplicit = true
	fir.ParamTypeNames = []string{"double", "int"}
	fir.ParamIsDouble = []bool{true, false}
	src := EmitPseudocode(fir, nil, nil).Source
	if !strings.Contains(src, "instanceMix(dynamic arg0, double arg1, int arg2)") {
		t.Fatalf("expected receiver, double, int in declared order, got:\n%s", src)
	}
	if !strings.Contains(src, "arg0 + arg2") {
		t.Fatalf("expected x1/x2 bound to the receiver and the int parameter, got:\n%s", src)
	}
}
