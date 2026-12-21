package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/stmt"
)

func TestPreStoreMemoryAliasPinning(t *testing.T) {
	// ldr x8, [x1, #7]  ; read arg0.f7
	// str x2, [x1, #7]  ; overwrite arg0.f7 with arg1
	// mov x0, x8        ; return the PRE-STORE value of arg0.f7!
	fir := newFuncIR("swapField", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.ArgRegs = []string{"x1", "x2"}
	fir.ArgRegIndices = []int{0, 1}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "ldr x8, [x1, #7]", DefRegs: []string{"x8"}},
			{Addr: 0x1004, Op: OpOther, Src: "str x2, [x1, #7]"},
			{Addr: 0x1008, Op: OpOther, Src: "mov x0, x8", DefRegs: []string{"x0"}},
			{Addr: 0x100c, Op: OpReturn, Src: "ret"},
		},
	})
	src := EmitPseudocode(fir, nil, nil).Source
	if strings.Contains(src, "return arg0.f7;") {
		t.Fatalf("post-store read leaked! Must pin pre-store arg0.f7 into temp before overwrite:\n%s", src)
	}
	if !strings.Contains(src, "final _t1 = arg0.f7;") || !strings.Contains(src, "return _t1;") {
		t.Fatalf("expected pinned pre-store temp _t1 before store, got:\n%s", src)
	}
	if strings.Index(src, "final _t1 = arg0.f7;") > strings.Index(src, "arg0.f7 = arg1;") {
		t.Fatalf("pin must appear BEFORE the overwriting store, got:\n%s", src)
	}
}

func TestTTSCastImplementedClassGuard(t *testing.T) {
	makeCastIR := func(implemented bool) *FuncIR {
		fir := newFuncIR("castField", 0x1000)
		fir.DartVersion = "3.12.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.PoolReg = "x27"
		fir.ReturnReg = "x0"
		fir.LinkReg = "x30"
		fir.ArgRegs = []string{"x1"}
		fir.ArgRegIndices = []int{0}
		fir.ClassNameToID = map[string]int{"MyIface": 200}
		fir.ClassIsImplemented = map[int]bool{200: implemented}
		fir.FieldNameResolver = func(classID int, byteOff int64) string {
			if classID == 200 && byteOff == 8 {
				return "secretField"
			}
			return ""
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x0, x1", DefRegs: []string{"x0"}},
				{Addr: 0x1004, Op: OpLoadPool, Src: "ldr x8, [x27, #0x10]", Target: "x8", PoolIndex: 0, DefRegs: []string{"x8"}},
				{Addr: 0x1008, Op: OpOther, Src: "ldr x9, [x8, #0x7]", DefRegs: []string{"x9"}},
				{Addr: 0x100c, Op: OpCall, Src: "blr x9", Target: "x9"},
				{Addr: 0x1010, Op: OpOther, Src: "ldr x0, [x0, #7]", DefRegs: []string{"x0"}},
				{Addr: 0x1014, Op: OpReturn, Src: "ret"},
			},
		})
		return fir
	}
	pool := func(idx int) (string, bool) {
		if idx == 0 {
			return "Type: MyIface", true
		}
		return "", false
	}

	// Concrete unimplemented class -> safe to resolve field name.
	concreteSrc := EmitPseudocode(makeCastIR(false), nil, pool).Source
	if !strings.Contains(concreteSrc, ".secretField") {
		t.Fatalf("expected unimplemented class cast to resolve .secretField, got:\n%s", concreteSrc)
	}
	// Implemented interface -> MUST NOT assume MyIface field offsets.
	ifaceSrc := EmitPseudocode(makeCastIR(true), nil, pool).Source
	if strings.Contains(ifaceSrc, ".secretField") {
		t.Fatalf("implemented interface cast must NOT assume MyIface field layout, got:\n%s", ifaceSrc)
	}
}

func TestFPUInterleavedSignatureAndCallArgs(t *testing.T) {
	// Function with signature (int, double, int) where x1=arg0, v0=arg1 (double), x2=arg2.
	fir := newFuncIR("mixArgs", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.FpuReturnReg = "v0"
	fir.LinkReg = "x30"
	fir.ArgRegs = []string{"x1", "x2", "x3"}
	fir.CallArgRegs = []string{"x1", "x2", "x3"}
	fir.FpuArgRegs = []string{"v0", "v1"}
	fir.ArgRegIndices = []int{0, 1}
	fir.ParamTypeNames = []string{"int", "double", "int"}
	fir.CalleeAt = func(va uint64) (CalleeInfo, bool) {
		if va == 0x2000 {
			return CalleeInfo{
				FixedParams:   3,
				FpuParamMask:  1 << 1, // param 1 is double
				FpuParamCount: 1,
			}, true
		}
		return CalleeInfo{}, false
	}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "fadd d0, d0, d0", DefRegs: []string{"v0"}},
			{Addr: 0x1004, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
			{Addr: 0x1008, Op: OpReturn, Src: "ret"},
		},
	})
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "targetFn", true
		}
		return "", false
	}
	src := EmitPseudocode(fir, syms, nil).Source
	if !strings.Contains(src, "mixArgs(int arg0, double arg1, int arg2)") {
		t.Fatalf("expected interleaved FPU signature (int arg0, double arg1, int arg2), got:\n%s", src)
	}
	if !strings.Contains(src, "targetFn(arg0, arg1 + arg1, arg2)") {
		t.Fatalf("expected interleaved FPU call args targetFn(arg0, arg1 + arg1, arg2), got:\n%s", src)
	}
}

func TestCollapseIdenticalIfElseArms(t *testing.T) {
	// Pure condition with inline CID comment MUST collapse.
	lines := []string{
		"if (classId(arg0.f11) != 94 /* cid 94 = _OneByteString@0150898 */) {",
		"  x = arg0.f11[i];",
		"} else {",
		"  x = arg0.f11[i];",
		"}",
	}
	tree := stmt.ParseStmts(lines)
	out, changed := stmt.CompactTree(tree)
	if !changed {
		t.Fatalf("expected identical if/else arms with pure condition to collapse")
	}
	got := strings.Join(stmt.PrintStmts(out), "\n")
	if strings.Contains(got, "if (") || !strings.Contains(got, "x = arg0.f11[i];") {
		t.Fatalf("unexpected collapsed output:\n%s", got)
	}

	// Side-effecting condition (`as`, `obj.classId()`) MUST NOT collapse.
	for _, impure := range []string{
		"if ((x as Foo) == null) {",
		"if (obj.classId(x) == 1) {",
		"if ((fn)(x) == 0) {",
	} {
		tr := stmt.ParseStmts([]string{impure, "  y = 1;", "} else {", "  y = 1;", "}"})
		res, ch := stmt.CompactTree(tr)
		if ch || !strings.Contains(strings.Join(stmt.PrintStmts(res), "\n"), "if (") {
			t.Fatalf("impure condition %q must NOT collapse, got:\n%s", impure, strings.Join(stmt.PrintStmts(res), "\n"))
		}
	}
}

func TestSpillTempRetainedInStringInterpolation(t *testing.T) {
	lines := []string{
		"final _t1 = arg0.f7;",
		"arg0.f7 = arg1;",
		`return "old=$_t1";`,
	}
	tree := stmt.ParseStmts(lines)
	out, _ := stmt.CompactTree(tree)
	got := strings.Join(stmt.PrintStmts(out), "\n")
	if !strings.Contains(got, "final _t1 = arg0.f7;") {
		t.Fatalf("live spill temp referenced in string interpolation was dropped:\n%s", got)
	}
}

func TestDistinctParamsAliasPinnedBeforeStore(t *testing.T) {
	// int swap(Box a, Box b, int v) { final old = a.f7; b.f7 = v; return old; }
	// Because a and b may alias the same object at runtime, a.f7 MUST be pinned.
	fir := newFuncIR("swapTwoBoxes", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.ArgRegs = []string{"x1", "x2", "x3"}
	fir.ArgRegIndices = []int{0, 1, 2}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "ldr x8, [x1, #7]", DefRegs: []string{"x8"}},
			{Addr: 0x1004, Op: OpOther, Src: "str x3, [x2, #7]"},
			{Addr: 0x1008, Op: OpOther, Src: "mov x0, x8", DefRegs: []string{"x0"}},
			{Addr: 0x100c, Op: OpReturn, Src: "ret"},
		},
	})
	src := EmitPseudocode(fir, nil, nil).Source
	if strings.Contains(src, "return arg0.f7;") {
		t.Fatalf("distinct formal params may alias; must pin arg0.f7 before arg1.f7 = arg2:\n%s", src)
	}
	if !strings.Contains(src, "final _t1 = arg0.f7;") || !strings.Contains(src, "return _t1;") {
		t.Fatalf("expected pinned _t1 before store, got:\n%s", src)
	}
}

// freshAllocIR builds a 3.12.2 ARM64 (compressed) function whose call at
// 0x1000 is the allocation stub stubName, followed by body.
func freshAllocIR(name, stubName string, body []Instr) (*FuncIR, SymbolLookup) {
	fir := newFuncIR(name, 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.LinkReg = "x30"
	fir.ArgRegs = []string{"x1", "x2"}
	fir.CallArgRegs = []string{"x1", "x2"}
	fir.ArgRegIndices = []int{0, 1}
	fir.CalleeAt = func(va uint64) (CalleeInfo, bool) {
		if va == 0x2000 {
			return CalleeInfo{Stub: true}, true
		}
		return CalleeInfo{}, false
	}
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return stubName, true
		}
		return "", false
	}
	instrs := append([]Instr{{Addr: 0x1000, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"}}, body...)
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, IsTerm: true, Instrs: instrs})
	return fir, syms
}

// D-F-04: a fresh allocation stops being unaliasable once it is stored
// somewhere. Here the array escapes into arg0.f7, a load through arg0.f7 reads
// its element, and a store through the allocation temp overwrites it: the load
// must be pinned before the store or the return reads the post-store value.
func TestEscapedFreshAllocAliasPinnedBeforeStore(t *testing.T) {
	fir, syms := freshAllocIR("escapedAlloc", "AllocateArray", []Instr{
		{Addr: 0x1004, Op: OpOther, Src: "str w0, [x1, #7]"},
		{Addr: 0x1008, Op: OpOther, Src: "ldur w3, [x1, #7]", DefRegs: []string{"x3"}},
		{Addr: 0x100c, Op: OpOther, Src: "ldur w4, [x3, #0xf]", DefRegs: []string{"x4"}},
		{Addr: 0x1010, Op: OpOther, Src: "stur w2, [x0, #0xf]"},
		{Addr: 0x1014, Op: OpOther, Src: "mov x0, x4", DefRegs: []string{"x0"}},
		{Addr: 0x1018, Op: OpReturn, Src: "ret"},
	})
	src := EmitPseudocode(fir, syms, nil).Source
	pin := strings.Index(src, "= arg0.f7.f15;")
	store := strings.Index(src, "[0] = arg1;")
	if store < 0 {
		t.Fatalf("fixture no longer stores through the allocation temp:\n%s", src)
	}
	if pin < 0 || pin > store || strings.Contains(src, "return arg0.f7.f15;") {
		t.Fatalf("load through the escaped allocation must be pinned before the store:\n%s", src)
	}
}

// D-F-04: a value loaded out of an object is not a fresh allocation even when
// its type says Array (a growable list's backing store). Pinning such a load
// into a temp must not make the temp look fresh: a later load of the same
// backing store through another expression still aliases it.
func TestArrayTypedSpillTempIsNotFresh(t *testing.T) {
	// GrowableObjectArray.data and Array element 0 are both at untagged
	// offset 16 on 3.12.2 compressed (disp 0xf).
	fir, syms := freshAllocIR("spillNotFresh", "AllocateGrowableArray", []Instr{
		{Addr: 0x1004, Op: OpOther, Src: "ldur w3, [x0, #0xf]", DefRegs: []string{"x3"}}, // x3 = t1.data (Array)
		{Addr: 0x1008, Op: OpOther, Src: "stur w2, [x1, #0xf]"},                          // same offset: pins x3 into an Array-typed temp
		{Addr: 0x100c, Op: OpOther, Src: "ldur w4, [x0, #0xf]", DefRegs: []string{"x4"}}, // x4 = t1.data again
		{Addr: 0x1010, Op: OpOther, Src: "ldur w5, [x4, #0xf]", DefRegs: []string{"x5"}}, // x5 = t1.data[0] (deferred)
		{Addr: 0x1014, Op: OpOther, Src: "stur w2, [x3, #0xf]"},                          // _tN[0] = arg1
		{Addr: 0x1018, Op: OpOther, Src: "mov x0, x5", DefRegs: []string{"x0"}},
		{Addr: 0x101c, Op: OpReturn, Src: "ret"},
	})
	src := EmitPseudocode(fir, syms, nil).Source
	store := strings.Index(src, "[0] = arg1;")
	if store < 0 || !strings.Contains(src, "final _t1 = t1.data;") {
		t.Fatalf("fixture no longer pins t1.data and stores through the temp:\n%s", src)
	}
	pin := strings.Index(src, "= t1.data[0];")
	if pin < 0 || pin > store || strings.Contains(src, "return t1.data[0];") {
		t.Fatalf("t1.data[0] aliases the pinned temp's element and must be pinned before the store:\n%s", src)
	}
}

// The escape tracking must not cost the precision fresh allocations exist
// for: a deferred load through an unrelated object is not pinned by a store
// into an allocation that has not escaped.
func TestUnescapedFreshAllocStoreDoesNotPinUnrelatedLoad(t *testing.T) {
	fir, syms := freshAllocIR("unescapedAlloc", "AllocateArray", []Instr{
		{Addr: 0x1004, Op: OpOther, Src: "ldur w3, [x1, #7]", DefRegs: []string{"x3"}},
		{Addr: 0x1008, Op: OpOther, Src: "stur w2, [x0, #0xf]"},
		{Addr: 0x100c, Op: OpOther, Src: "mov x0, x3", DefRegs: []string{"x0"}},
		{Addr: 0x1010, Op: OpReturn, Src: "ret"},
	})
	src := EmitPseudocode(fir, syms, nil).Source
	if !strings.Contains(src, "return arg0.f7;") {
		t.Fatalf("a store into an unescaped fresh allocation must not pin arg0.f7:\n%s", src)
	}
}

func TestFPUOverflowStackArgOrdering(t *testing.T) {
	// ARM64: 4 CPU regs (x1..x4), 6 FPU regs (v0..v5).
	// Callee: f(int a, int b, int c, int d, int e_on_stack, double g_in_v0).
	fir := newFuncIR("callOverflow", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.FpuReturnReg = "v0"
	fir.LinkReg = "x30"
	fir.ArgRegs = []string{"x1", "x2", "x3", "x4"}
	fir.CallArgRegs = []string{"x1", "x2", "x3", "x4"}
	fir.FpuArgRegs = []string{"v0", "v1"}
	fir.ArgRegIndices = []int{0, 1, 2, 3}
	fir.CalleeAt = func(va uint64) (CalleeInfo, bool) {
		if va == 0x2000 {
			return CalleeInfo{
				FixedParams:   6,
				FpuParamMask:  1 << 5, // param 5 is non-nullable double
				FpuParamCount: 1,
			}, true
		}
		return CalleeInfo{}, false
	}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "mov x8, #0x2a", DefRegs: []string{"x8"}},
			{Addr: 0x1004, Op: OpOther, Src: "str x8, [x15]"},
			{Addr: 0x1008, Op: OpOther, Src: "fadd d0, d0, d0", DefRegs: []string{"v0"}},
			{Addr: 0x100c, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
			{Addr: 0x1010, Op: OpReturn, Src: "ret"},
		},
	})
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "calleeSix", true
		}
		return "", false
	}
	src := EmitPseudocode(fir, syms, nil).Source
	if !strings.Contains(src, "calleeSix(arg0, arg1, arg2, arg3, 42, farg0 + farg0)") {
		t.Fatalf("expected stack overflow arg 42 BEFORE FPU arg farg0 + farg0, got:\n%s", src)
	}
}

// D-F-01: a callee whose doubles are not proven unboxed (no FpuParamMask)
// receives every fixed parameter in CPU registers. A double left in v0 by an
// earlier computation is not an argument and must not displace x3.
func TestUnprovenDoubleCalleeKeepsEveryCPUArgument(t *testing.T) {
	fir := newFuncIR("caller", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.CompressedPointers = true
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ReturnReg = "x0"
	fir.FpuReturnReg = "v0"
	fir.LinkReg = "x30"
	fir.ArgRegs = []string{"x1", "x2", "x3"}
	fir.CallArgRegs = []string{"x1", "x2", "x3"}
	fir.FpuArgRegs = []string{"v0", "v1"}
	fir.ArgRegIndices = []int{0, 1, 2}
	fir.CalleeAt = func(va uint64) (CalleeInfo, bool) {
		if va == 0x2000 {
			return CalleeInfo{FixedParams: 3}, true // f(int a, double b, int c), b boxed
		}
		return CalleeInfo{}, false
	}
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, IsTerm: true, Instrs: []Instr{
		{Addr: 0x1000, Op: OpOther, Src: "fadd d0, d0, d0", DefRegs: []string{"v0"}},
		{Addr: 0x1004, Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
		{Addr: 0x1008, Op: OpReturn, Src: "ret"},
	}})
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "f", true
		}
		return "", false
	}
	src := EmitPseudocode(fir, syms, nil).Source
	if !strings.Contains(src, "f(arg0, arg1, arg2)") {
		t.Fatalf("boxed-double callee must receive x1, x2, x3:\n%s", src)
	}
}
