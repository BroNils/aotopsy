package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/stmt"
	"aotopsy/internal/sdk"
)

func TestRewriteDartCodeMultiLineCommentsAndBlockComments(t *testing.T) {
	in := strings.Join([]string{
		"final a = x29 - SP; // comment mentioning x29",
		"final b = x29 + 8; /* block x29 */ final c = x29;",
	}, "\n")
	got := stmt.ReplaceIdent(in, "x29", "framePointer")
	want := strings.Join([]string{
		"final a = framePointer - SP; // comment mentioning x29",
		"final b = framePointer + 8; /* block x29 */ final c = framePointer;",
	}, "\n")
	if got != want {
		t.Fatalf("ReplaceIdent multi-line comment:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestCleanCalleeNamePreservesStubHex(t *testing.T) {
	if got := cleanCalleeName("stub_bba7bc"); got != "stub_bba7bc" {
		t.Fatalf("cleanCalleeName(stub_bba7bc) = %q, want stub_bba7bc", got)
	}
	if got := cleanCalleeName("Foo.bar_bba7bc"); got != "Foo.bar" {
		t.Fatalf("cleanCalleeName(Foo.bar_bba7bc) = %q, want Foo.bar", got)
	}
}

func TestLiveInFpuArgsAndX86MemDstLiveness(t *testing.T) {
	// x86_64: mov [rdi+7], rax reads rdi (memory destination), does not overwrite rdi;
	// ucomisd xmm1, [pp+...] reads xmm1 (FpuArgRegs[0]).
	fir := newFuncIR("x64_fpu_and_memdst", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.ReturnType = "double"
	fir.ArgRegs = []string{"rdi", "rsi"}
	fir.FpuArgRegs = []string{"xmm1", "xmm2"}
	fir.ReturnReg = sdk.X86ReturnRegStr
	fir.FpuReturnReg = sdk.X86FpuReturnRegStr
	fir.PoolReg = sdk.X86PoolRegStr
	fir.addBlock(Block{
		ID:      0,
		StartVA: 0x1000,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "mov rax, 0x2"},
			{Addr: 0x1004, Op: OpOther, Src: "mov [rdi+0x7], rax"},
			{Addr: 0x1008, Op: OpLoadPool, Target: "xmm0", PoolIndex: 1, Src: "movsd xmm0, [r15+0x17]"},
			{Addr: 0x100c, Op: OpOther, Src: "addsd xmm0, xmm1"},
			{Addr: 0x1010, Op: OpReturn, Src: "ret"},
		},
	})
	fir.ComputePreds()

	gpr := LiveInArgIndices(fir)
	if len(gpr) != 1 || gpr[0] != 0 {
		t.Fatalf("LiveInArgIndices = %v, want [0] (rdi read in mov [rdi+0x7], rax)", gpr)
	}
	fpu := LiveInFpuArgIndices(fir)
	if len(fpu) != 1 || fpu[0] != 0 {
		t.Fatalf("LiveInFpuArgIndices = %v, want [0] (xmm1)", fpu)
	}

	pool := func(idx int) (string, bool) {
		if idx == 1 {
			return "0xbff0000000000000", true // IEEE-754 -1.0
		}
		return "", false
	}
	src := EmitPseudocode(fir, nil, pool).Source
	if !strings.Contains(src, "double farg0") {
		t.Fatalf("expected live-in FPU parameter `double farg0`, got:\n%s", src)
	}
	if strings.Contains(src, "xmm1") {
		t.Fatalf("raw xmm1 leaked despite live-in FPU arg:\n%s", src)
	}
	if !strings.Contains(src, "-1.0") {
		t.Fatalf("expected IEEE-754 -1.0 from 0xbff0000000000000, got:\n%s", src)
	}
}

func TestX64FloatNotEqualFoldsFromUcomisdJpJne(t *testing.T) {
	fir := newFuncIR("checkNotMinusOne", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.FpuArgRegs = []string{"xmm1"}
	fir.ReturnReg = sdk.X86ReturnRegStr
	fir.FpuReturnReg = sdk.X86FpuReturnRegStr
	fir.PoolReg = sdk.X86PoolRegStr
	fir.addBlock(Block{
		ID:      0,
		StartVA: 0x1000,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpLoadPool, Target: "xmm0", PoolIndex: 1, Src: "movsd xmm0, [r15+0x17]"},
			{Addr: 0x1004, Op: OpOther, Src: "ucomisd xmm1, xmm0"},
			{Addr: 0x1008, Op: OpBranch, CondKind: "cmp", CondCode: "p", Src: "jp 0x1020"},
		},
		Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
	})
	fir.addBlock(Block{
		ID:      1,
		StartVA: 0x1010,
		Instrs: []Instr{
			{Addr: 0x1010, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Src: "jne 0x1020"},
		},
		Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 3, Cond: "F"}},
	})
	fir.addBlock(Block{
		ID:      2,
		StartVA: 0x1020,
		Instrs: []Instr{
			{Addr: 0x1020, Op: OpOther, Src: "mov rax, 0x2"},
			{Addr: 0x1024, Op: OpReturn, Src: "ret"},
		},
	})
	fir.addBlock(Block{
		ID:      3,
		StartVA: 0x1030,
		Instrs: []Instr{
			{Addr: 0x1030, Op: OpOther, Src: "mov rax, 0x4"},
			{Addr: 0x1034, Op: OpReturn, Src: "ret"},
		},
	})
	fir.ComputePreds()

	pool := func(idx int) (string, bool) {
		if idx == 1 {
			return "0xbff0000000000000", true // -1.0
		}
		return "", false
	}
	src := EmitPseudocode(fir, nil, pool).Source
	if strings.Contains(src, ".isNaN") {
		t.Fatalf("expected `farg0 != -1.0` without residual .isNaN, got:\n%s", src)
	}
	if !strings.Contains(src, "farg0 != -1.0") && !strings.Contains(src, "farg0 == -1.0") {
		t.Fatalf("expected folded float equality/inequality against -1.0, got:\n%s", src)
	}
}

func TestNonStubCallBindsFpuReturnReg(t *testing.T) {
	fir := newFuncIR("useDoubleReturn", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.ReturnType = "double"
	fir.ReturnReg = sdk.X86ReturnRegStr
	fir.FpuReturnReg = sdk.X86FpuReturnRegStr
	fir.PoolReg = sdk.X86PoolRegStr
	fir.addBlock(Block{
		ID:      0,
		StartVA: 0x1000,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpCall, Target: "0x2000", Src: "call 0x2000"},
			{Addr: 0x1005, Op: OpLoadPool, Target: "xmm1", PoolIndex: 1, Src: "movsd xmm1, [r15+0x17]"},
			{Addr: 0x1009, Op: OpOther, Src: "addsd xmm0, xmm1"},
			{Addr: 0x100d, Op: OpReturn, Src: "ret"},
		},
	})
	fir.ComputePreds()
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "computeDouble", true
		}
		return "", false
	}
	pool := func(idx int) (string, bool) {
		if idx == 1 {
			return "0x3fe0000000000000", true // 0.5
		}
		return "", false
	}
	src := EmitPseudocode(fir, syms, pool).Source
	if strings.Contains(src, "xmm0") {
		t.Fatalf("raw xmm0 leaked after non-stub Dart call:\n%s", src)
	}
	if !strings.Contains(src, "return computeDouble() + 0.5;") {
		t.Fatalf("expected `return computeDouble() + 0.5;` using FPU return binding, got:\n%s", src)
	}
}

func TestPackedNoReturnErrorStubsDoNotFallThrough(t *testing.T) {
	fir := newFuncIR("packedErrors", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.ArgRegs = []string{"rdi", "rsi"}
	fir.ArgRegIndices = []int{0, 1}
	fir.ReturnReg = sdk.X86ReturnRegStr
	fir.addBlock(Block{
		ID:      0,
		StartVA: 0x1000,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "cmp rdi, 0x0"},
			{Addr: 0x1004, Op: OpBranch, CondKind: "cmp", CondCode: "eq", Src: "je 0x1020"},
		},
		Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
	})
	fir.addBlock(Block{
		ID:      1,
		StartVA: 0x1008,
		Instrs: []Instr{
			{Addr: 0x1008, Op: OpOther, Src: "cmp rsi, 0x0"},
			{Addr: 0x100c, Op: OpBranch, CondKind: "cmp", CondCode: "eq", Src: "je 0x1028"},
		},
		Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 4, Cond: "F"}},
	})
	// Packed cold no-return stubs with synthetic fallthrough edge 2 -> 3 -> 4.
	fir.addBlock(Block{
		ID:      2,
		StartVA: 0x1020,
		Instrs:  []Instr{{Addr: 0x1020, Op: OpCall, Target: "0x3000", Src: "call 0x3000"}},
		Succs:   []Succ{{BlockID: 3}},
	})
	fir.addBlock(Block{
		ID:      3,
		StartVA: 0x1028,
		Instrs:  []Instr{{Addr: 0x1028, Op: OpCall, Target: "0x3010", Src: "call 0x3010"}},
		Succs:   []Succ{{BlockID: 4}},
	})
	fir.addBlock(Block{
		ID:      4,
		StartVA: 0x1030,
		Instrs: []Instr{
			{Addr: 0x1030, Op: OpOther, Src: "mov rax, rdi"},
			{Addr: 0x1034, Op: OpReturn, Src: "ret"},
		},
	})
	fir.ComputePreds()
	syms := func(va uint64) (string, bool) {
		switch va {
		case 0x3000:
			return "LateInitializationErrorSharedWithoutFPURegs", true
		case 0x3010:
			return "NullCastErrorSharedWithoutFPURegs", true
		}
		return "", false
	}
	src := EmitPseudocode(fir, syms, nil).Source
	if strings.Contains(src, "goto ") {
		t.Fatalf("packed no-return error stubs emitted spurious goto:\n%s", src)
	}
	// Block 2 (LateInitializationError) must NOT fall through into NullCastError.
	lateIdx := strings.Index(src, "LateInitializationErrorSharedWithoutFPURegs")
	nullIdx := strings.Index(src, "NullCastErrorSharedWithoutFPURegs")
	if lateIdx < 0 || nullIdx < 0 {
		t.Fatalf("expected both error stub calls in output, got:\n%s", src)
	}
	if !strings.Contains(src, "return arg0;") {
		t.Fatalf("expected clean `return arg0;` without synthetic phi from no-return stubs, got:\n%s", src)
	}
}

func TestRangeErrorMethodCallIsNotTreatedAsNoReturn(t *testing.T) {
	fir := newFuncIR("checkIndex", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.ArgRegs = []string{"rdi"}
	fir.ArgRegIndices = []int{0}
	fir.ReturnReg = sdk.X86ReturnRegStr
	fir.addBlock(Block{
		ID:      0,
		StartVA: 0x1000,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpCall, Target: "0x4000", Src: "call 0x4000"},
		},
		Succs: []Succ{{BlockID: 1}},
	})
	fir.addBlock(Block{
		ID:      1,
		StartVA: 0x1008,
		Instrs: []Instr{
			{Addr: 0x1008, Op: OpOther, Src: "mov rax, 0x2"},
			{Addr: 0x100c, Op: OpReturn, Src: "ret"},
		},
	})
	fir.ComputePreds()
	syms := func(va uint64) (string, bool) {
		if va == 0x4000 {
			return "RangeError.checkNotNegative_1a2b3c", true
		}
		return "", false
	}
	src := EmitPseudocode(fir, syms, nil).Source
	if !strings.Contains(src, "RangeError.checkNotNegative") {
		t.Fatalf("missing RangeError.checkNotNegative call:\n%s", src)
	}
	if !strings.Contains(src, "return 2;") {
		t.Fatalf("RangeError.checkNotNegative falsely truncated caller CFG:\n%s", src)
	}
}

func TestStrippedDoubleReturnAndBoxedDoubleReturnDisambiguation(t *testing.T) {
	t.Run("stripped ReturnType returns explicit FPU write over stale ReturnReg", func(t *testing.T) {
		fir := newFuncIR("strippedDouble", 0x1000)
		fir.DartVersion = "3.12.2"
		fir.ReturnReg = sdk.X86ReturnRegStr
		fir.FpuReturnReg = sdk.X86FpuReturnRegStr
		fir.PoolReg = sdk.X86PoolRegStr
		fir.addBlock(Block{
			ID:      0,
			StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpCall, Target: "0x2000", Src: "call 0x2000"},
				{Addr: 0x1005, Op: OpLoadPool, Target: "xmm1", PoolIndex: 1, Src: "movsd xmm1, [r15+0x17]"},
				{Addr: 0x1009, Op: OpOther, Src: "addsd xmm0, xmm1"},
				{Addr: 0x100d, Op: OpReturn, Src: "ret"},
			},
		})
		fir.ComputePreds()
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "computeDouble", true
			}
			return "", false
		}
		pool := func(idx int) (string, bool) {
			if idx == 1 {
				return "0x3fe0000000000000", true // 0.5
			}
			return "", false
		}
		src := EmitPseudocode(fir, syms, pool).Source
		if !strings.Contains(src, "return computeDouble() + 0.5;") {
			t.Fatalf("expected stripped double return `computeDouble() + 0.5`, got:\n%s", src)
		}
	})

	t.Run("boxed double function ignores speculative FpuReturnReg from earlier call", func(t *testing.T) {
		fir := newFuncIR("boxedDouble", 0x1000)
		fir.DartVersion = "3.12.2"
		fir.ReturnType = "double"
		fir.ReturnReg = sdk.X86ReturnRegStr
		fir.FpuReturnReg = sdk.X86FpuReturnRegStr
		fir.addBlock(Block{
			ID:      0,
			StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpCall, Target: "0x2000", Src: "call 0x2000"},
				{Addr: 0x1005, Op: OpCall, Target: "0x2010", Src: "call 0x2010"},
				{Addr: 0x100a, Op: OpReturn, Src: "ret"},
			},
		})
		fir.ComputePreds()
		syms := func(va uint64) (string, bool) {
			switch va {
			case 0x2000:
				return "helper", true
			case 0x2010:
				return "AllocateDoubleStub", true
			}
			return "", false
		}
		src := EmitPseudocode(fir, syms, nil).Source
		if !strings.Contains(src, "return AllocateDoubleStub();") && !strings.Contains(src, "return t2;") {
			t.Fatalf("boxed double return shadowed by speculative helper() in FpuReturnReg:\n%s", src)
		}
		if strings.Contains(src, "return helper();") || strings.Contains(src, "return t1;") {
			t.Fatalf("boxed double returned stale helper() instead of AllocateDoubleStub():\n%s", src)
		}
	})
}

func TestSimplifyLogicalOrPreservesSideEffects(t *testing.T) {
	in1 := strings.Join([]string{
		"dynamic f(dynamic a) {",
		"  if (a < 1.0 || sideEffect() || a > 1.0 || a.isNaN) {",
		"    return 1;",
		"  }",
		"  return 0;",
		"}",
	}, "\n")
	out1 := compactLines(in1, "", false)
	if strings.Contains(out1, "a != 1.0") {
		t.Fatalf("simplifyLogicalOr reordered across sideEffect():\n%s", out1)
	}

	in2 := strings.Join([]string{
		"dynamic g(dynamic obj) {",
		"  if (obj.flag || mutate(obj) || obj.flag) {",
		"    return 1;",
		"  }",
		"  return 0;",
		"}",
	}, "\n")
	out2 := compactLines(in2, "", false)
	if strings.Count(out2, "obj.flag") != 2 {
		t.Fatalf("simplifyLogicalOr deduplicated obj.flag across mutate(obj):\n%s", out2)
	}
}

func TestArm64PassthroughDoubleRecoversFarg0(t *testing.T) {
	fir := newFuncIR("idDouble", 0x1000)
	fir.DartVersion = "3.12.2"
	fir.ReturnType = "double"
	fir.ReturnReg = sdk.ARM64ReturnRegStr
	fir.FpuArgRegs = []string{"v0"}
	fir.FpuReturnReg = "v0"
	fir.addBlock(Block{
		ID:      0,
		StartVA: 0x1000,
		Instrs:  []Instr{{Addr: 0x1000, Op: OpReturn, Src: "ret"}},
	})
	fir.ComputePreds()
	src := EmitPseudocode(fir, nil, nil).Source
	if !strings.Contains(src, "double idDouble(double farg0)") || !strings.Contains(src, "return farg0;") {
		t.Fatalf("ARM64 passthrough double failed to recover farg0:\n%s", src)
	}
}
