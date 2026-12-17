package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/sdk"
)

func newBoolTestARM64IR(name string) *FuncIR {
	fir := newFuncIR(name, 0x1000)
	fir.DartVersion = "3.9.2"
	fir.FrameReg = "x29"
	fir.StackReg = "x15"
	fir.ThreadReg = "x26"
	fir.PoolReg = "x27"
	fir.NullReg = "x22"
	fir.ReturnReg = "x0"
	fir.ArgRegs = []string{"x0", "x1", "x2", "x3"}
	fir.SubtypeTestCacheReg, fir.SubtypeTestCacheResultReg, _ = sdk.SubtypeTestCacheRegs("3.9.2", true)
	return fir
}

func newBoolTestX64IR(name string) *FuncIR {
	fir := newFuncIR(name, 0x1000)
	fir.DartVersion = "3.12.2"
	fir.FrameReg = "rbp"
	fir.StackReg = "rsp"
	fir.ThreadReg = "r14"
	fir.PoolReg = "r15"
	fir.NullReg = "r13"
	fir.ReturnReg = "rax"
	fir.ArgRegs = []string{"rax", "rbx", "rcx", "rdx"}
	fir.SubtypeTestCacheReg, fir.SubtypeTestCacheResultReg, _ = sdk.SubtypeTestCacheRegs("3.12.2", false)
	return fir
}

func TestBoolTestARM64TBZAndTBNZProvenBool(t *testing.T) {
	for _, tc := range []struct {
		name     string
		condKind string
		wantCond string
	}{
		{name: "tbz_bit4_true_on_taken", condKind: "bittest0", wantCond: "if (arg0)"},
		{name: "tbnz_bit4_false_on_taken", condKind: "bittest1", wantCond: "if (!arg0)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fir := newBoolTestARM64IR(tc.name)
			fir.ArgRegIndices = []int{0}
			fir.ParamTypeNames = []string{"bool"}
			fir.addBlock(Block{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					{Op: OpBranch, Src: "tbz w0, #4, #0x1010", CondKind: tc.condKind, CondReg: "w0", CondBit: 4, Target: "0x1010"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			})
			fir.addBlock(Block{
				ID: 1, StartVA: 0x1010,
				Instrs: []Instr{
					{Op: OpOther, Src: "mov x0, #1"},
					{Op: OpReturn, Src: "ret"},
				},
			})
			fir.addBlock(Block{
				ID: 2, StartVA: 0x1004,
				Instrs: []Instr{
					{Op: OpOther, Src: "mov x0, #2"},
					{Op: OpReturn, Src: "ret"},
				},
			})
			src := EmitPseudocode(fir, nil, nil).Source
			if !strings.Contains(src, tc.wantCond) {
				t.Fatalf("expected %q in output, got:\n%s", tc.wantCond, src)
			}
			if strings.Contains(src, ">> 4") || strings.Contains(src, "0xffffffff") {
				t.Fatalf("bit-4 test or 32-bit view leaked into output:\n%s", src)
			}
		})
	}
}

func TestBoolTestARM64TstAndX64TestProvenBool(t *testing.T) {
	t.Run("arm64_tst_eq", func(t *testing.T) {
		fir := newBoolTestARM64IR("arm64_tst_eq")
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"bool"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "tst w0, #0x10"},
				{Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1008,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "if (arg0)") {
			t.Fatalf("expected `if (arg0)`, got:\n%s", src)
		}
		if strings.Contains(src, "& 16") {
			t.Fatalf("bit-4 mask leaked:\n%s", src)
		}
	})

	t.Run("x64_test_al_jne_and_spilled_slot", func(t *testing.T) {
		fir := newBoolTestX64IR("x64_test_bool")
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"bool"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov [rbp-0x8], rax"},
				{Op: OpOther, Src: "test [rbp-0x8], 0x10"},
				{Op: OpBranch, Src: "jne 0x1020", CondKind: "cmp", CondCode: "ne", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1010,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "if (!arg0)") {
			t.Fatalf("expected `if (!arg0)`, got:\n%s", src)
		}
		if strings.Contains(src, "& 16") {
			t.Fatalf("bit-4 mask leaked:\n%s", src)
		}
	})
}

func TestBoolNegateARM64AndX64(t *testing.T) {
	t.Run("arm64_eor_double_negate", func(t *testing.T) {
		fir := newBoolTestARM64IR("arm64_neg")
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"bool"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "eor x1, x0, #0x10"},
				{Op: OpOther, Src: "eor x2, x1, #0x10"},
				{Op: OpBranch, Src: "tbz w1, #4, #0x1020", CondKind: "bittest0", CondReg: "w1", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, x1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1010,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, x2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "if (!arg0)") {
			t.Fatalf("expected `if (!arg0)`, got:\n%s", src)
		}
		if !strings.Contains(src, "return !arg0;") || !strings.Contains(src, "return arg0;") {
			t.Fatalf("expected negated and double-negated returns, got:\n%s", src)
		}
		if strings.Contains(src, "^ 16") {
			t.Fatalf("raw ^ 16 leaked:\n%s", src)
		}
	})

	t.Run("x64_xor_and_test", func(t *testing.T) {
		fir := newBoolTestX64IR("x64_neg")
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"bool"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "xor rax, 0x10"},
				{Op: OpOther, Src: "test al, 0x10"},
				{Op: OpBranch, Src: "jne 0x1020", CondKind: "cmp", CondCode: "ne", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1010,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "if (arg0)") {
			t.Fatalf("expected double-negation `if (arg0)`, got:\n%s", src)
		}
		if strings.Contains(src, "^ 16") || strings.Contains(src, "& 16") {
			t.Fatalf("raw bool mask leaked:\n%s", src)
		}
	})
}

func TestBoolProofSources(t *testing.T) {
	t.Run("returns_bool_call", func(t *testing.T) {
		fir := newBoolTestARM64IR("call_returns_bool")
		fir.CalleeAt = func(va uint64) (CalleeInfo, bool) {
			if va == 0x2000 {
				return CalleeInfo{ReturnsBool: true}, true
			}
			return CalleeInfo{}, false
		}
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "isValid", true
			}
			return "", false
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Op: OpBranch, Src: "tbz w0, #4, #0x1020", CondKind: "bittest0", CondReg: "w0", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1008,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, syms, nil).Source
		if !strings.Contains(src, "if (t1)") {
			t.Fatalf("expected `if (t1)` from ReturnsBool callee, got:\n%s", src)
		}
	})

	t.Run("stack_bool_param_pre34", func(t *testing.T) {
		fir := newBoolTestARM64IR("stack_bool_param")
		fir.DartVersion = "2.19.0"
		fir.FirstFramedParamOff = 16
		fir.HasFramedParamOff = true
		fir.KnownFixedParams = 1
		fir.ArgRegs = nil
		fir.ParamTypeNames = []string{"bool"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
				{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
				{Op: OpOther, Src: "ldr x0, [x29, #16]", DefRegs: []string{"x0"}},
				{Op: OpBranch, Src: "tbz w0, #4, #0x1020", CondKind: "bittest0", CondReg: "w0", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1010,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "if (arg0)") || strings.Contains(src, ">> 4") {
			t.Fatalf("expected folded stack bool param `if (arg0)`, got:\n%s", src)
		}
	})

	t.Run("subtype_test_cache_arm64_clobbers_stale_result_reg", func(t *testing.T) {
		fir := newBoolTestARM64IR("stc_bool")
		fir.ArgRegIndices = []int{0, 1}
		pool := func(idx int) (string, bool) {
			if idx == 5 {
				return "<SubtypeTestCache>", true
			}
			return "", false
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x7, x1"}, // stale expression in result reg x7
				{Op: OpLoadPool, Src: "ldr x3, [x27, #0x28]", Target: "x3", PoolIndex: 5},
				{Op: OpCall, Src: "blr x30", Target: "x30"},
				{Op: OpBranch, Src: "tbnz w7, #4, #0x1020", CondKind: "bittest1", CondReg: "w7", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1010,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, pool).Source
		if strings.Contains(src, ">> 4") {
			t.Fatalf("SubtypeTestCache result in x7 should fold bit-4 test, got:\n%s", src)
		}
		if strings.Contains(src, "if (!arg1)") {
			t.Fatalf("stale expression arg1 leaked into SubtypeTestCache result x7:\n%s", src)
		}
		if !strings.Contains(src, "if (!x7)") {
			t.Fatalf("expected `if (!x7)` on SubtypeTestCache result, got:\n%s", src)
		}
	})

	t.Run("typed_bool_field_with_arm64_decompression", func(t *testing.T) {
		fir := newBoolTestARM64IR("bool_field")
		fir.ReceiverClassID = 100
		fir.ArgRegIndices = []int{0}
		fir.FieldNameResolver = func(cid int, off int64) string {
			if cid == 100 && off == 16 {
				return "enabled"
			}
			return ""
		}
		fir.FieldIsBool = func(cid int, off int64) bool {
			return cid == 100 && off == 16
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldr w1, [x0, #0xf]"},
				{Op: OpOther, Src: "add x1, x1, x28, lsl #32"}, // ARM64 compressed pointer decompression
				{Op: OpBranch, Src: "tbz w1, #4, #0x1020", CondKind: "bittest0", CondReg: "w1", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x100c,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "if (arg0.enabled)") {
			t.Fatalf("expected `if (arg0.enabled)` after decompression ADD, got:\n%s", src)
		}
	})

	t.Run("join_phi_all_bool_edges", func(t *testing.T) {
		fir := newBoolTestARM64IR("join_all_bool")
		fir.ArgRegIndices = []int{0, 1}
		fir.ParamTypeNames = []string{"int", "bool"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "cmp x0, #0"},
				{Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Op: OpOther, Src: "add x4, x22, #0x20"}, // true
				{Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x4, x1"}, // bool param arg1
				{Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		})
		fir.addBlock(Block{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Op: OpBranch, Src: "tbz w4, #4, #0x1040", CondKind: "bittest0", CondReg: "w4", CondBit: 4, Target: "0x1040"},
			},
			Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 5, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 5, StartVA: 0x1034,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if strings.Contains(src, ">> 4") {
			t.Fatalf("all-bool join phi should fold bit-4 test, got:\n%s", src)
		}
		if !strings.Contains(src, "if (phi_b3_x4)") {
			t.Fatalf("expected `if (phi_b3_x4)`, got:\n%s", src)
		}
	})

	t.Run("csel_and_cmov_proven_bool", func(t *testing.T) {
		firA := newBoolTestARM64IR("csel_bool")
		firA.ArgRegIndices = []int{0, 1}
		firA.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "add x2, x22, #0x20"}, // true
				{Op: OpOther, Src: "add x3, x22, #0x30"}, // false
				{Op: OpOther, Src: "cmp x0, x1"},
				{Op: OpOther, Src: "csel x4, x2, x3, eq"},
				{Op: OpBranch, Src: "tbnz w4, #4, #0x1020", CondKind: "bittest1", CondReg: "w4", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		firA.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		firA.addBlock(Block{
			ID: 2, StartVA: 0x1014,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		srcA := EmitPseudocode(firA, nil, nil).Source
		if strings.Contains(srcA, ">> 4") {
			t.Fatalf("csel of true/false should fold bit-4 test, got:\n%s", srcA)
		}

		firX := newBoolTestX64IR("cmov_bool")
		firX.ArgRegIndices = []int{0, 1}
		firX.ThreadFieldNames = map[int64]string{0x10: "bool_true", 0x18: "bool_false"}
		firX.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov rcx, [r14+0x10]"},
				{Op: OpOther, Src: "mov rdx, [r14+0x18]"},
				{Op: OpOther, Src: "cmp rax, rbx"},
				{Op: OpOther, Src: "cmove rdx, rcx"},
				{Op: OpOther, Src: "test dl, 0x10"},
				{Op: OpBranch, Src: "jne 0x1020", CondKind: "cmp", CondCode: "ne", Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		firX.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 1"}, {Op: OpReturn, Src: "ret"}},
		})
		firX.addBlock(Block{
			ID: 2, StartVA: 0x1018,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 2"}, {Op: OpReturn, Src: "ret"}},
		})
		srcX := EmitPseudocode(firX, nil, nil).Source
		if strings.Contains(srcX, "& 16") {
			t.Fatalf("cmove of true/false should fold test 0x10, got:\n%s", srcX)
		}
	})
}

func TestBoolTestSoundnessDoesNotFoldNonBool(t *testing.T) {
	t.Run("smi_bitmask_future_state_stays_unfolded", func(t *testing.T) {
		// `_Future._state & 8` (Smi 16 = bit 4) compiles to `tbz w1, #4` with
		// OPPOSITE polarity to EmitBoolTest. It MUST NOT fold to `if (arg0._state)`.
		fir := newBoolTestARM64IR("future_state_mask")
		fir.ReceiverClassID = 100
		fir.ArgRegIndices = []int{0}
		fir.FieldNameResolver = func(cid int, off int64) string {
			if cid == 100 && off == 16 {
				return "_state"
			}
			return ""
		}
		fir.FieldTypeResolver = func(cid int, off int64) int {
			if cid == 100 && off == 16 {
				return 44 // int / Smi, NOT BoolClassID
			}
			return 0
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldr w1, [x0, #0xf]"},
				{Op: OpBranch, Src: "tbz w1, #4, #0x1020", CondKind: "bittest0", CondReg: "w1", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1008,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, ">> 4 & 1") {
			t.Fatalf("non-bool Smi bitmask MUST keep `>> 4 & 1`, got:\n%s", src)
		}
		if strings.Contains(src, "if (arg0._state)") || strings.Contains(src, "if (!arg0._state)") {
			t.Fatalf("non-bool Smi bitmask falsely folded as bool:\n%s", src)
		}
	})

	t.Run("non_bool_xor_16_stays_xor", func(t *testing.T) {
		fir := newBoolTestARM64IR("int_xor_16")
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"int"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "eor x0, x0, #0x10"},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "^ 16") {
			t.Fatalf("int xor 16 MUST stay `^ 16`, got:\n%s", src)
		}
		if strings.Contains(src, "!arg0") {
			t.Fatalf("int xor 16 falsely folded to `!arg0`:\n%s", src)
		}
	})

	t.Run("mixed_bool_and_non_bool_join_does_not_fold", func(t *testing.T) {
		fir := newBoolTestARM64IR("join_mixed_bool")
		fir.ArgRegIndices = []int{0, 1}
		fir.ParamTypeNames = []string{"int", "int"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "cmp x0, #0"},
				{Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Op: OpOther, Src: "add x4, x22, #0x20"}, // true
				{Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x4, x1"}, // int, NOT bool
				{Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		})
		fir.addBlock(Block{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Op: OpBranch, Src: "tbz w4, #4, #0x1040", CondKind: "bittest0", CondReg: "w4", CondBit: 4, Target: "0x1040"},
			},
			Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 5, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 5, StartVA: 0x1034,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, ">> 4 & 1") {
			t.Fatalf("mixed bool/int join phi MUST NOT fold bit-4 test, got:\n%s", src)
		}
	})

	t.Run("overwritten_bool_spill_slot_clears_bool_proof", func(t *testing.T) {
		fir := newBoolTestX64IR("overwrite_bool_slot")
		fir.ArgRegIndices = []int{0, 1}
		fir.ParamTypeNames = []string{"bool", "int"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov [rbp-0x8], rax"}, // store bool
				{Op: OpOther, Src: "mov [rbp-0x8], rbx"}, // overwrite with int
				{Op: OpOther, Src: "mov rcx, [rbp-0x8]"},
				{Op: OpOther, Src: "test cl, 0x10"},
				{Op: OpBranch, Src: "je 0x1030", CondKind: "cmp", CondCode: "eq", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1030,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1018,
			Instrs: []Instr{{Op: OpOther, Src: "mov rax, 2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "& 16") {
			t.Fatalf("overwritten bool spill slot MUST NOT fold test 0x10, got:\n%s", src)
		}
	})

	t.Run("volatile_bool_reg_clobbered_across_call", func(t *testing.T) {
		fir := newBoolTestARM64IR("volatile_clobber")
		fir.ArgRegIndices = []int{0, 1}
		fir.ParamTypeNames = []string{"int", "bool"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x2, x1"}, // x2 holds proven bool
				{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Op: OpBranch, Src: "tbz w2, #4, #0x1020", CondKind: "bittest0", CondReg: "w2", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x100c,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, ">> 4 & 1") {
			t.Fatalf("volatile bool register after call MUST NOT fold, got:\n%s", src)
		}
	})

	t.Run("stc_marker_consumed_before_later_indirect_call", func(t *testing.T) {
		fir := newBoolTestARM64IR("stc_consumed")
		fir.ArgRegIndices = []int{0, 1}
		pool := func(idx int) (string, bool) {
			if idx == 5 {
				return "<SubtypeTestCache>", true
			}
			return "", false
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpLoadPool, Src: "ldr x3, [x27, #0x28]", Target: "x3", PoolIndex: 5},
				{Op: OpCall, Src: "blr x30", Target: "x30"}, // STC call consumes x3
				{Op: OpOther, Src: "mov x7, x1"},            // non-bool value in x7
				{Op: OpCall, Src: "blr x8", Target: "x8"},   // unrelated indirect call must NOT re-trigger STC
				{Op: OpBranch, Src: "tbz w7, #4, #0x1030", CondKind: "bittest0", CondReg: "w7", CondBit: 4, Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1030,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1014,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, pool).Source
		if !strings.Contains(src, ">> 4 & 1") {
			t.Fatalf("later unrelated indirect call MUST NOT re-trigger SubtypeTestCache, got:\n%s", src)
		}
	})

	t.Run("nullable_bool_param_rejected_via_ParamIsBool", func(t *testing.T) {
		fir := newBoolTestARM64IR("nullable_bool_param")
		fir.ArgRegIndices = []int{0}
		fir.ParamTypeNames = []string{"bool"}
		fir.ParamIsBool = []bool{false} // bool? or legacy bool*
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpBranch, Src: "tbz w0, #4, #0x1020", CondKind: "bittest0", CondReg: "w0", CondBit: 4, Target: "0x1020"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1004,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, ">> 4 & 1") {
			t.Fatalf("nullable/legacy bool param MUST NOT fold bit-4 test, got:\n%s", src)
		}
	})

	t.Run("overwritten_framed_stack_bool_param_clears_proof", func(t *testing.T) {
		fir := newBoolTestARM64IR("overwrite_stack_bool_param")
		fir.DartVersion = "2.19.0"
		fir.FirstFramedParamOff = 16
		fir.HasFramedParamOff = true
		fir.KnownFixedParams = 2
		fir.ArgRegs = nil
		fir.ParamTypeNames = []string{"int", "bool"}
		fir.ParamIsBool = []bool{false, true}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
				{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
				{Op: OpOther, Src: "ldr x1, [x29, #24]", DefRegs: []string{"x1"}}, // int arg0
				{Op: OpOther, Src: "str x1, [x29, #16]"},                          // overwrite bool slot arg1 with int
				{Op: OpOther, Src: "ldr x2, [x29, #16]", DefRegs: []string{"x2"}},
				{Op: OpBranch, Src: "tbz w2, #4, #0x1030", CondKind: "bittest0", CondReg: "w2", CondBit: 4, Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1030,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1018,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, ">> 4 & 1") {
			t.Fatalf("overwritten framed stack bool param MUST NOT fold bit-4 test, got:\n%s", src)
		}
	})

	t.Run("mixed_frame_spill_slot_across_join_does_not_fold", func(t *testing.T) {
		fir := newBoolTestARM64IR("mixed_spill_join")
		fir.ArgRegIndices = []int{0, 1}
		fir.ParamTypeNames = []string{"int", "int"}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "cmp x0, #0"},
				{Op: OpBranch, Src: "b.eq 0x1010", CondKind: "cmp", CondCode: "eq", Target: "0x1010"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1010,
			Instrs: []Instr{
				{Op: OpOther, Src: "add x4, x22, #0x20"}, // true
				{Op: OpOther, Src: "stur x4, [x29, #-8]"},
				{Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1020,
			Instrs: []Instr{
				{Op: OpOther, Src: "stur x1, [x29, #-8]"}, // int, NOT bool
				{Op: OpJump, Src: "b 0x1030", Target: "0x1030"},
			},
			Succs: []Succ{{BlockID: 3}},
		})
		fir.addBlock(Block{
			ID: 3, StartVA: 0x1030,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldur x4, [x29, #-8]"},
				{Op: OpBranch, Src: "tbz w4, #4, #0x1040", CondKind: "bittest0", CondReg: "w4", CondBit: 4, Target: "0x1040"},
			},
			Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 5, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 4, StartVA: 0x1040,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #1"}, {Op: OpReturn, Src: "ret"}},
		})
		fir.addBlock(Block{
			ID: 5, StartVA: 0x1038,
			Instrs: []Instr{{Op: OpOther, Src: "mov x0, #2"}, {Op: OpReturn, Src: "ret"}},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, ">> 4 & 1") {
			t.Fatalf("mixed bool/int frame spill slot across join MUST NOT fold bit-4 test, got:\n%s", src)
		}
	})
}

func TestBuildX86IRMemoryTestBoolFoldsViaCmpBoolExpr(t *testing.T) {
	// End-to-end x86_64 machine bytes:
	//   48 89 7d f8          mov [rbp-0x8], rdi
	//   f6 45 f8 10          test byte ptr [rbp-0x8], 0x10
	//   75 06                jne +6 (to 0x1010)
	//   b8 01 00 00 00       mov eax, 1
	//   c3                   ret
	//   b8 02 00 00 00       mov eax, 2
	//   c3                   ret
	code := []byte{
		0x48, 0x89, 0x7d, 0xf8,
		0xf6, 0x45, 0xf8, 0x10,
		0x75, 0x06,
		0xb8, 0x01, 0x00, 0x00, 0x00,
		0xc3,
		0xb8, 0x02, 0x00, 0x00, 0x00,
		0xc3,
	}
	insts, err := DecodeX86Range(code, 0x1000)
	if err != nil {
		t.Fatalf("DecodeX86Range: %v", err)
	}
	cc, _ := sdk.DartRegisterCallingConvention("3.12.2", false)
	fir := BuildX86IR("x64_mem_test_bool", "3.12.2", true, insts, cc)
	fir.ArgRegIndices = []int{0}
	fir.ParamTypeNames = []string{"bool"}
	fir.ParamIsBool = []bool{true}
	src := EmitPseudocode(fir, nil, nil).Source
	if !strings.Contains(src, "if (!arg0)") {
		t.Fatalf("expected `if (!arg0)` from lifted x86 memory TEST, got:\n%s", src)
	}
	if strings.Contains(src, ">> 0") || strings.Contains(src, "& 16") {
		t.Fatalf("broken bittest or raw mask leaked from lifted x86 memory TEST:\n%s", src)
	}
}
