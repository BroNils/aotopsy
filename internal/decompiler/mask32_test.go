package decompiler

import (
	"strings"
	"testing"
)

func TestCompressedPointerMask32CleanupF022(t *testing.T) {
	t.Run("compressed_null_and_sentinel_and_reg_equality_unmasked", func(t *testing.T) {
		fir := newFuncIR("cmpCompressed", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.NullReg = "x22"
		fir.ThreadReg = "x26"
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ThreadFieldNames = map[int64]string{96: "object_sentinel"}
		fir.ArgRegs = []string{"x1", "x2"}
		fir.ArgRegIndices = []int{0, 1}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpOther, Src: "cmp w1, w22"},
				{Op: OpBranch, Src: "b.eq 0x1020", CondKind: "cmp", CondCode: "eq"},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x0, #1", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1030,
			Instrs: []Instr{
				{Op: OpOther, Src: "ldr x3, [x26, #96]", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "cmp w1, w3"},
				{Op: OpBranch, Src: "b.eq 0x1040", CondKind: "cmp", CondCode: "eq"},
			},
			Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 4, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 3, StartVA: 0x1040, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x0, #2", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		fir.addBlock(Block{
			ID: 4, StartVA: 0x1050,
			Instrs: []Instr{
				{Op: OpOther, Src: "cmp w1, w2"},
				{Op: OpBranch, Src: "b.eq 0x1060", CondKind: "cmp", CondCode: "eq"},
			},
			Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 6, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 5, StartVA: 0x1060, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x0, #3", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		fir.addBlock(Block{
			ID: 6, StartVA: 0x1070, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x0, #4", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		for _, want := range []string{"arg0 == null", "arg0 == THR.object_sentinel", "arg0 == arg1"} {
			if !strings.Contains(src, want) {
				t.Fatalf("expected %q without & 0xffffffff, got:\n%s", want, src)
			}
		}
		if strings.Contains(src, "0xffffffff") {
			t.Fatalf("unexpected 0xffffffff leaked in compressed eq/ne comparisons:\n%s", src)
		}
	})

	t.Run("compressed_heap_field_context_array_stores_unmasked_while_typed_data_preserved", func(t *testing.T) {
		fir := newFuncIR("storeCompressed", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1", "x2", "x3"}
		fir.ArgRegIndices = []int{0, 1, 2}
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "AllocateContext", true
			}
			return "", false
		}
		fir.ReceiverClassID = 42
		fir.FieldNameResolver = func(cid int, off int64) string {
			if cid == 42 && off == 12 {
				return "child"
			}
			return ""
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Op: OpOther, Src: "stur w1, [x0, #15]"}, // Context.captured_0 -> unmasked
				{Op: OpOther, Src: "stur w2, [x1, #11]"}, // named Dart instance field `.child` -> unmasked
				// Compressed Array indexed store (disp=15) -> unmasked
				{Op: OpOther, Src: "add x4, x1, x3, lsl #2", DefRegs: []string{"x4"}},
				{Op: OpOther, Src: "stur w2, [x4, #15]"},
				// Dynamic TypedData Uint32List indexed store (disp=23) -> MUST keep & 0xffffffff!
				{Op: OpOther, Src: "add x5, x1, x3, lsl #2", DefRegs: []string{"x5"}},
				{Op: OpOther, Src: "stur w2, [x5, #23]"},
				// Constant-index Uint32List / FFI Pointer<Uint32> store (unresolved raw .f23/.f8) -> MUST keep & 0xffffffff!
				{Op: OpOther, Src: "stur w2, [x1, #23]"},
				{Op: OpOther, Src: "ldr x6, [x1, #7]", DefRegs: []string{"x6"}},
				{Op: OpOther, Src: "stur w2, [x6, #8]"},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, syms, nil).Source
		for _, want := range []string{
			".captured_0 = arg0;",
			"arg0.child = arg1;",
			"arg0[arg2] = arg1;",
			"arg0[arg2] = arg1 & 0xffffffff;",
			"arg0.f23 = arg1 & 0xffffffff;",
			"arg0.f7.f8 = arg1 & 0xffffffff;",
		} {
			if !strings.Contains(src, want) {
				t.Fatalf("expected %q, got:\n%s", want, src)
			}
		}
	})

	t.Run("tbz_low_bit_drops_redundant_mask32", func(t *testing.T) {
		fir := newFuncIR("smiCheck", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1"}
		fir.ArgRegIndices = []int{0}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Op: OpBranch, Src: "tbz w1, #0, 0x1020", CondKind: "bittest0", CondReg: "w1", CondBit: 0},
			},
			Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		})
		fir.addBlock(Block{
			ID: 1, StartVA: 0x1020, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x0, #1", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		fir.addBlock(Block{
			ID: 2, StartVA: 0x1030, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x0, #0", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if strings.Contains(src, "0xffffffff") {
			t.Fatalf("tbz w1, #0 MUST NOT emit redundant & 0xffffffff:\n%s", src)
		}
	})

	t.Run("alreadyMaskedWithin_and_formatAndExpr_and_int32_cmp_precedence_guards", func(t *testing.T) {
		if got := truncateRegExpr("t5 >> 1 & 31", 32); got != "t5 >> 1 & 31" {
			t.Errorf("decimal mask 31 was re-masked: %q", got)
		}
		if got := truncateRegExpr("stack_p8.toSigned(32) & 0xffffffff", 32); got != "stack_p8.toSigned(32) & 0xffffffff" {
			t.Errorf("unparenthesized 0xffffffff mask was re-masked: %q", got)
		}
		// Lower-precedence OR must still be wrapped.
		if got := truncateRegExpr("a | b & 0xffffffff", 32); got != "(a | b & 0xffffffff & 0xffffffff)" && got != "((a | b & 0xffffffff) & 0xffffffff)" {
			t.Errorf("OR-top-level expr was wrongly considered masked: %q", got)
		}
		// (x & 0xffffffff) & 1 == (x & 1) mathematically.
		if got := formatAndExpr("(x & 0xffffffff)", "1"); got != "(x & 1)" {
			t.Errorf("formatAndExpr did not simplify redundant 0xffffffff & 1: %q", got)
		}
		// Lower-precedence OR/XOR inside ((a | b) & 0xffffffff) MUST retain parens!
		if got := formatAndExpr("((arg0 | arg1) & 0xffffffff)", "1"); got != "((arg0 | arg1) & 1)" {
			t.Errorf("formatAndExpr broke OR precedence: got %q, want `((arg0 | arg1) & 1)`", got)
		}
		// Unparenthesized `a | b & 0xffffffff` MUST NOT unwrap b's mask.
		if got := unwrapUint32Mask("a | b & 0xffffffff"); got != "a | b & 0xffffffff" {
			t.Errorf("unwrapUint32Mask wrongly stripped mask under OR: got %q", got)
		}
		// Genuine 32-bit int arithmetic equality MUST retain & 0xffffffff.
		sInt := newLiftState("")
		sInt.setCmp("((arg0 + arg1) & 0xffffffff)", "(arg2 & 0xffffffff)", true, 32, cmpInt)
		if c, ok := flagCondition(true, sInt, "eq"); !ok || !strings.Contains(c.Pos, "0xffffffff") {
			t.Errorf("32-bit int arithmetic equality lost truncation mask: %q ok=%v", c.Pos, ok)
		}
		// Unsigned 32-bit comparison must not double-mask already-masked operands.
		s := newLiftState("")
		s.setCmp("(x & 0xffffffff)", "10", true, 32, cmpInt)
		if u, ok := flagCondition(true, s, "hi"); !ok || strings.Contains(u.Pos, "0xffffffff) & 0xffffffff") {
			t.Errorf("unsigned 32-bit comparison double-masked operand: %q ok=%v", u.Pos, ok)
		}
	})
}
