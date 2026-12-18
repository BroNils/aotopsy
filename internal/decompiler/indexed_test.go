package decompiler

import (
	"strings"
	"testing"
)

func TestIndexedAccessFoldingARM64AndX64(t *testing.T) {
	t.Run("arm64_compressed_array_load_and_store", func(t *testing.T) {
		fir := newFuncIR("arrayAccess", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1", "x2"}
		fir.ArgRegIndices = []int{0, 1}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "add x3, x1, x2, lsl #2", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "ldur w0, [x3, #15]", DefRegs: []string{"x0"}},
				{Op: OpOther, Src: "stur w0, [x3, #15]"},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "arg0[arg1] = ") || !strings.Contains(src, "return arg0[arg1];") {
			t.Fatalf("expected `arg0[arg1]` load and store, got:\n%s", src)
		}
	})

	t.Run("arm64_typed_data_byte_load_and_float64_store", func(t *testing.T) {
		fir := newFuncIR("typedData", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1", "x2", "x3"}
		fir.ArgRegIndices = []int{0, 1, 2}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "add x4, x1, x2", DefRegs: []string{"x4"}},
				{Op: OpOther, Src: "ldurb w0, [x4, #23]", DefRegs: []string{"x0"}},
				{Op: OpOther, Src: "add x5, x3, x2, lsl #3", DefRegs: []string{"x5"}},
				{Op: OpOther, Src: "stur x0, [x5, #23]"},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "arg2[arg1] = arg0[arg1];") {
			t.Fatalf("expected `arg2[arg1] = arg0[arg1];`, got:\n%s", src)
		}
	})

	t.Run("arm64_compute_element_address_zero_disp_store", func(t *testing.T) {
		fir := newFuncIR("computeAddr", 0x1000)
		fir.DartVersion = "2.12.0"
		fir.CompressedPointers = false
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1", "x2", "x3"}
		fir.ArgRegIndices = []int{0, 1, 2}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "add x4, x1, x2, lsl #3", DefRegs: []string{"x4"}},
				{Op: OpOther, Src: "add x4, x4, #23", DefRegs: []string{"x4"}},
				{Op: OpOther, Src: "str x3, [x4]"},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "arg0[arg1] = arg2;") {
			t.Fatalf("expected `arg0[arg1] = arg2;`, got:\n%s", src)
		}
	})

	t.Run("x64_sib_load_and_store_and_lea", func(t *testing.T) {
		fir := newFuncIR("x64Indexed", 0x1000)
		fir.DartVersion = "3.12.2"
		fir.CompressedPointers = true
		fir.FrameReg = "rbp"
		fir.StackReg = "rsp"
		fir.ReturnReg = "rax"
		fir.ArgRegs = []string{"rdi", "rcx", "rsi"}
		fir.ArgRegIndices = []int{0, 1, 2}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "movzxb eax, [rdi+rcx+0x17]", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "mov [rsi+8*rcx+0x17], rax"},
				{Op: OpOther, Src: "lea rdx, [rdi+4*rcx+0xf]", DefRegs: []string{"rdx"}},
				{Op: OpOther, Src: "mov [rdx], rax"},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		for _, want := range []string{"arg2[arg1] = arg0[arg1];", "arg0[arg1] = arg0[arg1];"} {
			if !strings.Contains(src, want) {
				t.Fatalf("expected %q in x64 indexed output, got:\n%s", want, src)
			}
		}
	})

	t.Run("allocate_array_constant_index_and_length", func(t *testing.T) {
		fir := newFuncIR("makeList", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1", "x2"}
		fir.ArgRegIndices = []int{0, 1}
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "AllocateArray", true
			}
			return "", false
		}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Op: OpOther, Src: "stur w1, [x0, #15]"},
				{Op: OpOther, Src: "stur w2, [x0, #19]"},
				{Op: OpOther, Src: "ldur w3, [x0, #11]", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "mov x0, x3", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, syms, nil).Source
		for _, want := range []string{"t1[0] = arg0", "t1[1] = arg1", "return t1.length;"} {
			if !strings.Contains(src, want) {
				t.Fatalf("expected %q for AllocateArray constant indexing, got:\n%s", want, src)
			}
		}
	})

	t.Run("rejects_non_indexed_pointer_arithmetic", func(t *testing.T) {
		fir := newFuncIR("nonIndexed", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.ThreadReg = "x26"
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ThreadFieldNames = map[int64]string{80: "top"}
		fir.ArgRegs = []string{"x1", "x2"}
		fir.ArgRegIndices = []int{0, 1}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				// Inline allocation tagging `(THR.top + 1).f23` MUST NOT fold to `THR.top[1]`.
				{Op: OpOther, Src: "ldr x3, [x26, #80]", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "add x3, x3, #1", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "stur x1, [x3, #23]"},
				// Uncompressed-only shift=3 at disp=15 MUST NOT fold on compressed 3.9.2.
				{Op: OpOther, Src: "add x4, x1, x2, lsl #3", DefRegs: []string{"x4"}},
				{Op: OpOther, Src: "ldur w0, [x4, #15]", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if strings.Contains(src, "THR.top[") {
			t.Fatalf("inline allocation tagging MUST NOT fold as array indexing:\n%s", src)
		}
		if strings.Contains(src, "arg0[arg1]") {
			t.Fatalf("invalid shift=3 at disp=15 MUST NOT fold as array indexing:\n%s", src)
		}
	})

	t.Run("rejects_large_const_offset_non_element_shifts_mixed_lea_unary_and_same_reg", func(t *testing.T) {
		fir := newFuncIR("soundnessGuards", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1", "x2"}
		fir.ArgRegIndices = []int{0, 1}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				// Large constant offset (PrepareLargeOffset): `add x3, x1, #8, lsl #12`
				{Op: OpOther, Src: "add x3, x1, #8, lsl #12", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "ldur w4, [x3, #15]", DefRegs: []string{"x4"}},
				// Non-element shift `lsl #5`
				{Op: OpOther, Src: "add x5, x1, x2, lsl #5", DefRegs: []string{"x5"}},
				{Op: OpOther, Src: "ldur w6, [x5, #15]", DefRegs: []string{"x6"}},
				// Unsigned right shift `lsr #32`
				{Op: OpOther, Src: "add x7, x1, x2, lsr #32", DefRegs: []string{"x7"}},
				{Op: OpOther, Src: "ldur w8, [x7, #23]", DefRegs: []string{"x8"}},
				// Unary `mvn` base must never fold to `~arg0[arg1]`
				{Op: OpOther, Src: "mvn x9, x1", DefRegs: []string{"x9"}},
				{Op: OpOther, Src: "add x9, x9, x2, lsl #2", DefRegs: []string{"x9"}},
				{Op: OpOther, Src: "ldur w10, [x9, #15]", DefRegs: []string{"x10"}},
				{Op: OpOther, Src: "add x0, x4, x6", DefRegs: []string{"x0"}},
				{Op: OpOther, Src: "add x0, x0, x8", DefRegs: []string{"x0"}},
				{Op: OpOther, Src: "add x0, x0, x10", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if strings.Contains(src, "[") {
			t.Fatalf("none of large-const-offset/lsl#5/lsr#32/unary-base should fold to subscript:\n%s", src)
		}

		// x64 mixed +/- LEA (`[rdi + 4*rcx - 0x10]`) and same-reg SIB (`[rdi + rdi + 0xf]`)
		firX := newFuncIR("x64Guards", 0x1000)
		firX.DartVersion = "3.12.2"
		firX.CompressedPointers = true
		firX.FrameReg = "rbp"
		firX.StackReg = "rsp"
		firX.ReturnReg = "rax"
		firX.ArgRegs = []string{"rdi", "rcx"}
		firX.ArgRegIndices = []int{0, 1}
		firX.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "lea rdx, [rdi+4*rcx-0x10]", DefRegs: []string{"rdx"}},
				{Op: OpOther, Src: "mov rsi, [rdx+0xf]", DefRegs: []string{"rsi"}},
				{Op: OpOther, Src: "mov rax, [rdi+rdi+0xf]", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "add rax, rsi", DefRegs: []string{"rax"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		srcX := EmitPseudocode(firX, nil, nil).Source
		if strings.Contains(srcX, "[") {
			t.Fatalf("mixed +/- lea and same-reg SIB must NOT fold to subscript:\n%s", srcX)
		}
	})

	t.Run("compressed_smi_tagged_indices_arm64_and_x64", func(t *testing.T) {
		// ARM64 compressed OneByteString Smi-tagged: `asr w16, w2, #1; add x16, x1, w16, sxtw; ldurb w0, [x16, #15]`
		fir := newFuncIR("smiStrARM64", 0x1000)
		fir.DartVersion = "3.9.2"
		fir.CompressedPointers = true
		fir.FrameReg = "x29"
		fir.StackReg = "x15"
		fir.ReturnReg = "x0"
		fir.ArgRegs = []string{"x1", "x2"}
		fir.ArgRegIndices = []int{0, 1}
		fir.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "asr w16, w2, #1", DefRegs: []string{"x16"}},
				{Op: OpOther, Src: "add x16, x1, w16, sxtw", DefRegs: []string{"x16"}},
				{Op: OpOther, Src: "ldurb w0, [x16, #15]", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		src := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(src, "return arg0[arg1 >> 1];") {
			t.Fatalf("expected clean `return arg0[arg1 >> 1];` without & 0xffffffff, got:\n%s", src)
		}

		// x64 compressed Array Smi-tagged: `or ecx, ecx; mov eax, [rdi+2*rcx+0xf]`
		firX := newFuncIR("smiArrX64", 0x1000)
		firX.DartVersion = "3.12.2"
		firX.CompressedPointers = true
		firX.FrameReg = "rbp"
		firX.StackReg = "rsp"
		firX.ReturnReg = "rax"
		firX.ArgRegs = []string{"rdi", "rcx"}
		firX.ArgRegIndices = []int{0, 1}
		firX.addBlock(Block{
			ID: 0, StartVA: 0x1000, IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "or ecx, ecx", DefRegs: []string{"rcx"}},
				{Op: OpOther, Src: "mov eax, [rdi+2*rcx+0xf]", DefRegs: []string{"rax"}},
				{Op: OpReturn, Src: "ret"},
			},
		})
		srcX := EmitPseudocode(firX, nil, nil).Source
		if !strings.Contains(srcX, "return arg0[arg1];") {
			t.Fatalf("expected clean `return arg0[arg1];` without & 0xffffffff, got:\n%s", srcX)
		}
	})
}
