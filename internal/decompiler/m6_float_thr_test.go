package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

func TestM6FPBitReinterpretationAndTHRMath(t *testing.T) {
	t.Run("arm64_pool_imm_to_fp_reg_pi", func(t *testing.T) {
		fir := &FuncIR{
			Name:        "piMulA64",
			DartVersion: "3.9.2",
			ReturnReg:   "x0",
			PoolReg:     "x27",
			ThreadReg:   "x26",
			NullReg:     "x22",
			Blocks: []Block{{
				ID:     0,
				IsTerm: true,
				Instrs: []Instr{
					{Op: OpLoadPool, Target: "d1", PoolIndex: 10, Src: "ldr d1, [x27, #0x50]"},
					{Op: OpOther, Src: "fmul d0, d0, d1"},
					{Op: OpOther, Src: "fmov x0, d0"},
					{Op: OpReturn, Src: "ret"},
				},
			}},
		}
		pool := func(idx int) (string, bool) {
			if idx == 10 {
				return "0x400921fb54442d18", true // IEEE-754 float64 pi
			}
			return "", false
		}
		got := EmitPseudocode(fir, nil, pool).Source
		if !strings.Contains(got, "3.141592653589793") {
			t.Fatalf("expected IEEE-754 pi constant, got:\n%s", got)
		}
		if strings.Contains(got, "4614256650576692846") {
			t.Fatalf("raw integer bits leaked into FP expression:\n%s", got)
		}
	})

	t.Run("x64_thr_nan_negate_abs_and_isolate_group", func(t *testing.T) {
		thrFields := map[int64]string{
			0x20:  "isolate_group",
			0x100: "double_nan_address",
			0x108: "double_negate_address",
			0x110: "double_abs_address",
		}
		fir := &FuncIR{
			Name:               "thrMathX64",
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			ReturnReg:          "rax",
			ThreadReg:          sdk.X86ThreadRegStr,
			ThreadFieldNames:   thrFields,
			Blocks: []Block{{
				ID:     0,
				IsTerm: true,
				Instrs: []Instr{
					// double.nan via THR.double_nan_address
					{Op: OpOther, Src: "mov rcx, [r14+0x100]"},
					{Op: OpOther, Src: "movsd_xmm xmm1, [rcx]"},
					// -xmm0 via THR.double_negate_address
					{Op: OpOther, Src: "mov rdx, [r14+0x108]"},
					{Op: OpOther, Src: "xorpd xmm0, [rdx]"},
					// xmm0.abs() via THR.double_abs_address
					{Op: OpOther, Src: "mov rsi, [r14+0x110]"},
					{Op: OpOther, Src: "andpd xmm0, [rsi]"},
					// add double.nan
					{Op: OpOther, Src: "addsd xmm0, xmm1"},
					// isolate_group cachedClassTable (offset 24 on 3.9.2)
					{Op: OpOther, Src: "mov r8, [r14+0x20]"},
					{Op: OpOther, Src: "mov rax, [r8+0x18]"},
					{Op: OpOther, Src: "movsd_xmm [rax+0x7], xmm0"},
					{Op: OpReturn, Src: "ret"},
				},
			}},
		}
		got := EmitPseudocode(fir, nil, nil).Source
		for _, want := range []string{"(-xmm0).abs()", "double.nan", "THR.isolate_group.cachedClassTable"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in:\n%s", want, got)
			}
		}
		if strings.Contains(got, "isolate_group.f24") || strings.Contains(got, "double_nan_address") {
			t.Errorf("raw THR math/isolate_group field leaked:\n%s", got)
		}
	})

	t.Run("x64_unary_xmm_with_constant_dst_ne_src", func(t *testing.T) {
		thrFields := map[int64]string{
			0x108: "double_negate_address",
			0x110: "double_abs_address",
		}
		fir := &FuncIR{
			Name:               "unaryXmmDstNeSrc",
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			ReturnReg:          "rax",
			ThreadReg:          sdk.X86ThreadRegStr,
			ThreadFieldNames:   thrFields,
			Blocks: []Block{{
				ID:     0,
				IsTerm: true,
				Instrs: []Instr{
					// SDK UNARY_XMM_WITH_CONSTANT (dst != src):
					// mov r11, [THR+double_negate_address]; movups xmm1, [r11]; xorpd xmm1, xmm0
					{Op: OpOther, Src: "mov r11, [r14+0x108]"},
					{Op: OpOther, Src: "movups xmm1, [r11]"},
					{Op: OpOther, Src: "xorpd xmm1, xmm0"},
					// mov r11, [THR+double_abs_address]; movups xmm2, [r11]; andpd xmm2, xmm1
					{Op: OpOther, Src: "mov r11, [r14+0x110]"},
					{Op: OpOther, Src: "movups xmm2, [r11]"},
					{Op: OpOther, Src: "andpd xmm2, xmm1"},
					{Op: OpOther, Src: "movsd_xmm [rax+0x7], xmm2"},
					{Op: OpReturn, Src: "ret"},
				},
			}},
		}
		got := EmitPseudocode(fir, nil, nil).Source
		if !strings.Contains(got, "(-xmm0).abs()") {
			t.Fatalf("expected dst!=src UNARY_XMM_WITH_CONSTANT to fold to (-xmm0).abs(), got:\n%s", got)
		}
		if strings.Contains(got, "xmm1") || strings.Contains(got, "xmm2") || strings.Contains(got, "double_abs_address") {
			t.Fatalf("leaked temp xmm or THR constant:\n%s", got)
		}
	})

	t.Run("pool_display_rich_decoding", func(t *testing.T) {
		for _, tc := range []struct {
			in   string
			want string
			kind ir.VMObjKind
		}{
			{"Closure: Foo@123.bar", "Foo.bar", ir.VMObjClosure},
			{"Closure: Foo.run.<anonymous closure>", "closure(Foo.run)", ir.VMObjClosure},
			{"Enum: Brightness.dark", "Brightness.dark", ir.VMObjNone},
			{"Instance: EmptyConst()", "const EmptyConst()", ir.VMObjNone},
			{"Instance: Duration", "constInstance(Duration)", ir.VMObjNone},
			{`const ["$x", 1]`, `const ["\$x", 1]`, ir.VMObjArray},
		} {
			e := poolDisplayToExpr(tc.in, 5)
			if got := ir.Render(e); got != tc.want {
				t.Errorf("poolDisplayToExpr(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if e.Type().VMKind != tc.kind {
				t.Errorf("poolDisplayToExpr(%q).VMKind = %v, want %v", tc.in, e.Type().VMKind, tc.kind)
			}
		}
	})
}
