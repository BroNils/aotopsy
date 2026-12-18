package decompiler

import (
	"strings"
	"testing"
)

func TestFormatCoreOperatorCallAndWrapClosureReceiver(t *testing.T) {
	if got, ok := formatCoreOperatorCall("_StringBase.[]", []string{"s", "i"}); !ok || got != "s[i]" {
		t.Fatalf("formatCoreOperatorCall(s, i) = (%q, %v), want (\"s[i]\", true)", got, ok)
	}
	if got, ok := formatCoreOperatorCall("_StringBase.[]", []string{"(a) + (b)", "i"}); !ok || got != "((a) + (b))[i]" {
		t.Fatalf("formatCoreOperatorCall((a)+(b), i) = (%q, %v), want (\"((a) + (b))[i]\", true)", got, ok)
	}
	if got, ok := formatCoreOperatorCall("_StringBase.[]", []string{"s"}); ok {
		t.Fatalf("formatCoreOperatorCall with 1 arg unexpectedly matched: %q", got)
	}
	if got := wrapClosureReceiver("(a) + (b)"); got != "((a) + (b))" {
		t.Fatalf("wrapClosureReceiver((a) + (b)) = %q, want \"((a) + (b))\"", got)
	}
	if got := wrapClosureReceiver("(a + b)"); got != "(a + b)" {
		t.Fatalf("wrapClosureReceiver((a + b)) = %q, want \"(a + b)\"", got)
	}
	if got := wrapClosureReceiver(`(a ?? "(") + (b ?? ")")`); got != `((a ?? "(") + (b ?? ")"))` {
		t.Fatalf("wrapClosureReceiver string-paren expr = %q, want outer parens", got)
	}
	if got := wrapClosureReceiver("!x"); got != "(!x)" {
		t.Fatalf("wrapClosureReceiver(!x) = %q, want \"(!x)\"", got)
	}
	if got := wrapClosureReceiver("~x"); got != "(~x)" {
		t.Fatalf("wrapClosureReceiver(~x) = %q, want \"(~x)\"", got)
	}
}

func TestEmitDirectAndTailCallStringIndexOperator(t *testing.T) {
	sym := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "_StringBase.[]", true
		}
		return "", false
	}
	makeFIR := func(instrs []Instr) *FuncIR {
		return &FuncIR{
			Name:          "testStringIndex",
			DartVersion:   "3.9.2",
			LinkReg:       "x30",
			ReturnReg:     "x0",
			FrameReg:      "x29",
			StackReg:      "x15",
			CallArgRegs:   []string{"x1", "x2"},
			ArgRegs:       []string{"x1", "x2"},
			ArgRegIndices: []int{0, 1},
			CalleeAt: func(va uint64) (CalleeInfo, bool) {
				if va == 0x2000 {
					return CalleeInfo{FixedParams: 2}, true
				}
				return CalleeInfo{}, false
			},
			Blocks: []Block{{ID: 0, Instrs: instrs}},
		}
	}

	t.Run("direct_call", func(t *testing.T) {
		art := EmitPseudocode(makeFIR([]Instr{
			{Addr: 0x1000, Op: OpCall, Target: "0x2000", Src: "bl #0x2000"},
			{Addr: 0x1004, Op: OpReturn, Src: "ret"},
		}), sym, nil)
		if !strings.Contains(art.Source, "arg0[arg1]") || strings.Contains(art.Source, "_StringBase.[]") {
			t.Fatalf("expected direct _StringBase.[] call to emit arg0[arg1], got:\n%s", art.Source)
		}
	})

	t.Run("tail_jump", func(t *testing.T) {
		art := EmitPseudocode(makeFIR([]Instr{
			{Addr: 0x1000, Op: OpJump, Target: "0x2000", Src: "b #0x2000"},
		}), sym, nil)
		if !strings.Contains(art.Source, "return arg0[arg1];") || strings.Contains(art.Source, "_StringBase.[]") {
			t.Fatalf("expected tail-jump _StringBase.[] call to emit return arg0[arg1];, got:\n%s", art.Source)
		}
	})
}
