package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/ir"
	"golang.org/x/arch/x86/x86asm"
)

func TestUnsignedAndSignedBranchConditionsRemainDistinct(t *testing.T) {
	if x86JccCondCode(x86asm.JB) != "lo" || x86JccCondCode(x86asm.JL) != "lt" {
		t.Fatal("x86 JB/JL signedness classification collapsed")
	}
	if arm64CondCode("lo") != "lo" || arm64CondCode("cc") != "lo" || arm64CondCode("lt") != "lt" {
		t.Fatal("ARM64 LO/LT signedness classification collapsed")
	}

	s := newLiftState("")
	s.setCmp(ir.TempVar("a", ir.ValType{}), ir.TempVar("b", ir.ValType{}), true, 32, ir.CmpInt)
	u, ok := flagCondition(false, s, "lo")
	if !ok || !strings.Contains(u.Pos, "0xffffffff") {
		t.Fatalf("unsigned 32-bit comparison was not masked: %q ok=%v", u.Pos, ok)
	}
	signed, ok := flagCondition(false, s, "lt")
	if !ok || signed.Pos != "a < b" || signed.Neg != "a >= b" {
		t.Fatalf("signed comparison changed unexpectedly: %+v ok=%v", signed, ok)
	}
	if u.Pos == signed.Pos {
		t.Fatalf("signed and unsigned conditions rendered identically: %q", u.Pos)
	}
}

func TestUnsignedConditionWithoutWidthDegradesToUnknown(t *testing.T) {
	s := newLiftState("")
	s.setCmp(ir.TempVar("memoryValue", ir.ValType{}), ir.IntConst(7), true, 0, ir.CmpInt)
	if got, ok := flagCondition(false, s, "hi"); ok {
		t.Fatalf("unknown-width unsigned comparison was guessed: %+v", got)
	}
}

// Every comparison operator has an integer flip, and flipping twice returns it.
func TestCmpFlipsIsTotal(t *testing.T) {
	s := newLiftState("")
	s.setCmp(ir.TempVar("a", ir.ValType{}), ir.TempVar("b", ir.ValType{}), true, 64, ir.CmpInt)
	pairs := [][2]string{{"eq", "ne"}, {"lt", "ge"}, {"le", "gt"}, {"lo", "hs"}, {"ls", "hi"}}
	for _, p := range pairs {
		c1, ok1 := flagCondition(false, s, p[0])
		c2, ok2 := flagCondition(false, s, p[1])
		if !ok1 || !ok2 {
			t.Fatalf("flagCondition failed for %v", p)
		}
		if c1.Pos != c2.Neg || c1.Neg != c2.Pos {
			t.Errorf("pair %v not symmetric: (%q/%q) vs (%q/%q)", p, c1.Pos, c1.Neg, c2.Pos, c2.Neg)
		}
	}
}
