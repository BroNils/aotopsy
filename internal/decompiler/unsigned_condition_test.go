package decompiler

import (
	"strings"
	"testing"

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
	s.setCmp("a", "b", true, 32, cmpInt)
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
	s.setCmp("memoryValue", "7", true, 0, cmpInt)
	if got, ok := flagCondition(false, s, "hi"); ok {
		t.Fatalf("unknown-width unsigned comparison was guessed: %+v", got)
	}
}

// Every comparison operator has an integer flip, and flipping twice returns it.
func TestCmpFlipsIsTotal(t *testing.T) {
	for op, flipped := range cmpFlips {
		if back, ok := cmpFlips[flipped]; !ok || back != op {
			t.Errorf("cmpFlips[%q] = %q, which does not flip back (got %q, ok=%v)", op, flipped, back, ok)
		}
	}
}
