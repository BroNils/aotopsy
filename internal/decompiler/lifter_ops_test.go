package decompiler

import (
	"strings"
	"testing"
)

func wantIn(t *testing.T, what, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s: missing %q in:\n%s", what, w, got)
		}
	}
}

// F-031. MOVZ+MOVK is LoadImmediate's 64-bit constant; with both halves known
// the value is computed (it printed `31161 & ~4294901760 | 2654404608`).
func TestMovkConstantIsFolded(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xD28F3720, // mov x0, #0x79b9
		0xF2B3C6E0, // movk x0, #0x9e37, lsl #16
		0xD65F03C0, // ret
	)
	wantIn(t, "movk", got, "return 2654435769;")
}

// F-031. The bitfield family printed the pseudo-call bitField(...), which is not
// Dart, or (SBFX other than the Smi untag) dropped its result.
func TestBitfieldInstructionsAreExactDart(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xD3442C20, // ubfx x0, x1, #4, #8
		0xD65F03C0, // ret
	)
	wantIn(t, "ubfx", got, "x1 >>> 4 & 0xff")
	if strings.Contains(got, "bitField") {
		t.Errorf("bitField pseudo-call leaked:\n%s", got)
	}
	// Compressed Smi untag: the 32-bit word is sign-extended before the shift,
	// so a negative Smi stays negative.
	got = emitA64(t, "3.9.2", 0x1000,
		0x93417C20, // sbfx x0, x1, #1, #31
		0xD65F03C0, // ret
	)
	wantIn(t, "sbfx", got, "x1.toSigned(32) >> 1")
	got = emitA64(t, "3.9.2", 0x1000,
		0x93407C20, // sxtw x0, w1
		0xD65F03C0, // ret
	)
	wantIn(t, "sxtw", got, "x1.toSigned(32)")
}

// F-014. Byte/halfword/sign-extending loads read the field at that address;
// they were dropped, so the destination printed as its register name.
func TestSizedLoadsAreLifted(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x3840F020, // ldurb w0, [x1, #15]
		0xD65F03C0, // ret
	)
	wantIn(t, "ldurb", got, "return x1.f15;")
}

// F-022. A 32-bit load zero-extends a field of exactly that width; re-masking
// it with `& 0xffffffff` printed every compressed pointer and int32 field as
// arithmetic.
func TestWordLoadIsNotReMasked(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xB840B020, // ldur w0, [x1, #11]
		0xD65F03C0, // ret
	)
	wantIn(t, "ldur w", got, "return x1.f11;")
	got = emitX64(t, "3.9.2", 0x1000, []byte{
		0x8B, 0x47, 0x0B, // mov eax, [rdi+0xb]
		0xC3, // ret
	})
	wantIn(t, "mov eax", got, "return rdi.f11;")
}

// F-013. SDIV is `~/`; MSUB of the SDIV quotient is the remainder.
func TestIntegerDivisionIsLifted(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x9AC20C20, // sdiv x0, x1, x2
		0xD65F03C0, // ret
	)
	wantIn(t, "sdiv", got, "return x1 ~/ x2;")
	got = emitA64(t, "3.9.2", 0x1000,
		0x9AC20C23, // sdiv x3, x1, x2
		0x9B028460, // msub x0, x3, x2, x1
		0xD65F03C0, // ret
	)
	wantIn(t, "msub", got, "return x1.remainder(x2);")
	got = emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x89, 0xF8, // mov rax, rdi
		0x48, 0x99, // cqo
		0x48, 0xF7, 0xFE, // idiv rsi
		0xC3, // ret
	})
	wantIn(t, "idiv", got, "return rdi ~/ rsi;")
}

// F-028. Class-id loads on every architecture/version, not only ARM64 2.19+.
func TestClassIDLoadsAreNamed(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x8B, 0x47, 0xFF, // mov eax, [rdi-0x1]
		0xC1, 0xE8, 0x0C, // shr eax, 0xc
		0xC3, // ret
	})
	wantIn(t, "x64 2.19+", got, "return classId(rdi);")
	got = emitX64(t, "2.18.0", 0x1000, []byte{
		0x0F, 0xB7, 0x47, 0x01, // movzx eax, word [rdi+0x1]
		0xC3, // ret
	})
	wantIn(t, "x64 <=2.18", got, "return classId(rdi);")
	got = emitA64(t, "2.18.0", 0x1000,
		0x78401020, // ldurh w0, [x1, #1]
		0xD65F03C0, // ret
	)
	wantIn(t, "arm64 <=2.18", got, "return classId(x1);")
}

// F-028. LoadTaggedClassIdMayBeSmi compares a Smi-tagged class id against a
// tagged constant; the compare is folded so the class id can be named.
func TestTaggedClassIDCompareIsUntagged(t *testing.T) {
	got := emitA64(t, "2.18.0", 0x1000,
		0x78401022, // ldurh w2, [x1, #1]
		0xD37FF842, // lsl x2, x2, #1
		0xF105505F, // cmp x2, #0x154
		0x54000061, // b.ne 0x1014
		0xD2800020, // mov x0, #1
		0xD65F03C0, // ret
		0xD2800000, // mov x0, #0
		0xD65F03C0, // ret
	)
	wantIn(t, "tagged cid", got, "classId(x1)", "170")
	if strings.Contains(got, "340") {
		t.Errorf("tagged constant left in the compare:\n%s", got)
	}
}

// `xorps x, x` is 0.0.
func TestXorpsSelfIsZero(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x0F, 0x57, 0xC0, // xorps xmm0, xmm0
		0xC3, // ret
	})
	wantIn(t, "xorps", got, "return 0.0;")
}
