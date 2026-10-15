package decompiler

import (
	"strings"
	"testing"
)

// F-024. After FCMP, ARM64 LE is also taken when either operand is NaN (NZCV =
// 0011 makes N != V). The SDK compiles `if (b > a) return 1; return 0;` as
// `fcmp b, a; b.le else` -- so printing the branch as `v1 <= v0` claims NaN
// returns 1 when the binary returns 0. The exact rendering prints the side that
// needs no NaN term: `if (v1 > v0) { return 1; } else { return 0; }`.
func TestFcmpLessOrEqualBranchKeepsNaNSemantics(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x1E602020, // fcmp d1, d0
		0x5400006D, // b.le 0x1010
		0xD2800020, // mov x0, #1
		0xD65F03C0, // ret
		0xD2800000, // mov x0, #0
		0xD65F03C0, // ret
	)
	if !strings.Contains(got, "if (v1 > v0) {") {
		t.Fatalf("FCMP+LE not rendered as the NaN-false side:\n%s", got)
	}
	if i, j := strings.Index(got, "return 1;"), strings.Index(got, "return 0;"); i < 0 || j < 0 || i > j {
		t.Fatalf("branch arms not swapped with the condition:\n%s", got)
	}
}

// F-024. COMISD leaves the integer compare paths with no operand width, so the
// unsigned Jcc that the SDK uses after it (jbe/ja/jb/jae) printed `/* cond */`
// for every double comparison on x86_64. JBE is taken for `<=` OR unordered.
func TestComisdBranchIsRendered(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x66, 0x0F, 0x2F, 0xC1, // comisd xmm0, xmm1
		0x76, 0x06, // jbe +6
		0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
		0xC3,                         // ret
		0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
		0xC3, // ret
	})
	if strings.Contains(got, "/* cond */") {
		t.Fatalf("COMISD branch left as a placeholder:\n%s", got)
	}
	if !strings.Contains(got, "if (xmm0 > xmm1) {") {
		t.Fatalf("JBE after COMISD not rendered as the ordered `>` side:\n%s", got)
	}
}

// F-024. JP after COMISD is the NaN test the SDK emits first for every double
// comparison (and alone for `isNaN`).
func TestComisdParityIsNaNTest(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x66, 0x0F, 0x2F, 0xC0, // comisd xmm0, xmm0
		0x7A, 0x06, // jp +6
		0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
		0xC3,                         // ret
		0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
		0xC3, // ret
	})
	if !strings.Contains(got, "(xmm0).isNaN") {
		t.Fatalf("JP after COMISD x, x is not rendered as isNaN:\n%s", got)
	}
}

// F-024. TBZ/TBNZ on bit 63 is the SDK's `x >= 0` / `x < 0`
// (CanGenerateCbzTbz); it printed as `((x1 >> 63) & 1) == 0`.
func TestTbzBit63IsSignTest(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xB6F80061, // tbz x1, #63, 0x100c
		0xD2800020, // mov x0, #1
		0xD65F03C0, // ret
		0xD2800000, // mov x0, #0
		0xD65F03C0, // ret
	)
	if strings.Contains(got, ">> 63") {
		t.Fatalf("sign test rendered as a bit test:\n%s", got)
	}
	if !strings.Contains(got, "x1 >= 0") && !strings.Contains(got, "x1 < 0") {
		t.Fatalf("sign test not rendered as a comparison with zero:\n%s", got)
	}
}

// F-024. CSET after FCMP: LT is taken for `<` or unordered, so `cset x0, lt` is
// 1 for NaN. `(v0 < v1 ? 1 : 0)` says 0.
func TestFcmpCsetLessThanKeepsNaNSemantics(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x1E612000, // fcmp d0, d1
		0x9A9FA7E0, // cset x0, lt
		0xD65F03C0, // ret
	)
	if strings.Contains(got, "v0 < v1 ? 1 : 0") {
		t.Fatalf("CSET LT after FCMP rendered NaN-false:\n%s", got)
	}
	if !strings.Contains(got, "v0 >= v1 ? 0 : 1") {
		t.Fatalf("CSET LT after FCMP not rendered exactly:\n%s", got)
	}
}
