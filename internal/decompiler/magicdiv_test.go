package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/ir"
)

// Every divisor's magic and shift lead back to it, and only to it.
func TestDivisorForMagicRoundTrips(t *testing.T) {
	check := func(d int64) {
		m, s := ir.CalculateMagicAndShift(d)
		corr := ""
		switch {
		case d > 0 && m < 0:
			corr = "+"
		case d < 0 && m > 0:
			corr = "-"
		}
		if got, ok := ir.DivisorForMagic(m, s, corr); !ok || got != d {
			t.Fatalf("DivisorForMagic(%d, %d, %q) = %d, %v; want %d", m, s, corr, got, ok, d)
		}
	}
	for d := int64(2); d <= 20000; d++ {
		check(d)
		check(-d)
	}
	for _, d := range []int64{1 << 40, 1<<62 + 3, 1000000007, -(1 << 33) - 1} {
		check(d)
	}
	// SDK values (Hacker's Delight): 7 -> 0x4924924924924925 >> 1.
	if m, s := ir.CalculateMagicAndShift(7); m != 0x4924924924924925 || s != 1 {
		t.Errorf("magic(7) = %#x, %d", m, s)
	}
}

// F-027. x64 `x ~/ c` and `x % c` multiply by a magic number; the quotient
// printed as `(rdx >> 1 >>> 63) + (rdx >> 1)` with the multiply not shown.
// Real encodings of EmitInt64ModTruncDiv (il_x64.cc).
func TestMagicDivisionIsTruncatingDivide(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x89, 0xF8, // mov rax, rdi
		0x49, 0x89, 0xC3, // mov r11, rax
		0x48, 0xB8, 0x25, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49, // movabs rax, magic(7)
		0x49, 0xF7, 0xEB, // imul r11
		0x48, 0xD1, 0xFA, // sar rdx, 1
		0x48, 0x89, 0xD0, // mov rax, rdx
		0x48, 0xC1, 0xEA, 0x3F, // shr rdx, 63
		0x48, 0x01, 0xC2, // add rdx, rax
		0x48, 0x89, 0xD0, // mov rax, rdx
		0xC3, // ret
	})
	wantIn(t, "x ~/ 7", got, "return rdi ~/ 7;")
}

// F-013/F-027. Dart's `%` is Euclidean: the truncating remainder is followed
// by a fix-up adding |d| when it is negative. It printed as a join of the two
// (`if (/* cond */) { r } else { r + 10 }`).
func TestEuclideanModuloIsPercent(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x89, 0xF8, // mov rax, rdi
		0x49, 0x89, 0xC3, // mov r11, rax
		0x48, 0xB8, 0x67, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, // movabs rax, magic(10)
		0x49, 0xF7, 0xEB, // imul r11
		0x48, 0xC1, 0xFA, 0x02, // sar rdx, 2
		0x48, 0x89, 0xD0, // mov rax, rdx
		0x48, 0xC1, 0xEA, 0x3F, // shr rdx, 63
		0x48, 0x01, 0xC2, // add rdx, rax
		0x4C, 0x89, 0xD8, // mov rax, r11
		0x41, 0xBB, 0x0A, 0x00, 0x00, 0x00, // mov r11d, 10
		0x49, 0x0F, 0xAF, 0xD3, // imul rdx, r11
		0x48, 0x29, 0xD0, // sub rax, rdx
		0x7D, 0x03, // jge pos
		0x4C, 0x01, 0xD8, // add rax, r11
		0x48, 0x89, 0xC2, // pos: mov rdx, rax
		0x48, 0x89, 0xD0, // mov rax, rdx
		0xC3, // ret
	})
	wantIn(t, "x64 x % 10", got, "return rdi % 10;")
	got = emitA64(t, "3.9.2", 0x1000,
		0xD2800142, // mov x2, #10
		0x9AC20C23, // sdiv x3, x1, x2
		0x9B028460, // msub x0, x3, x2, x1
		0xEB1F001F, // cmp x0, xzr
		0x5400004B, // b.lt fix
		0xD65F03C0, // done: ret
		0x8B020000, // fix: add x0, x0, x2
		0x17FFFFFE, // b done
	)
	wantIn(t, "arm64 x % 10", got, "return x1 % 10;")
}

// The same triangle on a value that is not a remainder is a real choice.
func TestFixupOnNonRemainderIsABranch(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xD2800142, // mov x2, #10
		0xAA0103E0, // mov x0, x1
		0xEB1F001F, // cmp x0, xzr
		0x5400004B, // b.lt fix
		0xD65F03C0, // done: ret
		0x8B020000, // fix: add x0, x0, x2
		0x17FFFFFE, // b done
	)
	wantIn(t, "not a remainder", got, "x1 < 0", "x1 + 10")
	if strings.Contains(got, "%") {
		t.Errorf("non-remainder folded to %%:\n%s", got)
	}
}
