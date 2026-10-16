package decompiler

import (
	"strings"
	"testing"
)

// Regression tests from real encodings (GNU as), in the shapes the SDK emits
// (boxidiom.go). Before, the Mint arm printed as a second definition of the
// value: a join variable assigned `AllocateMint...()..f7 = v` on one path.

// BoxInt64, compressed pointers (3.9.2 arm64): the walk takes the Smi path.
func TestBoxInt64SlowPathIsElided(t *testing.T) {
	got := emitA64Sym(t, "3.9.2", 0x1000, map[uint64]string{0x110C: "AllocateMintSharedWithoutFPURegs"},
		0x937F78A0, // sbfiz x0, x5, #1, #31
		0xEB8004BF, // cmp x5, x0, asr #1
		0x54000060, // b.eq done
		0x94000040, // bl AllocateMint
		0xF8007005, // stur x5, [x0, #7]
		0xD65F03C0, // done: ret
	)
	wantIn(t, "box", got, "return x5.toSigned(31) << 1;")
	for _, bad := range []string{"Allocate", "phi_", "orphan", "if ("} {
		if strings.Contains(got, bad) {
			t.Errorf("box slow path still shown (%q):\n%s", bad, got)
		}
	}
}

// LoadInt64FromBoxOrSmi on arm64: SmiUntag, TBZ bit 0, Mint value load.
func TestUnboxInt64SlowPathIsElidedA64(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x93417C41, // sbfx x1, x2, #1, #31
		0x36000042, // tbz w2, #0, done
		0xF8407041, // ldur x1, [x2, #7]
		0xAA0103E0, // done: mov x0, x1
		0xD65F03C0, // ret
	)
	wantIn(t, "unbox a64", got, "return x2.toSigned(32) >> 1;")
	if strings.Contains(got, ".f7") || strings.Contains(got, "phi_") {
		t.Errorf("unbox slow path still shown:\n%s", got)
	}
}

// LoadInt64FromBoxOrSmi on x64 (compressed): SmiUntagAndSignExtend, JAE on the
// carry of SAR, Mint value load.
func TestUnboxInt64SlowPathIsElidedX64(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x63, 0xD1, // movsxd rdx, ecx
		0x48, 0xD1, 0xFA, // sar rdx, 1
		0x73, 0x04, // jae done
		0x48, 0x8B, 0x51, 0x07, // mov rdx, [rcx+0x7]
		0x48, 0x89, 0xD0, // done: mov rax, rdx
		0xC3, // ret
	})
	if strings.Contains(got, ".f7") || strings.Contains(got, "phi_") || strings.Contains(got, "/* cond */") {
		t.Errorf("unbox slow path still shown:\n%s", got)
	}
}

// Non-compressed x64 (2.12.0): SmiUntag halved the register, so the Mint value
// is loaded from Address(value, TIMES_2, Mint::value_offset()).
func TestUnboxInt64SlowPathIsElidedX64Uncompressed(t *testing.T) {
	got := emitX64(t, "2.12.0", 0x1000, []byte{
		0x49, 0x89, 0xF8, // mov r8, rdi
		0x49, 0xD1, 0xF8, // sar r8, 1
		0x73, 0x08, // jae done
		0x4E, 0x8B, 0x04, 0x45, 0x08, 0x00, 0x00, 0x00, // mov r8, [r8*2+0x8]
		0x4C, 0x89, 0xC0, // done: mov rax, r8
		0xC3, // ret
	})
	if strings.Contains(got, ".f8") || strings.Contains(got, "phi_") || strings.Contains(got, "/* cond */") {
		t.Errorf("unbox slow path still shown:\n%s", got)
	}
}

// A load from +7 behind anything other than the Smi test of that object is an
// ordinary branch and keeps its join variable.
func TestPlusSevenLoadBehindOtherTestIsABranch(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xD2800001, // mov x1, #0
		0xB4000042, // cbz x2, done
		0xF8407041, // ldur x1, [x2, #7]
		0xAA0103E0, // done: mov x0, x1
		0xD65F03C0, // ret
	)
	wantIn(t, "not unbox", got, "= x2.f7;", "= 0;", "return phi_b")
}
