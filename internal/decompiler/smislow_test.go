package decompiler

import (
	"strings"
	"testing"
)

// Regression tests from real encodings (GNU as), in the shapes the SDK emits
// (smislow.go). Before, the Mint arm printed as a second definition of the
// value: a join variable assigned `AllocateMint...()..f7 = v` on one path.

// BoxInt64, compressed pointers (3.9.2 arm64): the Mint slow path is elided and
// the Dart int value (`x5`) is recovered without its Smi-tag shift.
func TestBoxInt64SlowPathIsElided(t *testing.T) {
	got := emitA64Sym(t, "3.9.2", 0x1000, map[uint64]string{0x110C: "AllocateMintSharedWithoutFPURegs"},
		0x937F78A0, // sbfiz x0, x5, #1, #31
		0xEB8004BF, // cmp x5, x0, asr #1
		0x54000060, // b.eq done
		0x94000040, // bl AllocateMint
		0xF8007005, // stur x5, [x0, #7]
		0xD65F03C0, // done: ret
	)
	wantIn(t, "box", got, "return x5;")
	for _, bad := range []string{"Allocate", "phi_", "orphan", "if (", "toSigned(31) << 1"} {
		if strings.Contains(got, bad) {
			t.Errorf("box slow path still shown (%q):\n%s", bad, got)
		}
	}
}

// LoadInt64FromBoxOrSmi on arm64: SmiUntag, TBZ bit 0, Mint value load.
// Recovers the Dart int value (`x2`) without its Smi-untag shift.
func TestUnboxInt64SlowPathIsElidedA64(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x93417C41, // sbfx x1, x2, #1, #31
		0x36000042, // tbz w2, #0, done
		0xF8407041, // ldur x1, [x2, #7]
		0xAA0103E0, // done: mov x0, x1
		0xD65F03C0, // ret
	)
	wantIn(t, "unbox a64", got, "return x2;")
	if strings.Contains(got, ".f7") || strings.Contains(got, "phi_") || strings.Contains(got, "toSigned(32) >> 1") {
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

// F-035. LoadClassIdMayBeSmi: kSmiCid on the Smi path, LoadClassId otherwise.
// Both are classId(o); the ladders of `o is ...` tests printed the Smi path's
// constant (`(60 - 60 & ...) > ...`) or a join of 60 and classId(o).
func TestClassIDMayBeSmiIsClassID(t *testing.T) {
	// Class names as the snapshot spells them (dart-3.9.2 corpus sample).
	smi60 := binaryFacts{classes: map[int]string{60: "_Smi@0150898", 61: "_Mint@0150898"}}
	got := emitA64With(t, "3.9.2", 0x1000, smi60,
		0xD2800783, // mov x3, #0x3c
		0x36000061, // tbz w1, #0, done
		0xF85FF023, // ldur x3, [x1, #-1]
		0xD34C7C63, // ubfx x3, x3, #12, #20
		0xAA0303E0, // done: mov x0, x3
		0xD65F03C0, // ret
	)
	wantIn(t, "arm64 3.9.2", got, "return classId(x1);")
	got = emitX64With(t, "3.9.2", 0x1000, smi60, []byte{
		0x48, 0x89, 0xF8, // mov rax, rdi
		0xA8, 0x01, // test al, 0x1
		0xBB, 0x3C, 0x00, 0x00, 0x00, // mov ebx, 0x3c
		0x74, 0x06, // je done
		0x8B, 0x58, 0xFF, // mov ebx, [rax-0x1]
		0xC1, 0xEB, 0x0C, // shr ebx, 0xc
		0x48, 0x89, 0xD8, // done: mov rax, rbx
		0xC3, // ret
	})
	wantIn(t, "x64 3.9.2", got, "return classId(rdi);")
	// LoadTaggedClassIdMayBeSmi, 2.12.0 (kSmiCid 49, tagged 98).
	got = emitA64With(t, "2.12.0", 0x1000, binaryFacts{classes: map[int]string{49: "_Smi@0150898"}},
		0xD2800C41, // mov x1, #0x62
		0x36000060, // tbz w0, #0, done
		0x78401001, // ldurh w1, [x0, #1]
		0xD37FF821, // lsl x1, x1, #1
		0xAA0103E0, // done: mov x0, x1
		0xD65F03C0, // ret
	)
	wantIn(t, "arm64 2.12 tagged", got, "return classId(x0) << 1;")
	if strings.Contains(got, "phi_") || strings.Contains(got, "98") {
		t.Errorf("Smi path constant still shown:\n%s", got)
	}
	// x64 2.12.0: SmiTag is addq(reg, reg).
	got = emitX64With(t, "2.12.0", 0x1000, binaryFacts{classes: map[int]string{49: "_Smi@0150898"}}, []byte{
		0x48, 0x89, 0xF8, // mov rax, rdi
		0xA8, 0x01, // test al, 0x1
		0xB9, 0x62, 0x00, 0x00, 0x00, // mov ecx, 0x62
		0x74, 0x08, // je done
		0x48, 0x0F, 0xB7, 0x48, 0x01, // movzx rcx, word [rax+0x1]
		0x48, 0x01, 0xC9, // add rcx, rcx
		0x48, 0x89, 0xC8, // done: mov rax, rcx
		0xC3, // ret
	})
	wantIn(t, "x64 2.12 tagged", got, "classId(rdi)")
	if strings.Contains(got, "phi_") || strings.Contains(got, "98") {
		t.Errorf("Smi path constant still shown:\n%s", got)
	}
}

// The immediate must be the binary's own Smi class id: another constant on
// the Smi path is a real choice between values.
func TestClassIDMayBeSmiNeedsTheSmiClassID(t *testing.T) {
	got := emitA64With(t, "3.9.2", 0x1000, binaryFacts{classes: map[int]string{60: "_Smi@0150898", 61: "_Mint@0150898"}},
		0xD28007A3, // mov x3, #0x3d
		0x36000061, // tbz w1, #0, done
		0xF85FF023, // ldur x3, [x1, #-1]
		0xD34C7C63, // ubfx x3, x3, #12, #20
		0xAA0303E0, // done: mov x0, x3
		0xD65F03C0, // ret
	)
	wantIn(t, "not kSmiCid", got, "= 61;", "= classId(x1);")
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

// Inverted polarity (TBNZ skipping Mint load) or a missing fast-path SmiUntag
// must NOT be treated as LoadInt64FromBoxOrSmi.
func TestInvertedSmiPolarityOrNonUntagNotElided(t *testing.T) {
	// TBNZ skips the slow path (wrong polarity: heap objects skip +7 load!).
	gotInv := emitA64(t, "3.9.2", 0x1000,
		0x93417C41, // sbfx x1, x2, #1, #31
		0x37000042, // tbnz w2, #0, done
		0xF8407041, // ldur x1, [x2, #7]
		0xAA0103E0, // done: mov x0, x1
		0xD65F03C0, // ret
	)
	wantIn(t, "inverted tbnz", gotInv, ".f7")

	// TBZ has right polarity, but predecessor computes x1 = #42 instead of SmiUntag(x2).
	gotNoUntag := emitA64(t, "3.9.2", 0x1000,
		0xD2800541, // mov x1, #42
		0x36000042, // tbz w2, #0, done
		0xF8407041, // ldur x1, [x2, #7]
		0xAA0103E0, // done: mov x0, x1
		0xD65F03C0, // ret
	)
	wantIn(t, "no smi untag", gotNoUntag, "= 42;", ".f7")

	// AllocateMint behind an unrelated branch (cbz x3, done) without SmiTag must NOT be elided.
	gotNotBox := emitA64Sym(t, "3.9.2", 0x1000, map[uint64]string{0x1108: "AllocateMintSharedWithoutFPURegs"},
		0xD2800540, // mov x0, #42
		0xB4000063, // cbz x3, done
		0x94000040, // bl AllocateMint
		0xF8007005, // stur x5, [x0, #7]
		0xD65F03C0, // done: ret
	)
	wantIn(t, "not box", gotNotBox, "AllocateMint")
}
