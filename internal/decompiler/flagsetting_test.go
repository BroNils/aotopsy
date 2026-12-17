package decompiler

import (
	"strings"
	"testing"
)

// F-011. ADDS/SUBS/ANDS with a real destination are the plain operation plus
// the flags of their ZR aliases (cmn/cmp/tst). They were not lifted: the
// destination kept its old value and the branch had no condition.
func TestFlagSettingArithmeticIsLifted(t *testing.T) {
	got := emitA64(t, "2.12.0", 0x1000,
		0xAB020020, // adds x0, x1, x2
		0xD65F03C0, // ret
	)
	wantIn(t, "adds", got, "return x1 + x2;")
	got = emitA64(t, "2.12.0", 0x1000,
		0xF1000420, // subs x0, x1, #1
		0x54000040, // b.eq zero
		0xD65F03C0, // ret
		0xD28000E0, // zero: mov x0, #7
		0xD65F03C0, // ret
	)
	wantIn(t, "subs", got, "x1 == 1", "return x1 - 1;", "return 7;")
	got = emitA64(t, "2.12.0", 0x1000,
		0xF2401C20, // ands x0, x1, #0xff
		0x54000041, // b.ne nz
		0xD65F03C0, // ret
		0xD28000E0, // nz: mov x0, #7
		0xD65F03C0, // ret
	)
	wantIn(t, "ands", got, "x1 & 255", "return 7;")
	if strings.Contains(got, "/* cond */") {
		t.Errorf("ands condition lost:\n%s", got)
	}
}

// BoxInt64 on uncompressed arm64 (2.10-2.14): `adds out, in, in` is the
// SmiTag; with the Mint slow path elided the Dart int value (`x2`) is recovered.
func TestBoxInt64UncompressedA64(t *testing.T) {
	got := emitA64Sym(t, "2.12.0", 0x1000, map[uint64]string{0x1108: "AllocateMintSharedWithoutFPURegs"},
		0xAB020040, // adds x0, x2, x2
		0x54000067, // b.vc done
		0x94000040, // bl AllocateMint
		0xF8007002, // stur x2, [x0, #7]
		0xD65F03C0, // done: ret
	)
	wantIn(t, "box 2.12", got, "return x2;")
	if strings.Contains(got, "Allocate") || strings.Contains(got, "return;") {
		t.Errorf("box result lost:\n%s", got)
	}
}
