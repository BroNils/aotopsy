package decompiler

import (
	"strings"
	"testing"
)

// A spill slot reloaded on the path that stored it reads what was stored, when
// that cannot have changed in between (lift.go isStableSlotValue). These pin
// the two ways forwarding would be wrong.

// Stored differently on the two paths into a join: the reload is the slot,
// not the first path's constant.
func TestSlotReloadAtJoinIsNotOnePathsValue(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xB4000081, // cbz x1, other
		0xD2800022, // mov x2, #1
		0xF81F83A2, // stur x2, [x29, #-8]
		0x14000003, // b done
		0xD2800042, // other: mov x2, #2
		0xF81F83A2, // stur x2, [x29, #-8]
		0xF85F83A0, // done: ldur x0, [x29, #-8]
		0xD65F03C0, // ret
	)
	wantIn(t, "slot join", got, "return local_m8;")
}

// A field value stored across a call is not re-read as the field: the call may
// have changed it.
func TestSlotHoldingFieldReadIsNotForwarded(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xF840F022, // ldur x2, [x1, #15]
		0xF81F83A2, // stur x2, [x29, #-8]
		0x94000040, // bl .+0x100
		0xF85F83A0, // ldur x0, [x29, #-8]
		0xD65F03C0, // ret
	)
	wantIn(t, "slot field", got, "return local_m8;")
	if strings.Contains(got, "return x1.f15;") {
		t.Errorf("field read forwarded past a call:\n%s", got)
	}
}

// `ubfx x, y, #0, #32` of a value already 32 bits wide adds no second mask
// (it printed `& 0xffffffff & 0xffffffff`, 7 times in the 3.9.2 arm64
// fidelity functions).
func TestUbfxOfNarrowValueAddsNoMask(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x11000C22, // add w2, w1, #3
		0xD3407C40, // ubfx x0, x2, #0, #32
		0xD65F03C0, // ret
	)
	wantIn(t, "ubfx", got, "return (x1 & 0xffffffff) + 3 & 0xffffffff;")
	if strings.Contains(got, "& 0xffffffff & 0xffffffff") {
		t.Errorf("double mask:\n%s", got)
	}
}
