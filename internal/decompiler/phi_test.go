package decompiler

import (
	"strings"
	"testing"
)

// The regression tests below start from real machine code (assembled with GNU
// as, laid out the way the SDK compiles the ground-truth functions of
// docs/sdk-backward F-007/F-008). Before join variables the walk printed the
// first path's value at every join.

// F-008: `x > 10 ? 4 : 0` printed `return 0` on both arms.
func TestDiamondValueIsJoinVariable(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xF100283F, // cmp x1, #10
		0x5400006C, // b.gt 0x1010
		0xD2800000, // mov x0, #0
		0x14000002, // b 0x1014
		0xD2800080, // mov x0, #4
		0xD65F03C0, // ret
	)
	wantIn(t, "diamond", got, "phi_b3_x0 = 0;", "phi_b3_x0 = 4;", "return phi_b3_x0;")
}

// F-008: `x >>> n` with the out-of-range arm returning 0 (bwRUshr) returned 0
// for every in-range shift too.
func TestShiftJoinKeepsBothArms(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xF100FC5F, // cmp x2, #0x3f
		0x54000068, // b.hi 0x1010
		0x9AC22420, // lsr x0, x1, x2
		0xD65F03C0, // ret
		0xAA1F03E0, // mov x0, xzr
		0x17FFFFFE, // b 0x100c
	)
	wantIn(t, "ushr", got, "= x1 >>> x2;", "= 0;", "return phi_b")
}

// F-007: `a, b = b, a + b` (bwFib). The ARM64 latch is a parallel move through
// fresh registers; the loop kept nothing and returned 0.
func TestLoopCarriedSwapA64(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xD2800002, // mov x2, #0      a
		0xD2800023, // mov x3, #1      b
		0xD2800004, // mov x4, #0      i
		0xEB01009F, // cmp x4, x1
		0x540000CA, // b.ge 0x1028
		0x8B030045, // add x5, x2, x3
		0xAA0303E2, // mov x2, x3
		0xAA0503E3, // mov x3, x5
		0x91000484, // add x4, x4, #1
		0x17FFFFFA, // b 0x100c
		0xAA0203E0, // mov x0, x2
		0xD65F03C0, // ret
	)
	wantIn(t, "a64 fib", got,
		"phi_b1_x2 = 0;", "phi_b1_x3 = 1;", "phi_b1_x4 = 0;",
		"phi_b1_x4 = phi_b1_x4 + 1;",
		"phi_b1_x2 = phi_b1_x3;", "_t1 + phi_b1_x3;",
		"return phi_b1_x2;")
}

// F-007: the x64 latch breaks the same cycle with XCHG
// (ParallelMoveEmitter::EmitSwap); x64 kept only `i` and returned 0.
func TestLoopCarriedSwapX64(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x31, 0xC0, // xor eax, eax
		0xBA, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
		0x31, 0xC9, // xor ecx, ecx
		0x48, 0x39, 0xF9, // cmp rcx, rdi
		0x7D, 0x0B, // jge done
		0x48, 0x01, 0xD0, // add rax, rdx
		0x48, 0x83, 0xC1, 0x01, // add rcx, 1
		0x48, 0x92, // xchg rdx, rax
		0xEB, 0xF0, // jmp loop
		0xC3, // ret
	})
	wantIn(t, "x64 fib", got,
		"phi_b1_rcx = phi_b1_rcx + 1;",
		"phi_b1_rax = phi_b1_rdx;", "_t1 + phi_b1_rdx;",
		"return phi_b1_rax;")
	for _, raw := range []string{"= rax;", "= rdx;"} {
		if strings.Contains(got, raw) {
			t.Errorf("raw register %q in:\n%s", raw, got)
		}
	}
}

// F-007: with a call in the loop the carried values live in spill slots and
// are reloaded at the latch (bwLoopWithCall); every one was lost. A reload
// reads what the header stored there, the join variable itself.
func TestLoopCarriedThroughSpillSlots(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xA9BF79FD, // stp x29, x30, [x15,#-16]!
		0xAA0F03FD, // mov x29, x15
		0xD10081EF, // sub x15, x15, #0x20
		0xAA0103E0, // mov x0, x1
		0xF81E03A1, // stur x1, [x29,#-32]
		0xD2800004, // mov x4, #0      acc
		0xD2800002, // mov x2, #0      i
		0xF81F83A4, // stur x4, [x29,#-8]
		0xF81F03A2, // stur x2, [x29,#-16]
		0xEB00005F, // cmp x2, x0
		0x5400012A, // b.ge done
		0xAA0203E1, // mov x1, x2
		0x94000040, // bl .+0x100
		0xF85F83A1, // ldur x1, [x29,#-8]
		0x8B000024, // add x4, x1, x0
		0xF85F03A2, // ldur x2, [x29,#-16]
		0x91000442, // add x2, x2, #1
		0xF85E03A0, // ldur x0, [x29,#-32]
		0x17FFFFF5, // b loop
		0xAA0403E0, // mov x0, x4
		0xAA1D03EF, // mov x15, x29
		0xA8C179FD, // ldp x29, x30, [x15], #16
		0xD65F03C0, // ret
	)
	wantIn(t, "loop with call", got,
		"phi_b1_x4 = 0;", "phi_b1_x2 = 0;",
		"phi_b1_x2 = phi_b1_x2 + 1;", "phi_b1_x4 = phi_b1_x4 + t",
		"return phi_b1_x4;")
}
