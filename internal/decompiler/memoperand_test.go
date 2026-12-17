package decompiler

import (
	"strings"
	"testing"
)

// Memory operands from real encodings (GNU as): the address each one denotes.

// A register-offset load read [base, #0]: the index was dropped (F-025).
func TestRegisterOffsetLoadKeepsItsIndex(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xF8627820, // ldr x0, [x1, x2, lsl #3]
		0xD65F03C0, // ret
	)
	wantIn(t, "lsl", got, "return *(x1 + (x2 << 3));")
	got = emitA64(t, "3.9.2", 0x1000,
		0xB862D820, // ldr w0, [x1, w2, sxtw #2]
		0xD65F03C0, // ret
	)
	wantIn(t, "sxtw", got, "return *(x1 + (x2.toSigned(32) << 2));")
	got = emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x8B, 0x44, 0x8A, 0x17, // mov rax, [rdx+4*rcx+0x17]
		0xC3, // ret
	})
	wantIn(t, "x64 SIB (TypedData disp 0x17)", got, "return rdx[rcx];")
	got = emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x8B, 0x44, 0x8A, 0x20, // mov rax, [rdx+4*rcx+0x20]
		0xC3, // ret
	})
	wantIn(t, "x64 SIB (non-container disp 0x20)", got, "return *(rdx + (rcx << 2) + 32);")
}

// LEA computes an address; it printed a field read (`rbx.m60`, the x64
// class-id range test of F-028) and dropped the index of `[rdi+rdi]`.
func TestLeaIsAddressArithmetic(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x8D, 0x43, 0xC4, // lea rax, [rbx-0x3c]
		0xC3, // ret
	})
	wantIn(t, "lea disp", got, "return rbx - 60;")
	got = emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0x8D, 0x04, 0x3F, // lea rax, [rdi+rdi]
		0xC3, // ret
	})
	wantIn(t, "lea index", got, "return rdi << 1;")
}

// x64 PushRegisters/PopRegisters save XMM registers into reserved stack space
// with movups around a slow-path call: the restore printed `stack_sp` (before
// that, the stack pointer's arithmetic).
func TestXmmSaveRestoreIsIdentityX64(t *testing.T) {
	got := emitX64(t, "3.9.2", 0x1000, []byte{
		0xF2, 0x48, 0x0F, 0x2A, 0xC7, // cvtsi2sd xmm0, rdi
		0x48, 0x83, 0xEC, 0x10, // sub rsp, 0x10
		0x0F, 0x11, 0x04, 0x24, // movups [rsp], xmm0
		0xE8, 0xF0, 0x00, 0x00, 0x00, // call .+0xf5
		0x0F, 0x10, 0x04, 0x24, // movups xmm0, [rsp]
		0x48, 0x83, 0xC4, 0x10, // add rsp, 0x10
		0xF2, 0x0F, 0x11, 0x40, 0x07, // movsd [rax+0x7], xmm0
		0xC3, // ret
	})
	wantIn(t, "xmm save", got, ".f7 = (rdi).toDouble();")
	if strings.Contains(got, "stack_sp") || strings.Contains(got, "SP") {
		t.Errorf("save/restore printed as stack traffic:\n%s", got)
	}
}

// Pre- and post-indexed accesses advance their base register; the second
// load of a copy loop read the same address as the first.
func TestIndexedWritebackAdvancesTheBase(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xF8408430, // ldr x16, [x1], #8
		0xF8408431, // ldr x17, [x1], #8
		0x8B110200, // add x0, x16, x17
		0xD65F03C0, // ret
	)
	wantIn(t, "post-index", got, "return (x1.f0 + *(x1 + 8));")
	got = emitA64(t, "3.9.2", 0x1000,
		0xF8408C30, // ldr x16, [x1, #8]!
		0xF9400020, // ldr x0, [x1]
		0xD65F03C0, // ret
	)
	wantIn(t, "pre-index", got, "return *(x1 + 8);")
}

// `ldr x0, [x1]` loads through x1; it printed x1 itself.
func TestZeroOffsetLoadDereferences(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xF9400020, // ldr x0, [x1]
		0xD65F03C0, // ret
	)
	wantIn(t, "[x1]", got, "return x1.f0;")
}
