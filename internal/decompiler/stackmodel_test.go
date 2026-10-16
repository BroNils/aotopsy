package decompiler

import (
	"strings"
	"testing"
)

// Regression tests from real encodings (GNU as) for the stack model
// (stackmodel.go, F-030) and the x64 pop drop (outargs_push.go, F-015).

// A register saved around a slow-path stub call (SaveLiveRegisters / PushQuad
// .. PopQuad) holds its value afterwards; it printed `push(SP)` and the value
// stored after the restore was `SP - 16`-style garbage.
func TestSlowPathSaveRestoreIsIdentityA64(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x9E620020, // scvtf d0, x1
		0x3C9F0DE0, // str q0, [x15, #-16]!
		0x94000040, // bl .+0x100
		0x3CC105E0, // ldr q0, [x15], #16
		0xFC007000, // stur d0, [x0, #7]
		0xD65F03C0, // ret
	)
	wantIn(t, "save/restore", got, "t1.f7 = (x1).toDouble();")
	if strings.Contains(got, "push(") || strings.Contains(got, "SP") {
		t.Errorf("save/restore printed as stack traffic:\n%s", got)
	}
}

// Saved and restored on one path into a join, the register still holds one
// value there: no join variable (it printed `phi_b3_v0 = SP - 304`).
func TestSaveRestoreIsNotAJoinDefinition(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0x9E620020, // scvtf d0, x1
		0xB4000082, // cbz x2, done
		0x3C9F0DE0, // str q0, [x15, #-16]!
		0x94000040, // bl .+0x100
		0x3CC105E0, // ldr q0, [x15], #16
		0xFC007060, // done: stur d0, [x3, #7]
		0xD65F03C0, // ret
	)
	wantIn(t, "save/restore join", got, "x3.f7 = (x1).toDouble();")
	if strings.Contains(got, "phi_") {
		t.Errorf("save/restore taken for a definition:\n%s", got)
	}
}

// ParallelMoveResolver::SpillScratch / RestoreScratch on x64: `push rax` ...
// `pop rax` around loading a double constant through a boxed Double. It printed
// `push(...)` and the restored register as `/* pop */`; the frame's `push rbp`
// printed `push(framePointer)`.
func TestScratchSpillIsIdentityX64(t *testing.T) {
	got := emitX64(t, "2.16.0", 0x1000, []byte{
		0x55,             // push rbp
		0x48, 0x89, 0xE5, // mov rbp, rsp
		0x48, 0x89, 0xF8, // mov rax, rdi
		0x50,                                     // push rax
		0x49, 0x8B, 0x87, 0x0F, 0x98, 0x00, 0x00, // mov rax, [r15+0x980f]
		0xF2, 0x0F, 0x10, 0x50, 0x07, // movsd xmm2, [rax+0x7]
		0x58,             // pop rax
		0x48, 0x89, 0xEC, // mov rsp, rbp
		0x5D, // pop rbp
		0xC3, // ret
	})
	wantIn(t, "scratch spill", got, "return rdi;")
	if strings.Contains(got, "push(") || strings.Contains(got, "pop") {
		t.Errorf("scratch spill printed as stack traffic:\n%s", got)
	}
}

// The argument drop pops into RCX even when RCX is what was pushed: around a
// Dart call nothing is saved by push/pop (`push rcx; call _interpolate; pop
// rcx` printed `_interpolate()`). Around a stub the same pair is a register
// save and restore.
func TestPopIntoPushedRegisterAfterDartCallIsADrop(t *testing.T) {
	code := []byte{
		0x48, 0x89, 0xF9, // mov rcx, rdi
		0x51,                         // push rcx
		0xE8, 0xFB, 0x00, 0x00, 0x00, // call 0x1104
		0x59,             // pop rcx
		0x48, 0x89, 0xC8, // mov rax, rcx
		0xC3, // ret
	}
	got := emitX64With(t, "2.16.0", 0x1000, binaryFacts{symbols: map[uint64]string{0x1104: "_StringBase._interpolate"}}, code)
	wantIn(t, "dart call", got, "_StringBase._interpolate(rdi)")
	got = emitX64With(t, "2.16.0", 0x1000, binaryFacts{
		symbols: map[uint64]string{0x1104: "AllocateArray"},
		callees: map[uint64]CalleeInfo{0x1104: {Stub: true}},
	}, code)
	wantIn(t, "stub call", got, "AllocateArray()", "return rdi;")
}

// x64 <= 2.19 drops up to four pushed arguments with `pop rcx`
// (Assembler::Drop): the call bound none of them and the pushes stayed as
// statements.
func TestPopDropBindsPushedArgsX64(t *testing.T) {
	got := emitX64(t, "2.12.0", 0x1000, []byte{
		0x57,                         // push rdi
		0x56,                         // push rsi
		0xE8, 0xFB, 0x00, 0x00, 0x00, // call .+0x100
		0x59, // pop rcx
		0x59, // pop rcx
		0xC3, // ret
	})
	wantIn(t, "pop drop", got, "(rdi, rsi)")
	if strings.Contains(got, "push(") {
		t.Errorf("arguments left as pushes:\n%s", got)
	}
}
