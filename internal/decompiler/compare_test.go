package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// The three flag-setting compares, checked against how dart-lang/sdk's own
// ARM64 assembler defines them (assembler_arm64.h at 3.9.2):
//
//	cmp(rn, o) -> subs(ZR, rn, o)   flags from rn - o
//	cmn(rn, o) -> adds(ZR, rn, o)   flags from rn + o
//	tst(rn, o) -> ands(ZR, rn, o)   flags from rn & o
func lastCmpOf(t *testing.T, srcs ...string) ([2]string, bool) {
	t.Helper()
	fir := &FuncIR{FrameReg: sdk.ARM64FrameRegStr, PoolReg: sdk.ARM64PoolRegStr, ThreadReg: sdk.ARM64ThreadRegStr}
	s := newLiftState("")
	for _, src := range srcs {
		ApplyOther(fir, s, Instr{Src: src})
	}
	return [2]string{ir.Render(s.Cmp.LHS), ir.Render(s.Cmp.RHS)}, s.Cmp.Valid
}

// Regression: TST computes `a & b`. Storing [a, "0"] is only correct for the
// self-test idiom, and on this corpus that idiom is the rare case -- 878 of
// 878 ARM64 TST instructions have distinct operands. The second operand was
// dropped almost everywhere.
func TestTstUsesBothOperands(t *testing.T) {
	got, ok := lastCmpOf(t, "tst x16, x28")
	if !ok {
		t.Fatal("HasCmp = false for a plain tst")
	}
	if got[0] != "x16 & x28" || got[1] != "0" {
		t.Errorf("tst x16, x28 -> %q == %q, want %q == %q", got[0], got[1], "x16 & x28", "0")
	}
}

// The self-test idiom stays readable: `x & x` is zero exactly when x is.
func TestTstSelfTestStaysSimple(t *testing.T) {
	got, _ := lastCmpOf(t, "tst x3, x3")
	if got[0] != "x3" || got[1] != "0" {
		t.Errorf("tst x3, x3 -> %q == %q, want %q == %q", got[0], got[1], "x3", "0")
	}
}

// The shifted-register operand form, which is the majority of TST on this
// corpus (468 of 878). `TST X16, X28, LSR #32` is the write-barrier check:
// HEAP_BITS >>> 32 (an LSR) is the write_barrier_mask.
func TestTstAppliesShiftedOperand(t *testing.T) {
	got, ok := lastCmpOf(t, "tst x16, x28, lsr #32")
	if !ok {
		t.Fatal("HasCmp = false for a shifted tst")
	}
	if got[0] != "x16 & x28 >>> 32" {
		t.Errorf("tst x16, x28, lsr #32 -> %q, want %q", got[0], "x16 & x28 >>> 32")
	}
}

// CMP's shifted operand was dropped too -- 152 occurrences in the 3.x sample.
func TestCmpAppliesShiftedOperand(t *testing.T) {
	got, ok := lastCmpOf(t, "cmp x0, x1, asr #2")
	if !ok {
		t.Fatal("HasCmp = false for a shifted cmp")
	}
	if got[0] != "x0" || got[1] != "x1 >> 2" {
		t.Errorf("cmp x0, x1, asr #2 -> %q == %q, want %q == %q", got[0], got[1], "x0", "x1 >> 2")
	}
}

// CMN takes its flags from rn + o, so equality means rn == -o. Sharing the
// cmp path reported the wrong sign.
func TestCmnNegatesItsOperand(t *testing.T) {
	got, _ := lastCmpOf(t, "cmn x0, x1")
	if got[1] != "-x1" {
		t.Errorf("cmn x0, x1 -> %q == %q, want rhs %q", got[0], got[1], "-x1")
	}
	lit, _ := lastCmpOf(t, "cmn x0, #8")
	if lit[1] != "-8" {
		t.Errorf("cmn x0, #8 -> rhs %q, want %q", lit[1], "-8")
	}
}

// An operand suffix that is not a renderable shift must clear HasCmp, so the
// emitter prints its placeholder rather than a condition missing a term.
func TestUnrenderableOperandSuffixSuppressesCondition(t *testing.T) {
	for _, src := range []string{"tst x0, x1, ror #4", "cmp x0, x1, uxtb"} {
		if _, ok := lastCmpOf(t, src); ok {
			t.Errorf("%q should not produce a usable condition", src)
		}
	}
}

// The x86_64 two-operand forms go through the same code.
func TestX86TestUsesBothOperands(t *testing.T) {
	got, ok := lastCmpOf(t, "test rax, rbx")
	if !ok {
		t.Fatal("HasCmp = false for test rax, rbx")
	}
	if got[0] != "rax & rbx" {
		t.Errorf("test rax, rbx -> %q, want %q", got[0], "rax & rbx")
	}
	self, _ := lastCmpOf(t, "test rax, rax")
	if self[0] != "rax" || self[1] != "0" {
		t.Errorf("test rax, rax -> %q == %q, want %q == %q", self[0], self[1], "rax", "0")
	}
}

// Compressed-pointer decompression is a mechanical artifact with no source
// counterpart, and it was the single largest source of noise in either
// architecture's output: 33264 `+ (x28 << 32)` on 3.x ARM64 and 47041
// `+ THR.heap_base` on x86_64.
//
// dart-lang/sdk emits both from inside `#if defined(DART_COMPRESSED_POINTERS)`:
//
//	assembler_arm64.h  add(dst, dst, Operand(HEAP_BITS, LSL, 32))
//	assembler_x64.cc   movl(dest, slot); addq(dest, Address(THR, heap_base_offset()))
func TestPointerDecompressionIsElided(t *testing.T) {
	arm := &FuncIR{DartVersion: "3.12.2", FrameReg: sdk.ARM64FrameRegStr, PoolReg: sdk.ARM64PoolRegStr, ThreadReg: sdk.ARM64ThreadRegStr,
		NullReg: sdk.ARM64NullRegStr, HeapBitsReg: sdk.ARM64HeapBitsStr}
	s := newLiftState(arm.NullReg)
	ApplyOther(arm, s, Instr{Src: "add x0, x1, x28, lsl #32"})
	if got := s.lookupReg("x0"); got != "x1" {
		t.Errorf("ARM64 decompression should render as the operand alone, got %q", got)
	}

	legacy := &FuncIR{DartVersion: "2.13.0", FrameReg: sdk.ARM64FrameRegStr, PoolReg: sdk.ARM64PoolRegStr, ThreadReg: sdk.ARM64ThreadRegStr,
		NullReg: sdk.ARM64NullRegStr, HeapBaseReg: sdk.ARM64HeapBaseLegacyStr, BarrierMaskReg: sdk.ARM64HeapBitsStr}
	sLegacy := newLiftState(legacy.NullReg)
	ApplyOther(legacy, sLegacy, Instr{Src: "add x0, x1, x23"})
	if got := sLegacy.lookupReg("x0"); got != "x1" {
		t.Errorf("Dart 2.13 HEAP_BASE decompression should render as the operand alone, got %q", got)
	}

	x64 := &FuncIR{FrameReg: sdk.X86FrameRegStr, PoolReg: sdk.X86PoolRegStr, ThreadReg: sdk.X86ThreadRegStr,
		ThreadFieldNames: map[int64]string{0x68: "heap_base"}}
	sx := newLiftState("")
	sx.Regs["rax"] = ir.TempVar("obj", ir.ValType{})
	ApplyOther(x64, sx, Instr{Src: "add rax, [r14+0x68]"})
	if got := sx.lookupReg("rax"); got != "obj" {
		t.Errorf("x86_64 decompression should leave the operand alone, got %q", got)
	}
}

// A shift that is not by 32, or a Thread field that is not heap_base, is
// ordinary arithmetic and must survive.
func TestNonDecompressionAddsSurvive(t *testing.T) {
	arm := &FuncIR{DartVersion: "3.12.2", FrameReg: sdk.ARM64FrameRegStr, PoolReg: sdk.ARM64PoolRegStr, ThreadReg: sdk.ARM64ThreadRegStr,
		NullReg: sdk.ARM64NullRegStr, HeapBitsReg: sdk.ARM64HeapBitsStr}
	s := newLiftState(arm.NullReg)
	ApplyOther(arm, s, Instr{Src: "add x0, x1, x28, lsl #16"})
	if got := s.lookupReg("x0"); got == "x1" {
		t.Errorf("a shift by 16 is not decompression, got %q", got)
	}
	ApplyOther(arm, s, Instr{Src: "add x2, x1, x3, lsl #32"})
	if got := s.lookupReg("x2"); got == "x1" {
		t.Errorf("only the heap-bits register marks decompression, got %q", got)
	}
	legacy := &FuncIR{DartVersion: "2.13.0", ThreadReg: sdk.ARM64ThreadRegStr}
	sLegacy := newLiftState("")
	ApplyOther(legacy, sLegacy, Instr{Src: "add x3, x1, x28"})
	if got := sLegacy.lookupReg("x3"); got == "x1" {
		t.Errorf("Dart 2.13 x28 is BARRIER_MASK, not decompression: %q", got)
	}

	x64 := &FuncIR{FrameReg: sdk.X86FrameRegStr, PoolReg: sdk.X86PoolRegStr, ThreadReg: sdk.X86ThreadRegStr,
		ThreadFieldNames: map[int64]string{0x68: "heap_base", 0x70: "stack_limit"}}
	sx := newLiftState("")
	sx.Regs["rax"] = ir.TempVar("obj", ir.ValType{})
	ApplyOther(x64, sx, Instr{Src: "add rax, [r14+0x70]"})
	if got := sx.lookupReg("rax"); got == "obj" {
		t.Errorf("adding a non-heap_base Thread field is real arithmetic, got %q", got)
	}
}

func TestFlagClobberInvalidatesRememberedComparison(t *testing.T) {
	x64 := &FuncIR{ThreadReg: sdk.X86ThreadRegStr}
	s := newLiftState("")
	ApplyOther(x64, s, Instr{Src: "cmp rax, rbx"})
	if !s.Cmp.Valid {
		t.Fatal("cmp did not establish comparison state")
	}
	ApplyOther(x64, s, Instr{Src: "add rcx, 1"})
	// x86 ADD sets EFLAGS (CF/OF/ZF/SF) for its own sum (CmpAddOverflow),
	// never leaving the stale `rax vs rbx` comparison live.
	if !s.Cmp.Valid || s.Cmp.Kind != ir.CmpAddOverflow || ir.Render(s.Cmp.LHS) != "rcx" || ir.Render(s.Cmp.RHS) != "1" {
		t.Fatalf("x86 ADD comparison = [%q, %q] (kind=%v, has=%v), want CmpAddOverflow(rcx, 1)", ir.Render(s.Cmp.LHS), ir.Render(s.Cmp.RHS), s.Cmp.Kind, s.Cmp.Valid)
	}
	ApplyOther(x64, s, Instr{Src: "imul rax, rdx"})
	if s.Cmp.Valid {
		t.Fatal("x86 IMUL left stale comparison state live")
	}

	arm := &FuncIR{ThreadReg: sdk.ARM64ThreadRegStr}
	sa := newLiftState("")
	ApplyOther(arm, sa, Instr{Src: "cmp x0, x1"})
	ApplyOther(arm, sa, Instr{Src: "add x2, x2, #1"})
	if !sa.Cmp.Valid {
		t.Fatal("plain ARM64 ADD incorrectly clobbered NZCV comparison state")
	}
	ApplyOther(arm, sa, Instr{Src: "adds x2, x2, #1"})
	// ADDS sets the flags of `cmn x2, #1` (F-011): its own comparison, never
	// the stale `x0 vs x1`. x2 is the value the plain ADD above left.
	if !sa.Cmp.Valid || ir.Render(sa.Cmp.LHS) != "x2 + 1" || ir.Render(sa.Cmp.RHS) != "-1" {
		t.Fatalf("ARM64 ADDS comparison = [%q, %q] (has=%v), want x2 + 1 vs -1", ir.Render(sa.Cmp.LHS), ir.Render(sa.Cmp.RHS), sa.Cmp.Valid)
	}
}

func TestMOVKReplacesSelectedHalfword(t *testing.T) {
	fir := &FuncIR{ThreadReg: sdk.ARM64ThreadRegStr}
	tests := []struct {
		dst, src  string
		wantMask  string
		wantValue string
	}{
		{"x0", "movk x0, #0x1234", "0xffffffffffff0000", "0x1234"},
		{"x0", "movk x0, #0x1234, lsl #16", "0xffffffff0000ffff", "0x12340000"},
		{"x0", "movk x0, #0x1234, lsl #32", "0xffff0000ffffffff", "0x123400000000"},
		{"x0", "movk x0, #0x1234, lsl #48", "0xffffffffffff", "0x1234000000000000"},
	}
	for _, tt := range tests {
		s := newLiftState("")
		s.setReg(tt.dst, ir.TempVar("old", ir.ValType{}))
		ApplyOther(fir, s, Instr{Src: tt.src})
		got := s.lookupReg(tt.dst)
		if !strings.Contains(got, tt.wantMask) || !strings.Contains(got, tt.wantValue) {
			t.Errorf("%s -> %q, expected clear mask %s and inserted value %s", tt.src, got, tt.wantMask, tt.wantValue)
		}
	}
	s := newLiftState("")
	s.setReg("w0", ir.TempVar("old", ir.ValType{}))
	ApplyOther(fir, s, Instr{Src: "movk w0, #0xabcd, lsl #16"})
	if got := s.lookupReg("x0"); !strings.Contains(got, "& 0xffffffff") {
		t.Fatalf("W-register MOVK did not zero-extend to 32 bits: %q", got)
	}
}

// A displacement off the Dart stack pointer addresses a STACK SLOT, not a
// field. The SDK names the register SPREG -- R15 on ARM64 ("SP in Dart code"
// in constants_arm64.h), RSP on x86_64 -- and the output was claiming field
// stores on it: `x15.m16 = framePointer`, `rsp.f8`, and even `rsp._tag`,
// which asserts an object header the stack pointer does not have. 4588 such
// renderings on the 3.x ARM64 sample and 5150 on x86_64.
func TestStackSlotsAreNotFields(t *testing.T) {
	arm := &FuncIR{FrameReg: sdk.ARM64FrameRegStr, PoolReg: sdk.ARM64PoolRegStr, ThreadReg: sdk.ARM64ThreadRegStr,
		NullReg: sdk.ARM64NullRegStr, HeapBitsReg: sdk.ARM64HeapBitsStr, StackReg: sdk.ARM64StackRegStr}
	s := newLiftState(arm.NullReg)
	ApplyOther(arm, s, Instr{Src: "ldr x0, [x15, #8]"})
	if got := s.lookupReg("x0"); got != "stack_p8" {
		t.Errorf("ARM64 stack load = %q, want %q", got, "stack_p8")
	}
	line, ok := ApplyOther(arm, s, Instr{Src: "str x1, [x15, #-16]"})
	if !ok || line != "stack_m16 = x1;" {
		t.Errorf("ARM64 stack store = %q (ok=%v), want %q", line, ok, "stack_m16 = x1;")
	}

	x64 := &FuncIR{FrameReg: sdk.X86FrameRegStr, PoolReg: sdk.X86PoolRegStr, ThreadReg: sdk.X86ThreadRegStr, StackReg: sdk.X86StackRegStr}
	sx := newLiftState("")
	ApplyOther(x64, sx, Instr{Src: "mov rax, [rsp+0x8]"})
	if got := sx.lookupReg("rax"); got != "stack_p8" {
		t.Errorf("x86_64 stack load = %q, want %q", got, "stack_p8")
	}
	// -1 is the object-header offset for real objects; the stack pointer has
	// no header, so it must not render as ._tag.
	ApplyOther(x64, sx, Instr{Src: "mov rcx, [rsp-0x1]"})
	if got := sx.lookupReg("rcx"); got != "stack_m1" {
		t.Errorf("x86_64 [rsp-1] = %q, want %q -- never ._tag", got, "stack_m1")
	}
}
