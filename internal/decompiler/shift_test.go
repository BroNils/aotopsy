package decompiler

import (
	"strings"
	"testing"
)

// F-033. LSR/SHR shift in zeros -- Dart's `>>>`. Rendering them as `>>`
// (arithmetic) is wrong for every negative operand.
func TestLogicalShiftIsUnsignedShift(t *testing.T) {
	got := emitA64(t, "3.9.2", 0x1000,
		0xD344FC20, // lsr x0, x1, #4
		0xD65F03C0, // ret
	)
	if !strings.Contains(got, ">>> 4") {
		t.Errorf("arm64 LSR not rendered as >>>:\n%s", got)
	}
	got = emitA64(t, "3.9.2", 0x1000,
		0x9344FC20, // asr x0, x1, #4
		0xD65F03C0, // ret
	)
	if strings.Contains(got, ">>>") || !strings.Contains(got, ">> 4") {
		t.Errorf("arm64 ASR must stay >>:\n%s", got)
	}
	got = emitX64(t, "3.9.2", 0x1000, []byte{
		0x48, 0xC1, 0xE8, 0x04, // shr rax, 4
		0xC3, // ret
	})
	if !strings.Contains(got, ">>> 4") {
		t.Errorf("x64 SHR not rendered as >>>:\n%s", got)
	}
}

// A shift by a register takes the count modulo the operand width on both
// CPUs (LSLV/ASRV/LSRV, x86 SHL/SAR/SHR by CL), while Dart's `<<` by 64 or
// more yields 0, `>>` yields the sign and a negative count throws. The SDK
// emits the bare instruction when range analysis proves the count in range
// (BinaryInt64OpInstr::EmitShiftInt64, BinaryUint32OpInstr::EmitShiftUint32
// @3.12.2 il_arm64.cc), which is invisible in machine code, so the rendering
// must spell out the mask the CPU applies.
func TestRegisterShiftCountIsMaskedLikeTheCPU(t *testing.T) {
	for _, tc := range []struct {
		name string
		word uint32
		want string
	}{
		{"lslv", 0x9AC22020, "return x1 << (x2 & 63);"},    // lsl x0, x1, x2
		{"asrv", 0x9AC22820, "return x1 >> (x2 & 63);"},    // asr x0, x1, x2
		{"lsrv", 0x9AC22420, "return x1 >>> (x2 & 63);"},   // lsr x0, x1, x2
		{"lslvw", 0x1AC22020, "<< (x2 & 31) & 0xffffffff"}, // lsl w0, w1, w2
	} {
		got := emitA64(t, "3.12.2", 0x1000, tc.word, 0xD65F03C0)
		if !strings.Contains(got, tc.want) {
			t.Errorf("arm64 %s: want %q in:\n%s", tc.name, tc.want, got)
		}
	}
	for _, tc := range []struct {
		name string
		code []byte
		want string
	}{
		// mov rcx, rsi; mov rax, rdi; <shift> rax, cl; ret
		{"shl", []byte{0x48, 0x89, 0xF1, 0x48, 0x89, 0xF8, 0x48, 0xD3, 0xE0, 0xC3}, "return rdi << (rsi & 63);"},
		{"sar", []byte{0x48, 0x89, 0xF1, 0x48, 0x89, 0xF8, 0x48, 0xD3, 0xF8, 0xC3}, "return rdi >> (rsi & 63);"},
		{"shr", []byte{0x48, 0x89, 0xF1, 0x48, 0x89, 0xF8, 0x48, 0xD3, 0xE8, 0xC3}, "return rdi >>> (rsi & 63);"},
		// mov ecx, esi; mov eax, edi; shl eax, cl; ret
		{"shl32", []byte{0x89, 0xF1, 0x89, 0xF8, 0xD3, 0xE0, 0xC3}, "<< (rsi & 31)"},
	} {
		got := emitX64(t, "3.12.2", 0x1000, tc.code)
		if !strings.Contains(got, tc.want) {
			t.Errorf("x64 %s: want %q in:\n%s", tc.name, tc.want, got)
		}
	}
}

// Behind the SDK's own count check (`cmp count, #63; b.hi slow`, EmitShiftInt64
// @3.12.2 il_arm64.cc:5794-5803, il_x64.cc:6183-6193) the count is in [0, 63]
// on the fall-through path and the CPU's mask is a no-op; a check that lets 64
// through proves nothing.
func TestCheckedShiftCountStaysUnmasked(t *testing.T) {
	got := emitX64(t, "3.12.2", 0x1000, []byte{
		0x48, 0x83, 0xF9, 0x3F, // cmp rcx, 0x3f
		0x77, 0x04, // ja 0x100a
		0x48, 0xD3, 0xE0, // shl rax, cl
		0xC3,       // ret
		0x31, 0xC0, // xor eax, eax
		0xEB, 0xFB, // jmp 0x1009
	})
	if !strings.Contains(got, "<< (rcx & 0xff)") || strings.Contains(got, "& 63") {
		t.Errorf("x64 checked shl: want the bare count:\n%s", got)
	}
	got = emitA64(t, "3.12.2", 0x1000,
		0xF101005F, // cmp x2, #0x40
		0x54000068, // b.hi 0x1010
		0x9AC22020, // lsl x0, x1, x2
		0xD65F03C0, // ret
		0xAA1F03E0, // mov x0, xzr
		0x17FFFFFE, // b 0x100c
	)
	if !strings.Contains(got, "x1 << (x2 & 63)") {
		t.Errorf("arm64 shift behind a check admitting 64 must stay masked:\n%s", got)
	}
}
