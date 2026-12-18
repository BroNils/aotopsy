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
