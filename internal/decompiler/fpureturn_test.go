package decompiler

import (
	"strings"
	"testing"
)

// F-012. An unboxed double is returned in V0 / XMM0 by every Dart function in
// every version (CallingConventions::kReturnFpuReg). The FPU return register
// used to be wired only together with a CONFIDENT register-argument calling
// convention, so with none -- every function before 3.4.3, and most after --
// the computed value was dropped and the function printed `return;`.
func TestDoubleReturnWithoutRegisterCallingConvention(t *testing.T) {
	for _, v := range []string{"2.12.0", "3.9.2"} {
		got := emitA64(t, v, 0x1000,
			0x1E610820, // fmul d0, d1, d1
			0xD65F03C0, // ret
		)
		if !strings.Contains(got, "return v1 * v1;") && !strings.Contains(got, "return (v1 * v1);") {
			t.Errorf("%s arm64: double result not returned:\n%s", v, got)
		}
		got = emitX64(t, v, 0x1000, []byte{
			0xF2, 0x0F, 0x59, 0xC1, // mulsd xmm0, xmm1
			0xC3, // ret
		})
		if !strings.Contains(got, "return xmm0 * xmm1;") && !strings.Contains(got, "return (xmm0 * xmm1);") {
			t.Errorf("%s x64: double result not returned:\n%s", v, got)
		}
	}
}
