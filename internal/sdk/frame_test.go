package sdk

import "testing"

func TestStackFrameParamLayoutUnit(t *testing.T) {
	for _, ver := range []string{"2.10.0", "2.15.0", "3.3.0", "3.4.3", "3.9.2", "3.13.0"} {
		if off, ok := FirstFramedParamByteOffset(ver, ArchARM64); !ok || off != 16 {
			t.Errorf("%s arm64 framed off = (%d, %v), want (16, true)", ver, off, ok)
		}
		if off, ok := FirstFramedParamByteOffset(ver, ArchX86); !ok || off != 16 {
			t.Errorf("%s x64 framed off = (%d, %v), want (16, true)", ver, off, ok)
		}
		if off, ok := FirstFramelessParamByteOffset(ver, ArchARM64); !ok || off != 0 {
			t.Errorf("%s arm64 frameless off = (%d, %v), want (0, true)", ver, off, ok)
		}
		if off, ok := FirstFramelessParamByteOffset(ver, ArchX86); !ok || off != 8 {
			t.Errorf("%s x64 frameless off = (%d, %v), want (8, true)", ver, off, ok)
		}
	}
	if _, ok := FirstFramedParamByteOffset("3.99.0", ArchARM64); ok {
		t.Errorf("unsupported version must fail closed")
	}
	if _, ok := FirstFramelessParamByteOffset("", ArchX86); ok {
		t.Errorf("empty version must fail closed")
	}
}
