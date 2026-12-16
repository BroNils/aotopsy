package sdk

import "testing"

func TestWriteBarrierWrapperEntriesUnit(t *testing.T) {
	step, regs, ok := WriteBarrierWrapperEntries("2.13.0", ArchARM64)
	if !ok || step != 32 || len(regs) != 19 {
		t.Fatalf("2.13.0 arm64 = (%d, %d regs, %v), want (32, 19, true)", step, len(regs), ok)
	}
	for _, r := range regs {
		if r == "x23" {
			t.Fatalf("2.13.0 arm64 must omit reserved HEAP_BASE x23, got %v", regs)
		}
	}

	for _, ver := range []string{"2.10.0", "2.14.0", "2.17.6", "3.9.2", "3.13.0"} {
		step, regs, ok = WriteBarrierWrapperEntries(ver, ArchARM64)
		if !ok || step != 32 || len(regs) != 20 || regs[0] != "x0" || regs[1] != "x1" || regs[19] != "x25" {
			t.Fatalf("%s arm64 = (%d, len=%d, %v), want (32, len=20, x0..x25)", ver, step, len(regs), ok)
		}
		step, regs, ok = WriteBarrierWrapperEntries(ver, ArchX86)
		if !ok || step != 13 || len(regs) != 11 || regs[0] != "rax" || regs[5] != "rdi" || regs[10] != "r13" {
			t.Fatalf("%s x64 = (%d, len=%d, %v), want (13, len=11, rax..r13)", ver, step, len(regs), ok)
		}
	}

	if _, _, ok := WriteBarrierWrapperEntries("3.99.0", ArchARM64); ok {
		t.Fatalf("unsupported version must fail closed")
	}
	if _, ok := StoreBufferWrapperSize("", ArchX86); ok {
		t.Fatalf("empty version must fail closed")
	}
}

func TestClassifyWriteBarrierStubNamesUnit(t *testing.T) {
	for _, stub := range []string{
		"WriteBarrier",
		"WriteBarrierStub",
		"WriteBarrierWrappers",
		"ArrayWriteBarrier",
		"WriteBarrierWrapper_x1",
		"WriteBarrierWrapper_rdi",
	} {
		if got := ClassifyStubRole("3.12.2", stub); got != StubRoleWriteBarrier {
			t.Errorf("ClassifyStubRole(%q) = %v, want StubRoleWriteBarrier", stub, got)
		}
		if !IsMundaneStub("3.12.2", stub) {
			t.Errorf("IsMundaneStub(%q) = false, want true", stub)
		}
	}
	for _, userFn := range []string{
		"MyGC.writeBarrier",
		"WriteBarrierHelper.check",
		"package:app/writebarrier.dart::run",
		"MyWriteBarrier",
		"WriteBarrierWrapper_",
	} {
		if got := ClassifyStubRole("3.12.2", userFn); got != StubRoleNone {
			t.Errorf("ClassifyStubRole(%q) = %v, want StubRoleNone (must not match user symbols)", userFn, got)
		}
	}
}
