package main

import (
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
)

func TestRequireX86_64RefusesEveryOtherArch(t *testing.T) {
	if err := requireX86_64(binfmt.ArchX86_64, "libapp.so"); err != nil {
		t.Fatalf("x86_64 refused: %v", err)
	}
	for _, arch := range []binfmt.Arch{binfmt.ArchARM64, binfmt.ArchARM32, binfmt.ArchUnknown} {
		err := requireX86_64(arch, "libapp.so")
		if err == nil || !strings.Contains(err.Error(), "x86_64") || !strings.Contains(err.Error(), arch.String()) {
			t.Errorf("%s accepted or unclear error: %v", arch, err)
		}
	}
}
