package frida

import (
	"strings"
	"testing"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
)

// BuildDartLayout must not keep its own copy of version boundaries: for every
// supported version it agrees with the drift-gated helpers.
func TestBuildDartLayoutAgreesWithSDKHelpers(t *testing.T) {
	for _, v := range snapshot.SupportedVersions() {
		for _, arm64 := range []bool{true, false} {
			for _, comp := range []bool{false, true} {
				prof := snapshot.ProfileForVersion(v)
				prof.CompressedPointers = comp
				dl := BuildDartLayout(prof, arm64)
				if dl == nil {
					t.Errorf("%s arm64=%v comp=%v: no layout", v, arm64, comp)
					continue
				}
				pos, size, _ := snapshot.ClassIdTagLayout(v)
				if dl.HeaderBitOffset != pos || dl.HeaderBitWidth != size {
					t.Errorf("%s: class-id tag %d/%d, want %d/%d", v, dl.HeaderBitOffset, dl.HeaderBitWidth, pos, size)
				}
				if arm64 {
					if dl.NullReg != sdk.ARM64NullRegStr || dl.THRReg != "" {
						t.Errorf("%s arm64: null=%q thr=%q", v, dl.NullReg, dl.THRReg)
					}
				} else if dl.THRReg != sdk.X86ThreadRegStr || dl.NullReg != "" {
					t.Errorf("%s x64: null=%q thr=%q", v, dl.NullReg, dl.THRReg)
				}
				reg, shift, ok := sdk.ARM64PointerDecompressionSpec(v)
				switch {
				case !comp:
					if dl.HeapBaseMode != "none" {
						t.Errorf("%s uncompressed: heap mode %q", v, dl.HeapBaseMode)
					}
				case arm64 && ok:
					want := "heap_base_reg"
					if shift == 32 {
						want = "heap_bits"
					}
					if dl.HeapBaseMode != want || dl.HeapReg != sdk.ARM64RegName(reg) {
						t.Errorf("%s arm64 compressed: %q/%q, want %q/%q", v, dl.HeapBaseMode, dl.HeapReg, want, sdk.ARM64RegName(reg))
					}
				}
			}
		}
	}
}

// The probe hazard note must carry its remedy in the script itself; it used
// to point at a doc comment that no longer exists.
func TestGeneratedScriptCarriesProbeHazardRemedy(t *testing.T) {
	script := GenerateFridaScriptWithOptions("libapp.so", true, []FridaHook{{VA: 0x1000, Name: "A.f"}},
		[]FridaProbe{{VA: 0x1010, Reg: "x16", FuncName: "A.f"}}, FridaOptions{})
	if strings.Contains(script, "generateFridaScript") {
		t.Fatal("script still points at the removed generateFridaScript doc comment")
	}
	for _, want := range []string{"Thread#setHardwareBreakpoint", "Process.setExceptionHandler"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks the hardware-breakpoint remedy (%q)", want)
		}
	}
}
