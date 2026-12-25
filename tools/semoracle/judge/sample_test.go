package judge

import (
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"aotopsy/tools/semoracle/facts"
)

// opened are the samples that a test has loaded; they stay open.
var opened = map[string]*facts.Image{}

func load(t *testing.T, sample string) *facts.Image {
	t.Helper()
	if opened[sample] != nil {
		return opened[sample]
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "dev", "backward_gt", "out", sample+".so")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("sample %s is absent", path)
	}
	img, err := facts.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	opened[sample] = img
	return img
}

func named(t *testing.T, img *facts.Image, name string) facts.Func {
	t.Helper()
	n := slices.IndexFunc(img.Funcs(), func(f facts.Func) bool { return f.Name == name })
	if n < 0 {
		t.Fatalf("no function %s", name)
	}
	return img.Funcs()[n]
}

// If a function reads a register that a caller has lost, the rule about lost registers is
// wrong: what the function would have read there is nothing.
func TestNoFunctionReadsWhatACallerHasLost(t *testing.T) {
	for _, sample := range []string{
		"dart-3.13.0-arm64", "dart-3.13.0-x64", "dart-3.12.2-arm64", "dart-3.12.2-x64",
		"dart-3.8.1-arm64", "dart-3.8.1-x64", "dart-3.4.3-arm64", "dart-3.4.3-x64",
	} {
		t.Run(sample, func(t *testing.T) {
			img := load(t, sample)
			r := newReader(img)
			called, reads := passingOf(img), 0
			for _, fn := range img.Funcs() {
				_, isStub := img.StubAt(fn.VA)
				in, ok := r.inputsOf([]uint64{fn.VA}, 0)
				if isStub || !ok {
					continue
				}
				used := registers{in.gprs, in.fprs}
				reads += bits.OnesCount32(used.gprs) + bits.OnesCount32(used.fprs)
				if both := used.and(called[fn.VA].lost); both != (registers{}) {
					t.Errorf("%s at %#x reads %+v", fn.Name, fn.VA, both)
				}
			}
			if reads < 1000 {
				t.Errorf("only %d registers", reads)
			}
		})
	}
}

func TestReturnOfRealFunctions(t *testing.T) {
	for sample, functions := range map[string]map[string]ReturnLoc{
		"dart-3.13.0-arm64": {
			"bwDoubleAccumulate": {Where: D0}, "BwVec.plus": {X0, Yes}, "bwDivConst": {X0, No}, "bwHelper": {X0, Unknown},
			"bwIsNaN": {X0, Yes}, "bwAdder.<anonymous closure>": {X0, Yes}, "bwRSumRecord": {X0, No},
		},
		"dart-3.13.0-x64": {
			"bwDoubleAccumulate": {Where: D0}, "BwVec.plus": {X0, Yes}, "bwDivConst": {X0, No}, "bwPiTimes": {Where: D0},
		},
		"dart-2.10.0-arm64": {
			"bwDoubleAccumulate": {Where: D0}, "BwVec.plus": {X0, Yes}, "bwDivConst": {X0, No}, "bwPiTimes": {Where: D0},
		},
	} {
		t.Run(sample, func(t *testing.T) {
			img := load(t, sample)
			for name, want := range functions {
				if loc := ReturnOf(img, named(t, img, name)); loc != want {
					t.Errorf("%s: %+v, want %+v", name, loc, want)
				}
			}
		})
	}
}
