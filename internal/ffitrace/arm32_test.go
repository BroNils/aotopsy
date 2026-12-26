package ffitrace

import (
	"errors"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
)

// Both detectors read per-function IR, which ARM32 does not build. A filter
// that selects nothing used to reach no IR build at all, so an ARM32 trace
// returned an empty, complete-looking result -- "no FFI" -- instead of the
// refusal every other ARM32 trace gets.
func TestTraceRefusesARM32EvenWhenNothingIsScanned(t *testing.T) {
	ctx := &analysis.AnalysisContext{
		Arch:   binfmt.ArchARM32,
		Code:   []byte{0x1e, 0xff, 0x2f, 0xe1}, // bx lr
		CodeVA: 0x1000,
		Ranges: []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: 4}},
	}
	for _, filter := range []string{"", "no-such-function"} {
		res, err := Trace(ctx, Options{Filter: filter})
		if !errors.Is(err, analysis.ErrARM32DecompileUnsupported) {
			t.Fatalf("filter %q: Trace err = %v, want ErrARM32DecompileUnsupported", filter, err)
		}
		if res.Attempted != 0 || len(res.Findings) != 0 {
			t.Fatalf("filter %q: ARM32 trace scanned before refusing: %+v", filter, res)
		}
	}
}
