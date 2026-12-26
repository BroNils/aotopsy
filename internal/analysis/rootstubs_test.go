package analysis

import (
	"sort"
	"strings"
	"testing"

	"aotopsy/internal/elfx"
)

// F-001. A 3.13.0 snapshot has no VM snapshot: its VM stubs are roots, and
// every call into one rendered as `sub_<va>` (82 call sites over the 25 probe
// functions). They are named from the roots prefix's stub-handle segment.
//
// The truth is the unstripped twin's symbol table, which spells each one
// `stub <Name>`: every such symbol must carry exactly that name.
func TestRootStubsAreNamedOn3130(t *testing.T) {
	for _, sample := range []string{"dart-3.13.0-gt-arm64.so", "dart-3.13.0-gt-x64.so"} {
		t.Run(sample, func(t *testing.T) {
			ctx, err := LoadContext(corpusSample(t, sample))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ctx.Close() }()
			ef, ok := unwrapBinary(ctx.Bin).(*elfx.File)
			if !ok {
				t.Fatalf("expected ELF binary, got %T", ctx.Bin)
			}
			syms, err := ef.FuncSymbols()
			if err != nil {
				t.Fatal(err)
			}
			var vas []uint64
			for va, s := range syms {
				if strings.HasPrefix(s, "stub ") {
					vas = append(vas, va)
				}
			}
			sort.Slice(vas, func(i, j int) bool { return vas[i] < vas[j] })
			if len(vas) < 150 {
				t.Fatalf("only %d `stub <Name>` symbols in the twin", len(vas))
			}
			wrong := 0
			for _, va := range vas {
				want := strings.TrimPrefix(syms[va], "stub ")
				if got := ctx.SymbolNames[va]; got != want {
					wrong++
					if wrong <= 10 {
						t.Errorf("%#x named %q, symbol table says %q", va, got, want)
					}
				}
			}
			if wrong > 0 {
				t.Errorf("%d of %d VM stubs misnamed", wrong, len(vas))
			}
		})
	}
}
