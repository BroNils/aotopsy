package analysis

import (
	"sync"
	"testing"

	"aotopsy/internal/decompiler"
)

// TestParallelFuncIRAndEmitIsRaceFreeAndDeterministic verifies that
// AnalysisContext.FuncIRFor + decompiler.EmitPseudocode execute cleanly across
// concurrent goroutines under -race and produce byte-identical output to
// sequential execution.
func TestParallelFuncIRAndEmitIsRaceFreeAndDeterministic(t *testing.T) {
	path := corpusSample(t, "dart-3.9.2-arm64.so")
	ctx, err := LoadContext(path)
	if err != nil {
		t.Fatalf("LoadContext: %v", err)
	}
	defer func() { _ = ctx.Close() }()

	var selected []int
	for i, r := range ctx.Ranges {
		if r.Size == 0 || r.RefID < 0 {
			continue
		}
		selected = append(selected, i)
		if len(selected) >= 64 {
			break
		}
	}
	if len(selected) == 0 {
		t.Fatal("no non-empty code ranges found")
	}

	sym := func(va uint64) (string, bool) {
		s, ok := ctx.SymbolLookup(va)
		return s, ok && s != ""
	}
	pool := func(idx int) (string, bool) {
		s, ok := ctx.PoolDisplay[idx]
		return s, ok
	}

	// Launch concurrent FuncIRFor on a fresh AnalysisContext without pre-calling
	// EnsureDecompileMaps to prove lazy enrichment initialization is race-free.
	par := make([]string, len(selected))
	jobs := make(chan int, len(selected))
	for i := range selected {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				fir, err := ctx.FuncIRFor(ctx.Ranges[selected[i]])
				if err != nil || fir == nil {
					t.Errorf("par FuncIRFor[%d]: %v", i, err)
					return
				}
				par[i] = decompiler.EmitPseudocode(fir, sym, pool).Source
			}
		}()
	}
	wg.Wait()

	if err := ctx.EnsureDecompileMaps(); err != nil {
		t.Fatalf("EnsureDecompileMaps: %v", err)
	}
	seq := make([]string, len(selected))
	for i, ri := range selected {
		fir, err := ctx.FuncIRFor(ctx.Ranges[ri])
		if err != nil || fir == nil {
			t.Fatalf("seq FuncIRFor[%d]: %v", i, err)
		}
		seq[i] = decompiler.EmitPseudocode(fir, sym, pool).Source
	}

	for i := range seq {
		if par[i] != seq[i] {
			t.Fatalf("parallel output mismatch at index %d", i)
		}
	}
}
