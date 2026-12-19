package analysis

import (
	"testing"

	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
)

func TestDispatchSelectorTableAndTypedDataOnCorpus(t *testing.T) {
	for _, sample := range []string{"dart-3.12.2-arm64.so", "dart-3.12.2-x64.so"} {
		t.Run(sample, func(t *testing.T) {
			path := corpusSample(t, sample)
			ctx, err := LoadContext(path)
			if err != nil {
				t.Fatalf("LoadContext(%s): %v", sample, err)
			}
			defer func() { _ = ctx.Close() }()
			if err := ctx.EnsureDecompileMaps(); err != nil {
				t.Fatalf("EnsureDecompileMaps: %v", err)
			}
			tbl := ctx.Enrichment.DispatchSelectors
			if tbl == nil {
				t.Fatalf("expected non-nil DispatchSelectors for %s", sample)
			}
			if len(tbl.unambiguous) < 50 {
				t.Fatalf("expected >= 50 unambiguous corroborated selectors, got %d", len(tbl.unambiguous))
			}
			if len(tbl.bySlot) < 1000 {
				t.Fatalf("expected >= 1000 exact slot entries, got %d", len(tbl.bySlot))
			}
			// Verify TypedData payloads were captured and decodable.
			if len(ctx.Result.TypedDataByRef) == 0 {
				t.Fatalf("expected captured TypedDataByRef payloads on %s", sample)
			}
			consts := naming.ExtractConstants(ctx.Result, ctx.Pool, nil, 8)
			if len(consts) == 0 {
				t.Fatalf("expected ExtractConstants > 0 on %s", sample)
			}
		})
	}
}

func TestDispatchSelectorTableRejectsAbstractAndUnrelatedPackedHoles(t *testing.T) {
	// Selector A declared on concrete class 10 occupies slot 4106 (offset=4096).
	// Abstract class 20 and unrelated concrete class 30 must NOT resolve to A
	// if another packed selector occupies slot offset + cid.
	tbl := &DispatchSelectorTable{
		unambiguous: map[int]decompiler.DispatchSelectorInfo{},
		bySlot: map[int]dispatchSlotEntry{
			4096 + 10: {info: decompiler.DispatchSelectorInfo{Name: "alpha"}, declCID: 10},
			4096 + 20: {info: decompiler.DispatchSelectorInfo{Name: "packedOther"}, declCID: 99},
			4096 + 30: {info: decompiler.DispatchSelectorInfo{Name: "packedOther"}, declCID: 99},
		},
		isConcrete: map[int]bool{
			10: true,
			11: true,
			20: false, // abstract
			30: true,
		},
		parentCID: map[int]int{
			11: 10,
		},
	}
	if info, ok := tbl.Lookup(4096, 10); !ok || info.Name != "alpha" {
		t.Fatalf("concrete declaring class should resolve, got (%+v, %v)", info, ok)
	}
	if info, ok := tbl.Lookup(4096, 20); ok {
		t.Fatalf("abstract class hole must fail closed, got %+v", info)
	}
	if info, ok := tbl.Lookup(4096, 30); ok {
		t.Fatalf("unrelated concrete class at packed hole must fail closed, got %+v", info)
	}
}
