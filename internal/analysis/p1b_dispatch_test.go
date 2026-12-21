package analysis

import (
	"sort"
	"testing"

	"aotopsy/internal/cluster"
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

// invertSlots runs invertDispatchTable over a synthetic table: slots maps a
// slot index to the ClusterIndex of its Code, or -1 for a DispatchStub entry.
func invertSlots(slots map[int]int, metas map[int]dispatchTargetMeta, parent map[int]int, concrete map[int]bool) *DispatchSelectorTable {
	var raw []cluster.DispatchTableEntry
	for idx, ci := range slots {
		e := cluster.DispatchTableEntry{Index: idx, Kind: cluster.DispatchCode, ClusterIndex: ci}
		if ci < 0 {
			e = cluster.DispatchTableEntry{Index: idx, Kind: cluster.DispatchStub}
		}
		raw = append(raw, e)
	}
	sort.Slice(raw, func(i, j int) bool { return raw[i].Index < raw[j].Index })
	return invertDispatchTable(raw, metas, nil, parent, concrete)
}

func wantSelector(t *testing.T, tbl *DispatchSelectorTable, off, recv int, want string) {
	t.Helper()
	info, ok := tbl.Lookup(off, recv)
	switch {
	case want == "" && ok:
		t.Errorf("Lookup(%d, %d) = %q, want no name", off, recv, info.Name)
	case want != "" && (!ok || info.Name != want):
		t.Errorf("Lookup(%d, %d) = (%q, %v), want %q", off, recv, info.Name, ok, want)
	}
}

// D-F-06: SelectorRow::FillTable (dispatch_table_generator.cc:239-264 @3.12.2)
// writes Code(F) only into F's own row, at offset + every concrete subclass
// of F's class. A candidate offset shifted past present-but-unnamed slots
// (stubs, unresolved owners) must not validate: its occurrences of Code(F)
// land on a class that does not inherit F.
func TestInvertDispatchTableRejectsOffsetShiftedPastUnnamedSlots(t *testing.T) {
	// toString declared on concrete non-leaf class 10 (subclasses 11, 12, no
	// overrides) at offset 100; the row at offset 99 has only an unnamed
	// target, at slot 109.
	tbl := invertSlots(
		map[int]int{109: -1, 110: 1, 111: 1, 112: 1},
		map[int]dispatchTargetMeta{1: {selName: "toString", declCID: 10}},
		map[int]int{11: 10, 12: 10},
		map[int]bool{10: true, 11: true, 12: true},
	)
	wantSelector(t, tbl, 100, 0, "toString")
	wantSelector(t, tbl, 99, 0, "")
}

// Two size-1 selectors packed at one offset (RowFitter fills holes,
// dispatch_table_generator.cc:631-664) have no single name for the offset;
// a known concrete receiver still resolves its own slot.
func TestInvertDispatchTablePackedSelectorsFailClosed(t *testing.T) {
	tbl := invertSlots(
		map[int]int{220: 1, 230: 2},
		map[int]dispatchTargetMeta{1: {selName: "alpha", declCID: 20}, 2: {selName: "beta", declCID: 30}},
		nil,
		map[int]bool{20: true, 30: true},
	)
	wantSelector(t, tbl, 200, 0, "")
	wantSelector(t, tbl, 200, 20, "alpha")
	wantSelector(t, tbl, 200, 30, "beta")
}

// An abstract declaring class has no slot of its own: its row is its concrete
// subclasses' slots.
func TestInvertDispatchTableAbstractDeclaringClass(t *testing.T) {
	tbl := invertSlots(
		map[int]int{341: 1, 342: 1},
		map[int]dispatchTargetMeta{1: {selName: "m", declCID: 40}},
		map[int]int{41: 40, 42: 40},
		map[int]bool{40: false, 41: true, 42: true},
	)
	wantSelector(t, tbl, 300, 0, "m")
	wantSelector(t, tbl, 300, 41, "m")
	wantSelector(t, tbl, 300, 40, "m") // abstract receiver: the unambiguous offset, not a slot
}

// FillTable runs top-down, so a deeper override replaces the inherited Code in
// its own slot; the row is still one selector.
func TestInvertDispatchTableDeeperOverride(t *testing.T) {
	tbl := invertSlots(
		map[int]int{450: 1, 451: 2, 452: 1},
		map[int]dispatchTargetMeta{1: {selName: "n", declCID: 50}, 2: {selName: "n", declCID: 51}},
		map[int]int{51: 50, 52: 50},
		map[int]bool{50: true, 51: true, 52: true},
	)
	wantSelector(t, tbl, 400, 0, "n")
	wantSelector(t, tbl, 400, 51, "n")
}
