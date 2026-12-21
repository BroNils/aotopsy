package analysis

import (
	"slices"
	"testing"

	"aotopsy/internal/typetrack"
)

func TestIndirectCallEdgesFromResolutions(t *testing.T) {
	inter := &typetrack.InterResult{Functions: map[string]*typetrack.FuncAnalysis{
		"A.caller_0": {Name: "A.caller_0", Intra: &typetrack.IntraResult{BLRResolutions: []typetrack.BlrResolution{
			// Monomorphic dispatch-table call.
			{PC: 0x1004, Resolved: true, TargetName: "B.mono"},
			// Polymorphic site: every candidate becomes an edge.
			{PC: 0x1010, Resolved: true, Polymorphic: true, TargetNames: []string{"B.mono", "C.poly"}},
			// Resolved to a name no function carries: no edge.
			{PC: 0x1020, Resolved: true, TargetName: "NoSuchFunction"},
			// Unresolved: no edge.
			{PC: 0x1030, Resolved: false},
		}}},
		// Caller the engine cannot place at an address: skipped.
		"Ghost.fn_9": {Name: "Ghost.fn_9", Intra: &typetrack.IntraResult{BLRResolutions: []typetrack.BlrResolution{
			{PC: 0x9000, Resolved: true, TargetName: "B.mono"},
		}}},
	}}
	callers := map[string][]uint64{"A.caller_0": {0x1000}}
	targets := map[string][]uint64{
		"B.mono": {0x2000},
		"C.poly": {0x3000, 0x3100}, // two functions share this display name
	}

	got := indirectCallEdges(inter, callers, targets)

	want := []IndirectCallEdge{
		{From: 0x1000, To: 0x2000},
		{From: 0x1000, To: 0x3000},
		{From: 0x1000, To: 0x3100},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("indirectCallEdges = %#v, want %#v", got, want)
	}
}
