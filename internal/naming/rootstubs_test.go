package naming

import (
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

// The stub-handle segment is named only when every ref in it is a Code: a
// prefix read from the wrong place names nothing rather than everything wrong.
func TestRootStubSymbolsAreAllOrNothing(t *testing.T) {
	profile := snapshot.ProfileForVersion("3.13.0")
	names := vmtables.VMStubNames("3.13.0")
	start := profile.RootsStubHandleStart
	result := &cluster.Result{RootsPrefixRefs: make([]int, profile.RootsPrefixRefCount)}
	for i := range names {
		ref := 5000 + i
		result.RootsPrefixRefs[start+i] = ref
		result.Codes = append(result.Codes, cluster.CodeEntry{RefID: ref})
	}
	got := BuildRootStubSymbols(result, profile)
	if len(got) != len(names) || got[5000] != names[0] || got[5000+len(names)-1] != names[len(names)-1] {
		t.Fatalf("segment not named in VM_STUB_CODE_LIST order: %d names, first %q", len(got), got[5000])
	}
	result.RootsPrefixRefs[start+3] = 42 // not a Code
	if got := BuildRootStubSymbols(result, profile); got != nil {
		t.Fatalf("a non-Code in the segment still named %d stubs", len(got))
	}
	if got := BuildRootStubSymbols(result, snapshot.ProfileForVersion("3.12.2")); got != nil {
		t.Fatalf("a version without the segment named %d stubs", len(got))
	}
}
