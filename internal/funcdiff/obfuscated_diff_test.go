package funcdiff

import "testing"

// Plain diff pairs functions by descriptor. Across obfuscated builds an
// obfuscator-shaped descriptor names whatever declaration got that name in
// each build (D-E-01), so it is neither a match nor an addition or removal:
// it is counted as unproven identity instead.
func TestDiffLoadedSetsDoesNotPairObfuscatedDescriptors(t *testing.T) {
	renamed := descriptor("a", "aB", "cD", "regular", "")
	kept := descriptor("dart:typed_data", "Uint8List", "[]=", "regular", "")
	onlyOld := descriptor("a", "aB", "eF", "regular", "")
	oldSet := &LoadedSet{Machine: "EM_AARCH64", Obfuscated: true, Descriptors: FuncSet{
		renamed: {{RefID: 1, CodeSize: 8, InstrHash: "p"}},
		kept:    {{RefID: 2, CodeSize: 8, InstrHash: "k1"}},
		onlyOld: {{RefID: 3, CodeSize: 8, InstrHash: "q"}},
	}}
	newSet := &LoadedSet{Machine: "EM_AARCH64", Obfuscated: true, Descriptors: FuncSet{
		renamed: {{RefID: 1, CodeSize: 8, InstrHash: "unrelated"}},
		kept:    {{RefID: 2, CodeSize: 8, InstrHash: "k2"}},
	}}
	rep := diffLoadedSets(oldSet, newSet, 0)
	if !rep.ObfuscatedOld || !rep.ObfuscatedNew {
		t.Fatalf("obfuscation flags not reported: %+v", rep)
	}
	if rep.MatchedIdentityTotal != 1 || rep.InstructionBytesDifferentTotal != 1 ||
		len(rep.InstructionBytesDifferent) != 1 || rep.InstructionBytesDifferent[0].Descriptor != kept {
		t.Fatalf("only the unrenamable dart: descriptor may pair: %+v", rep)
	}
	if rep.IdentityAddedTotal != 0 || rep.IdentityRemovedTotal != 0 {
		t.Fatalf("obfuscated names reported as added/removed: %+v", rep)
	}
	if rep.IdentityUnprovenOldTotal != 2 || rep.IdentityUnprovenNewTotal != 1 {
		t.Fatalf("unproven old=%d new=%d, want 2/1", rep.IdentityUnprovenOldTotal, rep.IdentityUnprovenNewTotal)
	}

	// One obfuscated side is enough: a plain name in the other build can
	// coincide with a rename.
	oldSet.Obfuscated = false
	if rep := diffLoadedSets(oldSet, newSet, 0); rep.MatchedIdentityTotal != 1 || rep.ObfuscatedOld || !rep.ObfuscatedNew {
		t.Fatalf("one-sided obfuscation: %+v", rep)
	}

	newSet.Obfuscated = false
	if rep := diffLoadedSets(oldSet, newSet, 0); rep.MatchedIdentityTotal != 2 || rep.IdentityRemovedTotal != 1 || rep.IdentityUnprovenOldTotal != 0 {
		t.Fatalf("unobfuscated builds must pair by descriptor as before: %+v", rep)
	}
}

// The base report inside diff --stages goes through the same rule.
func TestDiffStagedBaseReportDoesNotPairObfuscatedDescriptors(t *testing.T) {
	oldCtx := syntheticStagedBuild(t, []stagedDecl{{"a", "aB", "cD", body(10)}})
	newCtx := syntheticStagedBuild(t, []stagedDecl{{"a", "aB", "cD", body(30)}})
	rep, err := DiffStagedContexts(oldCtx, newCtx, StagedDiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b := rep.Base
	if !b.ObfuscatedOld || !b.ObfuscatedNew || b.MatchedIdentityTotal != 0 || b.InstructionBytesDifferentTotal != 0 ||
		b.IdentityUnprovenOldTotal != 1 || b.IdentityUnprovenNewTotal != 1 {
		t.Fatalf("base report paired obfuscated descriptors: %+v", b)
	}
}
