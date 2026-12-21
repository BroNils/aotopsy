package funcdiff

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/samplecorpus"
)

func TestUnifiedDiff(t *testing.T) {
	if got := UnifiedDiff("a", "b", "same\nline", "same\nline"); got != "" {
		t.Fatalf("identical inputs produced non-empty diff:\n%s", got)
	}
	ud := UnifiedDiff("old/f", "new/f", "int f() {\n  return 1;\n}\n", "int f() {\n  return 2;\n}\n")
	for _, want := range []string{"--- old/f", "+++ new/f", "@@ -1,3 +1,3 @@", "-  return 1;", "+  return 2;"} {
		if !strings.Contains(ud, want) {
			t.Fatalf("UnifiedDiff missing %q:\n%s", want, ud)
		}
	}
	emptyDiff := UnifiedDiff("old/f", "new/f", "", "line1\n")
	if !strings.Contains(emptyDiff, "@@ -0,0 +1,1 @@") {
		t.Fatalf("empty-old UnifiedDiff header wrong:\n%s", emptyDiff)
	}
}

func TestSignaturesNilGuards(t *testing.T) {
	if db := ExtractSignaturesFromContext(nil); db == nil || db.Count != 0 {
		t.Fatalf("ExtractSignaturesFromContext(nil) = %+v", db)
	}
	if rep := MatchSignaturesInContext(nil, nil); rep == nil || rep.MatchedCount != 0 {
		t.Fatalf("MatchSignaturesInContext(nil, nil) = %+v", rep)
	}
}

func TestSignaturesExtractSaveLoadAndObfuscatedMatch(t *testing.T) {
	path := samplecorpus.RequireSampleForTest(t, "dart-3.12.2-arm64.so")
	db, err := ExtractSignatures(path)
	if err != nil {
		t.Fatalf("ExtractSignatures: %v", err)
	}
	if db.Count == 0 || len(db.Entries) != db.Count {
		t.Fatalf("unexpected DB count=%d entries=%d", db.Count, len(db.Entries))
	}

	dbPath := filepath.Join(t.TempDir(), "sigs.json")
	if err := SaveSignatureDB(dbPath, db); err != nil {
		t.Fatalf("SaveSignatureDB: %v", err)
	}
	loaded, err := LoadSignatureDB(dbPath)
	if err != nil {
		t.Fatalf("LoadSignatureDB: %v", err)
	}
	if loaded.Count != db.Count || loaded.DartVersion != db.DartVersion || loaded.Arch != db.Arch {
		t.Fatalf("round-trip mismatch: got %+v, want count=%d ver=%s arch=%s", loaded, db.Count, db.DartVersion, db.Arch)
	}

	// Simulate an obfuscated target: wipe the symbol names and rename every
	// Code's display name (the normalizer and portableFuncName read
	// Pool.CodeNames first), so neither matching nor the target's NormHash
	// call tokens can lean on the real names.
	ctx, err := analysis.LoadContext(path)
	if err != nil {
		t.Fatalf("LoadContext: %v", err)
	}
	defer func() { _ = ctx.Close() }()
	for va := range ctx.SymbolNames {
		ctx.SymbolNames[va] = ""
	}
	for ref, ci := range ctx.Pool.CodeNames {
		ci.OwnerName = fmt.Sprintf("o%d", ref)
		ci.FuncName = fmt.Sprintf("f%d", ref)
		ci.EnclosingFunction = ""
		ctx.Pool.CodeNames[ref] = ci
	}

	rep := MatchSignaturesInContext(ctx, loaded)
	if rep.MatchedCount < 1000 {
		t.Fatalf("expected >=1000 matches against obfuscated same-build target, got %d (stages=%v)", rep.MatchedCount, rep.ByStage)
	}
	if rep.ByStage["exact_bytes"] == 0 {
		t.Fatalf("expected exact_bytes matches > 0, got %v", rep.ByStage)
	}

	// Also prove Stage 3 (string_anchors) AND Stage 4 (callgraph_propagation)
	// fire when InstrHash and NormHash are invalidated, and that duplicate
	// collisions are NEVER guessed.
	strippedDB := &SignatureDB{
		SchemaVersion: SignatureDBSchemaVersion,
		DartVersion:   loaded.DartVersion,
		Arch:          loaded.Arch,
		Entries:       make([]SignatureEntry, len(loaded.Entries)),
	}
	copy(strippedDB.Entries, loaded.Entries)
	for i := range strippedDB.Entries {
		strippedDB.Entries[i].InstrHash = ""
		strippedDB.Entries[i].NormHash = ""
	}
	dupAnchor := ""
	for i := range strippedDB.Entries {
		if strippedDB.Entries[i].StringAnchor != "" {
			dupAnchor = strippedDB.Entries[i].StringAnchor
			strippedDB.Entries = append(strippedDB.Entries, SignatureEntry{
				Name:         "SyntheticCollision",
				CodeSize:     strippedDB.Entries[i].CodeSize,
				StringAnchor: dupAnchor,
				StringCount:  strippedDB.Entries[i].StringCount,
			})
			break
		}
	}
	strippedDB.Count = len(strippedDB.Entries)
	repStr := MatchSignaturesInContext(ctx, strippedDB)
	if repStr.ByStage["string_anchors"] == 0 {
		t.Fatalf("expected string_anchors recovery > 0 when byte/norm hashes absent, got %v", repStr.ByStage)
	}
	if repStr.ByStage["callgraph_propagation"] == 0 {
		t.Fatalf("expected symmetric callgraph_propagation recovery > 0 from string_anchors seeds, got %v", repStr.ByStage)
	}
	for _, m := range repStr.Matches {
		if m.MatchedName == "SyntheticCollision" {
			t.Fatalf("matcher guessed across an ambiguous StringAnchor collision: %+v", m)
		}
	}
	t.Logf("obfuscated exact match=%d, string_anchors+cg=%d (by_stage=%v, ambiguous=%d)",
		rep.MatchedCount, repStr.MatchedCount, repStr.ByStage, repStr.AmbiguousCount)
}

func TestDiffStagedCrossVersionWithBodyDiff(t *testing.T) {
	oldPath := samplecorpus.RequireSampleForTest(t, "dart-3.9.2-arm64.so")
	newPath := samplecorpus.RequireSampleForTest(t, "dart-3.12.2-arm64.so")

	rep, err := DiffStaged(oldPath, newPath, StagedDiffOptions{
		TopN:        50,
		IncludeBody: true,
		BodyLimit:   5,
	})
	if err != nil {
		t.Fatalf("DiffStaged: %v", err)
	}
	if rep.TotalMatched == 0 {
		t.Fatalf("DiffStaged matched 0 functions across 3.9.2 -> 3.12.2")
	}
	// Portable descriptor names (without build-local _<pcOffset>) must match
	// thousands of unchanged-name functions at Stage 1 across 3.9.2 -> 3.12.2.
	if rep.ByStage["exact_descriptor"] < 1000 {
		t.Fatalf("expected exact_descriptor >= 1000 across 3.9.2 -> 3.12.2, got %d (by_stage=%v)", rep.ByStage["exact_descriptor"], rep.ByStage)
	}
	if rep.ModifiedWithDiff == 0 {
		t.Fatalf("expected >=1 unified Dart body diff across 3.9.2 -> 3.12.2, got 0")
	}
	hasDiffText := false
	for _, m := range rep.Matches {
		if m.UnifiedDiff != "" && strings.Contains(m.UnifiedDiff, "@@ ") {
			hasDiffText = true
			break
		}
	}
	if !hasDiffText {
		t.Fatalf("ModifiedWithDiff=%d but no match contained unified diff hunks", rep.ModifiedWithDiff)
	}
	t.Logf("DiffStaged 3.9.2->3.12.2: total_matched=%d by_stage=%v body_diffs=%d",
		rep.TotalMatched, rep.ByStage, rep.ModifiedWithDiff)
}
