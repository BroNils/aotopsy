package funcdiff

import (
	"fmt"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
)

// stagedCodeVA puts the second synthetic function at 0xfff0 and the third at
// 0x10000, so VA order and string order disagree.
const stagedCodeVA = 0xffe0

// machineBinary answers MachineName for the staged base report; any other
// binfmt.Binary call panics on the nil embedded interface.
type machineBinary struct{ binfmt.Binary }

func (machineBinary) MachineName() string { return "EM_AARCH64" }

// stagedDecl is one Dart function of a synthetic build: its source identity
// (library URL, owner class, name) and its ARM64 body.
type stagedDecl struct {
	lib, owner, name string
	words            []uint32
}

// syntheticStagedBuild models just enough of a snapshot for DiffStagedContexts:
// Library -> Class -> Function -> Code objects with names, plus the code image.
// It uses the legacy (<=2.15) Function.code_ encoding, where CodeIndex is the
// Code's ref ID.
func syntheticStagedBuild(t *testing.T, decls []stagedDecl) *analysis.AnalysisContext {
	t.Helper()
	ct := &snapshot.CIDTable{Function: 10, Class: 20, Library: 30}
	res := &cluster.Result{}
	pl := &naming.PoolLookups{CT: ct, RefToStr: map[int]string{}}
	libRef := map[string]int{}
	classRef := map[[2]string]int{}
	nextRef := 1000
	ref := func() int { nextRef++; return nextRef }
	var code []byte
	names := map[uint64]string{}
	var ranges []cluster.CodeRange
	for i, d := range decls {
		lr, ok := libRef[d.lib]
		if !ok {
			lr = ref()
			url := ref()
			pl.RefToStr[url] = d.lib
			res.Named = append(res.Named, cluster.NamedObject{RefID: lr, CID: ct.Library, NameRefID: url})
			libRef[d.lib] = lr
		}
		key := [2]string{d.lib, d.owner}
		cr, ok := classRef[key]
		if !ok {
			cr = ref()
			cname := ref()
			pl.RefToStr[cname] = d.owner
			res.Named = append(res.Named, cluster.NamedObject{RefID: cr, CID: ct.Class, NameRefID: cname})
			res.Classes = append(res.Classes, cluster.ClassInfo{RefID: cr, LibraryRefID: lr})
			classRef[key] = cr
		}
		fn, fname, codeRef := ref(), ref(), ref()
		pl.RefToStr[fname] = d.name
		res.Named = append(res.Named, cluster.NamedObject{RefID: fn, CID: ct.Function, NameRefID: fname,
			OwnerRefID: cr, CodeIndex: codeRef, FuncKind: cluster.FunctionKindRegular})
		off := len(code)
		for _, w := range d.words {
			code = append(code, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
		}
		ranges = append(ranges, cluster.CodeRange{RefID: codeRef, OwnerRef: fn, Index: i, PCOffset: uint32(off), Size: uint32(len(d.words) * 4)})
		names[stagedCodeVA+uint64(off)] = d.owner + "." + d.name
	}
	pl.RefToNamed = make(map[int]*cluster.NamedObject, len(res.Named))
	for i := range res.Named {
		pl.RefToNamed[res.Named[i].RefID] = &res.Named[i]
	}
	return &analysis.AnalysisContext{
		Bin:         machineBinary{},
		Info:        &snapshot.Info{Version: &snapshot.VersionProfile{DartVersion: "3.9.2", CIDs: ct}},
		Result:      res,
		Pool:        pl,
		Ranges:      ranges,
		Code:        code,
		CodeVA:      stagedCodeVA,
		SymbolNames: names,
		StubVAs:     map[uint64]bool{},
		PoolDisplay: map[int]string{},
		Arch:        binfmt.ArchARM64,
		IsARM64:     true,
		DartVersion: "3.9.2",
	}
}

func body(tag uint32) []uint32 {
	return []uint32{arm64MovzX0(tag), arm64MovzX0(tag + 1), arm64RET, arm64NOP}
}

func stagedPairs(t *testing.T, rep *StagedReport) map[string]StagedMatch {
	t.Helper()
	out := map[string]StagedMatch{}
	for _, m := range rep.Matches {
		out[m.OldName] = m
	}
	return out
}

// The obfuscator names declarations in encounter order (NextName/NewAtomicRename,
// precompiler.cc), so in two obfuscated builds the same name can denote
// different functions. Stage 1 must not pair them by that name.
func TestDiffStagedDoesNotPairObfuscatedNames(t *testing.T) {
	const lib = "a" // Precompiler::Obfuscate renames non-dart: library URLs too
	oldCtx := syntheticStagedBuild(t, []stagedDecl{
		{lib, "aB", "cD", body(10)},
		{lib, "aB", "eF", body(20)},
	})
	newCtx := syntheticStagedBuild(t, []stagedDecl{
		{lib, "aB", "cD", body(30)}, // the name cD now denotes a new function
		{lib, "aB", "xY", body(10)}, // old cD, renamed because a declaration was inserted
		{lib, "aB", "eF", body(20)},
	})
	rep, err := DiffStagedContexts(oldCtx, newCtx, StagedDiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.ObfuscatedOld || !rep.ObfuscatedNew {
		t.Fatalf("obfuscation not detected: old=%v new=%v", rep.ObfuscatedOld, rep.ObfuscatedNew)
	}
	if n := rep.ByStage["exact_descriptor"]; n != 0 {
		t.Fatalf("exact_descriptor paired %d functions of obfuscated builds by name", n)
	}
	m, ok := stagedPairs(t, rep)["aB.cD"]
	if !ok || m.NewName != "aB.xY" || m.Stage != "exact_bytes" {
		t.Fatalf("old aB.cD should pair with new aB.xY by bytes, got %+v (ok=%v)", m, ok)
	}
}

// In an obfuscated build a name the obfuscator cannot emit (it emits only
// optional '_' plus letters) was kept as is, so it still identifies the
// declaration; a dart: library keeps its URL.
func TestDiffStagedPairsUnrenamableDescriptorInObfuscatedBuild(t *testing.T) {
	oldCtx := syntheticStagedBuild(t, []stagedDecl{
		{"a", "aB", "cD", body(10)},
		{"dart:typed_data", "Uint8List", "[]=", body(40)},
	})
	newCtx := syntheticStagedBuild(t, []stagedDecl{
		{"b", "aB", "cD", body(50)},
		{"dart:typed_data", "Uint8List", "[]=", body(60)},
	})
	rep, err := DiffStagedContexts(oldCtx, newCtx, StagedDiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pairs := stagedPairs(t, rep)
	if m := pairs["Uint8List.[]="]; m.Stage != "exact_descriptor" || m.Status != "modified" {
		t.Fatalf("unrenamable dart: descriptor not paired by stage 1: %+v", m)
	}
	if m, ok := pairs["aB.cD"]; ok {
		t.Fatalf("obfuscator-shaped descriptor paired: %+v", m)
	}
}

// Without obfuscation Stage 1 pairs by the full descriptor: library URI is part
// of it, so one Foo.bar per side in different libraries is not a pair.
func TestDiffStagedStage1UsesFullDescriptor(t *testing.T) {
	oldCtx := syntheticStagedBuild(t, []stagedDecl{
		{"package:app/a.dart", "Foo", "bar", body(10)},
		{"package:app/main.dart", "App", "run", body(20)},
	})
	newCtx := syntheticStagedBuild(t, []stagedDecl{
		{"package:app/b.dart", "Foo", "bar", body(30)},
		{"package:app/main.dart", "App", "run", body(40)},
	})
	rep, err := DiffStagedContexts(oldCtx, newCtx, StagedDiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ObfuscatedOld || rep.ObfuscatedNew {
		t.Fatal("unobfuscated builds reported obfuscated")
	}
	pairs := stagedPairs(t, rep)
	if m := pairs["App.run"]; m.Stage != "exact_descriptor" || m.Confidence != 1.0 {
		t.Fatalf("App.run not paired by descriptor: %+v", m)
	}
	if m, ok := pairs["Foo.bar"]; ok {
		t.Fatalf("Foo.bar paired across libraries: %+v", m)
	}
}

func numberedLines(n int, change map[int]string) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		if s, ok := change[i]; ok {
			b.WriteString(s + "\n")
			continue
		}
		fmt.Fprintf(&b, "line %d\n", i)
	}
	return b.String()
}

// --body diffs of long functions must carry bounded context (3 lines), not
// the whole function as one hunk.
func TestUnifiedDiffEmitsBoundedHunks(t *testing.T) {
	old := numberedLines(40, nil)
	one := UnifiedDiff("a", "b", old, numberedLines(40, map[int]string{20: "changed"}))
	want := "--- a\n+++ b\n@@ -17,7 +17,7 @@\n line 17\n line 18\n line 19\n-line 20\n+changed\n line 21\n line 22\n line 23\n"
	if one != want {
		t.Fatalf("single change:\n%s\nwant:\n%s", one, want)
	}
	two := UnifiedDiff("a", "b", old, numberedLines(40, map[int]string{5: "x", 35: "y"}))
	if strings.Count(two, "@@ ") != 2 || !strings.Contains(two, "@@ -2,7 +2,7 @@") || !strings.Contains(two, "@@ -32,7 +32,7 @@") {
		t.Fatalf("distant changes should give two hunks:\n%s", two)
	}
	if strings.Contains(two, " line 20\n") {
		t.Fatalf("unchanged middle leaked into the diff:\n%s", two)
	}
	near := UnifiedDiff("a", "b", old, numberedLines(40, map[int]string{10: "x", 15: "y"}))
	if strings.Count(near, "@@ ") != 1 || !strings.Contains(near, "@@ -7,12 +7,12 @@") {
		t.Fatalf("changes 5 lines apart should share one hunk:\n%s", near)
	}
	del := UnifiedDiff("a", "b", "a\nb\n", "")
	if !strings.Contains(del, "@@ -1,2 +0,0 @@") {
		t.Fatalf("deletion header wrong:\n%s", del)
	}
}

// The report says how much of matches survived --filter/--top and how many
// functions stayed unmatched because a stage key was shared; matches are
// ordered by VA numerically, not as strings.
func TestDiffStagedReportsCountsAndNumericOrder(t *testing.T) {
	const lib = "package:app/main.dart"
	var oldDecls, newDecls []stagedDecl
	for i := 0; i < 17; i++ {
		name := fmt.Sprintf("f%02d", i)
		oldDecls = append(oldDecls, stagedDecl{lib, "C", name, body(uint32(100 + i*2))})
		newDecls = append(newDecls, stagedDecl{lib, "C", name, body(uint32(500 + i*2))})
	}
	// Two unnamed-identity twins per side with identical bytes: ambiguous.
	oldDecls = append(oldDecls, stagedDecl{lib, "D", "twin1", body(900)}, stagedDecl{lib, "D", "twin2", body(900)})
	newDecls = append(newDecls, stagedDecl{lib, "E", "twin1", body(900)}, stagedDecl{lib, "E", "twin2", body(900)})

	rep, err := DiffStagedContexts(syntheticStagedBuild(t, oldDecls), syntheticStagedBuild(t, newDecls), StagedDiffOptions{TopN: 5})
	if err != nil {
		t.Fatal(err)
	}
	if rep.MatchesTotal != 17 || !rep.Truncated || len(rep.Matches) != 5 {
		t.Fatalf("matches_total=%d truncated=%v len=%d, want 17/true/5", rep.MatchesTotal, rep.Truncated, len(rep.Matches))
	}
	if rep.AmbiguousOldCount != 2 || rep.AmbiguousNewCount != 2 {
		t.Fatalf("ambiguous old=%d new=%d, want 2/2", rep.AmbiguousOldCount, rep.AmbiguousNewCount)
	}
	full, err := DiffStagedContexts(syntheticStagedBuild(t, oldDecls), syntheticStagedBuild(t, newDecls), StagedDiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if full.Truncated {
		t.Fatal("untruncated report marked truncated")
	}
	filtered, err := DiffStagedContexts(syntheticStagedBuild(t, oldDecls), syntheticStagedBuild(t, newDecls), StagedDiffOptions{Filter: "no-such-function"})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.MatchesTotal != 0 || len(filtered.Matches) != 0 {
		t.Fatalf("filter with no hit: %+v", filtered.Matches)
	}
}

// Ties on status, confidence and name fall back to the old VA, compared as a
// number: "0x10000" sorts before "0xfff0" as a string.
func TestDiffStagedOrdersTiesByNumericVA(t *testing.T) {
	decls := []stagedDecl{
		{"package:app/pad.dart", "P", "pad", body(1)}, // stagedCodeVA = 0xffe0
		{"package:app/a.dart", "C", "dup", body(3)},   // 0xfff0
		{"package:app/b.dart", "C", "dup", body(5)},   // 0x10000
	}
	rep, err := DiffStagedContexts(syntheticStagedBuild(t, decls), syntheticStagedBuild(t, decls), StagedDiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var vas []string
	for _, m := range rep.Matches {
		if m.OldName == "C.dup" {
			vas = append(vas, m.OldVA)
		}
	}
	if len(vas) != 2 || vas[0] != "0xfff0" || vas[1] != "0x10000" {
		t.Fatalf("C.dup order = %v, want [0xfff0 0x10000]", vas)
	}
}
