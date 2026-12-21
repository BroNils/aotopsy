package funcdiff

import (
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
)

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
		names[synthCodeVA+uint64(off)] = d.owner + "." + d.name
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
		CodeVA:      synthCodeVA,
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
