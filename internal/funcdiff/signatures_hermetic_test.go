package funcdiff

import (
	"encoding/json"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/snapshot"
)

const (
	synthCodeVA = 0x10000
	arm64RET    = 0xd65f03c0
	arm64NOP    = 0xd503201f
)

// arm64MovzX0 encodes `movz x0, #imm`, a cheap way to give each synthetic
// function distinct bytes.
func arm64MovzX0(imm uint32) uint32 { return 0xd2800000 | (imm&0xffff)<<5 }

// synthFunc is one function of a synthetic ARM64 build. Words are laid out
// back to back from synthCodeVA; names are the context's SymbolNames
// (discarded-code ranges, RefID < 0, so no pool is needed).
type synthFunc struct {
	name  string
	words []uint32
}

// syntheticARM64Context builds an AnalysisContext with just enough state for
// the signature and staged-diff matchers: code bytes, ranges and names.
func syntheticARM64Context(t *testing.T, funcs []synthFunc) *analysis.AnalysisContext {
	t.Helper()
	var code []byte
	var ranges []cluster.CodeRange
	names := map[uint64]string{}
	for i, f := range funcs {
		off := len(code)
		for _, w := range f.words {
			code = append(code, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
		}
		ranges = append(ranges, cluster.CodeRange{RefID: -1, Index: i, PCOffset: uint32(off), Size: uint32(len(f.words) * 4)})
		if f.name != "" {
			names[synthCodeVA+uint64(off)] = f.name
		}
	}
	prof := snapshot.ProfileForVersion("3.9.2")
	if prof == nil {
		t.Fatal("no 3.9.2 profile")
	}
	return &analysis.AnalysisContext{
		Info:        &snapshot.Info{Version: prof},
		Result:      &cluster.Result{},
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

// A range that declares more bytes than the image holds must not get a
// fingerprint of the prefix that happens to be present (SliceExact rule,
// cluster/codeimage.go).
func TestSignaturesDoNotFingerprintTruncatedRange(t *testing.T) {
	ctx := syntheticARM64Context(t, []synthFunc{
		{"A.full", []uint32{arm64MovzX0(1), arm64RET}},
		{"B.truncated", []uint32{arm64MovzX0(2), arm64RET}},
	})
	ctx.Ranges[1].Size += 64 // claims bytes past the end of the image

	db := ExtractSignaturesFromContext(ctx)
	byName := map[string]SignatureEntry{}
	for _, e := range db.Entries {
		byName[e.Name] = e
	}
	if e := byName["A.full"]; e.InstrHash == "" || e.CodeSize != 8 {
		t.Fatalf("complete range lost its fingerprint: %+v", e)
	}
	e, ok := byName["B.truncated"]
	if !ok {
		t.Fatal("truncated range dropped from the DB; its name is still valid evidence")
	}
	if e.InstrHash != "" || e.NormHash != "" || e.CodeSize != 0 {
		t.Fatalf("truncated range was fingerprinted from a prefix: %+v", e)
	}
}

// arm64BL encodes `bl target` at pc.
func arm64BL(pc, target uint32) uint32 { return 0x94000000 | (((target - pc) / 4) & 0x3ffffff) }

// Two reference functions share the portable name "A.x" (same-named classes in
// different libraries). Callgraph propagation must key neighbours by exact DB
// identity, not by name: P' calls the matched A.x, so it must not be named Q,
// whose A.x neighbour is the other one and stayed unmatched.
func TestMatchSignaturesCallgraphIgnoresDuplicateNames(t *testing.T) {
	// Layout (16 bytes each): A1 0x00, A2 0x10, B 0x20, Z 0x30, P 0x40, Q 0x50.
	ref := syntheticARM64Context(t, []synthFunc{
		{"A.x", []uint32{arm64MovzX0(1), arm64RET, arm64NOP, arm64NOP}},
		{"A.x", []uint32{arm64MovzX0(2), arm64RET, arm64NOP, arm64NOP}},
		{"B", []uint32{arm64MovzX0(3), arm64RET, arm64NOP, arm64NOP}},
		{"Z", []uint32{arm64MovzX0(4), arm64RET, arm64NOP, arm64NOP}},
		{"P", []uint32{arm64BL(0x40, 0x00), arm64BL(0x44, 0x20), arm64BL(0x48, 0x30), arm64RET}},
		{"Q", []uint32{arm64BL(0x50, 0x10), arm64BL(0x54, 0x20), arm64MovzX0(6), arm64RET}},
	})
	db := ExtractSignaturesFromContext(ref)

	// Obfuscated rebuild: no names; the second A.x changed, P dropped its Z
	// call, Q changed too.
	tgt := syntheticARM64Context(t, []synthFunc{
		{"", []uint32{arm64MovzX0(1), arm64RET, arm64NOP, arm64NOP}},
		{"", []uint32{arm64MovzX0(9), arm64RET, arm64NOP, arm64NOP}},
		{"", []uint32{arm64MovzX0(3), arm64RET, arm64NOP, arm64NOP}},
		{"", []uint32{arm64MovzX0(4), arm64RET, arm64NOP, arm64NOP}},
		{"", []uint32{arm64BL(0x40, 0x00), arm64BL(0x44, 0x20), arm64MovzX0(5), arm64RET}},
		{"", []uint32{arm64BL(0x50, 0x10), arm64BL(0x54, 0x20), arm64MovzX0(7), arm64RET}},
	})
	rep := MatchSignaturesInContext(tgt, db)
	got := map[string]string{}
	for _, m := range rep.Matches {
		got[m.TargetVA] = m.MatchedName
	}
	if got["0x10000"] != "A.x" || got["0x10020"] != "B" || got["0x10030"] != "Z" {
		t.Fatalf("exact-bytes anchors not matched: %v", got)
	}
	if name, ok := got["0x10040"]; ok {
		t.Fatalf("P' was matched to %q through a same-named but different neighbour", name)
	}
}

// Matches are ordered by target VA as a number ("0x10000" sorts before
// "0xfff0" as a string).
func TestMatchSignaturesOrdersByNumericVA(t *testing.T) {
	funcs := []synthFunc{
		{"A.f", []uint32{arm64MovzX0(1), arm64RET}},
		{"B.g", []uint32{arm64MovzX0(2), arm64RET, arm64NOP, arm64NOP}},
	}
	db := ExtractSignaturesFromContext(syntheticARM64Context(t, funcs))
	tgt := syntheticARM64Context(t, []synthFunc{{"", funcs[0].words}, {"", funcs[1].words}})
	tgt.CodeVA = 0xfff8 // A at 0xfff8, B at 0x10000
	rep := MatchSignaturesInContext(tgt, db)
	if len(rep.Matches) != 2 || rep.Matches[0].TargetVA != "0xfff8" || rep.Matches[1].TargetVA != "0x10000" {
		t.Fatalf("order = %+v", rep.Matches)
	}
}

// One-to-many keys are never guessed, callgraph propagation needs at least two
// matched neighbours, and the report is deterministic.
func TestMatchSignaturesAmbiguityAndCallgraphThreshold(t *testing.T) {
	// Layout: T1 0x00, T2 0x10 (identical bytes), A 0x20, C1 0x30 (calls A).
	ref := syntheticARM64Context(t, []synthFunc{
		{"T.one", []uint32{arm64MovzX0(1), arm64RET, arm64NOP, arm64NOP}},
		{"T.two", []uint32{arm64MovzX0(1), arm64RET, arm64NOP, arm64NOP}},
		{"A.a", []uint32{arm64MovzX0(2), arm64RET, arm64NOP, arm64NOP}},
		{"C.one", []uint32{arm64BL(0x30, 0x20), arm64MovzX0(3), arm64RET, arm64NOP}},
	})
	db := ExtractSignaturesFromContext(ref)
	tgt := syntheticARM64Context(t, []synthFunc{
		{"", []uint32{arm64MovzX0(1), arm64RET, arm64NOP, arm64NOP}},
		{"", []uint32{arm64MovzX0(1), arm64RET, arm64NOP, arm64NOP}},
		{"", []uint32{arm64MovzX0(2), arm64RET, arm64NOP, arm64NOP}},
		{"", []uint32{arm64BL(0x30, 0x20), arm64MovzX0(4), arm64RET, arm64NOP}}, // changed, one neighbour
	})
	rep := MatchSignaturesInContext(tgt, db)
	for _, m := range rep.Matches {
		if m.TargetVA == "0x10000" || m.TargetVA == "0x10010" || m.TargetVA == "0x10030" {
			t.Fatalf("unsound match %+v", m)
		}
	}
	if rep.MatchedCount != 1 || rep.AmbiguousCount != 2 {
		t.Fatalf("matched=%d ambiguous=%d, want 1/2 (%+v)", rep.MatchedCount, rep.AmbiguousCount, rep.Matches)
	}
	again := MatchSignaturesInContext(tgt, db)
	a, _ := json.Marshal(rep)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatalf("non-deterministic report:\n%s\n%s", a, b)
	}
}
