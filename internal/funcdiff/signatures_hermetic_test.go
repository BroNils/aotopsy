package funcdiff

import (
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
