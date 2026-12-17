package analysis

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
)

func TestBuildSymbolNamesDeduplicatedAliases(t *testing.T) {
	ct := &snapshot.CIDTable{Function: 10, Code: 20}

	t.Run("Dart >=2.16 shared InstructionsTable PCOffset, discarded foo_100 vs foo, and sub_/stub_ names", func(t *testing.T) {
		pl := &naming.PoolLookups{
			CT: ct,
			RefToStr: map[int]string{
				1: "bwCastLen",
				2: "bwNBang",
				3: "foo",
				4: "foo_100",
				5: "sub_helper",
				6: "stub_handler",
				7: "lazyZero",
				8: "negIdx",
			},
			CodeNames: map[int]naming.CodeNameInfo{
				500: {FuncName: "bwCastLen"},
				501: {FuncName: "bwNBang"},
			},
			RefToNamed: map[int]*cluster.NamedObject{},
		}
		res := &cluster.Result{
			Named: []cluster.NamedObject{
				// CodeIndex 0 (LazyCompile) and -1 must be skipped cleanly.
				{RefID: 90, CID: ct.Function, NameRefID: 7, CodeIndex: 0},
				{RefID: 91, CID: ct.Function, NameRefID: 8, CodeIndex: -1},
				// Discarded functions sharing PCOffset 0x100: canonical is `foo_100`
				// (not QualifiedCodeName), so `foo` must NOT be stripped as self.
				{RefID: 100, CID: ct.Function, NameRefID: 3, CodeIndex: 1},
				{RefID: 101, CID: ct.Function, NameRefID: 4, CodeIndex: 2},
				// Non-discarded functions pointing at canonical Code slot 2 (PCOffset 0x200),
				// including legitimate Dart names starting with `sub_` and `stub_`.
				{RefID: 102, CID: ct.Function, NameRefID: 1, CodeIndex: 3},
				{RefID: 103, CID: ct.Function, NameRefID: 2, CodeIndex: 3},
				{RefID: 104, CID: ct.Function, NameRefID: 5, CodeIndex: 3},
				{RefID: 105, CID: ct.Function, NameRefID: 6, CodeIndex: 3},
			},
			Codes: []cluster.CodeEntry{
				{RefID: 500, ClusterIndex: 0, OwnerRef: 102},
			},
		}
		for i := range res.Named {
			pl.RefToNamed[res.Named[i].RefID] = &res.Named[i]
		}
		table := &cluster.InstructionsTable{
			FirstEntryWithCode: 2,
			Entries: []cluster.InstrTableEntry{
				{PCOffset: 0x100},
				{PCOffset: 0x100},
				{PCOffset: 0x200},
			},
		}
		ranges := []cluster.CodeRange{
			{RefID: -1, Index: 0, PCOffset: 0x100, Size: 0},
			{RefID: -1, Index: 1, PCOffset: 0x100, Size: 16},
			{RefID: 500, OwnerRef: 102, Index: 0, PCOffset: 0x200, Size: 12},
		}
		info := &snapshot.Info{
			Version: &snapshot.VersionProfile{
				DartVersion:       "3.9.2",
				CIDs:              ct,
				CodeIndexOneBased: true,
			},
		}
		img := cluster.CodeImage{CodeVA: 0x1000, CodeOff: 0}
		syms, err := BuildSymbolNames(ranges, img, true, pl, res, info, table, dartfmt.Options{}, nil)
		if err != nil {
			t.Fatalf("BuildSymbolNames: %v", err)
		}
		if syms.Names[0x1200] != "bwCastLen_200" {
			t.Fatalf("canonical 0x1200 = %q, want bwCastLen_200", syms.Names[0x1200])
		}
		if got := strings.Join(syms.Aliases[0x1200], ","); got != "bwNBang,stub_handler,sub_helper" {
			t.Fatalf("aliases 0x1200 = %q, want bwNBang,stub_handler,sub_helper", got)
		}
		if syms.Names[0x1100] != "foo_100" {
			t.Fatalf("canonical 0x1100 = %q, want foo_100", syms.Names[0x1100])
		}
		if got := strings.Join(syms.Aliases[0x1100], ","); got != "foo" {
			t.Fatalf("aliases 0x1100 = %q, want foo (must not strip _100 from discarded name)", got)
		}
	})

	t.Run("Dart <=2.15 shared Code RefID and shared PCOffset", func(t *testing.T) {
		pl := &naming.PoolLookups{
			CT: ct,
			RefToStr: map[int]string{
				1: "bwNBang",
				2: "bwCastLen",
				3: "bwExtra",
			},
			CodeNames: map[int]naming.CodeNameInfo{
				500: {FuncName: "bwNBang"},
				501: {FuncName: "bwExtra"},
			},
			RefToNamed: map[int]*cluster.NamedObject{},
		}
		res := &cluster.Result{
			Named: []cluster.NamedObject{
				{RefID: 100, CID: ct.Function, NameRefID: 1, CodeIndex: 500},
				// Shares exact same Code RefID 500 via DedupInstructionsWithSameMetadataVisitor
				{RefID: 101, CID: ct.Function, NameRefID: 2, CodeIndex: 500},
				{RefID: 102, CID: ct.Function, NameRefID: 3, CodeIndex: 501},
			},
			Codes: []cluster.CodeEntry{
				{RefID: 500, ClusterIndex: 0, OwnerRef: 100},
				{RefID: 501, ClusterIndex: 1, OwnerRef: 102},
			},
		}
		for i := range res.Named {
			pl.RefToNamed[res.Named[i].RefID] = &res.Named[i]
		}
		ranges := []cluster.CodeRange{
			{RefID: 500, OwnerRef: 100, Index: 0, PCOffset: 0x300, Size: 16},
			{RefID: 501, OwnerRef: 102, Index: 1, PCOffset: 0x300, Size: 16},
		}
		info := &snapshot.Info{
			Version: &snapshot.VersionProfile{
				DartVersion:       "2.12.0",
				CIDs:              ct,
				CodeIndexOneBased: false,
			},
		}
		img := cluster.CodeImage{CodeVA: 0x1000, CodeOff: 0}
		syms, err := BuildSymbolNames(ranges, img, true, pl, res, info, nil, dartfmt.Options{}, nil)
		if err != nil {
			t.Fatalf("BuildSymbolNames: %v", err)
		}
		if syms.Names[0x1300] != "bwExtra_300" {
			t.Fatalf("canonical 0x1300 = %q, want bwExtra_300", syms.Names[0x1300])
		}
		if got := strings.Join(syms.Aliases[0x1300], ","); got != "bwCastLen,bwNBang" {
			t.Fatalf("aliases 0x1300 = %q, want bwCastLen,bwNBang", got)
		}
	})

	t.Run("nil table, nil CIDs, and real isolate stubs produce no spurious aliases", func(t *testing.T) {
		pl := &naming.PoolLookups{
			CT:       ct,
			RefToStr: map[int]string{1: "fnA"},
			CodeNames: map[int]naming.CodeNameInfo{
				500: {FuncName: "fnA"},
			},
		}
		res := &cluster.Result{
			Named: []cluster.NamedObject{
				{RefID: 100, CID: ct.Function, NameRefID: 1, CodeIndex: 1},
			},
			// ObjectStoreRefs slot 0..: BuildIsolateStubSymbols only runs when isolateData != nil,
			// so test nil table + CodeIndexOneBased and nil CIDs safety directly.
		}
		ranges := []cluster.CodeRange{{RefID: 500, OwnerRef: 100, PCOffset: 0x100, Size: 16}}
		infoNoTable := &snapshot.Info{Version: &snapshot.VersionProfile{DartVersion: "3.9.2", CIDs: ct, CodeIndexOneBased: true}}
		syms, err := BuildSymbolNames(ranges, cluster.CodeImage{CodeVA: 0x1000}, true, pl, res, infoNoTable, nil, dartfmt.Options{}, nil)
		if err != nil {
			t.Fatalf("nil table BuildSymbolNames: %v", err)
		}
		if len(syms.Aliases) != 0 {
			t.Fatalf("expected no aliases with nil table and single owner, got %+v", syms.Aliases)
		}
		infoNoCIDs := &snapshot.Info{Version: &snapshot.VersionProfile{DartVersion: "3.9.2", CIDs: nil, CodeIndexOneBased: true}}
		if _, err := BuildSymbolNames(ranges, cluster.CodeImage{CodeVA: 0x1000}, true, pl, res, infoNoCIDs, nil, dartfmt.Options{}, nil); err != nil {
			t.Fatalf("nil CIDs BuildSymbolNames: %v", err)
		}
	})
}

func TestDecompileLoopFilterDeduplicatesSharedVARanges(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	var emittedRefs []int
	pl := &naming.PoolLookups{
		CodeNames: map[int]naming.CodeNameInfo{
			1: {OwnerName: "CustomPainter", FuncName: "paint"},
			2: {OwnerName: "DoNothingAction", FuncName: "invoke"},
			3: {OwnerName: "DoubleTapGestureRecognizer", FuncName: "reject"},
		},
	}
	err := RunDecompileLoop(DecompLoopDeps{
		Ranges: []cluster.CodeRange{
			{RefID: 1, PCOffset: 0x100, Size: 12},
			{RefID: 2, PCOffset: 0x100, Size: 12},
			{RefID: 3, PCOffset: 0x100, Size: 12},
		},
		CodeVA:      0x1000,
		SymbolNames: map[uint64]string{0x1100: "DoubleTapGestureRecognizer.reject_100"},
		SymbolAliases: map[uint64][]string{
			0x1100: {"CustomPainter.paint", "DoNothingAction.invoke"},
		},
		FilterSubstr: "DoNothingAction.invoke",
		Pl:           pl,
		DecompileRangeWithIR: func(r cluster.CodeRange) (*decompiler.FuncIR, decompiler.Artifact, error) {
			emittedRefs = append(emittedRefs, r.RefID)
			return nil, decompiler.Artifact{FunctionName: "DoubleTapGestureRecognizer.reject_100", Source: "// also: DoNothingAction.invoke\ndynamic f() {}"}, nil
		},
		W:            bufio.NewWriter(&buf),
		CombinedPath: filepath.Join(dir, "combined.dart"),
		OutDir:       dir,
		StartTime:    time.Now(),
	})
	if err != nil {
		t.Fatalf("RunDecompileLoop: %v", err)
	}
	if len(emittedRefs) != 1 || emittedRefs[0] != 2 {
		t.Fatalf("expected --filter DoNothingAction.invoke to emit only matching range RefID=2 once, got %v", emittedRefs)
	}
	if !strings.Contains(buf.String(), "class DoNothingAction {") {
		t.Fatalf("expected emitted function grouped under matching owner class DoNothingAction, got:\n%s", buf.String())
	}
}

func TestFindFunctionsByNameMatchesAliasesAndSortsByVA(t *testing.T) {
	names := map[uint64]string{
		0x2000: "bwCastLen_2000",
		0x1000: "other_1000",
	}
	aliases := map[uint64][]string{
		0x2000: {"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "bwNBang"},
		0x1000: {"bwNBangHelper"},
	}
	sizes := map[uint64]uint32{0x1000: 8, 0x2000: 12}

	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	hits := FindFunctionsByName(names, aliases, sizes, "bwNBang")
	_ = w.Close()
	os.Stdout = oldStdout
	outBytes, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()

	if hits != 2 {
		t.Fatalf("expected 2 hits, got %d", hits)
	}
	lines := strings.Split(strings.TrimSpace(string(outBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 output lines, got %q", string(outBytes))
	}
	if !strings.HasPrefix(lines[0], "0x1000  size=8  other_1000  (also: bwNBangHelper)") {
		t.Fatalf("line 0 mismatch: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "0x2000  size=12  bwCastLen_2000  (also: bwNBang,") || !strings.HasSuffix(lines[1], "(+2 more))") {
		t.Fatalf("line 1 mismatch: %q", lines[1])
	}
}
