package query

import (
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
)

const (
	arm64RET = 0xd65f03c0
	arm64BL  = 0x94000000
)

// blTo encodes an ARM64 BL at pc to target.
func blTo(pc, target uint64) uint32 {
	return arm64BL | uint32((int64(target)-int64(pc))/4)&0x03ffffff
}

// synthFunc describes one Code object of the synthetic image.
type synthFunc struct {
	ref      int
	pcOffset uint32
	owner    string
	name     string
	lib      string
}

// newSynthEngine builds an ARM64 engine without a snapshot. Image at 0x1000:
//
//	0x1000 main            BL 0x1008; RET          package:flutter_application_1
//	0x1008 B.callee        RET; RET                dart:core
//	       C.other         (deduplicated onto the same payload)   package:app/c.dart
//	0x1010 HttpClient.open RET; RET                dart:_http
//	0x1018 AuthService.login                       package:app/auth.dart
//	0x1020 _LoginPageState.login                   package:app/login.dart
//	0x1028 State.build     BL 0x1008; RET          package:app/a.dart
//	0x1030 State.build     BL 0x1008; RET          package:app/b.dart
func newSynthEngine() *Engine {
	funcs := []synthFunc{
		{1, 0x00, "", "main", "package:flutter_application_1/main.dart"},
		{2, 0x08, "B", "callee", "dart:core"},
		{3, 0x08, "C", "other", "package:app/c.dart"},
		{4, 0x10, "HttpClient", "open", "dart:_http"},
		{5, 0x18, "AuthService", "login", "package:app/auth.dart"},
		{6, 0x20, "_LoginPageState", "login", "package:app/login.dart"},
		{7, 0x28, "State", "build", "package:app/a.dart"},
		{8, 0x30, "State", "build", "package:app/b.dart"},
	}
	const base = 0x1000
	code := make([]byte, 0x38)
	put := func(va uint64, w uint32) { binary.LittleEndian.PutUint32(code[va-base:], w) }
	for va := uint64(base); va < base+0x38; va += 4 {
		put(va, arm64RET)
	}
	put(0x1000, blTo(0x1000, 0x1008))
	put(0x1028, blTo(0x1028, 0x1008))
	put(0x1030, blTo(0x1030, 0x1008))

	codeNames := map[int]naming.CodeNameInfo{}
	libs := map[int]string{}
	var ranges []cluster.CodeRange
	for _, f := range funcs {
		codeNames[f.ref] = naming.CodeNameInfo{OwnerName: f.owner, FuncName: f.name}
		libs[f.ref] = f.lib
		ranges = append(ranges, cluster.CodeRange{RefID: f.ref, PCOffset: f.pcOffset, Size: 8})
	}
	ctx := &analysis.AnalysisContext{
		Result: &cluster.Result{},
		Ranges: ranges,
		Pool:   &naming.PoolLookups{CodeNames: codeNames},
		Code:   code,
		CodeVA: base,
		SymbolNames: map[uint64]string{
			0x1000: "main_0",
			0x1008: "B.callee_8",
			0x1010: "HttpClient.open_10",
			0x1018: "AuthService.login_18",
			0x1020: "_LoginPageState.login_20",
			0x1028: "State.build_28",
			0x1030: "State.build_30",
		},
		SymbolAliases: map[uint64][]string{0x1008: {"C.other"}},
		Arch:          binfmt.ArchARM64,
		IsARM64:       true,
		DartVersion:   "3.9.2",
	}
	deps := &analysis.DecompileNativeDeps{
		Ctx:                  ctx,
		SymbolNames:          ctx.SymbolNames,
		SymbolAliases:        ctx.SymbolAliases,
		LibraryURLForCodeRef: func(ref int) string { return libs[ref] },
	}
	return &Engine{Ctx: ctx, Deps: deps}
}

func functionByVA(t *testing.T, rows []FunctionSummary, va string) FunctionSummary {
	t.Helper()
	for _, r := range rows {
		if r.VA == va {
			return r
		}
	}
	t.Fatalf("no row for %s in %d rows", va, len(rows))
	return FunctionSummary{}
}

// D-A-01: a deduplicated payload is one function, reported with the name,
// owner and library of the Code that named it.
func TestFunctionsOneRowPerStartVA(t *testing.T) {
	e := newSynthEngine()
	rows := e.Functions(FunctionsReq{})
	if len(rows) != 7 {
		t.Fatalf("Functions rows = %d, want 7 (one per start VA)", len(rows))
	}
	if syms := e.Symbols(); len(syms) != len(rows) {
		t.Fatalf("Symbols rows = %d, Functions rows = %d; they must agree", len(syms), len(rows))
	}
	if got := e.Meta().Functions; got != 7 {
		t.Fatalf("Meta.Functions = %d, want 7", got)
	}

	shared := functionByVA(t, rows, "0x1008")
	if shared.Name != "B.callee_8" || shared.Owner != "B" || shared.Library != "dart:core" || shared.Origin != "sdk" {
		t.Fatalf("shared-payload row mixes owners: %+v", shared)
	}
	if !slices.Equal(shared.Aliases, []string{"C.other"}) {
		t.Fatalf("aliases = %v, want [C.other]", shared.Aliases)
	}
	for _, s := range e.Symbols() {
		if s.VA == "0x1008" && s.Library != "dart:core" {
			t.Fatalf("Symbols library for shared payload = %q, want dart:core", s.Library)
		}
	}

	// --class matches any owner of the payload but still reports the canonical row.
	byClass := e.Functions(FunctionsReq{Class: "C"})
	if len(byClass) == 0 || functionByVA(t, byClass, "0x1008").Owner != "B" {
		t.Fatalf("--class C rows = %+v, want the shared payload reported with owner B", byClass)
	}
	// --origin app must not list the SDK-canonical shared payload as app code.
	for _, r := range e.Functions(FunctionsReq{Origin: "app"}) {
		if r.VA == "0x1008" {
			t.Fatalf("--origin app listed the dart:core canonical function: %+v", r)
		}
	}
	if got := e.Functions(FunctionsReq{Limit: 2}); len(got) != 2 {
		t.Fatalf("Limit 2 returned %d rows", len(got))
	}
}

// D-A-04: an app whose pub name starts with flutter_ is still the app.
func TestOriginAppNamedFlutterUnderscore(t *testing.T) {
	e := newSynthEngine()
	rows := e.Functions(FunctionsReq{})
	if got := functionByVA(t, rows, "0x1000"); got.Origin != "app" {
		t.Fatalf("package:flutter_application_1 origin = %q, want app", got.Origin)
	}
	app := e.Functions(FunctionsReq{Origin: "app"})
	if len(app) == 0 || functionByVA(t, app, "0x1000").Name != "main_0" {
		t.Fatalf("--origin app misses the app's own main: %+v", app)
	}
}

// D-A-03: an indicator function nobody calls has no caller; it is not its own caller.
func TestBehaviorUncalledIndicatorHasNoCaller(t *testing.T) {
	e := newSynthEngine()
	res, err := e.Behavior(BehaviorReq{Category: "network"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v, want exactly the HttpClient.open indicator", res.Findings)
	}
	f := res.Findings[0]
	if f.CallerVA != "" || f.CallerName != "" || f.FunctionVA != "0x1010" || f.Indicator != "HttpClient.open_10" {
		t.Fatalf("uncalled indicator finding = %+v, want empty caller and function_va 0x1010", f)
	}
}

// D-A-02: callers reached through resolved indirect calls are reported, apart
// from direct ones.
func TestVirtualCallersReported(t *testing.T) {
	e := newSynthEngine()
	e.indirectCalls = func() ([]analysis.IndirectCallEdge, error) {
		return []analysis.IndirectCallEdge{
			{From: 0x1000, To: 0x1010}, // main -> HttpClient.open through a dispatch-table call
			{From: 0x1000, To: 0x1008}, // already a direct call: stays direct only
		}, nil
	}

	x, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "HttpClient.open_10", Graph: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Callers) != 0 || !slices.Equal(x.VirtualCallers, []string{"main_0"}) {
		t.Fatalf("callers=%v virtual_callers=%v, want none and [main_0]", x.Callers, x.VirtualCallers)
	}
	if x.VirtualNote != "" {
		t.Fatalf("unexpected virtual note %q", x.VirtualNote)
	}
	sawVirtualEdge := false
	for _, ed := range x.GraphEdges {
		if ed.From == "main_0" && ed.To == "HttpClient.open_10" {
			sawVirtualEdge = ed.Virtual
		}
	}
	if !sawVirtualEdge {
		t.Fatalf("graph edges %+v lack the virtual main_0 -> HttpClient.open_10 edge", x.GraphEdges)
	}

	direct, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "B.callee_8"})
	if err != nil {
		t.Fatal(err)
	}
	if len(direct.VirtualCallers) != 0 {
		t.Fatalf("direct caller duplicated as virtual: %v", direct.VirtualCallers)
	}

	rows := e.Functions(FunctionsReq{Filter: "HttpClient", WithGraph: true})
	if len(rows) != 1 || !slices.Equal(rows[0].VirtualCallers, []string{"main_0"}) {
		t.Fatalf("functions --graph rows = %+v, want virtual_callers [main_0]", rows)
	}

	b, err := e.Behavior(BehaviorReq{Category: "network"})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 1 || b.Findings[0].CallerVA != "0x1000" || !b.Findings[0].CallerVirtual || b.Findings[0].Origin != "app" {
		t.Fatalf("behavior findings = %+v, want virtual caller 0x1000 (app)", b.Findings)
	}
}

// When inference cannot run the result says so instead of implying "no callers".
func TestVirtualCallsUnavailableIsReported(t *testing.T) {
	e := newSynthEngine() // no snapshot Info: type inference cannot run
	x, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "HttpClient.open_10"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(x.VirtualNote, "not resolved") {
		t.Fatalf("VirtualNote = %q, want an explanation that virtual calls were not resolved", x.VirtualNote)
	}
	e = newSynthEngine()
	e.indirectCalls = func() ([]analysis.IndirectCallEdge, error) { return nil, analysis.ErrIndirectCallsUnsupported }
	x, _ = e.Xrefs(XrefsReq{Kind: "function", Pattern: "HttpClient.open_10"})
	if !strings.Contains(x.VirtualNote, "not implemented") {
		t.Fatalf("VirtualNote = %q, want the unsupported-architecture reason", x.VirtualNote)
	}
}

// D-A-16: a substring pattern matching several functions is reported as ambiguous.
func TestXrefsAmbiguousPattern(t *testing.T) {
	e := newSynthEngine()
	x, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "login"})
	if err != nil {
		t.Fatal(err)
	}
	if !x.Ambiguous || x.CandidateCount != 2 || len(x.Candidates) != 2 {
		t.Fatalf("ambiguity not reported: %+v", x)
	}
	if x.TargetVA != "0x1018" || x.Candidates[1].VA != "0x1020" || x.Candidates[1].Name != "_LoginPageState.login_20" {
		t.Fatalf("candidates/target wrong: target=%s candidates=%+v", x.TargetVA, x.Candidates)
	}

	exact, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "AuthService.login_18"})
	if err != nil || exact.Ambiguous || exact.TargetVA != "0x1018" {
		t.Fatalf("exact name must not be ambiguous: %+v err=%v", exact, err)
	}
	byVA, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "0x1020"})
	if err != nil || byVA.Ambiguous || byVA.TargetVA != "0x1020" {
		t.Fatalf("explicit VA must not be ambiguous: %+v err=%v", byVA, err)
	}
	if _, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "no_such_fn"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing function err = %v, want ErrNotFound", err)
	}
}

// D-A-16: two callers that share a display name stay two entries.
func TestCallersWithSharedDisplayNameStayDistinct(t *testing.T) {
	e := newSynthEngine()
	e.Ctx.SymbolNames[0x1028] = "State.build"
	e.Ctx.SymbolNames[0x1030] = "State.build"
	x, err := e.Xrefs(XrefsReq{Kind: "function", Pattern: "B.callee_8", Graph: true, DOT: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"State.build @0x1028", "State.build @0x1030", "main_0"}
	if !slices.Equal(x.Callers, want) {
		t.Fatalf("callers = %v, want %v", x.Callers, want)
	}
	if !strings.Contains(x.DOT, `"State.build @0x1028" -> "B.callee_8"`) || !strings.Contains(x.DOT, `"State.build @0x1030" -> "B.callee_8"`) {
		t.Fatalf("DOT merged the two callers:\n%s", x.DOT)
	}
}

// D-A-16: the graph cap is reported.
func TestGraphTruncationFlag(t *testing.T) {
	e := newSynthEngine()
	e.ensureCallGraph()
	if g := e.bfsFunctionGraph(0x1008, 2, 2); !g.truncated || len(g.edges) != 2 {
		t.Fatalf("cap of 2 over 3 caller edges: truncated=%v edges=%d", g.truncated, len(g.edges))
	}
	if g := e.bfsFunctionGraph(0x1008, 2, 3); g.truncated || len(g.edges) != 3 {
		t.Fatalf("cap equal to edge count must not flag truncation: truncated=%v edges=%d", g.truncated, len(g.edges))
	}
}

// D-A-16: Matches counts before the cap and the cap is flagged.
func TestInspectFindReportsTotalAndTruncation(t *testing.T) {
	e := newSynthEngine()
	res, err := e.Inspect(InspectReq{Find: "login", MaxMatches: 1, Disasm: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Matches != 2 || !res.Truncated || len(res.Items) != 1 {
		t.Fatalf("matches=%d truncated=%v items=%d, want 2/true/1", res.Matches, res.Truncated, len(res.Items))
	}
	res, err = e.Inspect(InspectReq{Find: "login", MaxMatches: 2, Disasm: true})
	if err != nil || res.Matches != 2 || res.Truncated || len(res.Items) != 2 {
		t.Fatalf("uncapped: res=%+v err=%v", res, err)
	}
}

// D-A-13: --dart is strict. A snippet dart rejects, or a missing dart binary,
// is an error rather than an unverified success.
func TestInspectStrictDartFailsWhenUnverified(t *testing.T) {
	newEngine := func(src string) *Engine {
		e := newSynthEngine()
		e.Deps.DecompileRangeWithIR = func(r cluster.CodeRange) (*decompiler.FuncIR, decompiler.Artifact, error) {
			return &decompiler.FuncIR{}, decompiler.Artifact{Source: src}, nil
		}
		return e
	}

	installFakeDart(t, fakeDartFormat)
	res, err := newEngine("int add(int a,int b){return a+b;}").Inspect(InspectReq{FuncVA: "0x1018", StrictDart: true})
	if err != nil || len(res.Items) != 1 || res.Items[0].DartFormatOK == nil || !*res.Items[0].DartFormatOK {
		t.Fatalf("valid snippet: res=%+v err=%v", res, err)
	}
	if !strings.Contains(res.Items[0].Decompiled, "int add(int a, int b)") {
		t.Fatalf("formatted output not used: %q", res.Items[0].Decompiled)
	}

	res, err = newEngine("int broken( {").Inspect(InspectReq{FuncVA: "0x1018", StrictDart: true})
	if err == nil || !strings.Contains(err.Error(), "AuthService.login_18") || !strings.Contains(err.Error(), "dart format rejected") {
		t.Fatalf("rejected snippet err = %v, want a dart format rejection naming the function", err)
	}
	if res == nil || len(res.Items) != 1 || *res.Items[0].DartFormatOK {
		t.Fatalf("partial result should flag the failing item: %+v", res)
	}

	t.Setenv("PATH", t.TempDir())
	if _, statErr := os.Stat("/opt/flutter/bin/dart"); statErr != nil {
		if _, err := newEngine("void f() {}").Inspect(InspectReq{FuncVA: "0x1018", StrictDart: true}); err == nil || !strings.Contains(err.Error(), "dart CLI not found") {
			t.Fatalf("missing dart err = %v, want a clear dart-not-found error", err)
		}
	}
}

func TestKnownBehaviorCategory(t *testing.T) {
	for _, ok := range []string{"network", "NET", "crypto", "encryption", "ffi", "tls_pinning", "url", "ssl_pinning", "location"} {
		if !KnownBehaviorCategory(ok) {
			t.Errorf("KnownBehaviorCategory(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "bogus", "netwrok"} {
		if KnownBehaviorCategory(bad) {
			t.Errorf("KnownBehaviorCategory(%q) = true", bad)
		}
	}
}
