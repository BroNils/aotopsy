// Package verify implements runtime self-verification gates (G3-G17) for
// `aotopsy verify <input>`. Every gate validates concrete structural, snapshot,
// symbol, machine-code, or decompiler invariants against the actual binary
// rather than trusting parser heuristics.
package verify

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

// GateStatus classifies one verification gate's outcome.
type GateStatus string

const (
	StatusPass GateStatus = "pass"
	StatusFail GateStatus = "fail"
	StatusSkip GateStatus = "skip"
)

// Options configures a verification run.
type Options struct {
	// Strict fails G5 on any parser diagnostic (Diags) and turns every skipped
	// gate into a failure, except G16/G17 skipped by a negative MaxDecompile.
	Strict bool
	// MaxDecompile caps how many functions are sampled by G16/G17 (0 = default
	// 50; negative skips G16/G17). Functions are checked one at a time, so
	// memory does not grow with it; time does.
	MaxDecompile int
}

// GateResult records the measured verdict of one verification gate (G3..G17).
type GateResult struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Status   GateStatus `json:"status"`
	Detail   string     `json:"detail"`
	Checked  int        `json:"checked"`
	Failed   int        `json:"failed"`
	Evidence []string   `json:"evidence,omitempty"`
	// skipByChoice marks a skip the user asked for (a negative MaxDecompile);
	// every other skip means the input gave the gate nothing to check, which
	// Options.Strict turns into a failure.
	skipByChoice bool
}

// Report is the complete structured output of `aotopsy verify`.
type Report struct {
	InputPath          string       `json:"input_path,omitempty"`
	SHA256             string       `json:"sha256,omitempty"`
	Format             string       `json:"format,omitempty"`
	Arch               string       `json:"arch,omitempty"`
	DartVersion        string       `json:"dart_version,omitempty"`
	CompressedPointers bool         `json:"compressed_pointers"`
	Passed             bool         `json:"passed"`
	PassCount          int          `json:"pass_count"`
	FailCount          int          `json:"fail_count"`
	SkipCount          int          `json:"skip_count"`
	Gates              []GateResult `json:"gates"`
}

// VerifyFile loads inputPath (bare ELF/Mach-O, APK/AAB/IPA/XAPK, or directory)
// and executes all runtime verification gates G3..G17.
func VerifyFile(inputPath string, opts Options) (*Report, error) {
	ctx, err := analysis.LoadContext(inputPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ctx.Close() }()
	rep := VerifyContext(ctx, opts)
	rep.InputPath = inputPath
	return rep, nil
}

// VerifyContext executes gates G3..G17 directly against an already-loaded
// AnalysisContext (used both by VerifyFile and by perturbation tests).
func VerifyContext(ctx *analysis.AnalysisContext, opts Options) *Report {
	rep := &Report{
		Passed: true,
		Gates:  make([]GateResult, 0, 15),
	}
	if ctx == nil {
		rep.Passed = false
		rep.FailCount = 1
		rep.Gates = append(rep.Gates, GateResult{
			ID:     "G3",
			Name:   "binary_integrity",
			Status: StatusFail,
			Detail: "analysis context is nil",
			Failed: 1,
		})
		return rep
	}

	rep.Arch = ctx.Arch.String()
	rep.DartVersion = ctx.DartVersion
	if ctx.Bin != nil {
		rep.Format = ctx.Bin.Format().String()
		if sha, err := ctx.Bin.SHA256(); err == nil {
			rep.SHA256 = sha
		}
	}
	if ctx.Info != nil && ctx.Info.Version != nil {
		rep.CompressedPointers = ctx.Info.Version.CompressedPointers
	}

	var layouts []analysis.DartClassLayout
	if ctx.Result != nil && ctx.Pool != nil {
		layouts = analysis.BuildClassLayouts(ctx.Result, ctx.Pool, rep.CompressedPointers, ctx.Arch.Is32Bit())
	}

	maxDecomp := opts.MaxDecompile
	if maxDecomp == 0 {
		maxDecomp = 50
	}

	addGate := func(g GateResult) {
		if opts.Strict && g.Status == StatusSkip && !g.skipByChoice {
			g.Status = StatusFail
			g.Failed = max(g.Failed, 1)
			g.Detail += " (fails under --strict: nothing was verified)"
		}
		rep.Gates = append(rep.Gates, g)
		switch g.Status {
		case StatusPass:
			rep.PassCount++
		case StatusFail:
			rep.FailCount++
			rep.Passed = false
		case StatusSkip:
			rep.SkipCount++
		}
	}

	addGate(gateG3Binary(ctx))
	addGate(gateG4SnapshotProfile(ctx))
	addGate(gateG5ClusterAlloc(ctx, opts.Strict))
	addGate(gateG6RODataStrings(ctx))
	addGate(gateG7InstructionsTable(ctx))
	addGate(gateG8ClassLayouts(ctx, layouts))
	addGate(gateG9ObjectPoolClosure(ctx))
	addGate(gateG10CodeAndFunctionRefs(ctx))
	addGate(gateG11DispatchTable(ctx))
	addGate(gateG12SymbolUniqueness(ctx))
	addGate(gateG13THROffsets(ctx))
	addGate(gateG14ImplicitGetters(ctx, layouts))
	addGate(gateG15ImplicitSetters(ctx, layouts))

	g16, g17 := gateG16G17(ctx, maxDecomp)
	addGate(g16)
	addGate(g17)

	return rep
}

func gateG3Binary(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G3", Name: "binary_integrity", Status: StatusPass}
	if ctx.Bin == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing binary handle"
		return g
	}
	g.Checked = 3
	if ctx.Arch == binfmt.ArchUnknown {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, "unknown binary architecture")
	}
	if ctx.Bin.FileSize() <= 0 {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, fmt.Sprintf("invalid file size %d", ctx.Bin.FileSize()))
	}
	if len(ctx.Code) == 0 {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, "empty isolate instructions image")
	}
	if g.Failed == 0 {
		g.Detail = fmt.Sprintf("%s %s (%d bytes, code=%d bytes)", ctx.Bin.Format(), ctx.Arch, ctx.Bin.FileSize(), len(ctx.Code))
	} else {
		g.Detail = strings.Join(g.Evidence, "; ")
	}
	return g
}

func gateG4SnapshotProfile(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G4", Name: "snapshot_profile", Status: StatusPass}
	if ctx.Info == nil || ctx.Info.Version == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing snapshot version profile"
		return g
	}
	v := ctx.Info.Version
	g.Checked = 3
	if !snapshot.IsExactSupportedProfile(v) {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, fmt.Sprintf("unsupported/inexact profile %q", v.DartVersion))
	}
	if ctx.Arch.Is32Bit() && v.CompressedPointers {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, "32-bit binary cannot use DART_COMPRESSED_POINTERS")
	}
	if ctx.Info.IsolateHeader == nil || ctx.Info.IsolateHeader.TotalSize <= 0 {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, "invalid isolate snapshot header")
	}
	if g.Failed == 0 {
		g.Detail = fmt.Sprintf("Dart %s (compressed=%v, exact profile verified)", v.DartVersion, v.CompressedPointers)
	} else {
		g.Detail = strings.Join(g.Evidence, "; ")
	}
	return g
}

func gateG5ClusterAlloc(ctx *analysis.AnalysisContext, strict bool) GateResult {
	g := GateResult{ID: "G5", Name: "cluster_alloc_complete", Status: StatusPass}
	if ctx.Result == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing cluster parse result"
		return g
	}
	r := ctx.Result
	expectedClusters := int(r.Header.NumCanonicalClusters + r.Header.NumClusters)
	g.Checked = expectedClusters + 1
	if !r.AllocComplete {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, "AllocComplete is false")
	}
	if len(r.Clusters) != expectedClusters {
		g.Status = StatusFail
		g.Failed++
		g.Evidence = append(g.Evidence, fmt.Sprintf("parsed %d clusters != header %d", len(r.Clusters), expectedClusters))
	}
	if strict && len(r.Diags) > 0 {
		g.Status = StatusFail
		g.Failed += len(r.Diags)
		g.Evidence = append(g.Evidence, fmt.Sprintf("%d parser diagnostic(s) in strict mode", len(r.Diags)))
	}
	if g.Failed == 0 {
		g.Detail = fmt.Sprintf("%d clusters, %d objects (FillEnd=0x%x)", len(r.Clusters), r.Header.NumObjects, r.FillEnd)
	} else {
		g.Detail = strings.Join(g.Evidence, "; ")
	}
	return g
}

func gateG6RODataStrings(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G6", Name: "rodata_strings_bounds", Status: StatusPass}
	if ctx.Result == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing cluster result"
		return g
	}
	maxRef := int(ctx.Result.Header.NumObjects)
	seen := make(map[int]bool, len(ctx.Result.Strings))
	g.Checked = len(ctx.Result.Strings)
	for _, s := range ctx.Result.Strings {
		if s.RefID <= 0 || s.RefID > maxRef {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("string ref %d out of [1..%d]", s.RefID, maxRef))
			}
		}
		if seen[s.RefID] {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("duplicate string RefID %d", s.RefID))
			}
		}
		seen[s.RefID] = true
		if !utf8.ValidString(s.Value) {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("string ref %d contains invalid UTF-8", s.RefID))
			}
		}
	}
	if g.Failed > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d string invariant violation(s)", g.Failed)
	} else {
		g.Detail = fmt.Sprintf("%d strings verified (unique RefIDs, valid UTF-8)", g.Checked)
	}
	return g
}

func gateG7InstructionsTable(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G7", Name: "instructions_table_monotonic", Status: StatusPass}
	codeEnd := ctx.CodeOff + uint64(len(ctx.Code))
	checkRanges := func() {
		for _, r := range ctx.Ranges {
			start := uint64(r.PCOffset)
			end := start + uint64(r.Size)
			if start < ctx.CodeOff || end > codeEnd {
				g.Failed++
				if len(g.Evidence) < 10 {
					g.Evidence = append(g.Evidence, fmt.Sprintf("CodeRange [0x%x..0x%x) outside instructions image [0x%x..0x%x)", start, end, ctx.CodeOff, codeEnd))
				}
			}
		}
	}
	if ctx.InstrTable == nil {
		if ctx.Info != nil && ctx.Info.Version != nil && ctx.Info.Version.CodeTextOffsetDelta {
			g.Checked = len(ctx.Ranges)
			checkRanges()
			if g.Failed > 0 {
				g.Status = StatusFail
				g.Detail = fmt.Sprintf("%d pre-2.16 CodeRange bound violation(s)", g.Failed)
				return g
			}
			g.Detail = fmt.Sprintf("Dart %s pre-2.16 CodeTextOffsetDelta: %d ranges verified in bounds", ctx.Info.Version.DartVersion, len(ctx.Ranges))
			return g
		}
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "expected InstructionsTable for Dart >= 2.16 but table is nil"
		return g
	}
	tbl := ctx.InstrTable
	g.Checked = len(tbl.Entries) + len(ctx.Ranges)
	if len(tbl.Entries) != int(tbl.Length) {
		g.Failed++
		g.Evidence = append(g.Evidence, fmt.Sprintf("parsed %d entries != table Length %d", len(tbl.Entries), tbl.Length))
	}
	if tbl.FirstEntryWithCode > tbl.Length {
		g.Failed++
		g.Evidence = append(g.Evidence, fmt.Sprintf("FirstEntryWithCode %d > Length %d", tbl.FirstEntryWithCode, tbl.Length))
	}
	for i := 1; i < len(tbl.Entries); i++ {
		if tbl.Entries[i].PCOffset < tbl.Entries[i-1].PCOffset {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("non-monotonic PCOffset at entry %d: 0x%x < 0x%x", i, tbl.Entries[i].PCOffset, tbl.Entries[i-1].PCOffset))
			}
		}
	}
	checkRanges()
	if g.Failed > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d InstructionsTable/range violation(s)", g.Failed)
	} else {
		g.Detail = fmt.Sprintf("%d table entries monotonic, %d ranges in bounds", len(tbl.Entries), len(ctx.Ranges))
	}
	return g
}

func gateG8ClassLayouts(ctx *analysis.AnalysisContext, layouts []analysis.DartClassLayout) GateResult {
	g := GateResult{ID: "G8", Name: "class_layout_alignment", Status: StatusPass}
	if ctx.Result == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing cluster result"
		return g
	}
	var wordSize int32 = 8
	var headerBytes int32 = 8
	var headerWords int64 = 1
	if ctx.Arch.Is32Bit() {
		wordSize = 4
		headerBytes = 4
		headerWords = 1
	} else if ctx.Info != nil && ctx.Info.Version != nil && ctx.Info.Version.CompressedPointers {
		wordSize = 4
		headerWords = 2
	}

	classByRef := make(map[int]cluster.ClassInfo, len(ctx.Result.Classes))
	g.Checked = len(ctx.Result.Classes) + len(ctx.Result.Fields) + len(layouts)
	for _, ci := range ctx.Result.Classes {
		classByRef[ci.RefID] = ci
		if ci.ClassID < 0 || ci.InstanceSize < 0 {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("class ref=%d negative CID=%d or size=%d", ci.RefID, ci.ClassID, ci.InstanceSize))
			}
		}
		if ci.NextFieldOff > 0 && ci.InstanceSize > 0 && ci.NextFieldOff > ci.InstanceSize {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("class CID=%d NextFieldOff=%d > InstanceSize=%d", ci.ClassID, ci.NextFieldOff, ci.InstanceSize))
			}
		}
	}
	// Validate snapshot FieldInfo.HostOffset directly against owner class header
	// and InstanceSize bounds so corrupted field offsets are never silently
	// dropped by BuildClassLayouts.
	var owners *analysis.LibraryResolver
	if ctx.Pool != nil {
		owners = analysis.NewLibraryResolver(ctx.Result, ctx.Pool)
	}
	for _, fi := range ctx.Result.Fields {
		if fi.HostOffset < 0 {
			continue
		}
		wordOff, ok := ctx.Result.MintValues[int(fi.HostOffset)]
		if !ok || wordOff <= 0 {
			continue
		}
		if wordOff < headerWords {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("field ref=%d HostOffset=%d words inside %d-word object header", fi.RefID, wordOff, headerWords))
			}
			continue
		}
		ownerRef := fi.OwnerRefID
		if owners != nil && ownerRef > 0 {
			ownerRef = owners.EffectiveClassRef(ownerRef)
		}
		if ci, okOwner := classByRef[ownerRef]; okOwner && ci.InstanceSize > 0 && wordOff >= int64(ci.InstanceSize) {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("field ref=%d HostOffset=%d words >= class CID=%d InstanceSize=%d words", fi.RefID, wordOff, ci.ClassID, ci.InstanceSize))
			}
		}
	}
	for _, l := range layouts {
		for _, f := range l.Fields {
			if f.ByteOffset < headerBytes || f.ByteOffset%wordSize != 0 || (l.InstanceSize > 0 && f.ByteOffset >= l.InstanceSize) {
				g.Failed++
				if len(g.Evidence) < 10 {
					g.Evidence = append(g.Evidence, fmt.Sprintf("class %s (CID=%d) slot %s offset 0x%x misaligned or out of size 0x%x",
						l.ClassName, l.ClassID, f.Name, f.ByteOffset, l.InstanceSize))
				}
			}
		}
	}
	if g.Failed > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d class layout invariant violation(s)", g.Failed)
	} else {
		g.Detail = fmt.Sprintf("%d classes, %d fields, %d layouts aligned to %dB (header=%dB)", len(ctx.Result.Classes), len(ctx.Result.Fields), len(layouts), wordSize, headerBytes)
	}
	return g
}

func gateG9ObjectPoolClosure(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G9", Name: "object_pool_ref_closure", Status: StatusPass}
	if ctx.Result == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing cluster result"
		return g
	}
	maxRef := int(ctx.Result.Header.NumObjects)
	g.Checked = len(ctx.Result.Pool)
	for i, pe := range ctx.Result.Pool {
		if pe.Index != i {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("pool index mismatch at %d: got %d", i, pe.Index))
			}
		}
		if pe.Kind == cluster.PoolTagged {
			if pe.RefID <= 0 || pe.RefID > maxRef {
				g.Failed++
				if len(g.Evidence) < 10 {
					g.Evidence = append(g.Evidence, fmt.Sprintf("PP[%d] RefID %d out of [1..%d]", pe.Index, pe.RefID, maxRef))
				}
			}
		}
	}
	if g.Failed > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d ObjectPool ref closure violation(s)", g.Failed)
	} else {
		g.Detail = fmt.Sprintf("%d ObjectPool entries verified in bounds", g.Checked)
	}
	return g
}

func gateG10CodeAndFunctionRefs(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G10", Name: "code_function_ref_integrity", Status: StatusPass}
	if ctx.Result == nil || ctx.Info == nil || ctx.Info.Version == nil || ctx.Info.Version.CIDs == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing cluster result or CID table"
		return g
	}
	maxRef := int(ctx.Result.Header.NumObjects)
	codeRefs := make(map[int]bool, len(ctx.Result.Codes))
	for _, ce := range ctx.Result.Codes {
		codeRefs[ce.RefID] = true
	}
	for _, r := range ctx.Ranges {
		if r.RefID < 0 {
			continue
		}
		g.Checked++
		if !codeRefs[r.RefID] {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("CodeRange RefID %d not found in Result.Codes", r.RefID))
			}
		}
	}
	fnCID := ctx.Info.Version.CIDs.Function
	for _, no := range ctx.Result.Named {
		if no.CID != fnCID {
			continue
		}
		g.Checked++
		if no.RefID <= 0 || no.RefID > maxRef {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("Function RefID %d out of [1..%d]", no.RefID, maxRef))
			}
		}
		if no.NameRefID > maxRef || no.OwnerRefID > maxRef {
			g.Failed++
			if len(g.Evidence) < 10 {
				g.Evidence = append(g.Evidence, fmt.Sprintf("Function %d has OOB NameRefID=%d or OwnerRefID=%d", no.RefID, no.NameRefID, no.OwnerRefID))
			}
		}
	}
	if g.Failed > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d Code/Function ref integrity violation(s)", g.Failed)
	} else {
		g.Detail = fmt.Sprintf("%d Code ranges & Function objects verified", g.Checked)
	}
	return g
}

func gateG11DispatchTable(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G11", Name: "dispatch_table_bounds", Status: StatusPass}
	if ctx.Result == nil || ctx.Info == nil || ctx.Info.Version == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing cluster/snapshot info"
		return g
	}
	v := ctx.Info.Version
	if v.ObjectStoreAOTFieldCount <= 0 || ctx.Result.FillEnd <= 0 || len(ctx.Info.IsolateData.Data) == 0 {
		g.Status = StatusSkip
		g.Detail = "dispatch table skipped (no ObjectStoreAOTFieldCount or isolate data)"
		return g
	}
	entries, err := cluster.ParseDispatchTable(ctx.Info.IsolateData.Data, ctx.Result, v, ctx.InstrTable, dartfmt.Options{Mode: dartfmt.ModeStrict})
	if err != nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = fmt.Sprintf("ParseDispatchTable failed: %v", err)
		return g
	}
	g.Checked = len(entries)
	var maxCluster int
	var firstWithCode int
	if ctx.InstrTable != nil {
		firstWithCode = int(ctx.InstrTable.FirstEntryWithCode)
		if int(ctx.InstrTable.Length) > firstWithCode {
			maxCluster = int(ctx.InstrTable.Length) - firstWithCode
		}
	} else {
		maxCluster = len(ctx.Result.Codes)
	}
	maxRef := int(ctx.Result.Header.NumObjects)
	for _, e := range entries {
		switch e.Kind {
		case cluster.DispatchCode:
			if ctx.InstrTable == nil {
				if e.CodeRef <= 0 || e.CodeRef > maxRef {
					g.Failed++
					if len(g.Evidence) < 10 {
						g.Evidence = append(g.Evidence, fmt.Sprintf("DT[%d] unresolved Dart 2.x CodeRef %d (ClusterIndex=%d)", e.Index, e.CodeRef, e.ClusterIndex))
					}
				}
			} else if e.ClusterIndex < 0 || e.ClusterIndex >= maxCluster {
				g.Failed++
				if len(g.Evidence) < 10 {
					g.Evidence = append(g.Evidence, fmt.Sprintf("DT[%d] ClusterIndex %d out of [0..%d)", e.Index, e.ClusterIndex, maxCluster))
				}
			}
		case cluster.DispatchStub:
			if ctx.InstrTable != nil && (e.StubIndex < 0 || e.StubIndex >= firstWithCode) {
				g.Failed++
				if len(g.Evidence) < 10 {
					g.Evidence = append(g.Evidence, fmt.Sprintf("DT[%d] StubIndex %d out of [0..%d)", e.Index, e.StubIndex, firstWithCode))
				}
			}
		}
	}
	if g.Failed > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d dispatch table entry bound violation(s)", g.Failed)
	} else {
		g.Detail = fmt.Sprintf("%d dispatch table entries verified cleanly", g.Checked)
	}
	return g
}

func gateG12SymbolUniqueness(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G12", Name: "symbol_alias_integrity", Status: StatusPass}
	g.Checked = len(ctx.SymbolNames)
	if len(ctx.Ranges) > 0 && len(ctx.SymbolNames) == 0 {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "non-empty CodeRanges produced zero symbol names"
		return g
	}
	// Walk VAs in order so the capped Evidence list is the same on every run.
	vas := make([]uint64, 0, len(ctx.SymbolAliases))
	for va := range ctx.SymbolAliases {
		vas = append(vas, va)
	}
	slices.Sort(vas)
	for _, va := range vas {
		aliases := ctx.SymbolAliases[va]
		canon := ctx.SymbolNames[va]
		seen := make(map[string]bool, len(aliases)+1)
		if canon != "" {
			seen[canon] = true
		}
		for _, al := range aliases {
			g.Checked++
			if al == "" || seen[al] {
				g.Failed++
				if len(g.Evidence) < 10 {
					g.Evidence = append(g.Evidence, fmt.Sprintf("VA 0x%x duplicate/empty alias %q (canonical=%q)", va, al, canon))
				}
			}
			seen[al] = true
		}
	}
	if g.Failed > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d symbol alias violation(s)", g.Failed)
	} else {
		g.Detail = fmt.Sprintf("%d symbols, %d deduplicated alias groups verified", len(ctx.SymbolNames), len(ctx.SymbolAliases))
	}
	return g
}

func gateG13THROffsets(ctx *analysis.AnalysisContext) GateResult {
	g := GateResult{ID: "G13", Name: "thr_offset_table", Status: StatusPass}
	if ctx.Arch == binfmt.ArchARM32 {
		g.Status = StatusSkip
		g.Detail = "ARM32 THR offset table verification skipped (Tier 0-2)"
		return g
	}
	if ctx.Info == nil || ctx.Info.Version == nil {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = "missing snapshot version profile"
		return g
	}
	target, ok := vmtables.TargetProfileFromVersion(ctx.Info.Version, ctx.IsARM64)
	if !ok {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = fmt.Sprintf("no vmtables target profile for Dart %s (%s)", ctx.Info.Version.DartVersion, ctx.Arch)
		return g
	}
	fields := vmtables.THRFields(target)
	g.Checked = len(fields)
	if len(fields) < 20 {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = fmt.Sprintf("THR table unexpectedly small (%d entries)", len(fields))
		return g
	}
	hasNull := false
	hasStack := false
	for _, name := range fields {
		if strings.Contains(name, "object_null") || strings.Contains(name, "null_object") {
			hasNull = true
		}
		if strings.Contains(name, "stack_limit") {
			hasStack = true
		}
	}
	if !hasNull || !hasStack {
		g.Status = StatusFail
		g.Failed = 1
		g.Detail = fmt.Sprintf("THR table missing core fields (hasNull=%v hasStack=%v)", hasNull, hasStack)
		return g
	}
	g.Detail = fmt.Sprintf("%d SDK-verified THR offsets active for %s", len(fields), ctx.Arch)
	return g
}

func gateG14ImplicitGetters(ctx *analysis.AnalysisContext, layouts []analysis.DartClassLayout) GateResult {
	g := GateResult{ID: "G14", Name: "implicit_getter_disasm_crosscheck", Status: StatusPass}
	if ctx.Arch == binfmt.ArchARM32 {
		g.Status = StatusSkip
		g.Detail = "ARM32 implicit getter cross-check skipped"
		return g
	}
	res := verifyImplicitAccessors(ctx, layouts, false)
	g.Checked = res.Checked
	g.Failed = res.Mismatched
	g.Evidence = res.Mismatches
	if res.Mismatched > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d/%d ImplicitGetter machine-code offset mismatch(es) (%d const-folded)", res.Mismatched, res.Checked, res.ConstFolded)
		return g
	}
	if res.Checked == 0 {
		g.Status = StatusSkip
		g.Detail = fmt.Sprintf("no non-folded ImplicitGetter functions with surviving Field metadata (%d const-folded)", res.ConstFolded)
		return g
	}
	g.Detail = fmt.Sprintf("%d/%d ImplicitGetter field offsets match machine code (%d const-folded)", res.Matched, res.Checked, res.ConstFolded)
	return g
}

func gateG15ImplicitSetters(ctx *analysis.AnalysisContext, layouts []analysis.DartClassLayout) GateResult {
	g := GateResult{ID: "G15", Name: "implicit_setter_disasm_crosscheck", Status: StatusPass}
	if ctx.Arch == binfmt.ArchARM32 {
		g.Status = StatusSkip
		g.Detail = "ARM32 implicit setter cross-check skipped"
		return g
	}
	res := verifyImplicitAccessors(ctx, layouts, true)
	g.Checked = res.Checked
	g.Failed = res.Mismatched
	g.Evidence = res.Mismatches
	if res.Mismatched > 0 {
		g.Status = StatusFail
		g.Detail = fmt.Sprintf("%d/%d ImplicitSetter machine-code offset mismatch(es) (%d folded)", res.Mismatched, res.Checked, res.ConstFolded)
		return g
	}
	if res.Checked == 0 {
		g.Status = StatusSkip
		g.Detail = fmt.Sprintf("no non-folded ImplicitSetter functions with surviving Field metadata (%d folded)", res.ConstFolded)
		return g
	}
	g.Detail = fmt.Sprintf("%d/%d ImplicitSetter field offsets match machine code (%d folded)", res.Matched, res.Checked, res.ConstFolded)
	return g
}

// sampledArtifact is one decompiled function sampled by G16/G17.
type sampledArtifact struct {
	Name string
	VA   uint64
	FIR  *decompiler.FuncIR
	Art  decompiler.Artifact
}

// determinismSamples is how many sampled functions G16 re-emits to check for
// byte-identical output.
const determinismSamples = 10

// gateG16G17 decompiles up to maxDecomp non-stub functions and runs G16 and
// G17 on each one as it is produced, so memory stays flat in maxDecomp: no
// FuncIR or artifact outlives its own checks.
func gateG16G17(ctx *analysis.AnalysisContext, maxDecomp int) (GateResult, GateResult) {
	chk := newSampleChecker(newPoolStrings(ctx.PoolDisplay), nil, nil)
	if maxDecomp < 0 {
		return chk.skip("skipped (--max-decompile < 0)", true)
	}
	if ctx.Arch == binfmt.ArchARM32 {
		return chk.skip("ARM32 Tier-3 decompilation not supported (honest refusal)", false)
	}
	chk.sym = func(va uint64) (string, bool) {
		s, ok := ctx.SymbolNames[va]
		return s, ok && s != ""
	}
	chk.poolLookup = func(i int) (string, bool) {
		s, ok := ctx.PoolDisplay[i]
		return s, ok
	}

	seenVA := make(map[uint64]bool)
	for _, r := range ctx.Ranges {
		if chk.functions >= maxDecomp {
			break
		}
		if r.Size == 0 || r.RefID < 0 {
			continue
		}
		fs, ok := ctx.Slice(r)
		if !ok || ctx.StubVAs[fs.VA] || seenVA[fs.VA] {
			continue
		}
		seenVA[fs.VA] = true
		fir, err := ctx.FuncIRFor(r)
		if err != nil {
			chk.liftFailure(fmt.Sprintf("VA 0x%x: FuncIRFor failed: %v", fs.VA, err))
			continue
		}
		if fir == nil {
			chk.liftFailure(fmt.Sprintf("VA 0x%x: FuncIRFor returned nil IR", fs.VA))
			continue
		}
		art := decompiler.EmitPseudocode(fir, chk.sym, chk.poolLookup)
		chk.add(sampledArtifact{Name: art.FunctionName, VA: fs.VA, FIR: fir, Art: art})
	}
	return chk.results()
}

// verifyArtifacts runs G16 and G17 over already-emitted artifacts.
func verifyArtifacts(sampled []sampledArtifact, pool *poolStrings, sym decompiler.SymbolLookup, poolLookup decompiler.PoolLookup) (GateResult, GateResult) {
	chk := newSampleChecker(pool, sym, poolLookup)
	for _, s := range sampled {
		chk.add(s)
	}
	return chk.results()
}

// sampleChecker accumulates G16 (CFG edge soundness, coverage, source
// structure, byte-identical determinism) and G17 (string literal provenance)
// one function at a time.
type sampleChecker struct {
	pool       *poolStrings
	sym        decompiler.SymbolLookup
	poolLookup decompiler.PoolLookup
	g16, g17   GateResult
	functions  int // sampled functions, lift failures included
	emitted    int
	detChecked int
	// returnDiffs counts functions whose rendered return count differs from
	// the IR's; informational, see add.
	returnDiffs int
}

func newSampleChecker(pool *poolStrings, sym decompiler.SymbolLookup, poolLookup decompiler.PoolLookup) *sampleChecker {
	return &sampleChecker{
		pool:       pool,
		sym:        sym,
		poolLookup: poolLookup,
		g16:        GateResult{ID: "G16", Name: "cfg_soundness_and_determinism"},
		g17:        GateResult{ID: "G17", Name: "zero_fabrication_honesty"},
	}
}

func (c *sampleChecker) skip(detail string, byChoice bool) (GateResult, GateResult) {
	for _, g := range []*GateResult{&c.g16, &c.g17} {
		g.Status = StatusSkip
		g.Detail = detail
		g.skipByChoice = byChoice
	}
	return c.g16, c.g17
}

func addEvidence(g *GateResult, msg string) {
	g.Failed++
	if len(g.Evidence) < 10 {
		g.Evidence = append(g.Evidence, msg)
	}
}

func (c *sampleChecker) liftFailure(msg string) {
	c.functions++
	c.g16.Checked++
	addEvidence(&c.g16, msg)
}

func (c *sampleChecker) add(s sampledArtifact) {
	c.functions++
	c.emitted++
	c.g16.Checked++
	if s.FIR != nil {
		v := decompiler.VerifyCFG(s.FIR, s.Art)
		// MismatchedReturns is reported, not failed: the emitter legitimately
		// renders tail calls/jumps as `return f();` with no OpReturn in the
		// IR and drops the returns of elided runtime slow-path blocks, so the
		// return count differs on correct output. Every edge into a return
		// block is still checked exactly by MismatchedEdges.
		if v.MismatchedReturns > 0 {
			c.returnDiffs++
		}
		if v.MismatchedEdges > 0 || (len(s.FIR.Blocks) > 0 && v.CoveragePct == 0) || v.HasASTDefects() {
			addEvidence(&c.g16, fmt.Sprintf("%s @ 0x%x: CFG/AST verification failed (%s)", s.Name, s.VA, v.Summary()))
		}
	} else {
		ast := decompiler.VerifySourceAST(s.Art.Source)
		if ast.UnbalancedConstructs > 0 || len(ast.DanglingGotos) > 0 || len(ast.UnreferencedLabels) > 0 || ast.UnreachableAfterReturn > 0 {
			addEvidence(&c.g16, fmt.Sprintf("%s @ 0x%x: AST verification failed (unbalanced=%d dangling_gotos=%v unreferenced_labels=%v dead_after_return=%d)",
				s.Name, s.VA, ast.UnbalancedConstructs, ast.DanglingGotos, ast.UnreferencedLabels, ast.UnreachableAfterReturn))
		}
	}
	if c.emitted <= determinismSamples && s.FIR != nil {
		c.detChecked++
		if again := decompiler.EmitPseudocode(s.FIR, c.sym, c.poolLookup); again.Source != s.Art.Source {
			addEvidence(&c.g16, fmt.Sprintf("%s @ 0x%x: nondeterministic decompiler output", s.Name, s.VA))
		}
	}

	// G17: the emitter takes every string literal from the object pool
	// (dartPoolDisplay), and the interpolation idiom only joins such
	// literals, so each literal run must be built from pool strings. A run
	// that is not was invented or corrupted between pool and output.
	for _, run := range decompiler.StringLiteralFragments(s.Art.Source) {
		c.g17.Checked++
		if !c.pool.composes(run) {
			addEvidence(&c.g17, fmt.Sprintf("%s @ 0x%x: string literal %q is not built from object-pool strings", s.Name, s.VA, run))
		}
	}
}

func (c *sampleChecker) results() (GateResult, GateResult) {
	g16, g17 := c.g16, c.g17
	switch {
	case c.functions == 0:
		g16.Status, g16.Detail = StatusSkip, "no Dart functions sampled"
	case g16.Failed > 0:
		g16.Status = StatusFail
		g16.Detail = fmt.Sprintf("%d CFG/lift/determinism violation(s) across %d functions", g16.Failed, g16.Checked)
	default:
		g16.Status = StatusPass
		g16.Detail = fmt.Sprintf("%d functions CFG-verified, %d determinism double-checked (0 mismatches), %d with a return-count difference (informational)",
			g16.Checked, c.detChecked, c.returnDiffs)
	}
	switch {
	case c.emitted == 0:
		g17.Status, g17.Detail = StatusSkip, "no Dart functions sampled"
	case g17.Checked == 0:
		g17.Status, g17.Detail = StatusSkip, fmt.Sprintf("no string literals in %d sampled functions", c.emitted)
	case g17.Failed > 0:
		g17.Status = StatusFail
		g17.Detail = fmt.Sprintf("%d of %d string literal runs not found in the object pool", g17.Failed, g17.Checked)
	default:
		g17.Status = StatusPass
		g17.Detail = fmt.Sprintf("%d string literal runs in %d functions traced to object-pool strings", g17.Checked, c.emitted)
	}
	return g16, g17
}

// poolStrings holds the object pool's strings as the emitter spells them
// inside a Dart literal (decompiler.PoolStringLiteralText).
type poolStrings struct {
	set     map[string]bool
	lengths []int // distinct lengths, ascending
}

func newPoolStrings(display map[int]string) *poolStrings {
	p := &poolStrings{set: make(map[string]bool)}
	for _, d := range display {
		if s, ok := decompiler.PoolStringLiteralText(d); ok && s != "" && !p.set[s] {
			p.set[s] = true
			p.lengths = append(p.lengths, len(s))
		}
	}
	slices.Sort(p.lengths)
	p.lengths = slices.Compact(p.lengths)
	return p
}

// composes reports whether run is a concatenation of pool strings: the
// interpolation idiom (stmt_idioms.go formatStringInterpolation) merges
// adjacent literal parts into one run.
func (p *poolStrings) composes(run string) bool {
	reach := make([]bool, len(run)+1)
	reach[0] = true
	for i := 0; i < len(run); i++ {
		if !reach[i] {
			continue
		}
		for _, n := range p.lengths {
			if i+n > len(run) {
				break
			}
			if p.set[run[i:i+n]] {
				reach[i+n] = true
			}
		}
	}
	return reach[len(run)]
}
