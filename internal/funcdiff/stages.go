package funcdiff

import (
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
)

// StagedDiffOptions configures 6-stage obfuscation-resilient diffing and
// optional decompiled Dart body diffs (`--body`).
type StagedDiffOptions struct {
	TopN        int
	Filter      string
	IncludeBody bool
	// BodyLimit caps how many functions are decompiled & diffed when IncludeBody
	// is true (0 = unlimited; CLI defaults to 20).
	BodyLimit int
}

// StagedMatch records one cross-build function pairing recovered by Stages 1..6.
type StagedMatch struct {
	OldVA       string  `json:"old_va"`
	NewVA       string  `json:"new_va"`
	OldName     string  `json:"old_name"`
	NewName     string  `json:"new_name"`
	Stage       string  `json:"stage"`
	Confidence  float64 `json:"confidence"`
	Status      string  `json:"status"` // "equal", "semantic_equal", "modified"
	OldSize     int64   `json:"old_size"`
	NewSize     int64   `json:"new_size"`
	UnifiedDiff string  `json:"unified_diff,omitempty"`
}

// StagedReport extends the descriptor-level Report with 6-stage obfuscation-
// resilient pairing and optional decompiled Dart unified diffs.
type StagedReport struct {
	Base              *Report        `json:"base"`
	StagesUsed        []string       `json:"stages_used"`
	ByStage           map[string]int `json:"by_stage"`
	TotalMatched      int            `json:"total_matched"`
	ModifiedWithDiff  int            `json:"modified_with_diff"`
	UnmatchedOldCount int            `json:"unmatched_old_count"`
	UnmatchedNewCount int            `json:"unmatched_new_count"`
	Matches           []StagedMatch  `json:"matches"`
}

type stagedFunc struct {
	VA    uint64
	Name  string // portable address-independent name ("" if unnamed/obfuscated)
	Label string // display name (falls back to sub_<hex>)
	Range cluster.CodeRange
	Feat  FunctionFeatures
}

func collectStagedFuncs(ctx *analysis.AnalysisContext, norm *SemanticNormalizer) ([]stagedFunc, map[uint64]int) {
	items := orderedNonStubRanges(ctx)
	out := make([]stagedFunc, 0, len(items))
	vaToIdx := make(map[uint64]int, len(items)+len(ctx.EntryAliases))

	for _, it := range items {
		r, fs := it.Range, it.Slice
		pname := portableFuncName(ctx, r, fs.VA)
		label := pname
		if label == "" {
			label = fmt.Sprintf("sub_%x", fs.VA)
		}
		feat := ExtractFunctionFeatures(norm, fs.Code, fs.VA, ctx.StubVAs)
		idx := len(out)
		out = append(out, stagedFunc{
			VA:    fs.VA,
			Name:  pname,
			Label: label,
			Range: r,
			Feat:  feat,
		})
		vaToIdx[fs.VA] = idx
	}
	for aliasVA, startVA := range ctx.EntryAliases {
		if idx, ok := vaToIdx[startVA]; ok {
			vaToIdx[aliasVA] = idx
		}
	}
	return out, vaToIdx
}

// knownNormHashes indexes the NormHashes collectStagedFuncs already computed,
// so the base report does not hash every function a second time.
func knownNormHashes(funcs []stagedFunc) map[normHashKey]string {
	out := make(map[normHashKey]string, len(funcs))
	for _, f := range funcs {
		if f.Feat.CodeSize > 0 {
			out[normHashKey{f.VA, int(f.Feat.CodeSize)}] = f.Feat.NormHash
		}
	}
	return out
}

func buildBaseReportFromContexts(oldPath string, oldCtx *analysis.AnalysisContext, oldNorm *SemanticNormalizer, oldFuncs []stagedFunc,
	newPath string, newCtx *analysis.AnalysisContext, newNorm *SemanticNormalizer, newFuncs []stagedFunc, topN int) *Report {
	oldBuilt := buildFuncSet(oldCtx.Result, oldCtx.Pool, oldCtx.Info.Version, oldCtx.InstrTable, oldCtx.Ranges, oldCtx.Code, oldCtx.CodeOff, oldNorm, knownNormHashes(oldFuncs))
	newBuilt := buildFuncSet(newCtx.Result, newCtx.Pool, newCtx.Info.Version, newCtx.InstrTable, newCtx.Ranges, newCtx.Code, newCtx.CodeOff, newNorm, knownNormHashes(newFuncs))
	oldMachine := oldCtx.Bin.MachineName()
	newMachine := newCtx.Bin.MachineName()
	bytesComparable := oldMachine == newMachine
	rep := diffDescriptors(oldBuilt.Functions, newBuilt.Functions, topN, bytesComparable)
	rep.OldPath = oldPath
	rep.NewPath = newPath
	rep.OldVersion = oldCtx.DartVersion
	rep.NewVersion = newCtx.DartVersion
	rep.SameDartVersion = oldCtx.DartVersion != "" && oldCtx.DartVersion == newCtx.DartVersion
	rep.OldMachine = oldMachine
	rep.NewMachine = newMachine
	rep.OldIdentity = oldBuilt.Stats
	rep.NewIdentity = newBuilt.Stats
	rep.InstructionBytesComparable = bytesComparable
	if !bytesComparable {
		rep.InstructionBytesIncomparableReason = fmt.Sprintf("instruction bytes use different machines (%s vs %s)", oldMachine, newMachine)
	}
	return rep
}

// DiffStaged runs 6-stage obfuscation-resilient function matching between
// oldPath and newPath using a single load per binary:
//   - Stage 1: exact_descriptor (portable canonical Dart function identity)
//   - Stage 2: exact_bytes (unique raw machine-code SHA-256, same ISA)
//   - Stage 3: semantic_norm (unique relocation/pool/THR-normalized SHA-256, same ISA)
//   - Stage 4: string_anchors (unique non-trivial pool string multiset)
//   - Stage 5: callgraph_propagation (unique >=2 matched non-stub callee neighborhood)
//   - Stage 6: cfg_shape (unique CodeSize/BlockCount/BranchCount/CallCount, same ISA, CodeSize>=64 && BranchCount>=2)
//
// When opts.IncludeBody is true, modified/matched pairs (filtered by opts.Filter
// and bounded by opts.BodyLimit) include unified decompiled Dart diffs. Returns
// analysis.ErrARM32DecompileUnsupported if IncludeBody is requested on ARM32.
func DiffStaged(oldPath, newPath string, opts StagedDiffOptions) (*StagedReport, error) {
	oldCtx, err := analysis.LoadContext(oldPath)
	if err != nil {
		return nil, fmt.Errorf("funcdiff staged: %s: %w", oldPath, err)
	}
	defer func() { _ = oldCtx.Close() }()

	newCtx, err := analysis.LoadContext(newPath)
	if err != nil {
		return nil, fmt.Errorf("funcdiff staged: %s: %w", newPath, err)
	}
	defer func() { _ = newCtx.Close() }()

	if opts.IncludeBody && (oldCtx.Arch == binfmt.ArchARM32 || newCtx.Arch == binfmt.ArchARM32) {
		return nil, fmt.Errorf("diff --body: %w", analysis.ErrARM32DecompileUnsupported)
	}

	oldNorm := buildSemanticNormalizer(oldCtx)
	newNorm := buildSemanticNormalizer(newCtx)
	oldFuncs, oldVAToIdx := collectStagedFuncs(oldCtx, oldNorm)
	newFuncs, newVAToIdx := collectStagedFuncs(newCtx, newNorm)
	baseRep := buildBaseReportFromContexts(oldPath, oldCtx, oldNorm, oldFuncs, newPath, newCtx, newNorm, newFuncs, opts.TopN)
	sameArch := oldCtx.Arch == newCtx.Arch

	matchedOld := make(map[int]int) // oldIdx -> newIdx
	matchedNew := make(map[int]int) // newIdx -> oldIdx

	rep := &StagedReport{
		Base: baseRep,
		StagesUsed: []string{
			"exact_descriptor",
			"exact_bytes",
			"semantic_norm",
			"string_anchors",
			"callgraph_propagation",
			"cfg_shape",
		},
		ByStage: make(map[string]int),
		Matches: make([]StagedMatch, 0),
	}

	classifyStatus := func(oi, ni int) string {
		if sameArch && oldFuncs[oi].Feat.InstrHash != "" && oldFuncs[oi].Feat.InstrHash == newFuncs[ni].Feat.InstrHash {
			return "equal"
		}
		if sameArch && oldFuncs[oi].Feat.NormHash != "" && oldFuncs[oi].Feat.NormHash == newFuncs[ni].Feat.NormHash {
			return "semantic_equal"
		}
		return "modified"
	}

	addPair := func(oi, ni int, stage string, conf float64) {
		matchedOld[oi] = ni
		matchedNew[ni] = oi
		rep.ByStage[stage]++
		rep.Matches = append(rep.Matches, StagedMatch{
			OldVA:      fmt.Sprintf("0x%x", oldFuncs[oi].VA),
			NewVA:      fmt.Sprintf("0x%x", newFuncs[ni].VA),
			OldName:    oldFuncs[oi].Label,
			NewName:    newFuncs[ni].Label,
			Stage:      stage,
			Confidence: conf,
			Status:     classifyStatus(oi, ni),
			OldSize:    oldFuncs[oi].Feat.CodeSize,
			NewSize:    newFuncs[ni].Feat.CodeSize,
		})
	}

	matchStage := func(stage string, conf float64, oldKey func(int) string, newKey func(int) string) {
		oMap := make(map[string][]int)
		for oi := range oldFuncs {
			if _, ok := matchedOld[oi]; ok {
				continue
			}
			if k := oldKey(oi); k != "" {
				oMap[k] = append(oMap[k], oi)
			}
		}
		nMap := make(map[string][]int)
		for ni := range newFuncs {
			if _, ok := matchedNew[ni]; ok {
				continue
			}
			if k := newKey(ni); k != "" {
				nMap[k] = append(nMap[k], ni)
			}
		}
		keys := make([]string, 0, len(oMap))
		for k := range oMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			os := oMap[k]
			ns := nMap[k]
			if len(os) == 1 && len(ns) == 1 {
				addPair(os[0], ns[0], stage, conf)
			}
		}
	}

	// Stage 1: exact portable canonical symbol name (without build-local PC suffix).
	matchStage("exact_descriptor", 1.0,
		func(i int) string { return oldFuncs[i].Name },
		func(i int) string { return newFuncs[i].Name },
	)

	// Stage 2: exact raw instruction bytes (same ISA).
	if sameArch {
		matchStage("exact_bytes", 0.98,
			func(i int) string { return oldFuncs[i].Feat.InstrHash },
			func(i int) string { return newFuncs[i].Feat.InstrHash },
		)
	}

	// Stage 3: relocation/pool/THR-normalized instruction hash (same ISA).
	if sameArch {
		matchStage("semantic_norm", 0.93,
			func(i int) string { return oldFuncs[i].Feat.NormHash },
			func(i int) string { return newFuncs[i].Feat.NormHash },
		)
	}

	// Stage 4: unique non-trivial string-anchor multiset.
	matchStage("string_anchors", 0.85,
		func(i int) string {
			if oldFuncs[i].Feat.StringCount == 0 {
				return ""
			}
			return oldFuncs[i].Feat.StringAnchor
		},
		func(i int) string {
			if newFuncs[i].Feat.StringCount == 0 {
				return ""
			}
			return newFuncs[i].Feat.StringAnchor
		},
	)

	// Stage 5: symmetric call-graph neighbor propagation (up to 3 bounded rounds).
	for round := 0; round < 3; round++ {
		before := len(rep.Matches)
		matchStage("callgraph_propagation", 0.75,
			func(oi int) string {
				var ids []int
				seen := make(map[int]bool)
				for _, cva := range oldFuncs[oi].Feat.CalleeVAs {
					if coi, ok := oldVAToIdx[cva]; ok {
						if _, okM := matchedOld[coi]; okM && !seen[coi] {
							seen[coi] = true
							ids = append(ids, coi)
						}
					}
				}
				if len(ids) < 2 {
					return ""
				}
				sort.Ints(ids)
				return fmt.Sprintf("%v", ids)
			},
			func(ni int) string {
				var ids []int
				seen := make(map[int]bool)
				for _, cva := range newFuncs[ni].Feat.CalleeVAs {
					if cni, ok := newVAToIdx[cva]; ok {
						if coi, okM := matchedNew[cni]; okM && !seen[coi] {
							seen[coi] = true
							ids = append(ids, coi)
						}
					}
				}
				if len(ids) < 2 {
					return ""
				}
				sort.Ints(ids)
				return fmt.Sprintf("%v", ids)
			},
		)
		if len(rep.Matches) == before {
			break
		}
	}

	// Stage 6: structural CFG shape (same ISA only, restricted to non-trivial
	// functions with CodeSize >= 64 && BranchCount >= 2).
	if sameArch {
		cfgShapeKey := func(f FunctionFeatures) string {
			if f.CodeSize < 64 || f.BranchCount < 2 {
				return ""
			}
			return fmt.Sprintf("sz=%d:blk=%d:br=%d:call=%d", f.CodeSize, f.BlockCount, f.BranchCount, f.CallCount)
		}
		matchStage("cfg_shape", 0.60,
			func(i int) string { return cfgShapeKey(oldFuncs[i].Feat) },
			func(i int) string { return cfgShapeKey(newFuncs[i].Feat) },
		)
	}

	rep.TotalMatched = len(rep.Matches)
	rep.UnmatchedOldCount = len(oldFuncs) - len(matchedOld)
	rep.UnmatchedNewCount = len(newFuncs) - len(matchedNew)

	filterLower := strings.ToLower(strings.TrimSpace(opts.Filter))
	if filterLower != "" {
		filtered := rep.Matches[:0]
		for _, m := range rep.Matches {
			if strings.Contains(strings.ToLower(m.OldName), filterLower) ||
				strings.Contains(strings.ToLower(m.NewName), filterLower) ||
				strings.Contains(strings.ToLower(m.OldVA), filterLower) ||
				strings.Contains(strings.ToLower(m.NewVA), filterLower) {
				filtered = append(filtered, m)
			}
		}
		rep.Matches = filtered
	}

	// Deterministic order: modified first, then confidence descending, then name/VA.
	sort.Slice(rep.Matches, func(i, j int) bool {
		a, b := rep.Matches[i], rep.Matches[j]
		am := a.Status == "modified"
		bm := b.Status == "modified"
		if am != bm {
			return am
		}
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		if a.OldName != b.OldName {
			return a.OldName < b.OldName
		}
		return a.OldVA < b.OldVA
	})

	// Apply TopN truncation BEFORE `--body` so we never waste decompilations on
	// entries that would be truncated and ModifiedWithDiff always matches Matches.
	if opts.TopN > 0 && len(rep.Matches) > opts.TopN {
		rep.Matches = rep.Matches[:opts.TopN]
	}

	if opts.IncludeBody {
		oldSym := func(va uint64) (string, bool) { s, ok := oldCtx.SymbolLookup(va); return s, ok && s != "" }
		oldPool := func(i int) (string, bool) { s, ok := oldCtx.PoolDisplay[i]; return s, ok }
		newSym := func(va uint64) (string, bool) { s, ok := newCtx.SymbolLookup(va); return s, ok && s != "" }
		newPool := func(i int) (string, bool) { s, ok := newCtx.PoolDisplay[i]; return s, ok }

		oldByVA := make(map[string]stagedFunc, len(oldFuncs))
		for _, f := range oldFuncs {
			oldByVA[fmt.Sprintf("0x%x", f.VA)] = f
		}
		newByVA := make(map[string]stagedFunc, len(newFuncs))
		for _, f := range newFuncs {
			newByVA[fmt.Sprintf("0x%x", f.VA)] = f
		}

		// Cap total decompilation attempts even when many modified functions
		// produce identical pseudocode (3x BodyLimit when BodyLimit > 0).
		maxAttempts := 0
		if opts.BodyLimit > 0 {
			maxAttempts = opts.BodyLimit * 3
		}
		attempts := 0
		diffed := 0
		for i := range rep.Matches {
			if opts.BodyLimit > 0 && (diffed >= opts.BodyLimit || attempts >= maxAttempts) {
				break
			}
			m := &rep.Matches[i]
			if m.Status != "modified" && filterLower == "" {
				continue
			}
			of, okO := oldByVA[m.OldVA]
			nf, okN := newByVA[m.NewVA]
			if !okO || !okN {
				continue
			}
			attempts++
			oldFIR, errO := oldCtx.FuncIRFor(of.Range)
			newFIR, errN := newCtx.FuncIRFor(nf.Range)
			if errO != nil || errN != nil || oldFIR == nil || newFIR == nil {
				continue
			}
			oldSrc := decompiler.EmitPseudocode(oldFIR, oldSym, oldPool).Source
			newSrc := decompiler.EmitPseudocode(newFIR, newSym, newPool).Source
			ud := UnifiedDiff("old/"+m.OldName, "new/"+m.NewName, oldSrc, newSrc)
			if ud != "" {
				m.UnifiedDiff = ud
				rep.ModifiedWithDiff++
				diffed++
			}
		}
	}

	return rep, nil
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// UnifiedDiff computes a clean unified diff between oldText and newText using
// pure-Go LCS line alignment (returns "" when texts are identical).
func UnifiedDiff(oldLabel, newLabel, oldText, newText string) string {
	if oldText == newText {
		return ""
	}
	a := splitDiffLines(oldText)
	b := splitDiffLines(newText)
	m, n := len(a), len(b)
	oldStart := 1
	if m == 0 {
		oldStart = 0
	}
	newStart := 1
	if n == 0 {
		newStart = 0
	}

	// Guard against quadratic memory on huge decompiled functions (>2000 lines).
	if m*n > 4_000_000 {
		var sb strings.Builder
		fmt.Fprintf(&sb, "--- %s\n+++ %s\n@@ -%d,%d +%d,%d @@\n", oldLabel, newLabel, oldStart, m, newStart, n)
		for _, l := range a {
			sb.WriteString("-" + l + "\n")
		}
		for _, l := range b {
			sb.WriteString("+" + l + "\n")
		}
		return sb.String()
	}

	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	type diffOp struct {
		kind byte // ' ', '-', '+'
		line string
	}
	var ops []diffOp
	for i, j := 0, 0; i < m || j < n; {
		if i < m && j < n && a[i] == b[j] {
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		} else if j < n && (i == m || dp[i][j+1] >= dp[i+1][j]) {
			ops = append(ops, diffOp{'+', b[j]})
			j++
		} else {
			ops = append(ops, diffOp{'-', a[i]})
			i++
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n@@ -%d,%d +%d,%d @@\n", oldLabel, newLabel, oldStart, m, newStart, n)
	for _, op := range ops {
		sb.WriteByte(op.kind)
		sb.WriteString(op.line)
		sb.WriteByte('\n')
	}
	return sb.String()
}
