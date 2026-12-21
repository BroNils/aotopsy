package analysis

import (
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
)

// DecompileNativeDeps bundles everything the decompile-native command
// needs from the already-parsed Context, so the CLI handler can be thin.
type DecompileNativeDeps struct {
	Ctx                  *AnalysisContext
	Libapp               string
	IsARM64              bool
	MaxSteps             int
	SymbolNames          map[uint64]string
	SymbolAliases        map[uint64][]string
	SymbolSizes          map[uint64]uint32
	PoolDisplay          map[int]string
	BuildFuncIR          func(cluster.CodeRange) (*decompiler.FuncIR, error)
	SymbolLookup         decompiler.SymbolLookup
	PoolLookup           decompiler.PoolLookup
	DecompileRangeWithIR func(cluster.CodeRange) (*decompiler.FuncIR, decompiler.Artifact, error)
	// Library classification for --from-main
	LibraryURLForCodeRef      func(int) string
	LibraryURLForClassRef     func(int) string
	IsFrameworkLibraryURL     func(string) bool
	FunctionsByOwnerClassRef  map[int][]uint64
	ClassRefTouchedByPoolLoad func(poolIndex int) int
}

// BuildDecompileNativeDeps loads a Context and builds all the closures
// and lookup maps the decompile-native command needs.
func BuildDecompileNativeDeps(libapp string) (*DecompileNativeDeps, error) {
	return BuildDecompileNativeDepsWith(libapp, OpenInputOptions{})
}

// BuildDecompileNativeDepsWith is BuildDecompileNativeDeps with explicit
// container resolution options.
func BuildDecompileNativeDepsWith(libapp string, in OpenInputOptions) (*DecompileNativeDeps, error) {
	ctx, err := LoadContextWith(libapp, in)
	if err != nil {
		return nil, err
	}

	ctx.BuildCallSiteEvidence()

	info := ctx.Info
	result := ctx.Result
	ranges := ctx.Ranges
	codeOff := ctx.CodeOff
	codeVA := ctx.CodeVA
	pl := ctx.Pool
	symbolNames := ctx.SymbolNames
	symbolAliases := ctx.SymbolAliases
	symbolSizes := ctx.SymbolSizes

	symbolLookup := func(va uint64) (string, bool) {
		if n, ok := ctx.SymbolLookup(va); ok && n != "" {
			return n, true
		}
		return "", false
	}
	poolLookup := func(off int) (string, bool) {
		if ctx.PoolDisplay != nil {
			if s, ok := ctx.PoolDisplay[off]; ok {
				return s, true
			}
		}
		return "", false
	}
	buildFuncIR := ctx.FuncIRFor

	// Reachability/pool helpers used by --from-main.
	ctEarly := info.Version.CIDs
	classByRef := make(map[int]cluster.ClassInfo, len(result.Classes))
	for _, ci := range result.Classes {
		classByRef[ci.RefID] = ci
	}
	effectiveOwnerClassRef := func(funcObj *cluster.NamedObject) int {
		effectiveClass := funcObj.OwnerRefID
		if owner, ok := pl.RefToNamed[effectiveClass]; ok && owner.CID == ctEarly.PatchClass {
			effectiveClass = owner.OwnerRefID
		}
		return effectiveClass
	}
	poolByIndex := make(map[int]cluster.PoolEntry, len(result.Pool))
	for _, pe := range result.Pool {
		poolByIndex[pe.Index] = pe
	}

	deps := &DecompileNativeDeps{
		Ctx:           ctx,
		Libapp:        libapp,
		IsARM64:       ctx.IsARM64,
		SymbolNames:   symbolNames,
		SymbolAliases: symbolAliases,
		SymbolSizes:   symbolSizes,
		PoolDisplay:   ctx.PoolDisplay,
		SymbolLookup:  symbolLookup,
		PoolLookup:    poolLookup,
	}
	deps.BuildFuncIR = func(r cluster.CodeRange) (*decompiler.FuncIR, error) {
		fir, err := buildFuncIR(r)
		if err != nil {
			return nil, err
		}
		if deps.MaxSteps > 0 {
			fir.MaxSteps = deps.MaxSteps
		}
		return fir, nil
	}

	decompileRangeWithIR := func(r cluster.CodeRange) (*decompiler.FuncIR, decompiler.Artifact, error) {
		fir, err := deps.BuildFuncIR(r)
		if err != nil {
			return nil, decompiler.Artifact{}, err
		}
		artifact := decompiler.EmitPseudocode(fir, symbolLookup, poolLookup)
		verification := decompiler.VerifyCFG(fir, artifact)
		// Malformed rendered source (unbalanced braces, goto/label mismatch,
		// dead code after a return) is flagged as well as CFG mismatches, so the
		// decompile output and `aotopsy verify` G16 report the same defects.
		if verification.MismatchedBranches > 0 || verification.MismatchedReturns > 0 || verification.HasASTDefects() {
			artifact.Source += fmt.Sprintf("\n// CFG verification: %s\n", verification.Summary())
		}
		return fir, artifact, nil
	}
	deps.DecompileRangeWithIR = decompileRangeWithIR

	// Library classification for --from-main.
	ct := info.Version.CIDs
	firstEntryWithCode := -1
	if ctx.InstrTable != nil {
		firstEntryWithCode = int(ctx.InstrTable.FirstEntryWithCode)
	}
	byCodeIndex := naming.CodeIndexToFunc(result, ct, info.Version.CodeIndexOneBased, firstEntryWithCode)
	codeOwnerFunc := make(map[int]int, len(result.Codes))
	for _, ce := range result.Codes {
		if owner, ok := naming.ResolveCodeOwner(ce, pl.RefToNamed, byCodeIndex, ct); ok {
			codeOwnerFunc[ce.RefID] = owner.RefID
		}
	}
	libraryURLForClassRef := func(classRef int) string {
		classInfo, ok := classByRef[classRef]
		if !ok || classInfo.LibraryRefID < 0 {
			return ""
		}
		return pl.ResolveObjectName(classInfo.LibraryRefID)
	}
	libraryURLForCodeRef := func(codeRef int) string {
		funcRef, ok := codeOwnerFunc[codeRef]
		if !ok {
			return ""
		}
		funcObj, ok := pl.RefToNamed[funcRef]
		if !ok {
			return ""
		}
		return libraryURLForClassRef(effectiveOwnerClassRef(funcObj))
	}

	// Class-touch expansion support.
	classIDToClassRef := make(map[int32]int, len(result.Classes))
	for _, ci := range result.Classes {
		classIDToClassRef[ci.ClassID] = ci.RefID
	}
	functionsByOwnerClassRef := make(map[int][]uint64, len(result.Classes))
	for _, r := range ranges {
		if r.Size == 0 || r.RefID < 0 {
			continue
		}
		funcRef, ok := codeOwnerFunc[r.RefID]
		if !ok {
			continue
		}
		funcObj, ok := pl.RefToNamed[funcRef]
		if !ok {
			continue
		}
		classRef := effectiveOwnerClassRef(funcObj)
		funcVA, ok := cluster.CodeImage{CodeVA: codeVA, CodeOff: codeOff}.FuncVA(r)
		if !ok {
			continue
		}
		functionsByOwnerClassRef[classRef] = append(functionsByOwnerClassRef[classRef], funcVA)
	}
	classRefTouchedByPoolLoad := func(poolIndex int) int {
		if poolIndex < 0 {
			return -1
		}
		pe, ok := poolByIndex[poolIndex]
		if !ok || pe.Kind != cluster.PoolTagged {
			return -1
		}
		cid, ok := pl.RefCID[pe.RefID]
		if !ok {
			return -1
		}
		classRef, ok := classIDToClassRef[int32(cid)]
		if !ok {
			return -1
		}
		return classRef
	}

	deps.LibraryURLForCodeRef = libraryURLForCodeRef
	deps.LibraryURLForClassRef = libraryURLForClassRef
	deps.IsFrameworkLibraryURL = IsFrameworkLibraryURL
	deps.FunctionsByOwnerClassRef = functionsByOwnerClassRef
	deps.ClassRefTouchedByPoolLoad = classRefTouchedByPoolLoad
	return deps, nil
}

// FindFunctionsByName searches symbolNames and deduplicated symbolAliases for
// entries containing substr, printing VA + size + canonical name (plus any
// deduplicated aliases) in ascending VA order for each match.
func FindFunctionsByName(symbolNames map[uint64]string, symbolAliases map[uint64][]string, symbolSizes map[uint64]uint32, substr string) int {
	var matchedVAs []uint64
	for va, name := range symbolNames {
		if strings.Contains(name, substr) || anyAliasContains(symbolAliases[va], substr) {
			matchedVAs = append(matchedVAs, va)
		}
	}
	sort.Slice(matchedVAs, func(i, j int) bool { return matchedVAs[i] < matchedVAs[j] })
	for _, va := range matchedVAs {
		aliases := symbolAliases[va]
		if len(aliases) == 0 {
			fmt.Printf("0x%x  size=%d  %s\n", va, symbolSizes[va], symbolNames[va])
			continue
		}
		fmt.Printf("0x%x  size=%d  %s  (also: %s)\n", va, symbolSizes[va], symbolNames[va], formatFindAliases(aliases, substr))
	}
	return len(matchedVAs)
}

func anyAliasContains(aliases []string, substr string) bool {
	for _, a := range aliases {
		if strings.Contains(a, substr) {
			return true
		}
	}
	return false
}

// formatFindAliases places aliases matching substr first and caps long
// deduplication groups cleanly so the searched name is always visible.
func formatFindAliases(aliases []string, substr string) string {
	const maxShow = 8
	ordered := make([]string, 0, len(aliases))
	var rest []string
	for _, a := range aliases {
		if substr != "" && strings.Contains(a, substr) {
			ordered = append(ordered, a)
		} else {
			rest = append(rest, a)
		}
	}
	ordered = append(ordered, rest...)
	if len(ordered) <= maxShow {
		return strings.Join(ordered, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(ordered[:maxShow], ", "), len(ordered)-maxShow)
}
