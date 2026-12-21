package analysis

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/frida"
)

// FromMainDeps bundles everything RunFromMain needs from the
// already-parsed snapshot/pool state.
type FromMainDeps struct {
	Ranges                    []cluster.CodeRange
	CodeOff, CodeVA           uint64
	SymbolNames               map[uint64]string
	EntryAliases              map[uint64]uint64
	BuildFuncIR               func(cluster.CodeRange) (*decompiler.FuncIR, error)
	CallTargetsOf             func(*decompiler.FuncIR) []uint64
	LibraryURLForCodeRef      func(int) string
	LibraryURLForClassRef     func(int) string
	IsFrameworkLibraryURL     func(string) bool
	FunctionsByOwnerClassRef  map[int][]uint64
	ClassRefTouchedByPoolLoad func(poolIndex int) int
	SymbolLookup              decompiler.SymbolLookup
	PoolLookup                decompiler.PoolLookup
	MaxFuncs                  int
	W                         *bufio.Writer
	CombinedPath              string
	DebugTrace                bool
	GcEveryN                  int
	StartTime                 time.Time
	IsARM64                   bool
	GenFrida                  bool
	GenFridaOut               string
	FridaOpts                 frida.FridaOptions
	// FridaHook builds each function's hook (AnalysisContext.FridaHook);
	// required when GenFrida is set.
	FridaHook func(r cluster.CodeRange, name string, fir *decompiler.FuncIR) (frida.FridaHook, bool)
	LibPath   string
	OutDir    string
	// Strict aborts on the first function that cannot be decompiled instead of
	// recording it in DecompileFailuresFile and continuing.
	Strict bool
}

// canonicalVA normalizes an entry or unchecked-entry alias back to its
// canonical payload start VA when EntryAliases is available.
func canonicalVA(va uint64, aliases map[uint64]uint64) uint64 {
	if len(aliases) > 0 {
		if start, ok := aliases[va]; ok {
			return start
		}
	}
	return va
}

// matchesTopLevelSym reports whether sym is either exact want (e.g. "main") or
// a PC-disambiguated top-level form want_<hex> (e.g. "main_1a2b3c").
func matchesTopLevelSym(sym, want string) bool {
	if sym == want {
		return true
	}
	if !strings.HasPrefix(sym, want+"_") {
		return false
	}
	suffix := sym[len(want)+1:]
	if len(suffix) == 0 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// RunFromMain implements --from-main: a BFS over the real call graph
// starting at the app's own main() entry point, decompiling every reachable
// function EXCEPT those whose owning Dart library resolves to dart:* or
// package:flutter*.
func RunFromMain(d FromMainDeps) error {
	if d.GenFrida && d.FridaHook == nil {
		return fmt.Errorf("--gen-frida: no hook builder (FromMainDeps.FridaHook)")
	}
	if d.GcEveryN <= 0 {
		d.GcEveryN = 100
	}
	im := cluster.CodeImage{CodeVA: d.CodeVA, CodeOff: d.CodeOff}
	rangeByVA := make(map[uint64]cluster.CodeRange, len(d.Ranges))
	for _, r := range d.Ranges {
		if r.Size == 0 {
			continue
		}
		funcVA, ok := im.FuncVA(r)
		if !ok {
			continue
		}
		// Keep a named (RefID >= 0) range if one already occupies funcVA.
		if prev, exists := rangeByVA[funcVA]; exists && prev.RefID >= 0 && r.RefID < 0 {
			continue
		}
		rangeByVA[funcVA] = r
	}

	libURL := func(refID int) string {
		if refID < 0 || d.LibraryURLForCodeRef == nil {
			return ""
		}
		return d.LibraryURLForCodeRef(refID)
	}
	isFramework := func(url string) bool {
		if d.IsFrameworkLibraryURL == nil {
			return false
		}
		return d.IsFrameworkLibraryURL(url)
	}

	var exactCandidates, suffixedCandidates []uint64
	for va, name := range d.SymbolNames {
		if name == "main" {
			exactCandidates = append(exactCandidates, va)
		} else if matchesTopLevelSym(name, "main") {
			suffixedCandidates = append(suffixedCandidates, va)
		}
	}
	slices.Sort(exactCandidates)
	slices.Sort(suffixedCandidates)
	candidates := exactCandidates
	if len(candidates) == 0 {
		candidates = suffixedCandidates
	}
	if len(candidates) == 0 {
		runAppVA, ok := FindRunAppVA(d.SymbolNames)
		if !ok {
			return fmt.Errorf("--from-main: no top-level \"main\", no \"runApp\" symbol, and no pool-string fallback found -- not a recognizable Flutter entry point; locate it manually (e.g. --find runApp) and use --func instead")
		}
		found, err := findCallerOfAmongAppCode(runAppVA, d.EntryAliases, rangeByVA, d.BuildFuncIR, d.CallTargetsOf, libURL, isFramework)
		if err != nil {
			return fmt.Errorf("--from-main: no top-level \"main\" found, and could not locate the caller of runApp() either (%w) -- locate the entry point manually and use --func instead", err)
		}
		candidates = []uint64{found}
	}
	var mainVA uint64
	if len(candidates) == 1 {
		mainVA = candidates[0]
	} else {
		var nonFramework []uint64
		for _, va := range candidates {
			r := rangeByVA[va]
			if !isFramework(libURL(r.RefID)) {
				nonFramework = append(nonFramework, va)
			}
		}
		if len(nonFramework) == 1 {
			mainVA = nonFramework[0]
		} else {
			list := nonFramework
			if len(list) == 0 {
				list = candidates
			}
			msg := fmt.Sprintf("--from-main: %d candidate \"main\" functions found, could not pick one unambiguously:\n", len(candidates))
			for _, va := range list {
				r := rangeByVA[va]
				msg += fmt.Sprintf("  0x%x  library=%q\n", va, libURL(r.RefID))
			}
			msg += "use --func with the correct address instead"
			return fmt.Errorf("%s", msg)
		}
	}
	mainVA = canonicalVA(mainVA, d.EntryAliases)
	cli.Errf("--from-main: entry point at 0x%x\n", mainVA)

	visited := make(map[uint64]bool)
	touchedClasses := make(map[int]bool)
	classTouched := 0
	queue := []uint64{mainVA}
	emitted, frameworkSkipped, unknownLibrary := 0, 0, 0
	failures := FailureLog{Strict: d.Strict}
	var agg decompiler.Stats
	var fridaHooks []frida.FridaHook
	var fridaProbes []frida.FridaProbe
	fridaProbesDropped := 0

	for len(queue) > 0 {
		if d.MaxFuncs > 0 && emitted >= d.MaxFuncs {
			cli.Errf("--from-main: reached --max %d before the reachability walk was exhausted (%d functions still queued) -- output is a valid but incomplete prefix\n", d.MaxFuncs, len(queue))
			break
		}
		va := canonicalVA(queue[0], d.EntryAliases)
		queue = queue[1:]
		if visited[va] {
			continue
		}
		visited[va] = true

		r, ok := rangeByVA[va]
		if !ok {
			continue
		}

		url := libURL(r.RefID)
		if isFramework(url) {
			frameworkSkipped++
			continue
		}
		if url == "" {
			unknownLibrary++
		}

		if d.DebugTrace {
			cli.Errf("trace: about to decompile 0x%x size=%d %s (library=%q)\n", va, r.Size, d.SymbolNames[va], url)
		}

		if err := func() (err error) {
			defer func() {
				if rec := recover(); rec != nil {
					err = fmt.Errorf("panic: %v", rec)
				}
			}()

			fir, err := d.BuildFuncIR(r)
			if err != nil {
				return err
			}
			art := decompiler.EmitPseudocode(fir, d.SymbolLookup, d.PoolLookup)
			_, _ = fmt.Fprintf(d.W, "// === %s (PCOffset=0x%x) ===\n%s\n\n", art.FunctionName, r.PCOffset, art.Source)
			AggregateStats(&agg, art.Stats)
			emitted++
			if d.GenFrida {
				if hook, ok := d.FridaHook(r, art.FunctionName, fir); ok {
					fridaHooks = append(fridaHooks, hook)
				}
				for _, p := range frida.CollectIndirectCallProbes(fir) {
					if len(fridaProbes) >= frida.MaxFridaProbes {
						fridaProbesDropped++
						continue
					}
					fridaProbes = append(fridaProbes, p)
				}
			}

			for _, target := range d.CallTargetsOf(fir) {
				target = canonicalVA(target, d.EntryAliases)
				if !visited[target] {
					queue = append(queue, target)
				}
			}

			if d.ClassRefTouchedByPoolLoad != nil {
				for _, blk := range fir.Blocks {
					for _, ins := range blk.Instrs {
						if ins.Op != decompiler.OpLoadPool {
							continue
						}
						classRef := d.ClassRefTouchedByPoolLoad(ins.PoolIndex)
						if classRef < 0 || touchedClasses[classRef] {
							continue
						}
						touchedClasses[classRef] = true
						if d.LibraryURLForClassRef != nil && isFramework(d.LibraryURLForClassRef(classRef)) {
							continue
						}
						classTouched++
						for _, methodVA := range d.FunctionsByOwnerClassRef[classRef] {
							methodVA = canonicalVA(methodVA, d.EntryAliases)
							if !visited[methodVA] {
								queue = append(queue, methodVA)
							}
						}
					}
				}
			}
			return nil
		}(); err != nil {
			if ferr := failures.Record(va, r.RefID, d.SymbolNames[va], err); ferr != nil {
				return fmt.Errorf("--from-main: %w", ferr)
			}
			continue
		}

		if emitted > 0 && d.GcEveryN > 0 && emitted%d.GcEveryN == 0 {
			if err := d.W.Flush(); err != nil {
				return fmt.Errorf("flush %s: %w", d.CombinedPath, err)
			}
			runtime.GC()
			debug.FreeOSMemory()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			cli.Errf("progress: %d emitted, %d framework-skipped, heap=%dMiB, elapsed=%s\n",
				emitted, frameworkSkipped, m.HeapAlloc/1024/1024, time.Since(d.StartTime).Round(time.Second))
		}
	}
	if err := d.W.Flush(); err != nil {
		return fmt.Errorf("final flush %s: %w", d.CombinedPath, err)
	}

	cli.Errf("emitted %d functions (%d framework-excluded, %d unknown-library-but-included, %d app-code classes touched via object-pool references) to %s in %s\n",
		emitted, frameworkSkipped, unknownLibrary, classTouched, d.CombinedPath, time.Since(d.StartTime).Round(time.Second))
	PrintAggregateStats(agg)
	if err := failures.Finish(d.OutDir, os.Stderr); err != nil {
		return err
	}
	if d.GenFrida {
		if err := FinalizeFridaOutput(d.GenFridaOut, d.OutDir, d.LibPath, d.IsARM64, fridaHooks, fridaProbes, fridaProbesDropped, d.FridaOpts); err != nil {
			return err
		}
	}
	return nil
}

// FindRunAppVA deterministically finds the top-level "runApp" symbol (or its
// PC-disambiguated "runApp_<hex>" form if exact "runApp" is absent), choosing
// the lowest VA when multiple matches exist.
func FindRunAppVA(symbolNames map[uint64]string) (uint64, bool) {
	var exact, suffixed []uint64
	for va, name := range symbolNames {
		if name == "runApp" {
			exact = append(exact, va)
		} else if matchesTopLevelSym(name, "runApp") {
			suffixed = append(suffixed, va)
		}
	}
	if len(exact) > 0 {
		slices.Sort(exact)
		return exact[0], true
	}
	if len(suffixed) > 0 {
		slices.Sort(suffixed)
		return suffixed[0], true
	}
	return 0, false
}

// FindCallerOfAmongAppCode finds a non-framework-classified function that
// directly calls targetVA.
func FindCallerOfAmongAppCode(
	targetVA uint64,
	rangeByVA map[uint64]cluster.CodeRange,
	buildFuncIR func(cluster.CodeRange) (*decompiler.FuncIR, error),
	callTargetsOf func(*decompiler.FuncIR) []uint64,
	libraryURLForCodeRef func(int) string,
	isFrameworkLibraryURL func(string) bool,
) (uint64, error) {
	return findCallerOfAmongAppCode(targetVA, nil, rangeByVA, buildFuncIR, callTargetsOf, libraryURLForCodeRef, isFrameworkLibraryURL)
}

func findCallerOfAmongAppCode(
	targetVA uint64,
	entryAliases map[uint64]uint64,
	rangeByVA map[uint64]cluster.CodeRange,
	buildFuncIR func(cluster.CodeRange) (*decompiler.FuncIR, error),
	callTargetsOf func(*decompiler.FuncIR) []uint64,
	libraryURLForCodeRef func(int) string,
	isFrameworkLibraryURL func(string) bool,
) (uint64, error) {
	want := canonicalVA(targetVA, entryAliases)
	vas := make([]uint64, 0, len(rangeByVA))
	for va := range rangeByVA {
		vas = append(vas, va)
	}
	slices.Sort(vas)

	for _, va := range vas {
		r := rangeByVA[va]
		if isFrameworkLibraryURL(libraryURLForCodeRef(r.RefID)) {
			continue
		}
		fir, err := buildFuncIR(r)
		if err != nil {
			return 0, fmt.Errorf("build IR for caller candidate 0x%x: %w", va, err)
		}
		for _, callee := range callTargetsOf(fir) {
			if canonicalVA(callee, entryAliases) == want {
				return va, nil
			}
		}
	}
	return 0, fmt.Errorf("no non-framework function found calling 0x%x", targetVA)
}
