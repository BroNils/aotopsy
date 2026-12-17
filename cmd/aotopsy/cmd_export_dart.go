package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
	"aotopsy/internal/output"
	"aotopsy/internal/strutil"
)

// cmdExportDart implements "aotopsy export-dart --lib <libapp.so> --out <dir>":
// Synthesizes the full decompiled project into organized, idiomatic .dart files
// grouped by class, library, and package hierarchy, using a deterministic
// parallel worker pool.
func cmdExportDart(args []string) error {
	fs := flag.NewFlagSet("export-dart", flag.ContinueOnError)
	libapp := fs.String("lib", "", "path to libapp.so (ARM64 or x86_64)")
	outDir := fs.String("out", "", "output directory for synthesized Dart source files")
	appOnly := fs.Bool("app-only", false, "export only user app code (skip dart:* and package:flutter* libraries)")
	filterSubstr := fs.String("filter", "", "filter to classes or methods matching this substring")
	maxFuncs := fs.Int("max", 0, "max methods/functions to decompile (0 = unlimited)")
	workers := fs.Int("workers", runtime.GOMAXPROCS(0), "parallel decompilation workers (1 = sequential)")
	fast := fs.Bool("fast", false, "skip whole-binary call-site arity aggregation for faster export on huge binaries")
	strict := fs.Bool("strict", false, "abort on the first function that cannot be decompiled (default: skip it and list it in "+analysis.DecompileFailuresFile+")")

	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("max", *maxFuncs); err != nil {
		return err
	}
	if *workers <= 0 {
		*workers = 1
	}

	posArgs := fs.Args()
	consumed := 0
	if *libapp == "" && consumed < len(posArgs) {
		*libapp = posArgs[consumed]
		consumed++
	}
	if *outDir == "" && consumed < len(posArgs) {
		*outDir = posArgs[consumed]
		consumed++
	}
	if consumed != len(posArgs) {
		return fmt.Errorf("unexpected positional arguments: %v", posArgs[consumed:])
	}

	if *libapp == "" {
		return fmt.Errorf("--lib <path> (or first positional arg) is required")
	}
	if *outDir == "" {
		*outDir = "decompiled_dart"
	}

	contains, err := output.ContainsPath(*outDir, *libapp)
	if err != nil {
		return fmt.Errorf("compare export/source paths: %w", err)
	}
	if contains {
		return fmt.Errorf("export-dart output directory %s contains source binary %s", *outDir, *libapp)
	}

	ctx, err := analysis.LoadContext(*libapp)
	if err != nil {
		return err
	}
	defer func() { _ = ctx.Close() }()
	tx, err := output.BeginDirTransaction(*outDir)
	if err != nil {
		return fmt.Errorf("begin export-dart generation: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			tx.Abort()
		}
	}()
	stageOutDir := tx.StageDir()

	result := ctx.Result
	pl := ctx.Pool
	info := ctx.Info
	ranges := ctx.Ranges
	codeOff := ctx.CodeOff
	codeVA := ctx.CodeVA
	symbolNames := ctx.SymbolNames

	fmt.Printf("[export-dart] Loaded %s (Dart %s, %s)\n", *libapp, info.Version.DartVersion, map[bool]string{true: "ARM64", false: "x86_64"}[ctx.IsARM64])
	fmt.Printf("[export-dart] Total code entries: %d\n", len(ranges))

	if !*fast {
		ctx.BuildCallSiteEvidence()
	}
	if err := ctx.EnsureDecompileMaps(); err != nil {
		return fmt.Errorf("build decompile maps: %w", err)
	}

	// Library-URL and class metadata mapping (fields, superclass).
	ctEarly := info.Version.CIDs
	firstEntryWithCode := -1
	if ctx.InstrTable != nil {
		firstEntryWithCode = int(ctx.InstrTable.FirstEntryWithCode)
	}
	paramTypeByCodeIndex := naming.CodeIndexToFunc(result, ctEarly, info.Version.CodeIndexOneBased, firstEntryWithCode)
	effectiveOwnerClassRef := func(funcObj *cluster.NamedObject) int {
		effectiveClass := funcObj.OwnerRefID
		if ctEarly != nil && ctEarly.PatchClass != 0 {
			if owner, ok := pl.RefToNamed[effectiveClass]; ok && owner.CID == ctEarly.PatchClass {
				effectiveClass = owner.OwnerRefID
			}
		}
		return effectiveClass
	}
	libResolver := analysis.NewLibraryResolver(result, pl)
	codeRefToLibURL := make(map[int]string, len(result.Codes))
	for _, ce := range result.Codes {
		owner, ok := naming.ResolveCodeOwner(ce, pl.RefToNamed, paramTypeByCodeIndex, ctEarly)
		if !ok || owner == nil {
			continue
		}
		if url := libResolver.LibraryURLForClassRef(effectiveOwnerClassRef(owner)); url != "" {
			codeRefToLibURL[ce.RefID] = url
		}
	}

	// Build library-qualified superclass and direct-field lookups from snapshot
	// metadata so same-named classes in different libraries never collide and
	// private superclass names (`_Base@123`) sanitize identically on both sides.
	type classKey struct {
		libURL string
		name   string
	}
	classByID := make(map[int32]*cluster.ClassInfo, len(result.Classes))
	for i := range result.Classes {
		classByID[result.Classes[i].ClassID] = &result.Classes[i]
	}
	typeByRef := make(map[int]*cluster.TypeInfo, len(result.Types))
	for i := range result.Types {
		typeByRef[result.Types[i].RefID] = &result.Types[i]
	}
	var wordSize int32 = 8
	if info.Version.CompressedPointers {
		wordSize = 4
	}
	directFieldsByClassRef := make(map[int][]decompiler.FieldDecl)
	for _, fi := range result.Fields {
		if fi.OwnerRefID <= 0 || fi.HostOffset < 0 || fi.NameRefID < 0 {
			continue
		}
		wordOff, ok := result.MintValues[int(fi.HostOffset)]
		if !ok {
			continue
		}
		fname, ok := pl.StringForRef(fi.NameRefID)
		if !ok || fname == "" {
			continue
		}
		effOwner := libResolver.EffectiveClassRef(fi.OwnerRefID)
		directFieldsByClassRef[effOwner] = append(directFieldsByClassRef[effOwner], decompiler.FieldDecl{
			Name:       strutil.SanitizeDartIdent(fname),
			ByteOffset: int32(wordOff) * wordSize,
		})
	}
	classSuperByKey := make(map[classKey]string, len(result.Classes))
	classFieldsByKey := make(map[classKey][]decompiler.FieldDecl, len(result.Classes))
	for _, ci := range result.Classes {
		if ci.NameRefID < 0 {
			continue
		}
		cname, ok := pl.StringForRef(ci.NameRefID)
		if !ok || cname == "" {
			continue
		}
		libURL := libResolver.LibraryURLForClassRef(ci.RefID)
		if libURL == "" {
			libURL = "package:app/app.dart"
		}
		key := classKey{libURL: libURL, name: strutil.SanitizeDartIdent(cname)}
		if ci.SuperTypeRefID > cluster.RefNull {
			superName := ""
			if ti, ok := typeByRef[ci.SuperTypeRefID]; ok {
				if superCI, ok := classByID[ti.ClassID]; ok && superCI.NameRefID >= 0 {
					superName, _ = pl.StringForRef(superCI.NameRefID)
				}
			}
			if superName == "" {
				if sn := pl.ExactTypeName(ci.SuperTypeRefID); sn != "" && sn != "?" {
					if lt := strings.IndexByte(sn, '<'); lt >= 0 {
						sn = sn[:lt]
					}
					superName = sn
				}
			}
			if superName != "" {
				classSuperByKey[key] = strutil.SanitizeDartIdent(superName)
			}
		}
		if fields := directFieldsByClassRef[ci.RefID]; len(fields) > 0 && len(classFieldsByKey[key]) == 0 {
			classFieldsByKey[key] = fields
		}
	}

	symbolLookup := func(va uint64) (string, bool) {
		s, ok := ctx.SymbolLookup(va)
		return s, ok && s != ""
	}
	poolLookup := func(offset int) (string, bool) {
		if ctx.PoolDisplay != nil {
			if str, ok := ctx.PoolDisplay[offset]; ok {
				return str, true
			}
		}
		return "", false
	}

	type workItem struct {
		r          cluster.CodeRange
		funcVA     uint64
		funcName   string
		ownerClass string
		methodName string
		libURL     string
		ci         naming.CodeNameInfo
	}
	var items []workItem
	for _, r := range ranges {
		if *maxFuncs > 0 && len(items) >= *maxFuncs {
			break
		}
		funcVA, ok := cluster.CodeImage{CodeVA: codeVA, CodeOff: codeOff}.FuncVA(r)
		if !ok {
			continue
		}
		funcName := symbolNames[funcVA]
		if funcName == "" || ctx.StubVAs[funcVA] || strings.HasPrefix(funcName, "stub_") || strings.HasPrefix(funcName, "Stub_") {
			continue
		}
		if *filterSubstr != "" && !strings.Contains(funcName, *filterSubstr) {
			continue
		}
		libURL := codeRefToLibURL[r.RefID]
		if libURL == "" {
			libURL = "package:app/app.dart"
		}
		if *appOnly && analysis.IsFrameworkLibraryURL(libURL) {
			continue
		}
		var ci naming.CodeNameInfo
		if r.RefID >= 0 {
			ci = pl.CodeNames[r.RefID]
		}
		ownerClass, methodName := splitExportOwnerAndMethod(funcName, ci)
		items = append(items, workItem{
			r:          r,
			funcVA:     funcVA,
			funcName:   funcName,
			ownerClass: ownerClass,
			methodName: methodName,
			libURL:     libURL,
			ci:         ci,
		})
	}

	type workResult struct {
		fir *decompiler.FuncIR
		art decompiler.Artifact
		err error
	}
	results := make([]workResult, len(items))
	numWorkers := *workers
	if numWorkers > len(items) {
		numWorkers = len(items)
	}
	if numWorkers <= 1 {
		for i, it := range items {
			results[i] = decompileExportItem(ctx, it.r, symbolLookup, poolLookup)
		}
	} else {
		jobs := make(chan int, len(items))
		for i := range items {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		wg.Add(numWorkers)
		for w := 0; w < numWorkers; w++ {
			go func() {
				defer wg.Done()
				for i := range jobs {
					results[i] = decompileExportItem(ctx, items[i].r, symbolLookup, poolLookup)
				}
			}()
		}
		wg.Wait()
	}

	libraries := make(map[string]*decompiler.LibraryDecl)
	getOrCreateLib := func(url string) *decompiler.LibraryDecl {
		if url == "" {
			url = "package:app/main.dart"
		}
		if lib, ok := libraries[url]; ok {
			return lib
		}
		lib := decompiler.NewLibraryDecl(url)
		libraries[url] = lib
		return lib
	}

	exportedMethods := 0
	exportedClasses := make(map[classKey]bool)
	failures := analysis.FailureLog{Strict: *strict}

	for i, it := range items {
		res := results[i]
		if res.err != nil {
			if ferr := failures.Record(it.funcVA, it.r.RefID, it.funcName, res.err); ferr != nil {
				return ferr
			}
			continue
		}
		sanitized := strutil.SanitizeDartBody(res.art.Source)
		params, typeParams, body := decompiler.ExtractSignatureParts(sanitized)

		rawMethod := it.methodName
		isClosure := strings.Contains(rawMethod, ".") || strings.Contains(rawMethod, "<anonymous closure>") || res.fir.EnclosingFunction != ""
		isGetter := !it.ci.IsConstructor && !isClosure && strings.HasPrefix(rawMethod, "get:")
		isSetter := !it.ci.IsConstructor && !isClosure && strings.HasPrefix(rawMethod, "set:")
		if isGetter {
			rawMethod = strings.TrimPrefix(rawMethod, "get:")
		} else if isSetter {
			rawMethod = strings.TrimPrefix(rawMethod, "set:")
		}
		methodName := strutil.SanitizeDartIdent(rawMethod)
		ownerClass := ""
		if it.ownerClass != "" {
			ownerClass = strutil.SanitizeDartIdent(it.ownerClass)
		}
		if len(typeParams) == 0 && len(res.fir.TypeParamNames) > 0 {
			typeParams = res.fir.TypeParamNames
		}

		lib := getOrCreateLib(it.libURL)
		mDecl := decompiler.MethodDecl{
			Name:              methodName,
			ReturnType:        res.fir.ReturnType,
			TypeParams:        typeParams,
			Parameters:        params,
			IsStatic:          ownerClass != "" && it.ci.IsStatic && !it.ci.IsConstructor,
			IsGetter:          isGetter,
			IsSetter:          isSetter,
			IsAsync:           res.fir.IsAsync,
			IsAsyncStar:       res.fir.IsAsyncStar,
			IsSyncStar:        res.fir.IsSyncStar,
			VA:                it.funcVA,
			PCOffset:          uint64(it.r.PCOffset),
			AlsoNames:         res.fir.AlsoNames,
			EnclosingFunction: res.fir.EnclosingFunction,
			Body:              body,
		}

		if ownerClass != "" {
			key := classKey{libURL: it.libURL, name: ownerClass}
			cDecl, ok := lib.Classes[ownerClass]
			if !ok {
				cDecl = &decompiler.ClassDecl{
					Name:       ownerClass,
					LibraryURL: it.libURL,
					SuperClass: classSuperByKey[key],
					Fields:     classFieldsByKey[key],
				}
				lib.Classes[ownerClass] = cDecl
				exportedClasses[key] = true
			}
			cDecl.Methods = append(cDecl.Methods, mDecl)
		} else {
			lib.TopLevelMethods = append(lib.TopLevelMethods, mDecl)
		}
		exportedMethods++
	}

	urls := make([]string, 0, len(libraries))
	for url := range libraries {
		urls = append(urls, url)
	}
	sort.Strings(urls)

	totalFiles := 0
	for _, url := range urls {
		lib := libraries[url]
		if len(lib.Classes) == 0 && len(lib.TopLevelMethods) == 0 && len(lib.TopLevelFields) == 0 {
			continue
		}
		relPath := strutil.SanitizeLibraryPath(url)
		fullPath := filepath.Join(stageOutDir, relPath)

		content := decompiler.SynthesizeLibrary(lib)
		if err := output.WriteArtifactFile(stageOutDir, filepath.ToSlash(relPath), []byte(content), 0o644); err != nil {
			return fmt.Errorf("writing library %s: %w", fullPath, err)
		}
		totalFiles++
	}
	if err := failures.Finish(stageOutDir, os.Stderr); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("publish export-dart generation: %w", err)
	}
	committed = true

	fmt.Printf("[export-dart] Successfully exported %d methods across %d classes into %d .dart files under %s/\n",
		exportedMethods, len(exportedClasses), totalFiles, *outDir)
	return nil
}

func decompileExportItem(ctx *analysis.AnalysisContext, r cluster.CodeRange, symbols decompiler.SymbolLookup, pool decompiler.PoolLookup) (out struct {
	fir *decompiler.FuncIR
	art decompiler.Artifact
	err error
}) {
	defer func() {
		if rec := recover(); rec != nil {
			out.err = fmt.Errorf("panic: %v", rec)
		}
	}()
	fir, err := ctx.FuncIRFor(r)
	if err != nil {
		out.err = fmt.Errorf("build IR: %w", err)
		return out
	}
	if fir == nil {
		out.err = fmt.Errorf("build IR: no IR produced")
		return out
	}
	out.fir = fir
	out.art = decompiler.EmitPseudocode(fir, symbols, pool)
	return out
}

// splitExportOwnerAndMethod resolves the owning Dart class name (if any) and
// method name from CodeNameInfo metadata plus the disambiguated symbol name,
// handling unnamed/named constructors, closures inside constructors/getters,
// and closures inside top-level functions without inventing phantom classes.
func splitExportOwnerAndMethod(funcName string, ci naming.CodeNameInfo) (ownerClass, methodName string) {
	if ci.OwnerName != "" {
		trimmed := strings.TrimPrefix(funcName, "new ")
		if strings.HasPrefix(trimmed, ci.OwnerName+".") {
			return ci.OwnerName, trimmed[len(ci.OwnerName)+1:]
		}
		if strings.HasPrefix(trimmed, ci.OwnerName) {
			return ci.OwnerName, trimmed
		}
		if ci.FuncName != "" {
			return ci.OwnerName, ci.FuncName
		}
		return ci.OwnerName, trimmed
	}
	if ci.FuncName != "" {
		// CodeNameInfo explicitly reports no owning class (top-level function
		// or closure nested inside one such as `main.<anonymous closure>`).
		return "", funcName
	}
	trimmed := strings.TrimPrefix(funcName, "new ")
	if strings.Contains(trimmed, ".<anonymous closure>") {
		return "", funcName
	}
	if idx := strings.IndexByte(trimmed, '.'); idx > 0 {
		return trimmed[:idx], trimmed[idx+1:]
	}
	return "", funcName
}
