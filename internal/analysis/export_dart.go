package analysis

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
	"aotopsy/internal/output"
	"aotopsy/internal/strutil"
)

// ExportDartOptions configures a full-codebase Dart synthesis run.
type ExportDartOptions struct {
	LibPath        string
	OpenInput      OpenInputOptions
	OutDir         string
	AppOnly        bool
	FilterSubstr   string
	MaxFuncs       int
	Workers        int
	Fast           bool
	IncludeUnnamed bool
	Strict         bool
}

// ExportDartResult summarizes a completed Dart codebase export.
type ExportDartResult struct {
	Methods int
	Classes int
	Files   int
	OutDir  string
}

type exportWorkItem struct {
	r          cluster.CodeRange
	funcVA     uint64
	funcName   string
	ownerClass string
	methodName string
	libURL     string
	ci         naming.CodeNameInfo
}

// exportWorkResult carries only the compact synthesized MethodDecl rather than
// retaining *decompiler.FuncIR or the raw decompiler.Artifact across every
// function in a large Flutter binary.
type exportWorkResult struct {
	ownerClass string
	decl       decompiler.MethodDecl
	err        error
}

// RunExportDart synthesizes decompiled Dart source files grouped by library and
// class hierarchy into opts.OutDir using a deterministic parallel worker pool.
func RunExportDart(opts ExportDartOptions) (*ExportDartResult, error) {
	if opts.LibPath == "" {
		return nil, fmt.Errorf("--lib <path> (or first positional arg) is required")
	}
	if opts.OutDir == "" {
		opts.OutDir = "decompiled_dart"
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
		if opts.Workers <= 0 {
			opts.Workers = 1
		}
	}

	contains, err := output.ContainsPath(opts.OutDir, opts.LibPath)
	if err != nil {
		return nil, fmt.Errorf("compare export/source paths: %w", err)
	}
	if contains {
		return nil, fmt.Errorf("export-dart output directory %s contains source binary %s", opts.OutDir, opts.LibPath)
	}

	ctx, err := LoadContextWith(opts.LibPath, opts.OpenInput)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ctx.Close() }()
	if ctx.Arch == binfmt.ArchARM32 {
		return nil, ErrARM32DecompileUnsupported
	}

	tx, err := output.BeginDirTransaction(opts.OutDir)
	if err != nil {
		return nil, fmt.Errorf("begin export-dart generation: %w", err)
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

	archLabel := "x86_64"
	if ctx.IsARM64 {
		archLabel = "ARM64"
	}
	cli.Errf("[export-dart] Loaded %s (Dart %s, %s)\n", opts.LibPath, info.Version.DartVersion, archLabel)
	if c := ctx.Container; c != nil && c.Kind != "binary" {
		cli.Errf("[export-dart] Container: %s %s (abi %s)\n", c.Kind, c.InnerPath, c.ABI)
	}
	cli.Errf("[export-dart] Total code entries: %d\n", len(ranges))

	if !opts.Fast {
		ctx.BuildCallSiteEvidence()
	}
	if err := ctx.EnsureDecompileMaps(); err != nil {
		return nil, fmt.Errorf("build decompile maps: %w", err)
	}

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
	libResolver := NewLibraryResolver(result, pl)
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

	var mainURLs []string
	for _, r := range ranges {
		if va, ok := (cluster.CodeImage{CodeVA: codeVA, CodeOff: codeOff}).FuncVA(r); ok && IsMainSymbol(symbolNames[va]) {
			mainURLs = append(mainURLs, codeRefToLibURL[r.RefID])
		}
	}
	rootPkg := RootPackage(mainURLs)

	var items []exportWorkItem
	for _, r := range ranges {
		if opts.MaxFuncs > 0 && len(items) >= opts.MaxFuncs {
			break
		}
		funcVA, ok := cluster.CodeImage{CodeVA: codeVA, CodeOff: codeOff}.FuncVA(r)
		if !ok {
			continue
		}
		funcName := symbolNames[funcVA]
		isUnnamed := funcName == ""
		var ci naming.CodeNameInfo
		if r.RefID >= 0 {
			ci = pl.CodeNames[r.RefID]
		}
		isStub := ctx.StubVAs[funcVA] ||
			ci.IsAllocationStub ||
			strings.HasPrefix(funcName, "stub_") ||
			strings.HasPrefix(funcName, "Stub_") ||
			strings.HasPrefix(funcName, "TypeTestingStub_")
		if isUnnamed || isStub {
			if !opts.IncludeUnnamed {
				continue
			}
			if isUnnamed {
				funcName = fmt.Sprintf("sub_%x", funcVA)
			}
		}
		if opts.FilterSubstr != "" && !strings.Contains(funcName, opts.FilterSubstr) {
			continue
		}
		libURL := codeRefToLibURL[r.RefID]
		if libURL == "" {
			if isStub {
				libURL = "package:_ranges/stubs.dart"
			} else if isUnnamed {
				libURL = "package:_ranges/unnamed.dart"
			} else {
				libURL = "package:app/app.dart"
			}
		}
		if opts.AppOnly && ClassifyLibraryOrigin(libURL, rootPkg) != "app" {
			continue
		}
		ownerClass, methodName := SplitExportOwnerAndMethod(funcName, ci)
		items = append(items, exportWorkItem{
			r:          r,
			funcVA:     funcVA,
			funcName:   funcName,
			ownerClass: ownerClass,
			methodName: methodName,
			libURL:     libURL,
			ci:         ci,
		})
	}

	results := make([]exportWorkResult, len(items))
	numWorkers := opts.Workers
	if numWorkers > len(items) {
		numWorkers = len(items)
	}
	if numWorkers <= 1 {
		for i, it := range items {
			results[i] = decompileExportItem(ctx, it, symbolLookup, poolLookup)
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
					results[i] = decompileExportItem(ctx, items[i], symbolLookup, poolLookup)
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
	failures := FailureLog{Strict: opts.Strict}

	for i, it := range items {
		res := results[i]
		if res.err != nil {
			if ferr := failures.Record(it.funcVA, it.r.RefID, it.funcName, res.err); ferr != nil {
				return nil, ferr
			}
			continue
		}

		lib := getOrCreateLib(it.libURL)
		if res.ownerClass != "" {
			key := classKey{libURL: it.libURL, name: res.ownerClass}
			cDecl, ok := lib.Classes[res.ownerClass]
			if !ok {
				cDecl = &decompiler.ClassDecl{
					Name:       res.ownerClass,
					LibraryURL: it.libURL,
					SuperClass: classSuperByKey[key],
					Fields:     classFieldsByKey[key],
				}
				lib.Classes[res.ownerClass] = cDecl
				exportedClasses[key] = true
			}
			cDecl.Methods = append(cDecl.Methods, res.decl)
		} else {
			lib.TopLevelMethods = append(lib.TopLevelMethods, res.decl)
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
			return nil, fmt.Errorf("writing library %s: %w", fullPath, err)
		}
		totalFiles++
	}
	if ctx.Container != nil && (ctx.Container.Kind != "binary" || len(ctx.Container.Dependencies) > 0 || len(ctx.Container.Assets) > 0) {
		manifest := containerManifest(ctx.Container, archLabel, info.Version.DartVersion)
		if err := output.WriteArtifactFile(stageOutDir, "container.txt", []byte(manifest), 0o644); err != nil {
			return nil, fmt.Errorf("writing container.txt: %w", err)
		}
		if len(ctx.Container.Dependencies) > 0 {
			var db strings.Builder
			for _, dep := range ctx.Container.Dependencies {
				db.WriteString(dep.Name)
				db.WriteByte('\n')
			}
			if err := output.WriteArtifactFile(stageOutDir, "dependencies.txt", []byte(db.String()), 0o644); err != nil {
				return nil, fmt.Errorf("writing dependencies.txt: %w", err)
			}
		}
		if len(ctx.Container.Assets) > 0 {
			var ab strings.Builder
			for _, asset := range ctx.Container.Assets {
				ab.WriteString(asset)
				ab.WriteByte('\n')
			}
			if err := output.WriteArtifactFile(stageOutDir, "assets.txt", []byte(ab.String()), 0o644); err != nil {
				return nil, fmt.Errorf("writing assets.txt: %w", err)
			}
		}
	}
	if err := failures.Finish(stageOutDir, os.Stderr); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("publish export-dart generation: %w", err)
	}
	committed = true

	cli.Errf("[export-dart] Successfully exported %d methods across %d classes into %d .dart files under %s/\n",
		exportedMethods, len(exportedClasses), totalFiles, opts.OutDir)
	return &ExportDartResult{
		Methods: exportedMethods,
		Classes: len(exportedClasses),
		Files:   totalFiles,
		OutDir:  opts.OutDir,
	}, nil
}

// containerManifest renders export-dart's container.txt. The export tree is
// meant to be shared, so the input is recorded by file name only: the full
// path would publish the user's local directory layout.
func containerManifest(c *ContainerMetadata, arch, dartVersion string) string {
	var cb strings.Builder
	fmt.Fprintf(&cb, "kind: %s\n", c.Kind)
	fmt.Fprintf(&cb, "input: %s\n", filepath.Base(c.InputPath))
	if c.InnerPath != "" {
		fmt.Fprintf(&cb, "inner_path: %s\n", c.InnerPath)
	}
	if c.ABI != "" {
		fmt.Fprintf(&cb, "abi: %s\n", c.ABI)
	}
	fmt.Fprintf(&cb, "format: %s\n", c.Format.String())
	fmt.Fprintf(&cb, "arch: %s\n", arch)
	fmt.Fprintf(&cb, "dart_version: %s\n", dartVersion)
	if c.BinarySHA256 != "" {
		fmt.Fprintf(&cb, "binary_sha256: %s\n", c.BinarySHA256)
	}
	fmt.Fprintf(&cb, "dependencies: %d\n", len(c.Dependencies))
	fmt.Fprintf(&cb, "assets: %d\n", len(c.Assets))
	for _, w := range c.MetadataWarnings {
		fmt.Fprintf(&cb, "warning: %s\n", w)
	}
	return cb.String()
}

// decompileExportItem lifts, emits, and extracts a compact MethodDecl inside
// the worker so FuncIR and raw pseudocode strings are discarded immediately
// instead of accumulating across the entire binary.
func decompileExportItem(ctx *AnalysisContext, it exportWorkItem, symbols decompiler.SymbolLookup, pool decompiler.PoolLookup) (out exportWorkResult) {
	defer func() {
		if rec := recover(); rec != nil {
			out.err = fmt.Errorf("panic: %v", rec)
		}
	}()
	fir, err := ctx.FuncIRFor(it.r)
	if err != nil {
		out.err = fmt.Errorf("build IR: %w", err)
		return out
	}
	if fir == nil {
		out.err = fmt.Errorf("build IR: no IR produced")
		return out
	}
	art := decompiler.EmitPseudocode(fir, symbols, pool)
	sanitized := strutil.SanitizeDartBody(art.Source)
	params, typeParams, body := decompiler.ExtractSignatureParts(sanitized)

	rawMethod := it.methodName
	isClosure := strings.Contains(rawMethod, ".") || strings.Contains(rawMethod, "<anonymous closure>") || fir.EnclosingFunction != ""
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
	if len(typeParams) == 0 && len(fir.TypeParamNames) > 0 {
		typeParams = fir.TypeParamNames
	}

	out.ownerClass = ownerClass
	out.decl = decompiler.MethodDecl{
		Name:              methodName,
		ReturnType:        fir.ReturnType,
		TypeParams:        typeParams,
		Parameters:        params,
		IsStatic:          ownerClass != "" && it.ci.IsStatic && !it.ci.IsConstructor,
		IsGetter:          isGetter,
		IsSetter:          isSetter,
		IsAsync:           fir.IsAsync,
		IsAsyncStar:       fir.IsAsyncStar,
		IsSyncStar:        fir.IsSyncStar,
		VA:                it.funcVA,
		PCOffset:          uint64(it.r.PCOffset),
		AlsoNames:         fir.AlsoNames,
		EnclosingFunction: fir.EnclosingFunction,
		Body:              body,
	}
	return out
}

// SplitExportOwnerAndMethod resolves the owning Dart class name (if any) and
// method name from CodeNameInfo metadata plus the disambiguated symbol name,
// handling unnamed/named constructors, closures inside constructors/getters,
// and closures inside top-level functions without inventing phantom classes.
func SplitExportOwnerAndMethod(funcName string, ci naming.CodeNameInfo) (ownerClass, methodName string) {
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
