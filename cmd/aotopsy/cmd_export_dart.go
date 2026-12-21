package main

import (
	"flag"
	"runtime"

	"aotopsy/internal/analysis"
)

// cmdExportDart implements "aotopsy export-dart [<libapp.so> [out-dir]] [flags]":
// synthesizes the full decompiled project into organized, idiomatic .dart files
// grouped by class, library, and package hierarchy.
func cmdExportDart(args []string) error {
	fs := flag.NewFlagSet("export-dart", flag.ContinueOnError)
	libapp := fs.String("lib", "", "path to libapp.so (ARM64 or x86_64)")
	outDir := fs.String("out", "", "output directory for synthesized Dart source files")
	appOnly := fs.Bool("app-only", false, "export only user app code (skip dart:* and package:flutter* libraries)")
	filterSubstr := fs.String("filter", "", "filter to classes or methods matching this substring")
	maxFuncs := fs.Int("max", 0, "max methods/functions to decompile (0 = unlimited)")
	workers := fs.Int("workers", runtime.GOMAXPROCS(0), "parallel decompilation workers (1 = sequential)")
	fast := fs.Bool("fast", false, "skip whole-binary call-site arity aggregation for faster export on huge binaries")
	includeUnnamed := fs.Bool("include-unnamed", false, "also export unnamed/discarded code ranges and stubs into _ranges/ files (full coverage on --obfuscate builds)")
	strict := fs.Bool("strict", false, "abort on the first function that cannot be decompiled (default: skip it and list it in "+analysis.DecompileFailuresFile+")")
	abi := bindABIFlag(fs)

	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("max", *maxFuncs); err != nil {
		return err
	}
	if *workers <= 0 {
		return usageErrorf("--workers must be >= 1")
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
		return usageErrorf("unexpected positional arguments: %v", posArgs[consumed:])
	}
	if *libapp == "" {
		return usageErrorf("--lib <path> (or first positional arg) is required")
	}

	_, err := analysis.RunExportDart(analysis.ExportDartOptions{
		LibPath:        *libapp,
		OpenInput:      abi.openOptions(),
		OutDir:         *outDir,
		AppOnly:        *appOnly,
		FilterSubstr:   *filterSubstr,
		MaxFuncs:       *maxFuncs,
		Workers:        *workers,
		Fast:           *fast,
		IncludeUnnamed: *includeUnnamed,
		Strict:         *strict,
	})
	return err
}
