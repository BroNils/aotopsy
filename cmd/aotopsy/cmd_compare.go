package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"aotopsy/internal/decompiler/compare"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/output"
	"aotopsy/internal/snapshot"
)

// cmdCompareBlutter compares aotopsy output against blutter output.
// Usage: aotopsy compare-blutter [--out <path>] <blutter_dir> <aotopsy_dir>
func cmdCompareBlutter(args []string) error {
	fs := flag.NewFlagSet("compare-blutter", flag.ContinueOnError)
	outPath := fs.String("out", "", "path for JSON comparison report (default: <aotopsy_dir>/blutter_comparison.json)")
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return usageErrorf("usage: aotopsy compare-blutter [--out <path>] <blutter_dir> <aotopsy_dir>")
	}
	blutterDir := fs.Arg(0)
	aotopsyDir := fs.Arg(1)

	result, err := compare.CompareBlutter(blutterDir, aotopsyDir)
	if err != nil {
		return fmt.Errorf("compare: %w", err)
	}
	fmt.Print(result.Summary())

	// Write full report as JSON.
	reportPath := *outPath
	if reportPath == "" {
		reportPath = filepath.Join(aotopsyDir, "blutter_comparison.json")
	}
	for _, protected := range []string{
		blutterDir,
		aotopsyDir,
		filepath.Join(aotopsyDir, "functions.jsonl"),
		filepath.Join(aotopsyDir, "classes.jsonl"),
		filepath.Join(blutterDir, "objs.txt"),
		filepath.Join(blutterDir, "pp.txt"),
	} {
		same, err := output.SamePath(reportPath, protected)
		if err != nil {
			return fmt.Errorf("compare report path: %w", err)
		}
		if same {
			return usageErrorf("compare-blutter --out must not overwrite input path %s", protected)
		}
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	data = append(data, '\n')
	if err := output.WriteFileAtomic(reportPath, data, 0o644); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	fmt.Printf("\nFull report: %s\n", reportPath)
	return nil
}

// cmdImportDarter imports darter output for older Dart versions.
// Usage: aotopsy import-darter <darter.json> <output.r2>
func cmdImportDarter(args []string) error {
	fs := flag.NewFlagSet("import-darter", flag.ContinueOnError)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return usageErrorf("usage: aotopsy import-darter <darter.json> <output.r2>")
	}
	darterPath := fs.Arg(0)
	outputPath := fs.Arg(1)
	same, err := output.SamePath(darterPath, outputPath)
	if err != nil {
		return fmt.Errorf("compare darter input/output paths: %w", err)
	}
	if same {
		return fmt.Errorf("import-darter output must not replace its input JSON")
	}
	const maxDarterImportBytes = int64(64 << 20)
	snap, err := jsonutil.ReadJSONFile[compare.DarterSnapshot](darterPath, maxDarterImportBytes)
	if err != nil {
		return fmt.Errorf("parse darter JSON: %w", err)
	}
	if strings.TrimSpace(snap.DartVersion) == "" || strings.TrimSpace(snap.Arch) == "" {
		return fmt.Errorf("parse darter JSON: missing DartVersion or Arch")
	}
	fmt.Printf("Darter snapshot: %s %s, %d functions, %d classes, %d strings\n",
		snap.DartVersion, snap.Arch,
		len(snap.Functions), len(snap.Classes), len(snap.Strings))

	// Coverage notes
	supported := snapshot.SupportedVersions()
	for _, v := range supported {
		if v == snap.DartVersion {
			fmt.Printf("Note: aotopsy analyses Dart %s natively; running it on the\n"+
				"      libapp.so directly recovers more than this import can.\n", v)
			break
		}
	}
	if only := compare.DarterVersionSupport(supported); len(only) > 0 {
		fmt.Printf("Darter-only coverage (%d versions): %s\n",
			len(only), strings.Join(only, ", "))
	}
	r2 := compare.ImportDarter(&snap)
	if err := r2.Write(outputPath); err != nil {
		return fmt.Errorf("write r2 script: %w", err)
	}
	fmt.Printf("R2 script written to %s (%d lines)\n", outputPath, len(r2.Lines))
	return nil
}
