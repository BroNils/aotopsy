package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"aotopsy/internal/cli"
	"aotopsy/internal/funcdiff"
	"aotopsy/internal/output"
	"aotopsy/internal/query"
)

// cmdSignatures implements:
//
//	aotopsy signatures extract <input> --out <sigs.json> [-j]
//	aotopsy signatures match <target> --sigs <sigs.json> [-j]
func cmdSignatures(args []string) error {
	if len(args) == 0 {
		return usageErrorf("usage: aotopsy signatures (extract <input> --out <sigs.json> | match <target> --sigs <sigs.json>) [-j]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "extract":
		return cmdSignaturesExtract(args[1:])
	case "match":
		return cmdSignaturesMatch(args[1:])
	default:
		// Shorthand: `aotopsy signatures <input> --out <sigs.json>` -> extract.
		if !strings.HasPrefix(sub, "-") {
			return cmdSignaturesExtract(args)
		}
		return usageErrorf("signatures: unknown subcommand %q (want extract or match)", args[0])
	}
}

func cmdSignaturesExtract(args []string) error {
	fs := flag.NewFlagSet("signatures extract", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to reference binary/container (or first positional arg)")
	outPath := fs.String("out", "", "path to write JSON signature DB (default: stdout with -j)")
	abi := bindABIFlag(fs)
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 || *libPath == "" {
		return usageErrorf("usage: aotopsy signatures extract <input> --out <sigs.json> [-j]")
	}
	if *outPath == "" && !*jsonMode {
		return usageErrorf("signatures extract: specify --out <sigs.json> or -j")
	}
	if *outPath != "" {
		same, err := output.SamePath(*libPath, *outPath)
		if err != nil {
			return err
		}
		if same {
			return fmt.Errorf("signatures extract: --out must not overwrite input %s", *libPath)
		}
	}

	db, err := funcdiff.ExtractSignaturesWith(*libPath, abi.openOptions())
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := funcdiff.SaveSignatureDB(*outPath, db); err != nil {
			return err
		}
		if *jsonMode {
			return query.WriteJSON(os.Stdout, map[string]any{
				"out":          *outPath,
				"dart_version": db.DartVersion,
				"arch":         db.Arch,
				"count":        db.Count,
			}, isStdoutTTY())
		}
		cli.Errf("extracted %d signatures (%s, Dart %s) -> %s\n", db.Count, db.Arch, db.DartVersion, *outPath)
		return nil
	}
	return query.WriteJSON(os.Stdout, db, isStdoutTTY())
}

func cmdSignaturesMatch(args []string) error {
	fs := flag.NewFlagSet("signatures match", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to obfuscated/target binary/container (or first positional arg)")
	sigsPath := fs.String("sigs", "", "path to reference signature DB JSON")
	limit := fs.Int("limit", 200, "max matches printed in text mode (0 = unlimited)")
	abi := bindABIFlag(fs)
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("limit", *limit); err != nil {
		return err
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 || *libPath == "" || *sigsPath == "" {
		return usageErrorf("usage: aotopsy signatures match <target> --sigs <sigs.json> [--limit N] [-j]")
	}

	db, err := funcdiff.LoadSignatureDB(*sigsPath)
	if err != nil {
		return err
	}
	rep, err := funcdiff.MatchSignaturesWith(*libPath, db, abi.openOptions())
	if err != nil {
		return err
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, rep, isStdoutTTY())
	}
	fmt.Printf("target: %s (%s, Dart %s)  functions=%d  db=%d  matched=%d  ambiguous=%d\n",
		rep.TargetPath, rep.Arch, rep.DartVersion, rep.TargetCount, rep.DBCount, rep.MatchedCount, rep.AmbiguousCount)
	stages := make([]string, 0, len(rep.ByStage))
	for st := range rep.ByStage {
		stages = append(stages, st)
	}
	sort.Strings(stages)
	for _, st := range stages {
		fmt.Printf("  stage %-22s %d\n", st, rep.ByStage[st])
	}
	shown := rep.Matches
	if *limit > 0 && len(shown) > *limit {
		shown = shown[:*limit]
	}
	for _, m := range shown {
		fmt.Printf("%s  %-22s (%.2f)  %s -> %s\n", m.TargetVA, m.Stage, m.Confidence, m.TargetName, m.MatchedName)
	}
	return nil
}
