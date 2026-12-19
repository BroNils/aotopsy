package main

import (
	"flag"
	"fmt"
	"os"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cli"
)

// cmdMeta handles "aotopsy meta <libapp.so>" — full pipeline producing flutter_meta.json.
func cmdMeta(args []string) error {
	fs := flag.NewFlagSet("meta", flag.ContinueOnError)
	outDir := fs.String("out", "", "output directory (default: <basename>.aotopsy/)")
	maxSteps := fs.Int("max-steps", 0, "global loop cap")
	all := fs.Bool("all", false, "include all functions in focus list")
	var quiet bool
	fs.BoolVar(&quiet, "quiet", false, "suppress verbose output")
	fs.BoolVar(&quiet, "q", false, "suppress verbose output")
	from := fs.String("from", "", "reuse existing disasm output directory")

	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("max-steps", *maxSteps); err != nil {
		return err
	}

	// If --from is set, skip ELF parse and just regenerate meta.
	if *from != "" {
		if fs.NArg() != 0 {
			return fmt.Errorf("meta --from does not accept a libapp.so positional argument")
		}
		if flagWasSet(fs, "max-steps") {
			return fmt.Errorf("--max-steps cannot be used with --from because snapshot parsing/disassembly is skipped")
		}
		prov, ok, err := analysis.ReadProvenance(*from)
		if err != nil {
			return fmt.Errorf("read --from provenance: %w", err)
		}
		if !ok || prov.Arch != "arm64" {
			return fmt.Errorf("meta --from requires ARM64 analysis provenance")
		}
		if *outDir == "" {
			*outDir = *from
		}
		result, err := analysis.Run(analysis.Opts{
			FromDir: *from,
			OutDir:  *outDir,
			// The meta focus set is read from signal_graph.json, and a --from run
			// without the signal stage deletes every signal-derived artifact of the
			// cloned generation (see runFromExisting). Rebuild signal like the
			// fresh-run branch below does.
			Signal:    true,
			Meta:      analysis.MetaRequired,
			DecompAll: *all,
			Quiet:     quiet,
			Log:       os.Stderr,
		})
		if err != nil {
			return err
		}
		cli.Errf("wrote %s\n", result.MetaPath)
		return nil
	}

	if fs.NArg() != 1 {
		return fmt.Errorf("usage: aotopsy meta <libapp.so> [flags]")
	}

	libPath := fs.Arg(0)
	resolvedLib := resolveInputPath(libPath)
	if resolvedLib == "" {
		return fmt.Errorf("file not found: %s", libPath)
	}
	opened, err := analysis.OpenInput(resolvedLib, analysis.OpenInputOptions{})
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	ef, err := analysis.OpenBinary(opened.BinaryPath)
	if err != nil {
		_ = opened.Close()
		return fmt.Errorf("open input: %w", err)
	}
	isARM64 := ef.IsARM64()
	if err := ef.Close(); err != nil {
		_ = opened.Close()
		return fmt.Errorf("close input: %w", err)
	}
	_ = opened.Close()
	if !isARM64 {
		return fmt.Errorf("meta generation is ARM64-only for now; x86_64 Ghidra/IDA metadata is not implemented")
	}

	if *outDir == "" {
		*outDir = defaultOutDir(libPath)
	}

	result, err := analysis.Run(analysis.Opts{
		LibPath:   resolvedLib,
		OutDir:    *outDir,
		MaxSteps:  *maxSteps,
		Signal:    true,
		Meta:      analysis.MetaRequired,
		DecompAll: *all,
		Quiet:     quiet,
	})
	if err != nil {
		return err
	}

	cli.Errf("wrote %s\n", result.MetaPath)
	return nil
}
