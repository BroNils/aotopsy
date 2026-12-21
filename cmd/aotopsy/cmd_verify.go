package main

import (
	"flag"
	"fmt"
	"os"

	"aotopsy/internal/query"
	"aotopsy/internal/verify"
)

// cmdVerify implements "aotopsy verify <input> [--strict] [--max-decompile N] [-j]".
func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	strict := fs.Bool("strict", false, "fail on any parser diagnostic in addition to structural/semantic gates")
	maxDecomp := fs.Int("max-decompile", 50, "max functions sampled by G16/G17 CFG & determinism gates (0 or negative to skip)")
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
		return usageErrorf("usage: aotopsy verify <input> [--strict] [--max-decompile N] [-j]")
	}

	effectiveMax := *maxDecomp
	if effectiveMax <= 0 {
		effectiveMax = -1
	}
	rep, err := verify.VerifyFile(*libPath, verify.Options{
		Strict:       *strict,
		MaxDecompile: effectiveMax,
		OpenInput:    abi.openOptions(),
	})
	if err != nil {
		return err
	}
	if *jsonMode {
		if err := query.WriteJSON(os.Stdout, rep, isStdoutTTY()); err != nil {
			return err
		}
		if !rep.Passed {
			return &silentExitError{code: 1, msg: fmt.Sprintf("verification failed: %d gate(s) failed", rep.FailCount)}
		}
		return nil
	}
	fmt.Printf("aotopsy verify: %s (Dart %s, %s, %s)\n", rep.InputPath, rep.DartVersion, rep.Arch, rep.Format)
	if rep.ContainerKind != "" {
		fmt.Printf("  container: %s %s (abi %s)\n", rep.ContainerKind, rep.ContainerInner, rep.ContainerABI)
	}
	for _, g := range rep.Gates {
		fmt.Printf("  %-4s [%-4s] %-34s %s\n", g.ID, g.Status, g.Name, g.Detail)
		for _, ev := range g.Evidence {
			fmt.Printf("              ! %s\n", ev)
		}
	}
	fmt.Printf("summary: pass=%d fail=%d skip=%d\n", rep.PassCount, rep.FailCount, rep.SkipCount)
	if !rep.Passed {
		return fmt.Errorf("verification failed: %d gate(s) failed", rep.FailCount)
	}
	return nil
}
