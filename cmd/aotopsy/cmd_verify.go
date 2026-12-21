package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"aotopsy/internal/cli"
	"aotopsy/internal/query"
	"aotopsy/internal/verify"
)

// maxDecompileLimit bounds --max-decompile. G16/G17 lift, emit and verify each
// sampled function single-threaded (and re-emit the first ten), so the cost is
// time, not memory; 5000 is ten times `_debug decompile-native`'s default --max
// and keeps an accidental "all functions" request on a large app from running
// for hours.
const maxDecompileLimit = 5000

// cmdVerify implements "aotopsy verify <input> [--strict] [--max-decompile N] [-j]".
func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	strict := fs.Bool("strict", false, "fail on any parser diagnostic, and fail every gate that skipped for lack of data (a gate skipped by a negative --max-decompile stays skipped)")
	maxDecomp := fs.Int("max-decompile", 50, fmt.Sprintf("functions sampled by the G16/G17 decompiler gates (0 = default 50, negative skips both, at most %d)", maxDecompileLimit))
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
	if *maxDecomp > maxDecompileLimit {
		return usageErrorf("--max-decompile %d exceeds the limit of %d", *maxDecomp, maxDecompileLimit)
	}

	rep, err := verify.VerifyFile(*libPath, verify.Options{
		Strict:       *strict,
		MaxDecompile: *maxDecomp,
		OpenInput:    abi.openOptions(),
	})
	if err != nil {
		return err
	}
	if *jsonMode {
		if err := query.WriteJSON(os.Stdout, rep, isStdoutTTY()); err != nil {
			return err
		}
	} else {
		writeVerifyText(os.Stdout, rep)
	}
	return verifyOutcome(rep)
}

// verifyOutcome turns a failed report into an ordinary command error: exit 1,
// with the structured JSON error on stderr under -j like every other failure.
func verifyOutcome(rep *verify.Report) error {
	if rep.Passed {
		return nil
	}
	return fmt.Errorf("verification failed: %d gate(s) failed", rep.FailCount)
}

// writeVerifyText renders the report for a terminal. Paths, versions, gate
// details and evidence carry text from the analysed binary, so each line goes
// through cli.SafeLine.
func writeVerifyText(w io.Writer, rep *verify.Report) {
	_, _ = fmt.Fprintln(w, cli.SafeLine(fmt.Sprintf("aotopsy verify: %s (Dart %s, %s, %s)", rep.InputPath, rep.DartVersion, rep.Arch, rep.Format)))
	if rep.ContainerKind != "" {
		_, _ = fmt.Fprintln(w, cli.SafeLine(fmt.Sprintf("  container: %s %s (abi %s)", rep.ContainerKind, rep.ContainerInner, rep.ContainerABI)))
	}
	for _, g := range rep.Gates {
		_, _ = fmt.Fprintln(w, cli.SafeLine(fmt.Sprintf("  %-4s [%-4s] %-34s %s", g.ID, g.Status, g.Name, g.Detail)))
		for _, ev := range g.Evidence {
			_, _ = fmt.Fprintln(w, "              ! "+cli.SafeLine(ev))
		}
	}
	_, _ = fmt.Fprintf(w, "summary: pass=%d fail=%d skip=%d\n", rep.PassCount, rep.FailCount, rep.SkipCount)
}
