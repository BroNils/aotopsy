package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseInterspersedFlagsAfterPositional(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	out := fs.String("out", "", "")
	maxSteps := fs.Int("max-steps", 0, "")
	quiet := fs.Bool("quiet", false, "")
	if err := parseInterspersed(fs, []string{"--out", "dest", "libapp.so", "--max-steps", "123", "--quiet"}); err != nil {
		t.Fatal(err)
	}
	if *out != "dest" || *maxSteps != 123 || !*quiet {
		t.Fatalf("parsed out=%q maxSteps=%d quiet=%v", *out, *maxSteps, *quiet)
	}
	if fs.NArg() != 1 || fs.Arg(0) != "libapp.so" {
		t.Fatalf("positionals = %q, want [libapp.so]", fs.Args())
	}
}

func TestParseInterspersedPreservesFlagValuesThatLookPositional(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	out := fs.String("out", "", "")
	if err := parseInterspersed(fs, []string{"input.so", "--out", "directory-name"}); err != nil {
		t.Fatal(err)
	}
	if *out != "directory-name" || fs.NArg() != 1 || fs.Arg(0) != "input.so" {
		t.Fatalf("out=%q args=%q", *out, fs.Args())
	}
}

func TestParseInterspersedDoubleDashStopsFlagParsing(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	quiet := fs.Bool("quiet", false, "")
	if err := parseInterspersed(fs, []string{"--", "input.so", "--quiet"}); err != nil {
		t.Fatal(err)
	}
	if *quiet || fs.NArg() != 2 || fs.Arg(1) != "--quiet" {
		t.Fatalf("quiet=%v args=%q", *quiet, fs.Args())
	}
}

func TestParseNoPositionalsRejectsSurplusTokens(t *testing.T) {
	fs := flag.NewFlagSet("flag-only", flag.ContinueOnError)
	_ = fs.Bool("quiet", false, "")
	if err := parseNoPositionals(fs, []string{"--quiet", "surplus"}); err == nil {
		t.Fatal("flag-only parser accepted a positional token")
	}
}

func TestParseHexAddressRejectsMalformedOrZero(t *testing.T) {
	for _, raw := range []string{"", "0", "0x0", "not-hex"} {
		if _, err := parseHexAddress("target", raw); err == nil {
			t.Fatalf("parseHexAddress accepted %q", raw)
		}
	}
	if got, err := parseHexAddress("target", "0x1A2b"); err != nil || got != 0x1a2b {
		t.Fatalf("parseHexAddress got 0x%x, %v", got, err)
	}
}

func TestParseCLIFlagsReturnsUsageErrorInsteadOfExiting(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	_ = fs.Bool("known", false, "")
	err := parseCLIFlags(fs, []string{"--unknown"})
	var usageErr *cliUsageError
	if !errors.As(err, &usageErr) || !strings.Contains(err.Error(), "flag provided but not defined") {
		t.Fatalf("parse error = %T %v, want cliUsageError", err, err)
	}
}

func TestParseCLIFlagsPrintsHelpAndReturnsErrHelp(t *testing.T) {
	fs := flag.NewFlagSet("test-help", flag.ContinueOnError)
	_ = fs.Bool("known", false, "known option")
	var out bytes.Buffer
	fs.SetOutput(&out)
	err := parseCLIFlags(fs, []string{"--help"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help error = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(out.String(), "known option") {
		t.Fatalf("help output missing registered option: %q", out.String())
	}
}

func TestResolvePositionalLibRejectsDirectories(t *testing.T) {
	if got := resolvePositionalLib(t.TempDir()); got != "" {
		t.Fatalf("directory resolved as positional library: %q", got)
	}
	path := filepath.Join(t.TempDir(), "libapp.so")
	if err := os.WriteFile(path, []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolvePositionalLib(path); got == "" {
		t.Fatal("regular file did not resolve as positional library")
	}
}

func TestParseInterspersedDoubleDashPreservesDashPrefixedPositional(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	quiet := fs.Bool("quiet", false, "")
	if err := parseInterspersed(fs, []string{"--quiet", "--", "-weird.so", "--not-a-flag"}); err != nil {
		t.Fatal(err)
	}
	if !*quiet {
		t.Fatal("expected --quiet before -- to be parsed")
	}
	if fs.NArg() != 2 || fs.Arg(0) != "-weird.so" || fs.Arg(1) != "--not-a-flag" {
		t.Fatalf("args = %q, want [-weird.so --not-a-flag]", fs.Args())
	}
}

func TestUsageErrorsMapToExitCode2(t *testing.T) {
	fs := flag.NewFlagSet("flag-only", flag.ContinueOnError)
	_ = fs.Bool("quiet", false, "")
	cases := []struct {
		name string
		err  error
	}{
		{"parseNoPositionals", parseNoPositionals(fs, []string{"--quiet", "extra"})},
		{"requireNonNegativeFlag", requireNonNegativeFlag("max", -1)},
		{"parseHexAddress", func() error { _, err := parseHexAddress("func", "0x0"); return err }()},
		{"cmdCompareBlutter missing args", cmdCompareBlutter([]string{"only-one"})},
		{"cmdImportDarter missing args", cmdImportDarter([]string{"only-one"})},
		{"cmdInspect missing lib", cmdInspect([]string{"--func", "0x1000"})},
		{"cmdInspect both func and find", cmdInspect([]string{"libapp.so", "--func", "0x1000", "--find", "main"})},
		{"cmdInspect negative max", cmdInspect([]string{"libapp.so", "--find", "main", "--max", "-2"})},
		{"cmdInspect gen-frida-out without gen-frida", cmdInspect([]string{"libapp.so", "--func", "0x1000", "--gen-frida-out", "hook.js"})},
		{"cmdInspect gen-frida stdout mixed with decompile", cmdInspect([]string{"libapp.so", "--func", "0x1000", "--decompile", "--gen-frida"})},
		{"cmdExportDart negative workers", cmdExportDart([]string{"libapp.so", "--workers", "-3"})},
		{"cmdExportDart zero workers", cmdExportDart([]string{"libapp.so", "--workers", "0"})},
		{"cmdStrings xref with max-steps", cmdStrings([]string{"--lib", "libapp.so", "--find", "http", "--xref", "--max-steps", "10"})},
	}
	for _, tc := range cases {
		if tc.err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
		if code := commandErrorExitCode(tc.err); code != 2 {
			t.Fatalf("%s: exit code = %d (err=%v), want 2", tc.name, code, tc.err)
		}
	}
}

func TestCompareAndImportCommandsSupportHelp(t *testing.T) {
	if err := cmdCompareBlutter([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("cmdCompareBlutter --help = %v, want flag.ErrHelp", err)
	}
	if err := cmdImportDarter([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("cmdImportDarter --help = %v, want flag.ErrHelp", err)
	}
	if err := cmdInspect([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("cmdInspect --help = %v, want flag.ErrHelp", err)
	}
}
