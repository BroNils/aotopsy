package main

import (
	"bytes"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
)

// A diagnostic the pipeline recorded (here `run --decompile` on ARM32, which
// skips the decompile step) is repeated in the summary: the stage warning
// scrolls away above the summary, and the summary is what a run ends on.
func TestRunSummaryListsDiagnostics(t *testing.T) {
	skipped := "decompile: skipped -- " + analysis.ErrARM32DecompileUnsupported.Error()
	var out bytes.Buffer
	writeSummary(&out, &analysis.Result{
		OutDir: t.TempDir(),
		Arch:   "arm32",
		Diags:  []string{skipped, "isolate cluster diagnostic: bad\nFORGED"},
	})
	got := out.String()
	summary, _, _ := strings.Cut(got, "\nnext\n")
	if !strings.Contains(summary, "diagnostics: 2") || !strings.Contains(summary, "warning: "+skipped) {
		t.Fatalf("summary does not list the pipeline diagnostics:\n%s", got)
	}
	if strings.Contains(got, "\nFORGED") {
		t.Fatalf("diagnostic text broke the summary layout: %q", got)
	}

	out.Reset()
	writeSummary(&out, &analysis.Result{OutDir: t.TempDir(), Arch: "arm64"})
	if strings.Contains(out.String(), "diagnostics") || strings.Contains(out.String(), "warning:") {
		t.Fatalf("summary without diagnostics printed a diagnostics section:\n%s", out.String())
	}
}
