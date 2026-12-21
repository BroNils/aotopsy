package main

import (
	"path/filepath"
	"testing"
)

// --body-limit only means something with --body; accepting it alone hid a
// mistyped command behind a plain staged diff.
func TestDiffBodyLimitRequiresBody(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.so")
	err := cmdDiff([]string{missing, missing, "--stages", "--body-limit", "5"})
	if got := commandErrorExitCode(err); got != 2 {
		t.Fatalf("--body-limit without --body: exit %d (%v), want 2", got, err)
	}
	err = cmdDiff([]string{missing, missing, "--body", "--body-limit", "5"})
	if got := commandErrorExitCode(err); got == 2 {
		t.Fatalf("--body --body-limit rejected as usage error: %v", err)
	}
}
