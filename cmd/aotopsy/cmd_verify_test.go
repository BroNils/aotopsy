package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/verify"
)

func TestVerifyCLIExitCodesWithoutSamples(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.so")
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no input", nil, 2},
		{"two inputs", []string{"a.so", "b.so"}, 2},
		{"unknown flag", []string{"a.so", "--no-such-flag"}, 2},
		{"max-decompile above the cap", []string{missing, "--max-decompile", "5001"}, 2},
		{"unreadable input", []string{missing}, 1},
		{"unreadable input, json", []string{missing, "-j"}, 1},
	}
	for _, c := range cases {
		if got := commandErrorExitCode(cmdVerify(c.args)); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
}

// TestVerifyFailureReportsStructuredError: a failed verification exits 1 and,
// like every other command error, reaches stderr as structured JSON under -j
// (it used to be a silent exit with nothing on stderr).
func TestVerifyFailureReportsStructuredError(t *testing.T) {
	err := verifyOutcome(&verify.Report{Passed: false, FailCount: 2})
	if err == nil || commandErrorExitCode(err) != 1 {
		t.Fatalf("failed report: err=%v exit=%d, want an error with exit 1", err, commandErrorExitCode(err))
	}
	if verifyOutcome(&verify.Report{Passed: true}) != nil {
		t.Fatal("passed report returned an error")
	}

	r, w, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatal(pipeErr)
	}
	saved := os.Stderr
	os.Stderr = w
	emitStructuredCLIError(err, commandErrorExitCode(err), true)
	os.Stderr = saved
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	var got struct {
		Error string `json:"error"`
		Code  int    `json:"code"`
	}
	if jErr := json.Unmarshal(buf.Bytes(), &got); jErr != nil || got.Code != 1 || !strings.Contains(got.Error, "2 gate(s) failed") {
		t.Fatalf("stderr = %q (decode err %v), want {error: ...2 gate(s) failed, code: 1}", buf.String(), jErr)
	}
}

// TestVerifyTextOutputIsSanitized: gate details and evidence carry names from
// the analysed binary, so terminal control sequences must not reach stdout.
func TestVerifyTextOutputIsSanitized(t *testing.T) {
	evil := "a\x1b]0;pwned\x07b\x1b[31mc\u202ed"
	rep := &verify.Report{
		InputPath:   evil,
		DartVersion: evil,
		Gates: []verify.GateResult{{
			ID: "G8", Name: "class_layout_alignment", Status: verify.StatusFail,
			Detail: evil, Evidence: []string{"class " + evil + " misaligned"},
		}},
	}
	var buf bytes.Buffer
	writeVerifyText(&buf, rep)
	out := buf.String()
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Fatalf("text output contains %q:\n%q", bad, out)
		}
	}
	if !strings.Contains(out, "G8") || !strings.Contains(out, "misaligned") {
		t.Fatalf("text output lost content:\n%s", out)
	}
	var usage *cliUsageError
	if errors.As(verifyOutcome(rep), &usage) {
		t.Fatal("a failed report must not be reported as a usage error")
	}
}
