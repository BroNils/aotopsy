package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/query"
	"aotopsy/internal/samplecorpus"
)

func TestCommandErrorExitCodes(t *testing.T) {
	if got := commandErrorExitCode(nil); got != 0 {
		t.Fatalf("nil err -> %d, want 0", got)
	}
	if got := commandErrorExitCode(errors.New("generic failure")); got != 1 {
		t.Fatalf("generic err -> %d, want 1", got)
	}
	if got := commandErrorExitCode(usageErrorf("bad flag")); got != 2 {
		t.Fatalf("usage err -> %d, want 2", got)
	}
	if got := commandErrorExitCode(fmt.Errorf("%w: no match", query.ErrNotFound)); got != 3 {
		t.Fatalf("ErrNotFound -> %d, want 3", got)
	}
	if got := commandErrorExitCode(context.Canceled); got != 130 {
		t.Fatalf("context.Canceled -> %d, want 130", got)
	}
}

func TestQueryCommandsCLIContract(t *testing.T) {
	samplePath := samplecorpus.RequireSampleForTest(t, "dart-3.12.2-arm64.so")

	binPath := filepath.Join(t.TempDir(), "aotopsy"+exeSuffix())
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build aotopsy binary: %v\n%s", err, out)
	}

	// 1. classes -j -> compact single-line JSON on non-TTY pipe
	out, err := exec.Command(binPath, "classes", samplePath, "--limit", "5", "-j").Output()
	if err != nil {
		t.Fatalf("classes -j: %v", err)
	}
	if lines := strings.Split(strings.TrimSpace(string(out)), "\n"); len(lines) != 1 {
		t.Fatalf("classes -j non-TTY emitted %d lines, want 1 compact JSON line", len(lines))
	}
	var classes []query.ClassSummary
	if err := json.Unmarshal(out, &classes); err != nil || len(classes) == 0 {
		t.Fatalf("classes -j JSON decode failed: err=%v len=%d", err, len(classes))
	}

	// 2. Not found -> exit code 3 + structured JSON error on stderr
	missCmd := exec.Command(binPath, "classes", samplePath, "--filter", "__no_such_class_9999__", "-j")
	missOut, missErr := missCmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(missErr, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("classes miss exit code = %v, want 3 (out=%s)", missErr, missOut)
	}
	var errEnv struct {
		Error string `json:"error"`
		Code  int    `json:"code"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(missOut))), &errEnv); err != nil || errEnv.Code != 3 {
		t.Fatalf("classes miss stderr = %q, want JSON error with code=3", string(missOut))
	}

	// 3. functions --graph -j
	fnOut, err := exec.Command(binPath, "functions", samplePath, "--filter", "main", "--graph", "--limit", "3", "-j").Output()
	if err != nil {
		t.Fatalf("functions -j: %v", err)
	}
	var fns []query.FunctionSummary
	if err := json.Unmarshal(fnOut, &fns); err != nil || len(fns) == 0 {
		t.Fatalf("functions -j decode failed: err=%v len=%d", err, len(fns))
	}

	// 4. inspect --decompile --xrefs -j
	inspOut, err := exec.Command(binPath, "inspect", samplePath, "--func", fns[0].VA, "--decompile", "--xrefs", "-j").Output()
	if err != nil {
		t.Fatalf("inspect -j: %v", err)
	}
	var insp query.InspectResult
	if err := json.Unmarshal(inspOut, &insp); err != nil || len(insp.Items) != 1 || insp.Items[0].Decompiled == "" {
		t.Fatalf("inspect -j decode failed: err=%v res=%+v", err, insp)
	}

	// 5. symbols --format r2
	r2Out, err := exec.Command(binPath, "symbols", samplePath, "--format", "r2").Output()
	if err != nil || !strings.Contains(string(r2Out), " @ 0x") {
		t.Fatalf("symbols --format r2 failed: err=%v", err)
	}

	// 6. behavior -j
	behOut, err := exec.Command(binPath, "behavior", samplePath, "--limit", "10", "-j").Output()
	if err != nil {
		t.Fatalf("behavior -j: %v", err)
	}
	var beh query.BehaviorResult
	if err := json.Unmarshal(behOut, &beh); err != nil {
		t.Fatalf("behavior -j decode failed: %v", err)
	}

	// 7. inspect --dart -j (strict dart format field populated)
	dartOut, err := exec.Command(binPath, "inspect", samplePath, "--func", fns[0].VA, "--dart", "-j").Output()
	if err != nil {
		t.Fatalf("inspect --dart -j: %v", err)
	}
	var dartInsp query.InspectResult
	if err := json.Unmarshal(dartOut, &dartInsp); err != nil || len(dartInsp.Items) != 1 || dartInsp.Items[0].DartFormatOK == nil {
		t.Fatalf("inspect --dart -j decode failed: err=%v res=%+v", err, dartInsp)
	}

	// 8. Early validation returns exit code 2 + structured JSON error when -j is set
	for _, badArgs := range [][]string{
		{"symbols", samplePath, "--format", "bogus", "-j"},
		{"xrefs", samplePath, "badkind", "foo", "-j"},
		{"functions", samplePath, "--origin", "bad", "-j"},
		{"unknown-subcmd", "-j"},
	} {
		cmd := exec.Command(binPath, badArgs...)
		outBytes, runErr := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("%v exit = %v, want 2 (out=%s)", badArgs, runErr, outBytes)
		}
		var env struct {
			Error string `json:"error"`
			Code  int    `json:"code"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(string(outBytes))), &env); err != nil || env.Code != 2 {
			t.Fatalf("%v stderr = %q, want JSON error code=2", badArgs, string(outBytes))
		}
	}

	// 9. verify -j (G3..G17 byte-exact self-verification)
	verOut, err := exec.Command(binPath, "verify", samplePath, "--max-decompile", "10", "-j").Output()
	if err != nil {
		t.Fatalf("verify -j: %v", err)
	}
	var verRep struct {
		Passed    bool `json:"passed"`
		PassCount int  `json:"pass_count"`
		FailCount int  `json:"fail_count"`
	}
	if err := json.Unmarshal(verOut, &verRep); err != nil || !verRep.Passed || verRep.FailCount != 0 || verRep.PassCount < 14 {
		t.Fatalf("verify -j unexpected report: err=%v rep=%+v", err, verRep)
	}

	// 10. signatures extract + match -j
	sigsFile := filepath.Join(t.TempDir(), "sigs.json")
	sigExtOut, err := exec.Command(binPath, "signatures", "extract", samplePath, "--out", sigsFile, "-j").Output()
	if err != nil {
		t.Fatalf("signatures extract -j: %v", err)
	}
	var sigExt struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(sigExtOut, &sigExt); err != nil || sigExt.Count == 0 {
		t.Fatalf("signatures extract -j unexpected output: err=%v out=%s", err, sigExtOut)
	}
	sigMatchOut, err := exec.Command(binPath, "signatures", "match", samplePath, "--sigs", sigsFile, "-j").Output()
	if err != nil {
		t.Fatalf("signatures match -j: %v", err)
	}
	var sigMatch struct {
		MatchedCount int `json:"matched_count"`
	}
	if err := json.Unmarshal(sigMatchOut, &sigMatch); err != nil || sigMatch.MatchedCount == 0 {
		t.Fatalf("signatures match -j unexpected output: err=%v out=%s", err, sigMatchOut)
	}

	// 11. diff --stages --body -j
	diffOut, err := exec.Command(binPath, "diff", samplePath, samplePath, "--stages", "--top", "10", "-j").Output()
	if err != nil {
		t.Fatalf("diff --stages -j: %v", err)
	}
	var diffRep struct {
		TotalMatched int `json:"total_matched"`
	}
	if err := json.Unmarshal(diffOut, &diffRep); err != nil || diffRep.TotalMatched == 0 {
		t.Fatalf("diff --stages -j unexpected output: err=%v out=%s", err, diffOut)
	}
}
