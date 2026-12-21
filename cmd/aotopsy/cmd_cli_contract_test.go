package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"aotopsy/internal/query"
)

// The tests in this file drive the built binary through the agent-facing
// contract (exit codes, structured stderr errors) using only inputs that need
// no corpus, so they run on every CI runner.

var cliBin struct {
	once sync.Once
	dir  string
	path string
	err  error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if cliBin.dir != "" {
		_ = os.RemoveAll(cliBin.dir)
	}
	os.Exit(code)
}

func aotopsyBinary(t *testing.T) string {
	t.Helper()
	cliBin.once.Do(func() {
		cliBin.dir, cliBin.err = os.MkdirTemp("", "aotopsy-cli-test-")
		if cliBin.err != nil {
			return
		}
		// exec.Command finds a Windows binary only by its .exe name.
		cliBin.path = filepath.Join(cliBin.dir, "aotopsy"+exeSuffix())
		if out, err := exec.Command("go", "build", "-o", cliBin.path, ".").CombinedOutput(); err != nil {
			cliBin.err = errors.New(err.Error() + "\n" + string(out))
		}
	})
	if cliBin.err != nil {
		t.Fatalf("build aotopsy: %v", cliBin.err)
	}
	return cliBin.path
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// runCLI returns the exit code, stdout and stderr of one invocation.
func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(aotopsyBinary(t), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	return code, stdout.String(), stderr.String()
}

type cliErrorEnvelope struct {
	Error string `json:"error"`
	Code  int    `json:"code"`
}

func decodeEnvelope(t *testing.T, args []string, stderr string) cliErrorEnvelope {
	t.Helper()
	var env cliErrorEnvelope
	if err := json.Unmarshal([]byte(strings.TrimSpace(stderr)), &env); err != nil {
		t.Fatalf("%v: stderr %q is not a JSON error envelope: %v", args, stderr, err)
	}
	return env
}

// D-A-11: usage errors are exit 2 whether or not -j was passed.
func TestCLIUsageErrorsExitTwo(t *testing.T) {
	dummy := filepath.Join(t.TempDir(), "app.so")
	if err := os.WriteFile(dummy, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		nil,
		{"unknown-subcmd"},
		{"unknown-subcmd", "-j"},
		{"classes", dummy, "--limit", "-1"},
		{"symbols", dummy, "--format", "bogus"},
		{"xrefs", dummy, "badkind", "foo"},
		{"functions", dummy, "--origin", "bad"},
		{"constants", dummy, "--kind", "bad"},
		{"behavior", dummy, "--category", "bogus"},
		{"behavior", dummy, "--category", "netwrok", "-j"},
		{"serve"},
	} {
		code, _, stderr := runCLI(t, args...)
		if code != 2 {
			t.Errorf("%v exit = %d, want 2 (stderr=%q)", args, code, stderr)
		}
		if hasJSONFlag(args) {
			if env := decodeEnvelope(t, args, stderr); env.Code != 2 || env.Error == "" {
				t.Errorf("%v envelope = %+v, want code 2", args, env)
			}
		}
	}
}

// D-A-11: --json=1 and -j=true select JSON errors, --json=false does not, and
// the envelope is not HTML-escaped.
func TestCLIJSONFlagSpellingsAndEscaping(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.so")
	for _, flagArg := range []string{"--json=1", "--json=true", "-j=true", "--json", "-json"} {
		code, _, stderr := runCLI(t, "classes", missing, flagArg)
		if code != 1 {
			t.Errorf("classes %s on a missing input exit = %d, want 1", flagArg, code)
		}
		if env := decodeEnvelope(t, []string{flagArg}, stderr); env.Code != 1 {
			t.Errorf("%s envelope = %+v", flagArg, env)
		}
	}
	for _, flagArg := range []string{"--json=0", "--json=false"} {
		_, _, stderr := runCLI(t, "classes", missing, flagArg)
		if !strings.HasPrefix(stderr, "error:") {
			t.Errorf("%s: stderr = %q, want plain text error", flagArg, stderr)
		}
	}

	_, _, stderr := runCLI(t, "xrefs", "a", "b", "-j")
	if strings.Contains(stderr, `\u003c`) || !strings.Contains(stderr, "<input>") {
		t.Errorf("JSON error is HTML-escaped: %q", stderr)
	}
}

func TestHasJSONFlag(t *testing.T) {
	for args, want := range map[string]bool{
		"classes x -j":            true,
		"classes x --json":        true,
		"classes x -json":         true,
		"classes x --json=1":      true,
		"classes x --json=true":   true,
		"classes x -j=TRUE":       true,
		"classes x --json=false":  false,
		"classes x --json=0":      false,
		"classes x --json=banana": false,
		"classes x":               false,
		"classes -- -j":           false,
		"classes x --jsonx":       false,
	} {
		if got := hasJSONFlag(strings.Fields(args)); got != want {
			t.Errorf("hasJSONFlag(%q) = %v, want %v", args, got, want)
		}
	}
}

// D-A-15: an unpacked app directory is accepted as the implicit-run input.
func TestCLIDirectoryInputIsNotAnUnknownCommand(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := runCLI(t, dir)
	if strings.Contains(stderr, "unknown command") {
		t.Fatalf("directory input rejected as an unknown command: %q", stderr)
	}
	if code != 1 || !strings.Contains(stderr, "no supported Dart AOT binary") {
		t.Fatalf("exit=%d stderr=%q, want exit 1 from the pipeline (empty directory has no binary)", code, stderr)
	}
}

// A registered command name wins over a directory of the same name.
func TestCLICommandNameBeatsDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "doctor"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(aotopsyBinary(t), "doctor", "--help")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run()
	if strings.Contains(stderr.String(), "unknown command") || strings.Contains(stderr.String(), "no supported Dart AOT binary") {
		t.Fatalf("doctor resolved as an input directory: %q", stderr.String())
	}
}

// D-A-11: one rule for exit 3 — an explicit filter that matches nothing.
func TestRequireMatches(t *testing.T) {
	if err := requireMatches(true, 0, "no widgets matched"); !errors.Is(err, query.ErrNotFound) || commandErrorExitCode(err) != 3 {
		t.Fatalf("filtered, empty: err=%v code=%d, want ErrNotFound / 3", err, commandErrorExitCode(err))
	}
	if err := requireMatches(true, 2, "x"); err != nil {
		t.Fatalf("filtered, non-empty: %v", err)
	}
	if err := requireMatches(false, 0, "x"); err != nil {
		t.Fatalf("unfiltered, empty is not an error: %v", err)
	}
}

// D-D-14: names recovered from the binary never reach the terminal raw.
func TestPrintEdgeListStripsTerminalEscapes(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	printEdgeList("callers", "<-", []string{"Evil\x1b]0;pwned\x07.run", "ok\nforged line"})
	os.Stdout = old
	_ = w.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.ContainsAny(out, "\x1b\x07") || strings.Count(out, "\n") != 3 {
		t.Fatalf("unsanitized output: %q", out)
	}
}
