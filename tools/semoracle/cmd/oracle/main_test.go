//go:build semoracle

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/tools/semoracle/run"
)

const smallBaseline = `{"population":"bw","counts":{"equal":1},"samples":{"dart-1-x64":{"sha256":"%s","counts":{"equal":1},"functions":{"0x1000 bwFib":"equal"}}}}`

// root is a repository with the pin of one binary, the baseline of that, and a directory
// where the binary lies. It is none that can be opened.
func root(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	write := func(name, content string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("no ELF file")))
	write("bin/dart-1-x64.so", "no ELF file")
	write("tools/semoracle/testdata/bw.sha256", hash+"  dart-1-x64.so\n")
	write("tools/semoracle/testdata/baseline/bw.json", fmt.Sprintf(smallBaseline, hash))
	write(".tmp/oracle/bw.jsonl", "results of another run\n")
	t.Setenv("ORACLE_ROOT", dir)
	return dir
}

func TestCommandLine(t *testing.T) {
	dir := root(t)
	empty := t.TempDir()
	for _, args := range []string{
		"", "judge", "run", "run wide", "run bw bw", "record", "check wide", "check --colour red", "check --baseline", "self-test bw",
		"explain", "explain a.so", "run bw --binaries x", "explain " + dir + "/bin/dart-1-x64.so 0xzz",
	} {
		if err := command(strings.Fields(args)); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, args := range []string{
		"check --baseline " + dir + "/none.json", "explain " + dir + "/none.so f", "self-test --cases " + dir + "/none", "self-test --cases " + empty,
	} {
		if err := command(strings.Fields(args)); !errors.Is(err, errNeeds) {
			t.Errorf("%q: %v", args, err)
		}
	}
	t.Setenv("ORACLE_ROOT", "")
	if err := command([]string{"check"}); !errors.Is(err, errNeeds) {
		t.Errorf("without a root: %v", err)
	}
}

// Whatever is wrong with a binary, check fails, names it, and leaves no results behind.
func TestCheckFailsOnBinaries(t *testing.T) {
	for name, c := range map[string]struct {
		damage func(dir string) error
		want   []string
	}{
		"does not open": {func(string) error { return nil }, []string{"dart-1-x64.so"}},
		"missing":       {func(dir string) error { return os.Remove(filepath.Join(dir, "bin/dart-1-x64.so")) }, []string{"missing binary", "dart-1-x64.so"}},
		"changed": {func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "bin/dart-1-x64.so"), []byte("another"), 0o600)
		}, []string{"changed binary", "dart-1-x64.so"}},
		"extra": {func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "bin/dart-2-x64.so"), []byte("another"), 0o600)
		}, []string{"extra binary", "dart-2-x64.so"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := root(t)
			if err := c.damage(dir); err != nil {
				t.Fatal(err)
			}
			err := command([]string{"check", "bw", "--binaries", filepath.Join(dir, "bin")})
			if err == nil || errors.Is(err, errUsage) || errors.Is(err, errNeeds) {
				t.Fatalf("%v", err)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("no %q in %v", want, err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, ".tmp/oracle/bw.jsonl")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("results of another run are still there: %v", err)
			}
		})
	}
}

// Nor do results stay that have nothing to do with a baseline that cannot be used.
func TestCheckWithABadBaselineLeavesNoResults(t *testing.T) {
	for _, content := range []string{"", "{}", `{"population":"wide"}`} {
		dir := root(t)
		baseline := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(baseline, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := command([]string{"check", "--baseline", baseline}); !errors.Is(err, errNeeds) {
			t.Errorf("%q: %v", content, err)
		}
		if _, err := os.Stat(filepath.Join(dir, ".tmp/oracle/bw.jsonl")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: results of another run are still there: %v", content, err)
		}
	}
}

// The script takes away the results of an earlier run before it builds: if the build fails,
// this program does not get to do it.
func TestScriptLeavesNoResultsWhenTheBuildFails(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "scripts", "oracle.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for command, stays := range map[string]bool{"run bw": false, "check": false, "record bw": false, "explain a.so f": true, "self-test": true} {
		dir := root(t)
		for name, content := range map[string]string{"scripts/oracle.sh": string(script), "bin/go": "#!/bin/sh\nexit 1\n"} {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(filepath.Join(dir, "scripts/oracle.sh"), strings.Fields(command)...)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "the build failed") {
			t.Errorf("%s: %v\n%s", command, err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, ".tmp/oracle/bw.jsonl")); errors.Is(err, os.ErrNotExist) == stays {
			t.Errorf("%s: the results: %v", command, err)
		}
	}
}

// What is printed says that nothing has changed only if that is so.
func TestPrint(t *testing.T) {
	const nothing = "no verdict and no reason has changed"
	for name, c := range map[string]struct {
		report run.Report
		want   []string
		silent bool
	}{
		"nothing": {run.Report{}, []string{nothing}, true},
		"a note":  {run.Report{Notes: []string{"other reason: f"}}, []string{"note other reason: f"}, false},
		"a fault": {run.Report{Failures: []string{"left equal: f"}}, []string{"FAIL left equal: f"}, false},
	} {
		var out strings.Builder
		print(&out, c.report)
		for _, want := range c.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: no %q in %q", name, want, out.String())
			}
		}
		if strings.Contains(out.String(), nothing) != c.silent {
			t.Errorf("%s: %q", name, out.String())
		}
	}
}

// A record that fails leaves the baseline as it is.
func TestRecordKeepsTheBaseline(t *testing.T) {
	dir := root(t)
	t.Setenv("HOME", dir)
	path := filepath.Join(dir, "tools/semoracle/testdata/baseline/bw.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	o := oracle{root: dir, data: filepath.Join(dir, "tools/semoracle/testdata"), log: io.Discard}
	if err := o.record(); err == nil {
		t.Error("recorded nothing")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Errorf("%v, %s", err, after)
	}
}
