//go:build semoracle

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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
	write("tools/semoracle/testdata/wide.sha256", hash+"  dart-1-gt-x64.so\n")
	write("tools/semoracle/testdata/held-out.sha256", hash+"  dart-1-cmp-x64.so\n")
	write(".tmp/oracle/bw.jsonl", "results of another run\n")
	t.Setenv("ORACLE_ROOT", dir)
	return dir
}

func TestCommandLine(t *testing.T) {
	dir := root(t)
	empty := t.TempDir()
	for _, args := range []string{
		"", "judge", "run all", "run bw bw", "check bws", "check --colour red", "check --baseline", "self-test bw",
		"explain", "explain a.so", "run bw --binaries x", "explain " + dir + "/bin/dart-1-x64.so 0xzz",
	} {
		if err := command(strings.Fields(args)); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, args := range []string{
		"check bw --baseline " + dir + "/none.json", "explain " + dir + "/none.so f", "self-test --cases " + dir + "/none", "self-test --cases " + empty,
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

func TestPopulationsOnTheCommandLine(t *testing.T) {
	dir := root(t)
	t.Setenv("HOME", dir)
	for _, args := range []string{
		"causes held-out", "causes wide bw x", "causes all", // nobody lists what is held out
		"run wide --only dart-1-x64", "run --only dart-1-x64", "record bw --only dart-1-x64",
		"run bw --only dart-9-x64", "check bw --only dart-1-x64,dart-9-x64", // a name that does not exist chooses nothing
		"check --baseline x.json", "record --baseline x.json", "check bw wide --baseline x.json", "check --binaries bin",
		"run bw --baseline x.json", "causes --all",
	} {
		if err := command(strings.Fields(args)); !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
	// There is no baseline of wide, which has to be said before minutes have gone by.
	for _, args := range []string{"check wide", "check wide --all", "check", "check held-out"} {
		if err := command(strings.Fields(args)); !errors.Is(err, errNeeds) || !strings.Contains(err.Error(), ".json") {
			t.Errorf("%q: %v", args, err)
		}
	}
	// The binaries of wide lie in samples/, which a fresh clone does not have. That is a gate
	// which cannot pass, like any other missing binary.
	for _, args := range []string{"run wide", "run held-out", "run", "record wide --all --baseline " + dir + "/new.json"} {
		err := command(strings.Fields(args))
		if err == nil || errors.Is(err, errNeeds) || errors.Is(err, errUsage) || !strings.Contains(err.Error(), "missing binary dart-1-gt-x64.so") {
			t.Errorf("%q: %v", args, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "new.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a baseline of nothing: %v", err)
	}
}

func TestCausesReadsTheResults(t *testing.T) {
	dir := root(t)
	if err := command([]string{"causes", "wide"}); !errors.Is(err, errNeeds) {
		t.Errorf("without results: %v", err)
	}
	r := run.Result{Population: run.Wide, Sample: "dart-1-gt-x64", Func: "f", VA: 0x1000}
	r.Finding.Verdict, r.Finding.Reason = "differs", "result"
	o := oracle{root: dir, log: io.Discard}
	held := run.Result{Population: run.HeldOut}
	held.Finding.Verdict = "equal"
	if err := o.save([]string{run.Wide, run.HeldOut}, []run.Result{r, held}); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(filepath.Join(dir, ".tmp", "oracle"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.Contains(file.Name(), "held") {
			t.Errorf("%s is written", file.Name())
		}
	}
	if err := command([]string{"causes", "wide"}); err != nil {
		t.Error(err)
	}
}

// A check of a part says so at the end, and never that the gate has passed.
func TestClosing(t *testing.T) {
	if got := closing(run.FullTier, 4254, 4254); !strings.Contains(got, "the gate has passed") || strings.Contains(got, "quick") {
		t.Errorf("%q", got)
	}
	if got := closing(run.QuickTier, 1396, 4254); !strings.HasSuffix(got, "quick tier: 1396 of 4254 functions, no proof for a milestone or a merge") || strings.Contains(got, "has passed") {
		t.Errorf("%q", got)
	}
	for _, c := range []struct {
		r    request
		want run.Scope
	}{{request{}, run.QuickTier}, {request{all: true}, run.FullTier}, {request{only: []string{"x"}}, run.SomeBinaries}, {request{all: true, only: []string{"x"}}, run.SomeBinaries}} {
		if got := c.r.scope(); got != c.want {
			t.Errorf("%+v: %v", c.r, got)
		}
	}
	if got := closing(run.SomeBinaries, 91, 4254); !strings.HasSuffix(got, "some binaries: 91 of 4254 functions, no proof for a milestone or a merge") || strings.Contains(got, "has passed") || strings.Contains(got, "quick") {
		t.Errorf("%q", got)
	}
}

func TestSelfTestRefusesHeldOut(t *testing.T) {
	dir := root(t)
	t.Setenv("HOME", dir)
	if err := os.WriteFile(filepath.Join(dir, "case.txt"), []byte("sample: dart-1-x64\nfunction: Box4.open\nverdict: equal\n---\ndynamic f() {\n  return 1;\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := command([]string{"self-test", "--cases", dir}); !errors.Is(err, errUsage) || !strings.Contains(err.Error(), "held out") {
		t.Errorf("%v", err)
	}
}

// overflow ends the process as a fault in the oracle or in the C library would: the runtime
// prints every goroutine with its arguments, and no recover helps.
//
//go:noinline
func overflow(marker uint64, bytes []byte) uint64 {
	if marker == 0 {
		return 0
	}
	return overflow(marker, bytes) + marker
}

const (
	crashAs = "ORACLE_TEST_CRASH" // the command line of a process that is to crash
	marker  = 0x5ec2e7
)

// TestMain is the program itself for TestCrashTellsNothing. The binary it is about to look at
// is a pipe, so when somebody opens that, the run is on its way.
func TestMain(m *testing.M) {
	args, ok := os.LookupEnv(crashAs)
	if !ok {
		os.Exit(m.Run())
	}
	go func() {
		if _, err := os.OpenFile(os.Getenv(crashAs+"_AT"), os.O_WRONLY, 0); err != nil {
			fmt.Println(err)
			os.Exit(3)
		}
		overflow(marker, nil)
	}()
	os.Args = append(os.Args[:1], strings.Fields(args)...)
	main()
}

// A crash ends in a trace with addresses of the binary, which may not be shown of a real app
// or of held-out. Whoever runs those has to know that there will be none.
func TestCrashTellsNothing(t *testing.T) {
	const bw, wide = "dev/backward_gt/out/dart-1-x64.so", "samples/dart-1-gt-x64.so"
	for args, c := range map[string]struct {
		at    string
		tells bool
	}{
		"run bw": {bw, true}, "run wide": {wide, false}, "run held-out --all": {wide, false}, "run": {bw, false}, "record": {bw, false},
		"record wide --baseline bw": {wide, false},
	} {
		dir := root(t)
		pipe := filepath.Join(dir, c.at)
		if err := os.MkdirAll(filepath.Dir(pipe), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		cmd := exec.CommandContext(ctx, os.Args[0])
		cmd.Env = append(os.Environ(), "HOME="+dir, crashAs+"="+args, crashAs+"_AT="+pipe)
		out, err := cmd.CombinedOutput()
		cancel()
		if code := cmd.ProcessState.ExitCode(); err == nil || code != 2 {
			t.Fatalf("%s: no crash: %v\n%.500s", args, err, out)
		}
		if tells := strings.Contains(string(out), "5ec2e7"); tells != c.tells {
			t.Errorf("%s: a trace with arguments: %v\n%.1500s", args, tells, out)
		}
		if says := strings.Contains(string(out), "no trace") && strings.Contains(string(out), "run bw"); says == c.tells {
			t.Errorf("%s: says that there is no trace: %v\n%.500s", args, says, out)
		}
	}
}

// Whoever closes standard error of the script gives this program the script itself there, open
// for reading, as bash takes the free number for it. The run goes on without a word.
func TestRunWithoutStandardError(t *testing.T) {
	dir := root(t)
	pipe := filepath.Join(dir, "samples/dart-1-gt-x64.so")
	if err := os.MkdirAll(filepath.Dir(pipe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	unwritable, err := os.Open(filepath.Join(dir, "bin/dart-1-x64.so"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unwritable.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(os.Environ(), "HOME="+dir, crashAs+"=run wide", crashAs+"_AT="+pipe)
	cmd.Stderr = unwritable
	// It crashes when it opens the binary, so that is how far it has come.
	if err := cmd.Run(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 {
		t.Errorf("not come to the binary: %v", err)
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
			err := command([]string{"check", "bw", "--all", "--binaries", filepath.Join(dir, "bin")})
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

// The one binary here is not in the quick tier, so a quick check would look at nothing.
func TestQuickCheckOfNothingFails(t *testing.T) {
	dir := root(t)
	err := command([]string{"check", "bw", "--binaries", filepath.Join(dir, "bin")})
	if err == nil || errors.Is(err, errUsage) || errors.Is(err, errNeeds) || !strings.Contains(err.Error(), "quick tier") {
		t.Errorf("%v", err)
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
		if err := command([]string{"check", "bw", "--baseline", baseline}); !errors.Is(err, errNeeds) {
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
	for command, stays := range map[string]bool{"run bw": false, "check": false, "record bw": false, "explain a.so f": true, "self-test": true,
		"run": false, "check --all": false, "check --all bw": false, "check --baseline x bw": false, "causes": true,
		"run wide": true, "check held-out --all": true} {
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
	if err := o.record(request{populations: []string{run.BW}}); err == nil {
		t.Error("recorded nothing")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Errorf("%v, %s", err, after)
	}
}
