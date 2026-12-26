//go:build semoracle

// Command oracle runs the execution oracle (tools/semoracle/README.md). scripts/oracle.sh
// builds and starts it.
//
// Exit codes: 0 is ok, 1 a gate that has failed or a run that has not come to its end, 2 a
// wrong command line or something that is missing.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"aotopsy/tools/semoracle/run"
)

const (
	population = "bw"
	usage      = `usage: scripts/oracle.sh <command>
  self-test [--cases <dir>]     judge texts that are known to be right or wrong
  run <population>              judge a population, results in .tmp/oracle/<population>.jsonl
  check [population] [--baseline <file>] [--binaries <dir>]
                                judge a population and compare it with the baseline
  explain <so> <func>           show how the verdict on a function comes about;
                                <func> is a name or an address, 0x...
  record <population>           judge a population and make that the baseline
The only population is bw.
`
	// limit is for one function or for opening one binary, which take a few seconds at most.
	limit = 2 * time.Minute
)

var (
	errGate  = errors.New("the gate has failed")
	errUsage = errors.New("wrong command line")
	errNeeds = errors.New("something is missing")
)

func main() {
	if os.Getenv("GOGC") == "" {
		// Little is alive at a time and much is made, so a small heap costs an eighth of the
		// time and saves a few hundred megabytes.
		debug.SetGCPercent(400)
	}
	err := command(os.Args[1:])
	switch {
	case err == nil:
		return
	case errors.Is(err, errUsage):
		fmt.Fprintf(os.Stderr, "oracle: %v\n%s", err, usage)
		os.Exit(2)
	case errors.Is(err, errNeeds):
		fmt.Fprintf(os.Stderr, "oracle: %v\n", err)
		os.Exit(2)
	}
	fmt.Fprintf(os.Stderr, "oracle: %v\n", err)
	os.Exit(1)
}

func command(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	root := os.Getenv("ORACLE_ROOT")
	if root == "" {
		return fmt.Errorf("%w: ORACLE_ROOT, start scripts/oracle.sh", errNeeds)
	}
	o := oracle{root: root, data: filepath.Join(root, "tools", "semoracle", "testdata"), log: os.Stderr}
	name, args := args[0], args[1:]
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var cases, baseline, binaries string
	switch name {
	case "self-test":
		flags.StringVar(&cases, "cases", filepath.Join(root, "tools", "semoracle", "run", "testdata", "selftest"), "")
	case "check":
		flags.StringVar(&baseline, "baseline", o.baseline(), "")
		flags.StringVar(&binaries, "binaries", "", "")
	}
	args, err := parse(flags, args)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if name == "check" && len(args) == 0 {
		args = []string{population}
	}
	switch name {
	case "run", "check", "record":
		if len(args) != 1 || args[0] != population {
			return fmt.Errorf("%w: %s takes the population bw", errUsage, name)
		}
		// Whatever goes wrong from here on, nobody finds the results of an earlier run.
		if err := os.Remove(o.results()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	case "self-test":
		if len(args) > 0 {
			return errUsage
		}
	case "explain":
		if len(args) != 2 {
			return errUsage
		}
		if strings.HasPrefix(args[1], "0x") {
			if _, err := strconv.ParseUint(args[1], 0, 64); err != nil {
				return fmt.Errorf("%w: %v", errUsage, err)
			}
		}
	}

	switch name {
	case "self-test":
		return o.selfTest(cases)
	case "run":
		_, _, err := o.run("")
		return err
	case "check":
		return o.check(baseline, binaries)
	case "record":
		return o.record()
	case "explain":
		if _, err := os.Stat(args[0]); err != nil {
			return fmt.Errorf("%w: %v", errNeeds, err)
		}
		return run.Explain(os.Stdout, args[0], args[1])
	}
	return fmt.Errorf("%w: no command %s", errUsage, name)
}

// parse takes flags out of args wherever they are.
func parse(flags *flag.FlagSet, args []string) ([]string, error) {
	var out []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		if flags.NArg() == 0 {
			return out, nil
		}
		out, args = append(out, flags.Arg(0)), flags.Args()[1:]
	}
}

type oracle struct {
	root, data string
	log        io.Writer
}

func (o oracle) baseline() string { return filepath.Join(o.data, "baseline", population+".json") }

func (o oracle) results() string {
	return filepath.Join(o.root, ".tmp", "oracle", population+".jsonl")
}

// binaries are the pinned ones in dir, or where they lie on this machine if dir is "".
func (o oracle) binaries(dir string) (bins []run.Binary, problems []string, err error) {
	dirs := []string{dir}
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", errNeeds, err)
		}
		dirs = []string{filepath.Join(home, "dev", "backward_gt", "out"), filepath.Join(home, "dev", "rsi_samples")}
	}
	list := filepath.Join(o.data, population+".sha256")
	file, err := os.Open(list)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errNeeds, err)
	}
	defer func() { _ = file.Close() }()
	pins, err := run.ReadPins(file)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %v", errNeeds, list, err)
	}
	bins, problems = run.Find(pins, dirs, false)
	return bins, problems, nil
}

// run judges the population, writes the results file and prints the summary.
func (o oracle) run(dir string) ([]run.Binary, []run.Result, error) {
	path := o.results()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, nil, err
	}
	bins, problems, err := o.binaries(dir)
	if err != nil {
		return nil, nil, err
	}
	if len(problems) > 0 {
		return nil, nil, fmt.Errorf("the binaries are not those of testdata/%s.sha256\n%s", population, strings.Join(problems, "\n"))
	}
	start := time.Now()
	results, err := run.NewRunner(limit, o.log).Run(bins)
	if err != nil {
		return nil, nil, err
	}
	var out bytes.Buffer
	if err := run.WriteResults(&out, results); err != nil {
		return nil, nil, err
	}
	if err := replaceFile(path, out.Bytes()); err != nil {
		return nil, nil, err
	}
	_, _ = fmt.Fprintf(o.log, "%.0f s, %s of memory at most, results in %s\n", time.Since(start).Seconds(), peakMemory(), path)
	fmt.Print(run.Summary(results))
	return bins, results, nil
}

func (o oracle) check(baseline, dir string) error {
	file, err := os.Open(baseline)
	if err != nil {
		return fmt.Errorf("%w: %v", errNeeds, err)
	}
	defer func() { _ = file.Close() }()
	base, err := run.ReadBaseline(file)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", errNeeds, baseline, err)
	}
	if base.Population != population {
		return fmt.Errorf("%w: %s is a baseline of the population %q", errNeeds, baseline, base.Population)
	}
	bins, results, err := o.run(dir)
	if err != nil {
		return err
	}
	report := base.Compare(bins, results, true)
	print(os.Stdout, report)
	if len(report.Failures) > 0 {
		return fmt.Errorf("%w: %d failures against %s", errGate, len(report.Failures), baseline)
	}
	fmt.Println("\nthe gate has passed")
	return nil
}

// record makes the results the baseline, and shows what that changes.
func (o oracle) record() error {
	bins, results, err := o.run("")
	if err != nil {
		return err
	}
	base, err := run.NewBaseline(population, bins, results)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(o.baseline())
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Println("\nthe first baseline")
	case err != nil:
		return err
	default:
		before, err := run.ReadBaseline(bytes.NewReader(old))
		if err != nil {
			fmt.Printf("\nthe old baseline cannot be read: %v\n", err)
			break
		}
		fmt.Println("\nagainst the baseline that this one replaces")
		print(os.Stdout, before.Compare(bins, results, true))
	}
	var out bytes.Buffer
	if err := base.Write(&out); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(o.baseline()), 0o755); err != nil {
		return err
	}
	if err := replaceFile(o.baseline(), out.Bytes()); err != nil {
		return err
	}
	fmt.Printf("recorded %s\n", o.baseline())
	return nil
}

func print(w io.Writer, report run.Report) {
	_, _ = fmt.Fprintln(w)
	for _, line := range report.Failures {
		_, _ = fmt.Fprintln(w, "FAIL "+line)
	}
	for _, line := range report.Notes {
		_, _ = fmt.Fprintln(w, "note "+line)
	}
	if len(report.Failures)+len(report.Notes) == 0 {
		_, _ = fmt.Fprintln(w, "no verdict and no reason has changed")
	}
}

func (o oracle) selfTest(dir string) error {
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("%w: %v", errNeeds, err)
	}
	cases, err := run.ReadCases(os.DirFS(dir))
	if err != nil {
		return fmt.Errorf("%w: %v", errNeeds, err)
	}
	if len(cases) == 0 {
		return fmt.Errorf("%w: no cases in %s", errNeeds, dir)
	}
	bins, problems, err := o.binaries("")
	if err != nil {
		return err
	}
	failed, err := run.NewRunner(limit, o.log).SelfTest(os.Stdout, cases, bins)
	if err != nil {
		return fmt.Errorf("%w: %v\n%s", errNeeds, err, strings.Join(problems, "\n"))
	}
	if failed > 0 {
		return fmt.Errorf("%w: %d of %d cases", errGate, failed, len(cases))
	}
	fmt.Printf("%d cases are as expected\n", len(cases))
	return nil
}

func (o oracle) save(populations []string, results []run.Result) error { return nil }

func closing(whole bool, judged, recorded int) string { return "" }

// replaceFile writes a file so that nobody finds half of it.
func replaceFile(path string, content []byte) error {
	next := path + ".new"
	if err := os.WriteFile(next, content, 0o644); err != nil {
		return err
	}
	return os.Rename(next, path)
}

// peakMemory is the largest resident size of this process so far, as Linux counts it.
func peakMemory() string {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "an unknown amount"
	}
	for line := range strings.Lines(string(status)) {
		if size, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			return strings.TrimSpace(size)
		}
	}
	return "an unknown amount"
}
