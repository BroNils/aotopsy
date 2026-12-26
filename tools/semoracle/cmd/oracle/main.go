//go:build semoracle

// Command oracle runs the execution oracle (tools/semoracle/README.md). scripts/oracle.sh
// builds and starts it.
//
// Exit codes: 0 is ok, 1 a gate that has failed or a run that has not come to its end, 2 a
// wrong command line or something that is missing.
package main

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"aotopsy/tools/semoracle/run"
)

const (
	usage = `usage: scripts/oracle.sh <command>
  self-test [--cases <dir>]     judge texts that are known to be right or wrong
  run [population] [--all]      judge, results in .tmp/oracle/<population>.jsonl
  check [population] [--all]    judge and compare with the baseline
  record [population]           judge and make that the baseline, always with --all
  causes [bw|wide]              group the results of the last run by what is wrong
  explain <so> <func>           show how the verdict on a function comes about; <func> is a
                                name, an address 0x..., or '#...' for one of a real app
The populations are bw, wide and held-out; without a name it is all of them. --all is the
full tier, which has to pass before a merge and a baseline. With one population:
  --baseline <file>             for check and record, another file than the tracked one
  --binaries <dir>              for check, where the binaries lie
  --only <sample>,<sample>      for run and check of bw, only these binaries
`
	// limit is a guard against a hang. The work on a function is bounded by counted steps, which
	// take less than half a minute, and opening a binary takes a few seconds.
	limit = 2 * time.Minute
)

var (
	errGate  = errors.New("the gate has failed")
	errUsage = errors.New("wrong command line")
	errNeeds = errors.New("something is missing")
)

// stderr is where the program writes what is no result. It is not always file descriptor 2, see
// withoutTraces.
var stderr io.Writer = os.Stderr

// beforeHidden is called before a run opens a binary for wide or held-out. Only the program
// itself sets it, so that tests keep their standard error.
var beforeHidden = func() error { return nil }

// withoutTraces takes file descriptor 2 away from the Go runtime and the C library, and lets
// stderr go to the same place through another one. After a stack overflow or a fault in the C
// library the runtime prints the arguments of all functions, among which are addresses of the
// binary. debug.SetTraceback has no say in that, since such a trace is always complete
// (runtime.gotraceback, Go 1.27).
//
// os.Stderr stays what it is: a File that nobody holds any more is closed, and the next one that
// is opened would get the number 2, and the trace.
func withoutTraces() error {
	other, err := syscall.Dup(2)
	if err != nil {
		return err
	}
	syscall.CloseOnExec(other)
	nowhere, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = nowhere.Close() }()
	if err := syscall.Dup3(int(nowhere.Fd()), 2, 0); err != nil {
		return err
	}
	stderr = os.NewFile(uintptr(other), "stderr")
	// If nobody can read this, nobody will miss a trace either.
	_, _ = fmt.Fprintln(stderr, "if the oracle itself crashes in this run, it ends with code 2 and no trace, because that has"+
		" addresses of the binary in it; to see one, crash it with: scripts/oracle.sh run bw")
	return nil
}

func main() {
	beforeHidden = withoutTraces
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
		_, _ = fmt.Fprintf(stderr, "oracle: %v\n%s", err, usage)
		os.Exit(2)
	case errors.Is(err, errNeeds):
		_, _ = fmt.Fprintf(stderr, "oracle: %v\n", err)
		os.Exit(2)
	}
	_, _ = fmt.Fprintf(stderr, "oracle: %v\n", err)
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
	o := oracle{root: root, data: filepath.Join(root, "tools", "semoracle", "testdata"), log: stderr}
	name, args := args[0], args[1:]
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var cases, only string
	var r request
	switch name {
	case "self-test":
		flags.StringVar(&cases, "cases", filepath.Join(root, "tools", "semoracle", "run", "testdata", "selftest"), "")
	case "run", "check", "record":
		flags.BoolVar(&r.all, "all", false, "")
		if name != "run" {
			flags.StringVar(&r.baseline, "baseline", "", "")
		}
		if name == "check" {
			flags.StringVar(&r.binaries, "binaries", "", "")
		}
		if name != "record" {
			flags.StringVar(&only, "only", "", "")
		}
	}
	args, err := parse(flags, args)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	switch name {
	case "run", "check", "record":
		if r.populations, err = populations(args, run.Populations); err != nil {
			return err
		}
		if len(r.populations) > 1 && (r.baseline != "" || r.binaries != "" || only != "") {
			return fmt.Errorf("%w: --baseline, --binaries and --only need one population", errUsage)
		}
		if only != "" {
			if r.only = strings.Split(only, ","); r.populations[0] != run.BW {
				return fmt.Errorf("%w: --only is for bw", errUsage)
			}
		}
		// Whatever goes wrong from here on, nobody finds the results of an earlier run.
		for _, p := range r.populations {
			if err := os.Remove(o.results(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	case "causes":
		if r.populations, err = populations(args, []string{run.BW, run.Wide}); err != nil {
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

	if len(r.populations) > 0 && name != "causes" && !slices.Equal(r.populations, []string{run.BW}) {
		if err := beforeHidden(); err != nil {
			return err
		}
		o.log = stderr
	}
	switch name {
	case "self-test":
		return o.selfTest(cases)
	case "run":
		_, _, err := o.judge(r)
		return err
	case "check":
		return o.check(r)
	case "record":
		return o.record(r)
	case "causes":
		return o.causes(r.populations)
	case "explain":
		if _, err := os.Stat(args[0]); err != nil {
			return fmt.Errorf("%w: %v", errNeeds, err)
		}
		err := run.Explain(os.Stdout, args[0], args[1])
		if errors.Is(err, run.ErrHeldOut) {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		return err
	}
	return fmt.Errorf("%w: no command %s", errUsage, name)
}

// populations are the ones named in args, one or all of them.
func populations(args, all []string) ([]string, error) {
	switch {
	case len(args) == 0:
		return all, nil
	case len(args) == 1 && slices.Contains(all, args[0]):
		return args, nil
	}
	return nil, fmt.Errorf("%w: %q is not one of %s", errUsage, strings.Join(args, " "), strings.Join(all, ", "))
}

// request is what run, check and record are asked for.
type request struct {
	populations []string
	all         bool     // the full tier
	only        []string // samples of bw, all if empty
	baseline    string   // of the one population, "" for the tracked one
	binaries    string   // directory, "" for where they lie on this machine
}

// scope is what of the populations a request looks at.
func (r request) scope() run.Scope {
	switch {
	case len(r.only) > 0:
		return run.SomeBinaries // also with --all
	case r.all:
		return run.FullTier
	}
	return run.QuickTier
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

func (o oracle) baseline(population string) string {
	return filepath.Join(o.data, "baseline", population+".json")
}

func (o oracle) results(population string) string {
	return filepath.Join(o.root, ".tmp", "oracle", population+".jsonl")
}

// pins are the hashes of the binaries of a population. held-out has those of wide, and two
// of its own.
func (o oracle) pins(population string) (map[string]string, error) {
	lists := []string{population}
	if population == run.HeldOut {
		lists = []string{run.Wide, run.HeldOut}
	}
	all := map[string]string{}
	for _, name := range lists {
		list := filepath.Join(o.data, name+".sha256")
		content, err := os.ReadFile(list)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errNeeds, err)
		}
		pins, err := run.ReadPins(bytes.NewReader(content))
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", errNeeds, list, err)
		}
		maps.Copy(all, pins)
	}
	return all, nil
}

// binaries are the pinned ones in dir, or where they lie on this machine if dir is "".
func (o oracle) binaries(population, dir string) (bins []run.Binary, problems []string, err error) {
	pins, err := o.pins(population)
	if err != nil {
		return nil, nil, err
	}
	dirs := []string{dir}
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", errNeeds, err)
		}
		at := map[string]bool{}
		for name := range pins {
			dir := run.Dir(population, strings.TrimSuffix(name, ".so"))
			if under, ok := strings.CutPrefix(dir, "~/"); ok {
				at[filepath.Join(home, filepath.FromSlash(under))] = true
			} else {
				at[filepath.Join(o.root, dir)] = true
			}
		}
		dirs = slices.Sorted(maps.Keys(at))
	}
	// The directories of bw hold nothing else, so a binary without a hash is a mistake there.
	bins, problems = run.Find(pins, dirs, population != run.BW)
	for n := range bins {
		bins[n].Populations = []string{population}
	}
	return bins, problems, nil
}

// choose takes the binaries that a request is about. None at all is an error: a check that
// looks at nothing finds nothing.
func (r request) choose(population string, bins []run.Binary) ([]run.Binary, error) {
	if population != run.BW {
		return bins, nil // the tiers differ in the functions
	}
	out := slices.DeleteFunc(slices.Clone(bins), func(b run.Binary) bool {
		if len(r.only) > 0 {
			return !slices.Contains(r.only, b.Sample)
		}
		return !r.all && !run.QuickBW(b.Sample)
	})
	if len(out) == 0 {
		return nil, errors.New("no binary of bw is in the quick tier")
	}
	return out, nil
}

// judge judges what is asked for, writes the results files and prints the summaries. It
// returns binaries and results by population.
func (o oracle) judge(r request) (map[string][]run.Binary, map[string][]run.Result, error) {
	if len(r.only) > 0 {
		pins, err := o.pins(run.BW)
		if err != nil {
			return nil, nil, err
		}
		for _, sample := range r.only {
			if pins[sample+".so"] == "" {
				return nil, nil, fmt.Errorf("%w: bw has no binary %q", errUsage, sample)
			}
		}
	}
	chosen := map[string][]run.Binary{}
	var problems []string
	var all []run.Binary // each once, whatever populations it has
	for _, p := range r.populations {
		bins, wrong, err := o.binaries(p, r.binaries)
		if err != nil {
			return nil, nil, err
		}
		for _, problem := range wrong {
			problems = append(problems, p+": "+problem)
		}
		if len(wrong) > 0 {
			continue
		}
		if chosen[p], err = r.choose(p, bins); err != nil {
			return nil, nil, err
		}
		for _, bin := range chosen[p] {
			if n := slices.IndexFunc(all, func(b run.Binary) bool { return b.Path == bin.Path }); n >= 0 {
				all[n].Populations = append(all[n].Populations, p)
			} else {
				all = append(all, bin)
			}
		}
	}
	if len(problems) > 0 {
		return nil, nil, fmt.Errorf("the binaries are not those of the lists in testdata\n%s", strings.Join(problems, "\n"))
	}
	start := time.Now()
	runner := run.NewRunner(limit, o.log)
	runner.All = r.all
	results, err := runner.Run(all)
	if err != nil {
		return nil, nil, err
	}
	if err := o.save(r.populations, results); err != nil {
		return nil, nil, err
	}
	_, _ = fmt.Fprintf(o.log, "%.0f s, %s of memory at most\n", time.Since(start).Seconds(), peakMemory())
	by := split(results)
	for _, p := range r.populations {
		fmt.Printf("\n%s\n%s", p, run.Summary(by[p]))
	}
	return chosen, by, nil
}

func split(results []run.Result) map[string][]run.Result {
	by := map[string][]run.Result{}
	for _, r := range results {
		by[r.Population] = append(by[r.Population], r)
	}
	return by
}

// save writes the results files. There is none of held-out.
func (o oracle) save(populations []string, results []run.Result) error {
	by := split(results)
	for _, p := range populations {
		if p == run.HeldOut {
			continue
		}
		var out bytes.Buffer
		if err := run.WriteResults(&out, by[p]); err != nil {
			return err
		}
		path := o.results(p)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := replaceFile(path, out.Bytes()); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(o.log, "results in %s\n", path)
	}
	return nil
}

// recorded is a baseline, by function or of totals.
type recorded interface {
	Compare(bins []run.Binary, results []run.Result, scope run.Scope) run.Report
	Write(w io.Writer) error
}

func readRecorded(population string, r io.Reader) (recorded, error) {
	if population == run.HeldOut {
		return run.ReadTiers(r)
	}
	base, err := run.ReadBaseline(r)
	if err == nil && base.Population != population {
		err = fmt.Errorf("a baseline of the population %q", base.Population)
	}
	return base, err
}

func newRecorded(population string, bins []run.Binary, results []run.Result) (recorded, error) {
	if population == run.HeldOut {
		return run.NewTiers(bins, results)
	}
	return run.NewBaseline(population, bins, results)
}

func (o oracle) check(r request) error {
	// First what can fail at once, and then what takes minutes.
	baselines := map[string]recorded{}
	for _, p := range r.populations {
		path := cmp.Or(r.baseline, o.baseline(p))
		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("%w: %v", errNeeds, err)
		}
		if baselines[p], err = readRecorded(p, bytes.NewReader(content)); err != nil {
			return fmt.Errorf("%w: %s: %v", errNeeds, path, err)
		}
	}
	bins, results, err := o.judge(r)
	if err != nil {
		return err
	}
	scope := r.scope()
	failures, judged, all := 0, 0, 0
	for _, p := range r.populations {
		report := baselines[p].Compare(bins[p], results[p], scope)
		fmt.Printf("\n%s against %s", p, cmp.Or(r.baseline, o.baseline(p)))
		print(os.Stdout, report)
		failures += len(report.Failures)
		judged += report.Judged
		all += report.Recorded
	}
	if failures == 0 || scope != run.FullTier {
		fmt.Println(closing(scope, judged, all))
	}
	if failures > 0 {
		return fmt.Errorf("%w: %d failures", errGate, failures)
	}
	return nil
}

// closing is the last line of a check. One of a part never says that the gate has passed.
func closing(scope run.Scope, judged, recorded int) string {
	what := "quick tier"
	switch scope {
	case run.FullTier:
		return "\nthe gate has passed"
	case run.SomeBinaries:
		what = "some binaries"
	}
	return fmt.Sprintf("\n%s: %d of %d functions, no proof for a milestone or a merge", what, judged, recorded)
}

// record makes the results of the full tier the baseline, and shows what that changes.
func (o oracle) record(r request) error {
	r.all = true
	bins, results, err := o.judge(r)
	if err != nil {
		return err
	}
	files := map[string][]byte{}
	for _, p := range r.populations {
		base, err := newRecorded(p, bins[p], results[p])
		if err != nil {
			return err
		}
		var out bytes.Buffer
		if err := base.Write(&out); err != nil {
			return err
		}
		path := cmp.Or(r.baseline, o.baseline(p))
		files[path] = out.Bytes()

		old, err := os.ReadFile(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			fmt.Printf("\n%s: the first baseline\n", p)
			continue
		case err != nil:
			return err
		}
		before, err := readRecorded(p, bytes.NewReader(old))
		if err != nil {
			fmt.Printf("\n%s: the old baseline cannot be read: %v\n", p, err)
			continue
		}
		fmt.Printf("\n%s against the baseline that this one replaces", p)
		print(os.Stdout, before.Compare(bins[p], results[p], run.FullTier))
	}
	// All of them or none.
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := replaceFile(path, files[path]); err != nil {
			return err
		}
		fmt.Printf("recorded %s\n", path)
	}
	return nil
}

// causes groups the results that the last run has written.
func (o oracle) causes(populations []string) error {
	var all []run.Result
	for _, p := range populations {
		content, err := os.ReadFile(o.results(p))
		if err != nil {
			return fmt.Errorf("%w: %v; scripts/oracle.sh run %s writes it", errNeeds, err, p)
		}
		results, err := run.ReadResults(bytes.NewReader(content))
		if err != nil {
			return fmt.Errorf("%w: %s: %v", errNeeds, o.results(p), err)
		}
		all = append(all, results...)
	}
	run.Causes(os.Stdout, all)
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
	bins, problems, err := o.binaries(run.BW, "")
	if err != nil {
		return err
	}
	failed, err := run.NewRunner(limit, o.log).SelfTest(os.Stdout, cases, bins)
	if errors.Is(err, run.ErrHeldOut) {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if err != nil {
		return fmt.Errorf("%w: %v\n%s", errNeeds, err, strings.Join(problems, "\n"))
	}
	if failed > 0 {
		return fmt.Errorf("%w: %d of %d cases", errGate, failed, len(cases))
	}
	fmt.Printf("%d cases are as expected\n", len(cases))
	return nil
}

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
