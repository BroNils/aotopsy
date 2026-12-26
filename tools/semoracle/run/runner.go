//go:build semoracle

package run

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/text/source"
)

// TextPath is where the judged text comes from (R19).
const TextPath = "inspect --decompile"

// Runner judges the functions of the populations of a list of binaries, one binary after the
// other. The results do not depend on the number of workers. No more than three binaries
// are open at a time: one that is judged, the last functions of the one before, and the next.
type Runner struct {
	Workers int           // functions at the same time, GOMAXPROCS if 0
	Limit   time.Duration // for opening a binary, and for each function
	Log     io.Writer     // progress
	All     bool          // the full tier of the populations that are drawn, not the quick one

	open  func(Binary) (*binary, error)
	judge func(*binary, facts.Func) Result
}

// NewRunner gives a Runner with as many workers as there are processors.
func NewRunner(limit time.Duration, log io.Writer) *Runner {
	return &Runner{Workers: runtime.GOMAXPROCS(0), Limit: limit, Log: log, open: openBinary, judge: (*binary).judge}
}

// Run returns either a result for every function of the populations or an error, never a part
// of the results. A binary that does not open or has fewer functions than it should, a panic, a
// function that takes longer than the limit and a failure of Unicorn are errors: they say
// nothing about the text, so they must not look like a verdict. Each error names binary and
// function. Results and errors have only what may be shown (Result.public), so of a function
// of held-out nobody learns more than its key, and that only when the oracle has failed on it.
func (r *Runner) Run(bins []Binary) ([]Result, error) {
	samples := make([]sample, len(bins))
	start := time.Now()
	var hung atomic.Bool // what has hung goes on in the background, so nothing new begins

	// Most of the time to open a binary is spent on one processor. While the functions of one
	// are judged, the next is opened, and no other.
	opened := make(chan *sample)
	go func() {
		defer close(opened)
		for n, bin := range bins {
			if hung.Load() {
				return
			}
			s := &samples[n]
			if s.open(r, bin); errors.Is(s.err, errLimit) {
				hung.Store(true)
			}
			opened <- s
		}
	}()

	workers := newPool(r.Workers)
	var open sync.WaitGroup
	for s := range opened {
		var functions sync.WaitGroup
		for _, n := range s.largestFirst() {
			functions.Add(1)
			workers.do(func() {
				defer functions.Done()
				if hung.Load() {
					return
				}
				if s.judge(r, n); errors.Is(s.failed[n], errLimit) {
					hung.Store(true)
				}
			})
		}
		open.Go(func() {
			functions.Wait()
			if s.binary != nil && !hung.Load() {
				s.binary.close()
			}
			_, _ = fmt.Fprintf(r.Log, "%4.0f s  %s: %d functions\n", time.Since(start).Seconds(), s.name, len(s.results))
			s.binary, s.tasks = nil, nil // which hold the code
		})
	}
	workers.finish()
	open.Wait()

	var all []Result
	var failed []error
	for n := range samples {
		all = append(all, samples[n].results...)
		failed = append(append(failed, samples[n].err), samples[n].failed...)
	}
	if err := errors.Join(failed...); err != nil {
		return nil, err
	}
	return all, nil
}

// sample is the work on one binary.
type sample struct {
	name    string
	binary  *binary
	tasks   []task
	results []Result
	failed  []error // by task
	err     error   // of the binary
}

// task is one function to be judged.
type task struct {
	fn         facts.Func
	population string
	quick      bool // of the quick tier
}

func (s *sample) open(r *Runner, bin Binary) {
	s.name = bin.Sample
	hidden := IsRealApp(bin.Sample)
	s.binary, s.err = guarded(r.Limit, bin.Path, hidden, func() (*binary, error) { return r.open(bin) })
	if s.err != nil {
		return
	}
	s.tasks, s.err = guarded(r.Limit, bin.Path, hidden, func() ([]task, error) { return s.binary.tasks(r.All) })
	if s.err == nil {
		s.err = checkQuota(bin, s.tasks, r.All)
	}
	if s.err != nil {
		s.tasks = nil
	}
	s.results, s.failed = make([]Result, len(s.tasks)), make([]error, len(s.tasks))
}

// checkQuota is an error if a binary has fewer functions for its populations than it should.
func checkQuota(bin Binary, tasks []task, all bool) error {
	quota := QuotaOf(bin.Sample, all)
	want := map[string]int{BW: 1, Wide: quota.Wide, HeldOut: quota.HeldOut}
	got := map[string]int{}
	for _, t := range tasks {
		got[t.population]++
	}
	if len(bin.Populations) == 0 {
		return fmt.Errorf("%s: of no population", bin.Path)
	}
	for _, p := range bin.Populations {
		if got[p] == 0 && want[p] > 0 {
			return fmt.Errorf("%s: no function of the population %s, want %d", bin.Path, p, want[p])
		}
		if got[p] < want[p] {
			return fmt.Errorf("%s: only %d functions of the population %s, want %d", bin.Path, got[p], p, want[p])
		}
	}
	return nil
}

// tasks are the functions of a binary for its populations. Those of wide and held-out are
// drawn before the text of any function is printed, so that the text has no part in it.
func (b *binary) tasks(all bool) ([]task, error) {
	var out []task
	if slices.Contains(b.Populations, BW) {
		funcs, err := b.population()
		if err != nil {
			return nil, err
		}
		for _, fn := range funcs {
			out = append(out, task{fn, BW, QuickBW(b.Sample)})
		}
	}
	quota, quick := QuotaOf(b.Sample, all), QuotaOf(b.Sample, false)
	if !slices.Contains(b.Populations, Wide) {
		quota.Wide = 0
	}
	if !slices.Contains(b.Populations, HeldOut) {
		quota.HeldOut = 0
	}
	if quota == (Quota{}) {
		return out, nil
	}
	wide, heldOut := Choose(b.Sample, b.functions(), quota)
	for n, fn := range wide {
		out = append(out, task{fn, Wide, n < quick.Wide})
	}
	for n, fn := range heldOut {
		out = append(out, task{fn, HeldOut, n < quick.HeldOut})
	}
	return out, nil
}

// largestFirst are the numbers of the tasks. The large functions tend to take the longest, and
// no worker should begin with one when the others have finished.
func (s *sample) largestFirst() []int {
	out := make([]int, len(s.tasks))
	for n := range out {
		out[n] = n
	}
	slices.SortStableFunc(out, func(a, b int) int { return cmp.Compare(s.tasks[b].fn.Size, s.tasks[a].fn.Size) })
	return out
}

func (s *sample) judge(r *Runner, n int) {
	b, t := s.binary, s.tasks[n] // a function that hangs keeps them
	hidden := t.population == HeldOut || IsRealApp(s.name)
	what := fmt.Sprintf("%s %#x %s", s.name, t.fn.VA, t.fn.Name)
	if hidden {
		what = s.name + " " + hiddenKey(s.name, t.fn)
	}
	s.results[n], s.failed[n] = guarded(r.Limit, what, hidden, func() (Result, error) {
		out := r.judge(b, t.fn)
		out.Population, out.Quick = t.population, t.quick
		return out.public(), engineFailure(out)
	})
}

const engineReason = "engine" // of a verdict that is none, see engineFailure

var (
	errEngine = errors.New("engine")
	errLimit  = errors.New("longer than the limit")
	errHidden = errors.New("the reason is not shown, because it can say what is in the binary")
)

// engineFailure is the failure of Unicorn that a result stands for.
func engineFailure(r Result) error {
	if r.Finding.Verdict == judge.Unmodelled && r.Finding.Reason == engineReason {
		return fmt.Errorf("%w: %s", errEngine, r.Finding.Detail)
	}
	return nil
}

// frames are the functions of a panic with their lines. A stack of package debug has the
// arguments too, among which are addresses.
func frames() string {
	at := make([]uintptr, 64)
	at = at[:runtime.Callers(3, at)]
	var out strings.Builder
	for all := runtime.CallersFrames(at); ; {
		f, more := all.Next()
		_, _ = fmt.Fprintf(&out, "\t%s %s:%d\n", f.Function, filepath.Base(f.File), f.Line)
		if !more {
			return out.String()
		}
	}
}

// guarded is f, whose panic and whose running for longer than limit are errors. It leaves a
// call that has not come back behind. If hidden, an error says what has happened and where in
// the oracle, but nothing that the oracle was working on.
func guarded[T any](limit time.Duration, what string, hidden bool, f func() (T, error)) (T, error) {
	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		var o outcome
		defer func() {
			p := recover()
			switch {
			case p != nil && hidden:
				o.err = fmt.Errorf("panic (%T)\n%s", p, frames())
			case p != nil:
				o.err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
			case hidden && errors.Is(o.err, errEngine):
				o.err = errEngine
			case hidden && o.err != nil:
				o.err = errHidden
			}
			done <- o
		}()
		o.value, o.err = f()
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	o := outcome{}
	select {
	case o = <-done:
	case <-timer.C:
		o.err = fmt.Errorf("%w of %v", errLimit, limit)
	}
	if o.err != nil {
		o.err = fmt.Errorf("%s: %w", what, o.err)
	}
	return o.value, o.err
}

// pool does jobs, as many at the same time as it has workers.
type pool struct {
	jobs    chan func()
	workers sync.WaitGroup
}

func newPool(workers int) *pool {
	p := &pool{jobs: make(chan func())}
	for range max(1, workers) {
		p.workers.Go(func() {
			for job := range p.jobs {
				job()
			}
		})
	}
	return p
}

// do gives a job to the next worker that is free.
func (p *pool) do(job func()) { p.jobs <- job }

// finish waits until all jobs are done.
func (p *pool) finish() {
	close(p.jobs)
	p.workers.Wait()
}

// binary is an opened Binary.
type binary struct {
	Binary
	img   *facts.Image
	texts *source.Texts
	emit  func(va uint64) (string, error) // the text of a function
	stub  func(va uint64) bool            // whether the code is a stub and no function
}

// ErrHeldOut says that a function is held out, see IsHeldOut.
var ErrHeldOut = errors.New("the function is held out, and nobody may look at it (tools/semoracle/RULES.md R17)")

func openBinary(b Binary) (*binary, error) {
	out := &binary{Binary: b}
	var err error
	if out.img, err = facts.Open(b.Path); err != nil {
		return nil, err
	}
	if out.texts, err = source.Open(b.Path); err != nil {
		out.close()
		return nil, err
	}
	out.emit = out.texts.Emit
	out.stub = func(va uint64) bool { _, ok := out.img.StubAt(va); return ok }
	return out, nil
}

func (b *binary) close() {
	_ = b.img.Close()
	if b.texts != nil {
		_ = b.texts.Close()
	}
}

// functions is all code but the stubs: those of the VM, those that test a type, and those that
// allocate an object of a class.
func (b *binary) functions() []facts.Func {
	return slices.DeleteFunc(slices.Clone(b.img.Funcs()), func(f facts.Func) bool { return b.stub != nil && b.stub(f.VA) })
}

// population is the functions of bw, by address, with the names that put them there: the
// name in the symbol table; without one, the name in the snapshot; and where that has none,
// because functions share the code, the name in the header of the emitted text. A function
// that nothing names is an error, since it can be one of them.
func (b *binary) population() ([]facts.Func, error) {
	funcs := b.functions()
	var failed []error
	for n := range funcs {
		var err error
		if funcs[n].Name, err = b.nameOf(funcs[n]); err != nil {
			failed = append(failed, err)
		}
	}
	return slices.DeleteFunc(funcs, func(f facts.Func) bool { return !inBW(f.Name) }), errors.Join(failed...)
}

// nameOf is the name of a function in the population. The initialiser of a global or of a
// member always has the snapshot's, init:x or C.init:x, because a symbol table calls it x or
// C.x like what it initialises.
func (b *binary) nameOf(fn facts.Func) (string, error) {
	if strings.HasPrefix(fn.Name, "init:") || strings.Contains(fn.Name, ".init:") {
		return fn.Name, nil
	}
	if name := cmp.Or(b.img.Symtab()[fn.VA], fn.Name); name != "" {
		return name, nil
	}
	text, err := b.emit(fn.VA)
	if err == nil {
		if name := headerName(text); name != "" {
			return name, nil
		}
		err = fmt.Errorf("the header %q cannot be read", header(text))
	}
	return "", fmt.Errorf("nothing says what the function at %#x is called: %w", fn.VA, err)
}

// inBW reports whether a function of that name is in the population bw.
func inBW(name string) bool {
	name = strings.TrimPrefix(strings.TrimPrefix(name, "new "), "init:")
	return strings.HasPrefix(name, "bw") || strings.HasPrefix(name, "Bw")
}

// header is the line of an emitted text that has the function's signature.
func header(text string) string {
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(line, "//") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// headerName is the function's name in the header of an emitted text, without the suffix
// that makes it unique, "" if the header cannot be read. The name is the word in front of the
// parameters, with type parameters in between or without. The parentheses of a record or a
// function type, which can stand in front of it, are no parameters.
func headerName(text string) string {
	word, angles, parens := "", 0, 0
	for _, c := range header(text) {
		switch {
		case c == '<':
			angles++
		case c == '>':
			angles--
		case angles > 0:
		case c == '(':
			if parens == 0 && word != "" && word != "Function" {
				name, _, _ := facts.SplitName(word)
				return name
			}
			parens++
		case c == ')':
			parens--
		case parens > 0:
		case c == '_' || c == '$' || unicode.IsLetter(c) || unicode.IsDigit(c):
			word += string(c)
		default:
			word = ""
		}
	}
	return ""
}

// judge judges a function whose Name is that in the population. If the decompiler gives no
// text, the verdict is unreadable, reason no-text.
func (b *binary) judge(fn facts.Func) Result {
	name := fn.Name
	fn, _ = b.img.Func(fn.VA) // the oracle goes by the name in the snapshot
	var r Result
	if text, err := b.emit(fn.VA); err != nil {
		r = Result{VA: fn.VA, Finding: judge.Finding{Verdict: judge.Unreadable, Reason: "no-text", Detail: err.Error()}}
	} else {
		r = Function(b.img, text, fn, Config{})
	}
	r.Sample, r.Func, r.Size, r.TextPath = b.Sample, name, fn.Size, TextPath
	if IsRealApp(b.Sample) {
		r.ID = hiddenKey(b.Sample, fn)
	}
	return r
}

// SelfTest runs the cases, opening each sample that they name once, and writes a line for
// each. It returns how many have not given what they expect. A case for a function that is held
// out is refused: its verdict would say what the text of that function has to be.
func (r *Runner) SelfTest(w io.Writer, cases []Case, bins []Binary) (failed int, err error) {
	images := map[string]*facts.Image{}
	defer func() {
		for _, img := range images {
			_ = img.Close()
		}
	}()
	for _, c := range cases {
		if !c.IsSynthetic() && IsHeldOut(c.Func) && !inBW(c.Func) {
			return 0, fmt.Errorf("case %s: %w", c.Name, ErrHeldOut)
		}
	}
	for _, c := range cases {
		if c.IsSynthetic() || images[c.Sample] != nil {
			continue
		}
		n := slices.IndexFunc(bins, func(b Binary) bool { return b.Sample == c.Sample })
		if n < 0 {
			return 0, fmt.Errorf("case %s needs the binary %s.so", c.Name, c.Sample)
		}
		img, err := facts.Open(bins[n].Path)
		if err != nil {
			return 0, err
		}
		images[c.Sample] = img
	}
	results, failures := make([]Result, len(cases)), make([]error, len(cases))
	workers := newPool(r.Workers)
	for n, c := range cases {
		workers.do(func() {
			results[n], failures[n] = guarded(r.Limit, c.Name, false, func() (Result, error) {
				return c.Run(func(sample string) (*facts.Image, error) { return images[sample], nil }, Config{})
			})
		})
	}
	workers.finish()
	verdict := func(v judge.Verdict, reason string, line int) string {
		out := strings.TrimSpace(string(v) + " " + reason)
		if line != 0 {
			out += fmt.Sprintf(", line %d", line)
		}
		return out
	}
	for n, c := range cases {
		f := results[n].Finding
		status, got := "ok  ", verdict(f.Verdict, f.Reason, f.Line)
		if failures[n] != nil {
			got = failures[n].Error()
		}
		if failures[n] != nil || f.Verdict != c.Verdict || c.Reason != "" && f.Reason != c.Reason || c.Line != 0 && f.Line != c.Line {
			status = "FAIL"
			failed++
		}
		_, _ = fmt.Fprintf(w, "%s %s %s: expected %s; actual %s\n", status, c.Name, c.Sample, verdict(c.Verdict, c.Reason, c.Line), got)
	}
	return failed, nil
}
