//go:build semoracle

package run

import (
	"cmp"
	"errors"
	"fmt"
	"io"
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

// Runner judges the functions of the population bw in a list of binaries, one binary after
// the other. The results do not depend on the number of workers. No more than three binaries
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

// Run returns either a result for every function of the population or an error, never a part
// of the results. A binary that does not open or has no such function, a panic, a function
// that takes longer than the limit and a failure of Unicorn are errors: they say nothing
// about the text, so they must not look like a verdict. Each error names binary and function.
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
			s.binary, s.funcs = nil, nil // which hold the code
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
	funcs   []facts.Func
	results []Result
	failed  []error // by function
	err     error   // of the binary
}

func (s *sample) open(r *Runner, bin Binary) {
	s.name = bin.Sample
	s.binary, s.err = guarded(r.Limit, bin.Path, func() (*binary, error) { return r.open(bin) })
	if s.err != nil {
		return
	}
	s.funcs, s.err = guarded(r.Limit, bin.Path, func() ([]facts.Func, error) {
		funcs, err := s.binary.population()
		if err == nil && len(funcs) == 0 {
			err = errors.New("no function of the population")
		}
		if err != nil {
			return nil, err
		}
		return funcs, nil
	})
	s.results, s.failed = make([]Result, len(s.funcs)), make([]error, len(s.funcs))
}

// largestFirst are the numbers of the functions. The large ones tend to take the longest, and
// no worker should begin with one when the others have finished.
func (s *sample) largestFirst() []int {
	out := make([]int, len(s.funcs))
	for n := range out {
		out[n] = n
	}
	slices.SortStableFunc(out, func(a, b int) int { return cmp.Compare(s.funcs[b].Size, s.funcs[a].Size) })
	return out
}

func (s *sample) judge(r *Runner, n int) {
	what := fmt.Sprintf("%s %#x %s", s.name, s.funcs[n].VA, s.funcs[n].Name)
	b, fn := s.binary, s.funcs[n] // a function that hangs keeps them
	s.results[n], s.failed[n] = guarded(r.Limit, what, func() (Result, error) {
		out := r.judge(b, fn)
		return out, engineFailure(out)
	})
}

const engineReason = "engine" // of a verdict that is none, see engineFailure

// engineFailure is the failure of Unicorn that a result stands for.
func engineFailure(r Result) error {
	if r.Finding.Verdict == judge.Unmodelled && r.Finding.Reason == engineReason {
		return errors.New("engine: " + r.Finding.Detail)
	}
	return nil
}

var errLimit = errors.New("longer than the limit")

// guarded is f, whose panic and whose running for longer than limit are errors. It leaves a
// call that has not come back behind.
func guarded[T any](limit time.Duration, what string, f func() (T, error)) (T, error) {
	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		var o outcome
		defer func() {
			if p := recover(); p != nil {
				o.err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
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

// ErrHeldOut says that a function belongs to held-out.
var ErrHeldOut = errors.New("the function is held out")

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
	return out, nil
}

func (b *binary) close() {
	_ = b.img.Close()
	if b.texts != nil {
		_ = b.texts.Close()
	}
}

// population is the functions of bw, by address, with the names that put them there: the
// name in the symbol table; without one, the name in the snapshot; and where that has none,
// because functions share the code or it is a stub that allocates, the name in the header
// of the emitted text. A function that nothing names is an error, since it can be one of them.
func (b *binary) population() ([]facts.Func, error) {
	funcs := slices.Clone(b.img.Funcs())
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
	if stub, ok := b.img.StubAt(fn.VA); ok {
		// Those of the VM lie in front of the code that has text. If it allocates an object of
		// ours, the name says so.
		return stub.Name, nil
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
	r.Sample, r.Func, r.TextPath = b.Sample, name, TextPath
	return r
}

// SelfTest runs the cases, opening each sample that they name once, and writes a line for
// each. It returns how many have not given what they expect.
func (r *Runner) SelfTest(w io.Writer, cases []Case, bins []Binary) (failed int, err error) {
	images := map[string]*facts.Image{}
	defer func() {
		for _, img := range images {
			_ = img.Close()
		}
	}()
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
			results[n], failures[n] = guarded(r.Limit, c.Name, func() (Result, error) {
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
