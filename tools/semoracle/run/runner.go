//go:build semoracle

package run

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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

	jobs := make(chan func())
	var workers, open sync.WaitGroup
	for range max(1, r.Workers) {
		workers.Go(func() {
			for job := range jobs {
				job()
			}
		})
	}
	for s := range opened {
		var functions sync.WaitGroup
		for _, n := range s.largestFirst() {
			functions.Add(1)
			jobs <- func() {
				defer functions.Done()
				if hung.Load() {
					return
				}
				if s.judge(r, n); errors.Is(s.failed[n], errLimit) {
					hung.Store(true)
				}
			}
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
	close(jobs)
	workers.Wait()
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
		funcs := s.binary.population()
		if len(funcs) == 0 {
			return nil, errors.New("no function of the population")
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

// engineFailure is the failure of Unicorn that a result stands for.
func engineFailure(r Result) error {
	if r.Finding.Verdict == judge.Unmodelled && r.Finding.Reason == "engine" {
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

// inParallel calls f with 0 to n-1.
func inParallel(n, workers int, f func(int)) {
	var group sync.WaitGroup
	next := make(chan int)
	for range max(1, workers) {
		group.Go(func() {
			for i := range next {
				f(i)
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	group.Wait()
}

// binary is an opened Binary.
type binary struct {
	Binary
	img   *facts.Image
	texts *source.Texts
}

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
	return out, nil
}

// release closes an image and lets go of what Function keeps for it.
func release(img *facts.Image) {
	callers.Delete(img)
	_ = img.Close()
}

func (b *binary) close() {
	release(b.img)
	if b.texts != nil {
		_ = b.texts.Close()
	}
}

// population is the functions of bw, by address, with the names that put them there: the
// name in the symbol table; without one, the name in the snapshot; and where that has none,
// because functions share the code or it is a stub that allocates, the name in the header
// of the emitted text.
func (b *binary) population() []facts.Func {
	funcs := slices.Clone(b.img.Funcs())
	for n := range funcs {
		funcs[n].Name = b.nameOf(funcs[n])
	}
	return slices.DeleteFunc(funcs, func(f facts.Func) bool { return !inBW(f.Name) })
}

func (b *binary) nameOf(fn facts.Func) string {
	if name := cmp.Or(b.img.Symtab()[fn.VA], fn.Name); name != "" {
		return name
	}
	text, err := b.texts.Emit(fn.VA)
	if err != nil {
		return "" // a stub in front of the snapshot's code, for which there is no text
	}
	return headerName(text)
}

// inBW reports whether a function of that name is in the population bw.
func inBW(name string) bool {
	name = strings.TrimPrefix(name, "new ")
	return strings.HasPrefix(name, "bw") || strings.HasPrefix(name, "Bw")
}

var (
	printedName = regexp.MustCompile(`(?:^| )([\w$]+)\(`)
	nameSuffix  = regexp.MustCompile(`_[0-9a-f]+(_[0-9a-f]{32})?$`) // the offset, and a hash
)

// headerName is the function's name in the header of an emitted text, without the suffix
// that makes it unique, "" if there is none.
func headerName(text string) string {
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "//") {
			continue
		}
		if m := printedName.FindStringSubmatch(line); m != nil {
			return nameSuffix.ReplaceAllString(m[1], "")
		}
		break
	}
	return ""
}

// judge judges a function whose Name is that in the population. If the decompiler gives no
// text, the verdict is unreadable, reason no-text.
func (b *binary) judge(fn facts.Func) Result {
	name := fn.Name
	fn, _ = b.img.Func(fn.VA) // the oracle goes by the name in the snapshot
	var r Result
	if text, err := b.texts.Emit(fn.VA); err != nil {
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
			release(img)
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
	inParallel(len(cases), r.Workers, func(n int) {
		results[n], failures[n] = guarded(r.Limit, cases[n].Name, func() (Result, error) {
			return cases[n].Run(func(sample string) (*facts.Image, error) { return images[sample], nil }, Config{})
		})
	})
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
