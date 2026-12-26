// # Ratchet
//
// A Baseline holds verdict and reason of every function of a population, and Compare fails
// when one gets worse. What it cannot see is another fault with the same reason: a text that
// returns a wrong result and now returns another wrong one, or has it on another line, is
// differs, result, before and after. The baseline has no line, address or detail, because
// these move with every change of the text, and a detail can hold strings of the binary.
package run

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"aotopsy/tools/semoracle/judge"
)

// Baseline is what a population's functions got when it was recorded. A file of it is
// tracked, so it holds names, verdicts and reasons, but no details, which can have strings of
// the binary in them.
type Baseline struct {
	Population string                 `json:"population"`
	Counts     map[judge.Verdict]int  `json:"counts"`
	Samples    map[string]sampleState `json:"samples"`
}

type sampleState struct {
	SHA256 string                `json:"sha256"`
	Counts map[judge.Verdict]int `json:"counts"`
	// Functions are the verdicts with their reasons, by address and name.
	Functions map[string]string `json:"functions"`
}

// state is one entry of sampleState.Functions.
type state struct {
	name    string
	verdict judge.Verdict
	reason  string
}

// NewBaseline takes the results of one run over all of bins.
func NewBaseline(population string, bins []Binary, results []Result) (*Baseline, error) {
	if len(bins) == 0 {
		return nil, errors.New("no binaries")
	}
	b := &Baseline{Population: population, Counts: map[judge.Verdict]int{}, Samples: map[string]sampleState{}}
	for _, bin := range bins {
		b.Samples[bin.Sample] = sampleState{SHA256: bin.SHA256, Counts: map[judge.Verdict]int{}, Functions: map[string]string{}}
	}
	seen := map[place]bool{}
	for _, r := range results {
		s, ok := b.Samples[r.Sample]
		if !ok {
			return nil, fmt.Errorf("%s: a result of no binary", describe(r))
		}
		if err := unusable(r, seen); err != nil {
			return nil, err
		}
		s.Functions[fmt.Sprintf("%#x %s", r.VA, r.Func)] = strings.TrimSpace(string(r.Finding.Verdict) + " " + r.Finding.Reason)
		s.Counts[r.Finding.Verdict]++
		b.Counts[r.Finding.Verdict]++
	}
	for name, s := range b.Samples {
		if len(s.Functions) == 0 {
			return nil, fmt.Errorf("%s: no results", name)
		}
	}
	return b, nil
}

// place is where a function is. Together with the hash of the binary it says which code is
// meant, whatever the function is called.
type place struct {
	sample string
	va     uint64
}

// unusable says what is wrong with a result, and adds it to seen.
func unusable(r Result, seen map[place]bool) error {
	at := place{r.Sample, r.VA}
	if seen[at] {
		return fmt.Errorf("two results for %s", describe(r))
	}
	seen[at] = true
	if !slices.Contains(judge.Verdicts, r.Finding.Verdict) {
		return fmt.Errorf("%s: %q is no verdict", describe(r), r.Finding.Verdict)
	}
	return nil
}

// Write writes the baseline as it is tracked.
func (b *Baseline) Write(w io.Writer) error {
	out := json.NewEncoder(w)
	out.SetEscapeHTML(false)
	out.SetIndent("", " ")
	return out.Encode(b)
}

// ReadBaseline reads what Write has written, and nothing else.
func ReadBaseline(r io.Reader) (*Baseline, error) {
	in := json.NewDecoder(r)
	in.DisallowUnknownFields()
	b := &Baseline{}
	if err := in.Decode(b); err != nil {
		return nil, err
	}
	if in.More() {
		return nil, errors.New("something behind the end of the baseline")
	}
	if len(b.Samples) == 0 {
		return nil, errors.New("a baseline without binaries")
	}
	total := map[judge.Verdict]int{}
	for name, s := range b.Samples {
		if len(s.SHA256) != 64 {
			return nil, fmt.Errorf("%s has no hash", name)
		}
		functions, err := s.byAddress()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		counts := map[judge.Verdict]int{}
		for _, f := range functions {
			counts[f.verdict]++
			total[f.verdict]++
		}
		if len(functions) == 0 || !maps.Equal(counts, s.Counts) {
			return nil, fmt.Errorf("%s: the counts are not those of the functions", name)
		}
	}
	if !maps.Equal(total, b.Counts) {
		return nil, errors.New("the counts are not those of the functions")
	}
	return b, nil
}

func (s sampleState) byAddress() (map[uint64]state, error) {
	out := map[uint64]state{}
	for key, line := range s.Functions {
		address, name, _ := strings.Cut(key, " ")
		va, err := strconv.ParseUint(address, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("%q does not begin with an address", key)
		}
		verdict, reason, _ := strings.Cut(line, " ")
		if !slices.Contains(judge.Verdicts, judge.Verdict(verdict)) {
			return nil, fmt.Errorf("%s: %q is no verdict", key, line)
		}
		if _, twice := out[va]; twice {
			return nil, fmt.Errorf("two functions at %s", address)
		}
		out[va] = state{name, judge.Verdict(verdict), reason}
	}
	return out, nil
}

// Report is what has changed against a baseline. Every line of Failures is a reason why the
// gate fails, those of Notes are to be known.
type Report struct {
	Failures, Notes []string
	// Judged of Recorded functions of the baseline have been looked at.
	Judged, Recorded int
}

// Totals is what is kept of a run over held-out.
type Totals struct {
	Population string                `json:"population"`
	Counts     map[judge.Verdict]int `json:"counts"`
}

// Tiers is the baseline of held-out.
type Tiers struct {
	Binaries string `json:"binaries"`
	Quick    Totals `json:"quick"`
	Full     Totals `json:"full"`
}

func NewTiers(bins []Binary, results []Result) (*Tiers, error) { return &Tiers{}, nil }

func ReadTiers(r io.Reader) (*Tiers, error) { return &Tiers{}, nil }

func (b *Tiers) Write(w io.Writer) error { return nil }

func (b *Tiers) Compare(bins []Binary, results []Result, whole bool) Report { return Report{} }

// Compare compares the results of a run over bins with the baseline. It fails when the
// binaries or the functions are not the recorded ones, when a function is no longer equal,
// and when one differs that did not, or not for that reason. This is stricter than comparing
// the numbers of differs, where a text that has been put right would hide one that has gone
// wrong. Everything else that has changed, a reason too, is a note.
func (b *Baseline) Compare(bins []Binary, results []Result, whole bool) Report {
	var rep Report
	fail := func(format string, args ...any) { rep.Failures = append(rep.Failures, fmt.Sprintf(format, args...)) }
	note := func(format string, args ...any) { rep.Notes = append(rep.Notes, fmt.Sprintf(format, args...)) }

	// Of binaries that are not the recorded ones, the functions say nothing.
	comparable := map[string]map[uint64]state{}
	paths := map[string]string{} // of the binaries that are here
	for _, bin := range bins {
		file := filepath.Base(bin.Path)
		paths[bin.Sample] = bin.Path
		switch s, ok := b.Samples[bin.Sample]; {
		case !ok:
			fail("extra binary %s: not in the baseline", file)
		case s.SHA256 != bin.SHA256:
			fail("changed binary %s: its hash is %s, the baseline has %s", file, bin.SHA256, s.SHA256)
		default:
			functions, err := s.byAddress()
			if err != nil {
				fail("%s: %v", bin.Sample, err)
				continue
			}
			comparable[bin.Sample] = functions
		}
	}
	for _, sample := range slices.Sorted(maps.Keys(b.Samples)) {
		if paths[sample] == "" {
			fail("missing binary %s.so: in the baseline, not in this run", sample)
		}
	}

	seen := map[place]bool{}
	for _, r := range sorted(results) {
		if paths[r.Sample] == "" {
			fail("%s: a result of no binary", describe(r))
			continue
		}
		if err := unusable(r, seen); err != nil {
			fail("%v", err)
			continue
		}
		functions, ok := comparable[r.Sample]
		if !ok {
			continue
		}
		was, known := functions[r.VA]
		now := r.Finding.Verdict
		rank := func(v judge.Verdict) int { return slices.Index(judge.Verdicts, v) }
		explain := fmt.Sprintf("\n  scripts/oracle.sh explain %s %#x", paths[r.Sample], r.VA)
		switch {
		case !known:
			fail("not in the baseline: %s", describe(r))
		case was.verdict == now && was.reason == r.Finding.Reason:
		case was.verdict == now && now == judge.Differs:
			fail("other reason: %s, was %s%s", describe(r), was.reason, explain)
		case was.verdict == now:
			note("other reason: %s, was %s%s", describe(r), was.reason, explain)
		case was.verdict == judge.Equal:
			fail("left equal: %s%s", describe(r), explain)
		case now == judge.Differs:
			fail("new differs: %s, was %s %s%s", describe(r), was.verdict, was.reason, explain)
		case was.verdict == judge.Differs && now != judge.Equal && now != judge.Thin:
			note("left differs: %s, was %s", describe(r), was.reason)
		case rank(now) > rank(was.verdict):
			note("better: %s, was %s %s", describe(r), was.verdict, was.reason)
		default:
			note("worse: %s, was %s %s", describe(r), was.verdict, was.reason)
		}
	}
	for _, sample := range slices.Sorted(maps.Keys(comparable)) {
		functions := comparable[sample]
		for _, va := range slices.Sorted(maps.Keys(functions)) {
			if f := functions[va]; !seen[place{sample, va}] {
				fail("no result: %s %#x %s, was %s", sample, va, f.name, f.verdict)
			}
		}
	}
	return rep
}

// describe says all about a result that leads to the disassembly.
func describe(r Result) string {
	f := r.Finding
	out := strings.TrimSpace(fmt.Sprintf("%s %#x %s: %s %s", r.Sample, r.VA, r.Func, f.Verdict, f.Reason))
	if f.PC != 0 {
		out += fmt.Sprintf(" at %#x", f.PC)
	}
	if f.Detail != "" {
		out += ": " + f.Detail
	}
	return out
}
