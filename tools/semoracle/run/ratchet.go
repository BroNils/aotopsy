// # Ratchet
//
// A Baseline holds verdict and reason of every function of a population, and Compare fails
// when one gets worse. What it cannot see is another fault with the same reason: a text that
// returns a wrong result and now returns another wrong one, or has it on another line, is
// differs, result, before and after. The baseline has no line, address or detail, because
// these move with every change of the text, and a detail can hold strings of the binary.
//
// Of held-out there are Tiers instead, which only have totals.
package run

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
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
	// Functions are the verdicts with their reasons, by Result.Key.
	Functions map[string]string `json:"functions"`
	// Quick are the keys of the quick tier of a real app. Elsewhere the addresses say it.
	Quick []string `json:"quick,omitempty"`
}

// checkQuick is an error if a quick check could not know what it has to look at.
func (s sampleState) checkQuick(sample string) error {
	want := 0
	if IsRealApp(sample) {
		want = min(len(s.Functions), QuotaOf(sample, false).Wide)
	}
	if n := len(slices.Compact(slices.Sorted(slices.Values(s.Quick)))); n != want {
		return fmt.Errorf("%d functions in the quick tier, want %d", n, want)
	}
	for _, key := range s.Quick {
		if _, ok := s.Functions[key]; !ok {
			return fmt.Errorf("%s is in the quick tier, and no function", key)
		}
	}
	return nil
}

// state is one entry of sampleState.Functions.
type state struct {
	name    string
	verdict judge.Verdict
	reason  string
}

// NewBaseline takes the results of one run over all of bins.
func NewBaseline(population string, bins []Binary, results []Result) (*Baseline, error) {
	if population == HeldOut {
		return nil, errors.New("held-out has no baseline by function")
	}
	if len(bins) == 0 {
		return nil, errors.New("no binaries")
	}
	b := &Baseline{Population: population, Counts: map[judge.Verdict]int{}, Samples: map[string]sampleState{}}
	for _, bin := range bins {
		b.Samples[bin.Sample] = sampleState{SHA256: bin.SHA256, Counts: map[judge.Verdict]int{}, Functions: map[string]string{}}
	}
	seen := map[place]bool{}
	for _, r := range sorted(results) {
		s, ok := b.Samples[r.Sample]
		if !ok {
			return nil, fmt.Errorf("%s: a result of no binary", describe(r))
		}
		if err := unusable(r, seen); err != nil {
			return nil, err
		}
		s.Functions[r.Key()] = strings.TrimSpace(string(r.Finding.Verdict) + " " + r.Finding.Reason)
		s.Counts[r.Finding.Verdict]++
		b.Counts[r.Finding.Verdict]++
		if r.Quick && IsRealApp(r.Sample) {
			s.Quick = append(s.Quick, r.Key())
			b.Samples[r.Sample] = s
		}
	}
	for name, s := range b.Samples {
		if len(s.Functions) == 0 {
			return nil, fmt.Errorf("%s: no results", name)
		}
		if err := s.checkQuick(name); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return b, nil
}

// place is where a function is: its address, or the key that stands for that. Together with
// the hash of the binary it says which code is meant, whatever the function is called.
type place struct{ sample, at string }

func placeOf(r Result) place {
	at, _, _ := strings.Cut(r.Key(), " ")
	return place{r.Sample, at}
}

// unusable says what is wrong with a result, and adds it to seen.
func unusable(r Result, seen map[place]bool) error {
	if r.Population == HeldOut {
		return errors.New("a result of held-out")
	}
	at := placeOf(r)
	if _, err := parsePlace(at.at); err != nil {
		return fmt.Errorf("%s: a result without a key", describe(r))
	}
	if seen[at] {
		return fmt.Errorf("two results for %s", describe(r))
	}
	seen[at] = true
	if !slices.Contains(judge.Verdicts, r.Finding.Verdict) {
		return fmt.Errorf("%s: %q is no verdict", describe(r), r.Finding.Verdict)
	}
	return nil
}

func writeJSON(w io.Writer, v any) error {
	out := json.NewEncoder(w)
	out.SetEscapeHTML(false)
	out.SetIndent("", " ")
	return out.Encode(v)
}

// readJSON reads one value that writeJSON has written, and nothing else.
func readJSON(r io.Reader, v any) error {
	in := json.NewDecoder(r)
	in.DisallowUnknownFields()
	if err := in.Decode(v); err != nil {
		return err
	}
	if in.More() {
		return errors.New("something behind the end of the baseline")
	}
	return nil
}

// Write writes the baseline as it is tracked.
func (b *Baseline) Write(w io.Writer) error { return writeJSON(w, b) }

// ReadBaseline reads what Write has written, and nothing else.
func ReadBaseline(r io.Reader) (*Baseline, error) {
	b := &Baseline{}
	if err := readJSON(r, b); err != nil {
		return nil, err
	}
	if len(b.Samples) == 0 {
		return nil, errors.New("a baseline without binaries")
	}
	total := map[judge.Verdict]int{}
	for name, s := range b.Samples {
		if len(s.SHA256) != 64 {
			return nil, fmt.Errorf("%s has no hash", name)
		}
		functions, err := s.byPlace()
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
		if err := s.checkQuick(name); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if !maps.Equal(total, b.Counts) {
		return nil, errors.New("the counts are not those of the functions")
	}
	return b, nil
}

// byPlace are the functions by what place.at has for them.
func (s sampleState) byPlace() (map[string]state, error) {
	out := map[string]state{}
	for key, line := range s.Functions {
		at, name, _ := strings.Cut(key, " ")
		if _, err := parsePlace(at); err != nil {
			return nil, fmt.Errorf("%q does not begin with an address", key)
		}
		verdict, reason, _ := strings.Cut(line, " ")
		if !slices.Contains(judge.Verdicts, judge.Verdict(verdict)) {
			return nil, fmt.Errorf("%s: %q is no verdict", key, line)
		}
		if _, twice := out[at]; twice {
			return nil, fmt.Errorf("two functions at %s", at)
		}
		out[at] = state{name, judge.Verdict(verdict), reason}
	}
	return out, nil
}

// parsePlace is the address or the number of the key that a place has.
func parsePlace(at string) (uint64, error) {
	if key, ok := strings.CutPrefix(at, "#"); ok {
		return strconv.ParseUint(key, 16, 64)
	}
	va, err := strconv.ParseUint(at, 0, 64)
	if err == nil && at != fmt.Sprintf("%#x", va) {
		err = errors.New("not as it is written")
	}
	return va, err
}

// quickPart is what the quick tier has of the functions of a sample: those with the smallest
// ranks, as Choose takes them, or for a real app those that the baseline says.
func (s sampleState) quickPart(sample string, functions map[string]state) map[string]bool {
	quick := s.Quick
	if !IsRealApp(sample) {
		rank := func(at string) uint64 {
			va, _ := parsePlace(at) // byPlace has read it
			return Rank(sample, va)
		}
		quick = slices.SortedFunc(maps.Keys(functions), func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })
		quick = quick[:min(len(quick), QuotaOf(sample, false).Wide)]
	}
	out := map[string]bool{}
	for _, at := range quick {
		out[at] = true
	}
	return out
}

// Scope is what of a population a run was over.
type Scope int

const (
	FullTier     Scope = iota
	QuickTier          // the quick tier of all binaries
	SomeBinaries       // of bw, that somebody has chosen
)

// Report is what has changed against a baseline. Every line of Failures is a reason why the
// gate fails, those of Notes are to be known.
type Report struct {
	Failures, Notes []string
	// Judged of Recorded functions of the baseline have been looked at.
	Judged, Recorded int
}

func (r *Report) fail(format string, args ...any) {
	r.Failures = append(r.Failures, fmt.Sprintf(format, args...))
}

func (r *Report) note(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

// Compare compares the results of a run over bins with the baseline. It fails when the
// binaries or the functions are not the recorded ones, when a function is no longer equal,
// and when one differs that did not, or not for that reason. This is stricter than comparing
// the numbers of differs, where a text that has been put right would hide one that has gone
// wrong. Everything else that has changed, a reason too, is a note.
//
// If the run was not over the whole population, functions that it had not to look at are no
// failure, and are counted. Those are, of bw, all of the binaries that are not in the quick
// tier or were not chosen, and otherwise what is not in the quick tier. A binary or a function
// that it had to look at and has no result for is a failure all the same.
func (b *Baseline) Compare(bins []Binary, results []Result, scope Scope) Report {
	whole := scope == FullTier
	var rep Report
	// Of binaries that are not the recorded ones, the functions say nothing.
	comparable := map[string]map[string]state{}
	paths := map[string]string{} // of the binaries that are here
	for _, bin := range bins {
		file := filepath.Base(bin.Path)
		paths[bin.Sample] = bin.Path
		switch s, ok := b.Samples[bin.Sample]; {
		case !ok:
			rep.fail("extra binary %s: not in the baseline", file)
		case s.SHA256 != bin.SHA256:
			rep.fail("changed binary %s: its hash is %s, the baseline has %s", file, bin.SHA256, s.SHA256)
		default:
			functions, err := s.byPlace()
			if err != nil {
				rep.fail("%s: %v", bin.Sample, err)
				continue
			}
			comparable[bin.Sample] = functions
		}
	}
	for _, sample := range slices.Sorted(maps.Keys(b.Samples)) {
		rep.Recorded += len(b.Samples[sample].Functions)
		if paths[sample] == "" && (whole || b.Population != BW || scope == QuickTier && QuickBW(sample)) {
			rep.fail("missing binary %s.so: in the baseline, not in this run", sample)
		}
	}

	seen := map[place]bool{}
	for _, r := range sorted(results) {
		if r.Population != HeldOut && paths[r.Sample] == "" {
			rep.fail("%s: a result of no binary", describe(r))
			continue
		}
		if err := unusable(r, seen); err != nil {
			rep.fail("%v", err)
			continue
		}
		functions, ok := comparable[r.Sample]
		if !ok {
			continue
		}
		was, known := functions[placeOf(r).at]
		if known {
			rep.Judged++
		}
		now := r.Finding.Verdict
		rank := func(v judge.Verdict) int { return slices.Index(judge.Verdicts, v) }
		explain := "\n  " + explainCommand(paths[r.Sample], r)
		switch {
		case !known:
			rep.fail("not in the baseline: %s", describe(r))
		case was.verdict == now && was.reason == r.Finding.Reason:
		case was.verdict == now && now == judge.Differs:
			rep.fail("other reason: %s, was %s%s", describe(r), was.reason, explain)
		case was.verdict == now:
			rep.note("other reason: %s, was %s%s", describe(r), was.reason, explain)
		case was.verdict == judge.Equal:
			rep.fail("left equal: %s%s", describe(r), explain)
		case now == judge.Differs:
			rep.fail("new differs: %s, was %s %s%s", describe(r), was.verdict, was.reason, explain)
		case was.verdict == judge.Differs && now != judge.Equal && now != judge.Thin:
			rep.note("left differs: %s, was %s", describe(r), was.reason)
		case rank(now) > rank(was.verdict):
			rep.note("better: %s, was %s %s", describe(r), was.verdict, was.reason)
		default:
			rep.note("worse: %s, was %s %s", describe(r), was.verdict, was.reason)
		}
	}
	for _, sample := range slices.Sorted(maps.Keys(comparable)) {
		functions := comparable[sample]
		part := b.Samples[sample].quickPart(sample, functions)
		// By address: they are written alike, so the shorter one is the smaller.
		for _, at := range slices.SortedFunc(maps.Keys(functions), func(a, b string) int {
			return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
		}) {
			if f := functions[at]; !seen[place{sample, at}] && (whole || b.Population == BW || part[at]) {
				rep.fail("no result: %s, was %s", strings.TrimSpace(sample+" "+at+" "+f.name), f.verdict)
			}
		}
	}
	if rep.Judged == 0 && len(rep.Failures) == 0 {
		rep.fail("nothing of the baseline has been looked at")
	}
	return rep
}

// explainCommand is what shows how the verdict on a result came about. A # begins a comment
// in a shell.
func explainCommand(path string, r Result) string {
	at := placeOf(r).at
	if strings.HasPrefix(at, "#") {
		at = "'" + at + "'"
	}
	return fmt.Sprintf("scripts/oracle.sh explain %s %s", path, at)
}

// describe says all about a result that leads to the disassembly, and may be shown.
func describe(r Result) string {
	r = r.public()
	f := r.Finding
	out := strings.TrimSpace(fmt.Sprintf("%s %s: %s %s", r.Sample, r.Key(), f.Verdict, f.Reason))
	if f.PC != 0 {
		out += fmt.Sprintf(" at %#x", f.PC)
	}
	if f.Detail != "" {
		out += ": " + f.Detail
	}
	return out
}

// Totals is what is kept of a run over held-out.
type Totals struct {
	Population string                `json:"population"`
	Counts     map[judge.Verdict]int `json:"counts"`
}

func (t Totals) functions() (n int) {
	for _, count := range t.Counts {
		n += count
	}
	return n
}

// Tiers is the baseline of held-out. Nobody is to know more of its functions than how many
// there are of each verdict, so that nobody can work on them by accident.
type Tiers struct {
	Binaries string `json:"binaries"` // a hash over all of their hashes
	Quick    Totals `json:"quick"`
	Full     Totals `json:"full"`
}

// NewTiers takes the results of one run over the full tier.
func NewTiers(bins []Binary, results []Result) (*Tiers, error) {
	t := &Tiers{Binaries: hashOfAll(bins), Quick: Totals{HeldOut, map[judge.Verdict]int{}}, Full: Totals{HeldOut, map[judge.Verdict]int{}}}
	for _, r := range results {
		if r.Population != HeldOut {
			return nil, fmt.Errorf("%s: not of held-out", describe(r))
		}
		t.Full.Counts[r.Finding.Verdict]++
		if r.Quick {
			t.Quick.Counts[r.Finding.Verdict]++
		}
	}
	return t, t.check()
}

func hashOfAll(bins []Binary) string {
	var lines []string
	for _, b := range bins {
		lines = append(lines, b.SHA256+"  "+b.Sample+"\n")
	}
	slices.Sort(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(h[:])
}

func (t *Tiers) check() error {
	if len(t.Binaries) != 64 {
		return errors.New("held-out: no hash of the binaries")
	}
	for _, tier := range []Totals{t.Quick, t.Full} {
		if tier.Population != HeldOut || tier.functions() == 0 {
			return errors.New("held-out: a tier without functions")
		}
		for v := range tier.Counts {
			if !slices.Contains(judge.Verdicts, v) {
				return fmt.Errorf("held-out: %q is no verdict", v)
			}
			if t.Quick.Counts[v] > t.Full.Counts[v] {
				return errors.New("held-out: the quick tier has more than the full one")
			}
		}
	}
	return nil
}

// Write writes the totals as they are tracked.
func (t *Tiers) Write(w io.Writer) error { return writeJSON(w, t) }

// ReadTiers reads what Write has written, and nothing else.
func ReadTiers(r io.Reader) (*Tiers, error) {
	t := &Tiers{}
	if err := readJSON(r, t); err != nil {
		return nil, err
	}
	return t, t.check()
}

// Compare compares the results of a run over the full tier, or over the quick one if it was not
// whole. It fails when the binaries or the number of functions are not the recorded ones. A
// total that has changed is a note, whichever way it went: a failure would ask somebody to look
// at the function, and nobody may.
func (t *Tiers) Compare(bins []Binary, results []Result, scope Scope) Report {
	was := t.Quick
	if scope == FullTier {
		was = t.Full
	}
	rep := Report{Judged: len(results), Recorded: t.Full.functions()}
	if hashOfAll(bins) != t.Binaries {
		rep.fail("held-out: the binaries are not the recorded ones")
	}
	now := map[judge.Verdict]int{}
	for _, r := range results {
		now[r.Finding.Verdict]++
		if !slices.Contains(judge.Verdicts, r.Finding.Verdict) {
			rep.fail("held-out: %q is no verdict", r.Finding.Verdict)
		}
	}
	if len(results) != was.functions() {
		rep.fail("held-out: %d functions, the baseline has %d", len(results), was.functions())
	}
	for _, v := range judge.Verdicts {
		if now[v] != was.Counts[v] {
			rep.note("held-out: %d %s, was %d", now[v], v, was.Counts[v])
		}
	}
	return rep
}
