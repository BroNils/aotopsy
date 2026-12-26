package run

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
)

const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func twoBinaries() []Binary {
	return []Binary{
		{Sample: "dart-1-arm64", Path: "/bin/dart-1-arm64.so", SHA256: hashA, Populations: []string{BW}},
		{Sample: "dart-1-x64", Path: "/bin/dart-1-x64.so", SHA256: hashB, Populations: []string{BW}},
	}
}

func result(sample, name string, va uint64, v judge.Verdict, reason string) Result {
	return Result{Sample: sample, Func: name, VA: va, Finding: judge.Finding{Verdict: v, Reason: reason}}
}

// recorded is a run with one function of each verdict that matters here.
func recorded() []Result {
	return []Result{
		result("dart-1-arm64", "bwEqual", 0x1000, judge.Equal, ""),
		result("dart-1-arm64", "bwDiffers", 0x2000, judge.Differs, "result"),
		result("dart-1-arm64", "bwHonest", 0x3000, judge.Honest, "args"),
		result("dart-1-x64", "bwEqual", 0x1000, judge.Equal, ""),
		result("dart-1-x64", "", 0x2000, judge.Thin, "coverage"),
	}
}

func baselineOf(t *testing.T, bins []Binary, results []Result) *Baseline {
	t.Helper()
	b, err := NewBaseline("bw", bins, results)
	if err != nil {
		t.Fatal(err)
	}
	// What is compared is what the file gives back.
	var file bytes.Buffer
	if err := b.Write(&file); err != nil {
		t.Fatal(err)
	}
	read, err := ReadBaseline(&file)
	if err != nil {
		t.Fatal(err)
	}
	return read
}

func TestRatchet(t *testing.T) {
	set := func(n int, v judge.Verdict, reason string) func([]Result) []Result {
		return func(rs []Result) []Result {
			rs[n].Finding = judge.Finding{Verdict: v, Reason: reason, Detail: "the detail", PC: 0x1010}
			return rs
		}
	}
	for name, c := range map[string]struct {
		change func([]Result) []Result
		// The report has to have a line with all of these, among the failures or the notes.
		failure, note []string
	}{
		"no change":           {change: func(rs []Result) []Result { return rs }},
		"left equal, differs": {change: set(0, judge.Differs, "result"), failure: []string{"left equal", "dart-1-arm64", "bwEqual", "0x1000", "0x1010", "result", "the detail"}},
		"left equal, thin":    {change: set(0, judge.Thin, "coverage"), failure: []string{"left equal", "dart-1-arm64", "bwEqual", "thin", "coverage"}},
		"left equal, honest":  {change: set(3, judge.Honest, "args"), failure: []string{"left equal", "dart-1-x64", "bwEqual", "honest", "args"}},
		"left equal, unmodelled": {
			change: set(0, judge.Unmodelled, "handlers"), failure: []string{"left equal", "bwEqual", "unmodelled", "handlers"},
		},
		"left equal, unreadable": {
			change: set(0, judge.Unreadable, "syntax"), failure: []string{"left equal", "bwEqual", "unreadable", "syntax"},
		},
		"new differs": {
			change: set(2, judge.Differs, "callee"), failure: []string{"new differs", "dart-1-arm64", "bwHonest", "callee", "0x3000", "0x1010", "the detail", "explain /bin/dart-1-arm64.so 0x3000"},
		},
		// The number of differs is the same, but the text of one more function is wrong.
		"one differs for another": {
			change: func(rs []Result) []Result {
				return set(2, judge.Differs, "callee")(set(1, judge.Equal, "")(rs))
			},
			failure: []string{"new differs", "bwHonest"}, note: []string{"better", "bwDiffers"},
		},
		"differs to equal":  {change: set(1, judge.Equal, ""), note: []string{"better", "dart-1-arm64", "bwDiffers", "differs", "equal"}},
		"differs to thin":   {change: set(1, judge.Thin, "coverage"), note: []string{"better", "bwDiffers", "thin"}},
		"honest to equal":   {change: set(2, judge.Equal, ""), note: []string{"better", "bwHonest", "honest", "equal"}},
		"differs to honest": {change: set(1, judge.Honest, "args"), note: []string{"left differs", "bwDiffers", "honest", "args"}},
		"differs to unreadable": {
			change: set(1, judge.Unreadable, "syntax"), note: []string{"left differs", "bwDiffers", "unreadable", "syntax"},
		},
		"differs for another reason": {
			change:  set(1, judge.Differs, "callee"),
			failure: []string{"other reason", "dart-1-arm64", "bwDiffers", "0x2000", "0x1010", "differs callee", "was result", "explain /bin/dart-1-arm64.so 0x2000"},
		},
		"honest for another reason": {
			change: set(2, judge.Honest, "result-open"),
			note:   []string{"other reason", "dart-1-arm64", "bwHonest", "0x3000", "0x1010", "honest result-open", "was args", "explain /bin/dart-1-arm64.so 0x3000"},
		},
		"thin for another reason": {change: set(4, judge.Thin, "budget"), note: []string{"other reason", "dart-1-x64", "thin budget", "was coverage"}},
		"honest to unmodelled":    {change: set(2, judge.Unmodelled, "handlers"), note: []string{"worse", "bwHonest", "unmodelled", "handlers"}},
		"vanished":                {change: func(rs []Result) []Result { return rs[1:] }, failure: []string{"no result", "dart-1-arm64", "bwEqual", "0x1000"}},
		"vanished, not equal":     {change: func(rs []Result) []Result { return slices.Delete(rs, 2, 3) }, failure: []string{"no result", "bwHonest", "0x3000"}},
		"not recorded": {
			change:  func(rs []Result) []Result { return append(rs, result("dart-1-x64", "bwNew", 0x5000, judge.Equal, "")) },
			failure: []string{"not in the baseline", "dart-1-x64", "bwNew", "0x5000"},
		},
		"nothing ran": {change: func([]Result) []Result { return nil }, failure: []string{"no result", "dart-1-x64"}},
		"no verdict":  {change: set(1, "", ""), failure: []string{"verdict", "bwDiffers"}},
		"twice":       {change: func(rs []Result) []Result { return append(rs, rs[1]) }, failure: []string{"two results", "bwDiffers", "0x2000"}},
		"of no binary": {
			change: func(rs []Result) []Result {
				return append(rs, result("dart-9-x64", "bwEqual", 0x1000, judge.Equal, ""))
			}, failure: []string{"dart-9-x64"},
		},
		// The hash says which code it is, so the name alone is no other function.
		"renamed": {change: func(rs []Result) []Result { rs[0].Func = "bwOther"; return rs }},
	} {
		t.Run(name, func(t *testing.T) {
			report := baselineOf(t, twoBinaries(), recorded()).Compare(twoBinaries(), c.change(recorded()), FullTier)
			expect(t, "failures", report.Failures, c.failure)
			expect(t, "notes", report.Notes, c.note)
		})
	}
}

// expect wants one line with all parts, or no line at all.
func expect(t *testing.T, what string, lines, parts []string) {
	t.Helper()
	if parts == nil {
		if len(lines) > 0 {
			t.Errorf("%s: %q", what, lines)
		}
		return
	}
	if !slices.ContainsFunc(lines, func(line string) bool {
		return !slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(line, part) })
	}) {
		t.Errorf("%s: %q, want one with all of %q", what, lines, parts)
	}
}

func TestRatchetBinaries(t *testing.T) {
	base := baselineOf(t, twoBinaries(), recorded())
	arm := slices.DeleteFunc(recorded(), func(r Result) bool { return r.Sample == "dart-1-x64" })

	report := base.Compare(twoBinaries()[:1], arm, FullTier)
	expect(t, "missing", report.Failures, []string{"missing binary", "dart-1-x64.so"})
	if len(report.Failures) != 1 {
		t.Errorf("a missing binary is one failure, not one for each function: %q", report.Failures)
	}

	other := twoBinaries()
	other[1].SHA256 = hashA
	expect(t, "changed", base.Compare(other, recorded(), FullTier).Failures, []string{"changed binary", "dart-1-x64.so"})

	extra := append(twoBinaries(), Binary{Sample: "dart-2-x64", Path: "/bin/dart-2-x64.so", SHA256: hashA})
	report = base.Compare(extra, append(recorded(), result("dart-2-x64", "bwEqual", 0x1000, judge.Equal, "")), FullTier)
	expect(t, "extra", report.Failures, []string{"extra binary", "dart-2-x64.so"})
}

// drawn is a run over wide: 70 functions of one sample, of which the baseline has the 60 with
// the smallest ranks and the quick tier the 20 with the smallest.
func drawn(t *testing.T) (bins []Binary, full []Result, quick int) {
	t.Helper()
	const sample = "dart-3.13.0-gt-arm64"
	var funcs []facts.Func
	for n := range uint64(90) {
		funcs = append(funcs, facts.Func{VA: 0x1000 * (n + 1), Size: 16, Name: fmt.Sprintf("C%d.m", n)})
	}
	wide, _ := Choose(sample, funcs, QuotaOf(sample, true))
	if len(wide) != 60 {
		t.Fatalf("%d functions", len(wide))
	}
	for _, f := range wide {
		r := result(sample, f.Name, f.VA, judge.Equal, "")
		r.Population = Wide
		full = append(full, r)
	}
	return []Binary{{Sample: sample, Path: "samples/" + sample + ".so", SHA256: hashA, Populations: []string{Wide}}}, full, QuotaOf(sample, false).Wide
}

// A quick check looks at a part of what the baseline has. What it looks at has to be as good as
// recorded, and it says how much that was.
func TestQuickAgainstFull(t *testing.T) {
	bins, full, n := drawn(t)
	base, err := NewBaseline(Wide, bins, full)
	if err != nil {
		t.Fatal(err)
	}
	quick := func() []Result { return slices.Clone(full[:n]) }
	if r := base.Compare(bins, quick(), QuickTier); len(r.Failures)+len(r.Notes) > 0 || r.Judged != 20 || r.Recorded != 60 {
		t.Errorf("%+v", r)
	}
	if r := base.Compare(bins, slices.Clone(full), FullTier); len(r.Failures)+len(r.Notes) > 0 || r.Judged != 60 || r.Recorded != 60 {
		t.Errorf("%+v", r)
	}
	expect(t, "a full check without a function", base.Compare(bins, full[1:], FullTier).Failures, []string{"no result", full[0].Func})

	worse := quick()
	worse[3].Finding = judge.Finding{Verdict: judge.Honest, Reason: "args"}
	expect(t, "left equal", base.Compare(bins, worse, QuickTier).Failures, []string{"left equal", worse[3].Func})
	other := append(quick(), result(bins[0].Sample, "C.new", 0x9, judge.Equal, ""))
	expect(t, "not recorded", base.Compare(bins, other, QuickTier).Failures, []string{"not in the baseline", "C.new"})
	// The quick choice is the head of the full one, so this is one that it has to look at.
	expect(t, "a quick check without a function", base.Compare(bins, full[1:n], QuickTier).Failures, []string{"no result", full[0].Func})
	expect(t, "nothing", base.Compare(bins, nil, QuickTier).Failures, []string{"no result", full[0].Func})

	changed := slices.Clone(bins)
	changed[0].SHA256 = hashB
	expect(t, "changed binary", base.Compare(changed, quick(), QuickTier).Failures, []string{"changed binary", bins[0].Sample})

	// bw: some binaries, and all of their functions.
	bw := baselineOf(t, twoBinaries(), recorded())
	x64 := recorded()[3:]
	if r := bw.Compare(twoBinaries()[1:], x64, SomeBinaries); len(r.Failures)+len(r.Notes) > 0 || r.Judged != 2 || r.Recorded != 5 {
		t.Errorf("%+v", r)
	}
	expect(t, "bw without a binary", bw.Compare(nil, nil, SomeBinaries).Failures, []string{"nothing", "looked at"})
	expect(t, "bw without a function", bw.Compare(twoBinaries()[1:], x64[:1], SomeBinaries).Failures, []string{"no result", "dart-1-x64", "0x2000"})
	// Of a binary of bw every function counts, also when it has more than wide would draw.
	var many []Result
	for n := range uint64(60) {
		many = append(many, result("dart-1-x64", "bwF", 0x1000*(n+1), judge.Equal, ""))
	}
	large := baselineOf(t, twoBinaries()[1:], many)
	for n := range many {
		expect(t, "a large binary of bw", large.Compare(twoBinaries()[1:], slices.Delete(slices.Clone(many), n, n+1), SomeBinaries).Failures, []string{"no result"})
	}
	// Without a choice of binaries, a quick check needs all those of the quick tier.
	pair := []Binary{{Sample: "dart-3.13.0-x64", Path: "/bin/dart-3.13.0-x64.so", SHA256: hashA}, {Sample: "dart-3.9.2-x64", Path: "/bin/dart-3.9.2-x64.so", SHA256: hashB}, {Sample: "dart-2.10.0-x64", Path: "/bin/dart-2.10.0-x64.so", SHA256: hashB}}
	var both []Result
	for _, b := range pair {
		both = append(both, result(b.Sample, "bwF", 0x1000, judge.Equal, ""))
	}
	tier := baselineOf(t, pair, both)
	expect(t, "a quick binary is gone", tier.Compare(pair[2:], both[2:], QuickTier).Failures, []string{"missing binary", "dart-3.13.0-x64.so"})
	expect(t, "one that is not quick is not there", tier.Compare([]Binary{pair[0], pair[2]}, []Result{both[0], both[2]}, QuickTier).Failures, nil)
	expect(t, "a choice", tier.Compare(pair[2:], both[2:], SomeBinaries).Failures, nil)
	// The tiers of wide differ in the functions, so no binary may be missing.
	expect(t, "wide without a binary", base.Compare(nil, nil, QuickTier).Failures, []string{"missing binary", bins[0].Sample})
}

// secret is a function of the real app whose name, address and detail are easy to find again.
// Its key was computed with sha256sum, from sample, address and code ("code").
const (
	realApp    = "dart-3.12.2-sampleapp-arm64"
	secretKey  = "#2acbdf091fac4b47"
	secretName = "SECRET1"
	secretText = "SECRET2"
)

func secret(v judge.Verdict, reason string) Result {
	r := result(realApp, secretName, 0x5ec2e7, v, reason)
	r.Finding.Detail, r.Finding.PC, r.Population, r.Size = secretText, 0x5ec2e7, Wide, 0x5ec2e7
	r.ID, r.Quick = secretKey, true
	return r
}

// noSecret fails if a text tells the name, the address or the detail of secret.
func noSecret(t *testing.T, what, text string) {
	t.Helper()
	for _, s := range []string{secretName, secretText, "5ec2e7", fmt.Sprint(0x5ec2e7)} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
			t.Errorf("%s has %s:\n%s", what, s, text)
		}
	}
}

// The key says nothing about the address, so the baseline has to say which functions are of the
// quick tier.
func TestQuickTierOfARealApp(t *testing.T) {
	bins := []Binary{{Sample: realApp, Path: "samples/" + realApp + ".so", SHA256: hashA, Populations: []string{Wide}}}
	var full []Result
	for n := range uint64(200) {
		r := secret(judge.Equal, "")
		// As if by chance, so that the order of the keys is not that of the choice.
		r.ID, r.Quick = fmt.Sprintf("#%016x", (n+1)*0x9e3779b97f4a7c15), n < 60
		full = append(full, r)
	}
	made, err := NewBaseline(Wide, bins, full)
	if err != nil {
		t.Fatal(err)
	}
	var file bytes.Buffer
	if err := made.Write(&file); err != nil {
		t.Fatal(err)
	}
	content := file.String()
	base, err := ReadBaseline(&file)
	if err != nil {
		t.Fatal(err)
	}
	if r := base.Compare(bins, slices.Clone(full[:60]), QuickTier); len(r.Failures)+len(r.Notes) > 0 || r.Judged != 60 || r.Recorded != 200 {
		t.Errorf("%+v", r)
	}
	for n := range 60 {
		expect(t, "without one of the quick tier", base.Compare(bins, slices.Delete(slices.Clone(full[:60]), n, n+1), QuickTier).Failures, []string{"no result", full[n].ID})
	}
	// A baseline that does not say it would let a quick check pass over nothing.
	for name, text := range map[string]string{
		"one less":   strings.Replace(content, `"`+full[0].ID+`",`, "", 1),
		"no key":     strings.Replace(content, `"`+full[0].ID+`",`, `"#1",`, 1),
		"none":       strings.Replace(content, `"quick"`, `"slow"`, 1),
		"one doubly": strings.Replace(content, `"`+full[0].ID+`",`, `"`+full[1].ID+`",`, 1),
	} {
		if text == content {
			t.Fatalf("%s: nothing changed", name)
		}
		if _, err := ReadBaseline(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	full[0].Quick = false
	if _, err := NewBaseline(Wide, bins, full); err == nil {
		t.Error("a baseline with 59 functions in the quick tier")
	}
	full[0].Quick, full[0].ID = true, ""
	if _, err := NewBaseline(Wide, bins, full); err == nil {
		t.Error("a baseline with a function that has no key")
	} else {
		noSecret(t, "the error", err.Error())
	}
}

func TestRealAppsHaveNoNames(t *testing.T) {
	bins := []Binary{{Sample: realApp, Path: "samples/" + realApp + ".so", SHA256: hashA, Populations: []string{Wide}}}
	was, now := secret(judge.Equal, ""), secret(judge.Differs, "result")
	if was.Key() != secretKey {
		t.Errorf("key %q", was.Key())
	}

	var file bytes.Buffer
	if err := WriteResults(&file, []Result{now}); err != nil {
		t.Fatal(err)
	}
	noSecret(t, "the results file", file.String())
	if !strings.Contains(file.String(), secretKey) {
		t.Errorf("no key in %s", file.String())
	}
	read, err := ReadResults(&file)
	if err != nil || len(read) != 1 || read[0].Key() != secretKey {
		t.Fatalf("%+v, %v", read, err)
	}

	base, err := NewBaseline(Wide, bins, []Result{was})
	if err != nil {
		t.Fatal(err)
	}
	var tracked bytes.Buffer
	if err := base.Write(&tracked); err != nil {
		t.Fatal(err)
	}
	noSecret(t, "the baseline", tracked.String())
	if base, err = ReadBaseline(&tracked); err != nil {
		t.Fatal(err)
	}
	for name, results := range map[string][]Result{"fresh": {now}, "read": read} {
		report := base.Compare(bins, results, FullTier)
		noSecret(t, name, strings.Join(slices.Concat(report.Failures, report.Notes), "\n"))
		expect(t, name, report.Failures, []string{"left equal", realApp, secretKey, "differs result", "explain samples/" + realApp + ".so '" + secretKey + "'"})
	}
	for name, results := range map[string][]Result{"vanished": nil, "twice": {now, now}, "no verdict": {secret("", "")}, "unknown": {was, result(realApp, secretName, 0x5ec2e8, judge.Equal, "")}} {
		report := base.Compare(bins, results, FullTier)
		if len(report.Failures) == 0 {
			t.Errorf("%s: no failure", name)
		}
		noSecret(t, name, strings.ReplaceAll(strings.Join(slices.Concat(report.Failures, report.Notes), "\n"), "5ec2e8", "5ec2e7"))
	}
	if _, err := NewBaseline(Wide, bins, []Result{was, was}); err == nil {
		t.Error("two results make a baseline")
	} else {
		noSecret(t, "an error", err.Error())
	}

	// The name of a type or class can stand in a reason too.
	named := secret(judge.Unmodelled, "stub new "+secretName)
	if base, err = NewBaseline(Wide, bins, []Result{named}); err != nil {
		t.Fatal(err)
	}
	tracked.Reset()
	if err := base.Write(&tracked); err != nil {
		t.Fatal(err)
	}
	noSecret(t, "a reason", tracked.String()+Summary([]Result{named}))
	if !strings.Contains(tracked.String(), "unmodelled stub") {
		t.Errorf("no reason at all: %s", tracked.String())
	}
	if kept := secret(judge.Unmodelled, "stub CallBootstrapNative"); !strings.Contains(Summary([]Result{kept}), "stub CallBootstrapNative") {
		t.Error("the name of a stub of the VM is no secret")
	}
}

// Of held-out there are totals, for each tier, and nothing else.
func TestHeldOutShowsTotalsOnly(t *testing.T) {
	bins := []Binary{{Sample: "dart-3.14.0-cmp-x64", Path: "/x.so", SHA256: hashA, Populations: []string{HeldOut}}}
	held := func(v judge.Verdict, quick bool) Result {
		r := secret(v, secretText)
		r.Sample, r.Population, r.Quick = "dart-3.14.0-cmp-x64", HeldOut, quick
		return r
	}
	was := []Result{held(judge.Equal, true), held(judge.Honest, true), held(judge.Equal, false)}

	var out bytes.Buffer
	if err := WriteResults(&out, was); err == nil || out.Len() > 0 {
		t.Errorf("results of held-out are written: %v, %q", err, out.String())
	} else {
		noSecret(t, "the error", err.Error())
	}
	if _, err := NewBaseline(HeldOut, bins, was); err == nil {
		t.Error("a baseline by function of held-out")
	} else {
		noSecret(t, "the error", err.Error())
	}
	Causes(&out, was)
	noSecret(t, "the causes", out.String()+Summary(was))

	base, err := NewTiers(bins, was)
	if err != nil {
		t.Fatal(err)
	}
	var file bytes.Buffer
	if err := base.Write(&file); err != nil {
		t.Fatal(err)
	}
	noSecret(t, "the baseline", file.String())
	if strings.Contains(file.String(), "cmp") {
		t.Errorf("a sample in %s", file.String())
	}
	content := file.String()
	if base, err = ReadTiers(&file); err != nil {
		t.Fatal(err)
	}
	if base.Quick.Counts[judge.Equal] != 1 || base.Quick.Counts[judge.Honest] != 1 || base.Full.Counts[judge.Equal] != 2 || base.Full.Population != HeldOut {
		t.Errorf("%+v", base)
	}
	if r := base.Compare(bins, was, FullTier); len(r.Failures)+len(r.Notes) > 0 || r.Judged != 3 || r.Recorded != 3 {
		t.Errorf("%+v", r)
	}
	if r := base.Compare(bins, was[:2], QuickTier); len(r.Failures)+len(r.Notes) > 0 || r.Judged != 2 || r.Recorded != 3 {
		t.Errorf("%+v", r)
	}
	// Whoever wants to know which function it was must not learn it here.
	worse := []Result{held(judge.Differs, true), was[1], was[2]}
	report := base.Compare(bins, worse, FullTier)
	expect(t, "worse", report.Notes, []string{"held-out", "equal", "2", "1"})
	expect(t, "worse", report.Failures, nil)
	noSecret(t, "the report", strings.Join(report.Notes, "\n"))
	// But nothing may be left out.
	expect(t, "a function less", base.Compare(bins, was[1:], FullTier).Failures, []string{"held-out", "2 functions", "3"})
	expect(t, "nothing", base.Compare(bins, nil, QuickTier).Failures, []string{"held-out", "0 functions", "2"})
	other := slices.Clone(bins)
	other[0].SHA256 = hashB
	expect(t, "other binaries", base.Compare(other, was, FullTier).Failures, []string{"held-out", "binaries"})
	expect(t, "no verdict", base.Compare(bins, []Result{held("", true), was[1], was[2]}, FullTier).Failures, []string{"verdict"})

	for name, text := range map[string]string{
		"empty": "", "{}": "{}", "twice": content + content,
		"cut off":   content[:len(content)/2],
		"no hash":   strings.Replace(content, `"binaries": "`, `"binaries": "x`, 1),
		"other key": strings.Replace(content, `"quick"`, `"fast"`, 1),
		// Quick is a part of full.
		"more in quick": strings.Replace(content, `"honest": 1`, `"honest": 9`, 1),
		"no verdict":    strings.Replace(content, `"honest"`, `"fine"`, 1),
	} {
		if text == content {
			t.Errorf("%s: nothing changed in\n%s", name, content)
		}
		if _, err := ReadTiers(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewTiers(bins, nil); err == nil {
		t.Error("totals of nothing")
	}
	if _, err := NewTiers(bins, []Result{secret(judge.Equal, "")}); err == nil {
		t.Error("totals of wide")
	} else {
		noSecret(t, "the error", err.Error())
	}
}

func TestNewBaselineRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		bins    []Binary
		results []Result
		want    string
	}{
		"no binaries":            {nil, nil, "no binar"},
		"binary without results": {twoBinaries(), recorded()[:3], "dart-1-x64"},
		"result of no binary":    {twoBinaries()[:1], recorded(), "dart-1-x64"},
		"two results":            {twoBinaries(), append(recorded(), recorded()[0]), "two results"},
		"no verdict":             {twoBinaries(), append(recorded(), result("dart-1-x64", "f", 1, "", "")), "verdict"},
	} {
		if _, err := NewBaseline("bw", c.bins, c.results); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A file that has been edited by hand or cut off is no baseline.
func TestReadBaselineRefuses(t *testing.T) {
	var file bytes.Buffer
	if err := baselineOf(t, twoBinaries(), recorded()).Write(&file); err != nil {
		t.Fatal(err)
	}
	good := file.String()
	for name, text := range map[string]string{
		"empty":          "",
		"no samples":     `{"population":"bw","counts":{},"samples":{}}`,
		"cut off":        good[:len(good)/2],
		"other verdict":  strings.Replace(good, `"differs result"`, `"honest result"`, 1),
		"no verdict":     strings.Replace(good, `"differs result"`, `"fine"`, 1),
		"function gone":  strings.Replace(good, "\"0x3000 bwHonest\": \"honest args\"", "\"0x3000 bwHonest\": \"\"", 1),
		"no address":     strings.Replace(good, "0x3000 bwHonest", "bwHonest", 1),
		"other hash":     strings.Replace(good, hashA, "aa", 1),
		"unknown fields": strings.Replace(good, `"population"`, `"people"`, 1),
		"other total":    strings.Replace(good, `"equal": 2`, `"equal": 3`, 1),
		"other count":    strings.Replace(good, `"equal": 1`, `"equal": 2`, 1),
		"more behind it": good + good,
	} {
		if text == good {
			t.Errorf("%s: nothing changed in\n%s", name, good)
		}
		if _, err := ReadBaseline(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The baseline depends on the results only, not on their order.
func TestBaselineIsStable(t *testing.T) {
	text := func(bins []Binary, results []Result) string {
		b, err := NewBaseline("bw", bins, results)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := b.Write(&out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	bins, results := twoBinaries(), recorded()
	want := text(bins, results)
	slices.Reverse(bins)
	slices.Reverse(results)
	if got := text(bins, results); got != want {
		t.Errorf("in another order\n%s\nwant\n%s", got, want)
	}
}
