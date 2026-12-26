package run

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"aotopsy/tools/semoracle/judge"
)

const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func twoBinaries() []Binary {
	return []Binary{{Sample: "dart-1-arm64", Path: "/bin/dart-1-arm64.so", SHA256: hashA}, {Sample: "dart-1-x64", Path: "/bin/dart-1-x64.so", SHA256: hashB}}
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
			report := baselineOf(t, twoBinaries(), recorded()).Compare(twoBinaries(), c.change(recorded()))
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

	report := base.Compare(twoBinaries()[:1], arm)
	expect(t, "missing", report.Failures, []string{"missing binary", "dart-1-x64.so"})
	if len(report.Failures) != 1 {
		t.Errorf("a missing binary is one failure, not one for each function: %q", report.Failures)
	}

	other := twoBinaries()
	other[1].SHA256 = hashA
	expect(t, "changed", base.Compare(other, recorded()).Failures, []string{"changed binary", "dart-1-x64.so"})

	extra := append(twoBinaries(), Binary{Sample: "dart-2-x64", Path: "/bin/dart-2-x64.so", SHA256: hashA})
	report = base.Compare(extra, append(recorded(), result("dart-2-x64", "bwEqual", 0x1000, judge.Equal, "")))
	expect(t, "extra", report.Failures, []string{"extra binary", "dart-2-x64.so"})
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
