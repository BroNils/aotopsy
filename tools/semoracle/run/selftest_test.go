//go:build semoracle

package run

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
)

var opened sync.Map // sample to func() (*facts.Image, error)

// samplePath is where the reference binaries lie.
func samplePath(sample string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "dev", "backward_gt", "out", sample+".so")
}

func openSample(sample string) (*facts.Image, error) {
	once, _ := opened.LoadOrStore(sample, sync.OnceValues(func() (*facts.Image, error) { return facts.Open(samplePath(sample)) }))
	return once.(func() (*facts.Image, error))()
}

func cases(t *testing.T) []Case {
	t.Helper()
	all, err := ReadCases(os.DirFS("testdata/selftest"))
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// TestSelfTest runs the whole oracle on texts that are known to be right, on the same texts
// with one damage each, and on wrong texts that the decompiler printed when this was written.
func TestSelfTest(t *testing.T) {
	for _, c := range cases(t) {
		t.Run(c.Name+"/"+c.Sample, func(t *testing.T) {
			if _, err := os.Stat(samplePath(c.Sample)); err != nil && !c.IsSynthetic() {
				t.Skipf("sample %s is absent", c.Sample)
			}
			r, err := c.Run(openSample, Config{})
			if err != nil {
				t.Fatal(err)
			}
			f := r.Finding
			if f.Verdict != c.Verdict || c.Reason != "" && f.Reason != c.Reason || c.Line != 0 && f.Line != c.Line {
				t.Errorf("%s %s, line %d: %s\nwant %s %s, line %d\n%d vectors, %d of %d covered\n%s",
					f.Verdict, f.Reason, f.Line, f.Detail, c.Verdict, c.Reason, c.Line, r.Vectors, r.Covered, r.Reachable, c.Text)
			}
		})
	}
}

// Every damaged text says what is wrong and where, and the text that it was made from is a
// case too, for the same sample, which is not expected to be wrong.
func TestDamagedTextsHaveAnUndamagedOne(t *testing.T) {
	all := cases(t)
	verdicts := map[judge.Verdict]int{}
	for _, c := range all {
		verdicts[c.Verdict]++
		if c.Undamaged == "" {
			continue
		}
		// What the text leaves out is on no line.
		if c.Verdict != judge.Differs || c.Reason == "" || (c.Line == 0) != (c.Reason == "store-missing") {
			t.Errorf("%s: a damaged text without a reason and a line", c.Name)
		}
		if !slices.ContainsFunc(all, func(o Case) bool {
			return o.Name == c.Undamaged && o.Sample == c.Sample && o.Func == c.Func && o.Verdict != judge.Differs && o.Text != c.Text
		}) {
			t.Errorf("%s: no undamaged text %s for %s of %s", c.Name, c.Undamaged, c.Func, c.Sample)
		}
	}
	if verdicts[judge.Differs] < 14 || verdicts[judge.Equal] < 10 {
		t.Errorf("cases by verdict: %v", verdicts)
	}
}

func TestReadCases(t *testing.T) {
	for text, want := range map[string]string{
		"sample: a\nfunction: f\nverdict: right\n---\nint f() {}\n":           "verdict",
		"sample: a\nfunction: f\n---\nint f() {}\n":                           "verdict",
		"function: f\nverdict: equal\n---\nint f() {}\n":                      "sample",
		"sample: a\nverdict: equal\n---\nint f() {}\n":                        "function",
		"sample: a\nfunction: f\nverdict: equal\nline: x\n---\nint f() {}\n":  "line",
		"sample: a\nfunction: f\nverdict: equal\ncolour: red\n---\nint f()\n": "colour",
		"sample: a\nfunction: f\nverdict: equal\nint f() {}\n":                "---",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadCases(os.DirFS(dir)); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "x.txt") {
			t.Errorf("%q: %v", text, err)
		}
	}
}
