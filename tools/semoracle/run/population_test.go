package run

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aotopsy/tools/semoracle"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
)

func TestReadPins(t *testing.T) {
	pins, err := ReadPins(strings.NewReader(hashA + "  dart-1-arm64.so\n" + hashB + "  dart-1-x64.so\n"))
	if err != nil || len(pins) != 2 || pins["dart-1-x64.so"] != hashB {
		t.Errorf("%v, %v", pins, err)
	}
	for name, text := range map[string]string{
		"empty":      "",
		"no hash":    "dart-1-x64.so\n",
		"short hash": "abcd  dart-1-x64.so\n",
		"a path":     hashA + "  out/dart-1-x64.so\n",
		"twice":      hashA + "  a.so\n" + hashB + "  a.so\n",
	} {
		if _, err := ReadPins(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFind(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	pins := map[string]string{}
	write := func(dir, name string, pinned bool) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		if pinned {
			pins[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
		}
	}
	write(second, "dart-1-arm64.so", true)
	write(first, "dart-2-x64.so", true)
	// Of other populations and architectures, or no binaries.
	write(second, "dart-3-cmp-x64.so", false)
	write(second, "dart-3-bw-arm32.so", false)
	write(second, "SHA256SUMS", false)
	dirs := []string{first, second}

	bins, problems := Find(pins, dirs, false)
	if len(problems) > 0 || len(bins) != 2 || bins[0].Sample != "dart-1-arm64" || bins[0].Path != filepath.Join(second, "dart-1-arm64.so") || bins[0].SHA256 != pins["dart-1-arm64.so"] {
		t.Fatalf("%+v, %q", bins, problems)
	}

	write(second, "dart-4-x64.so", false)
	_, problems = Find(pins, dirs, false)
	expect(t, "extra", problems, []string{"extra binary", "dart-4-x64.so"})
	write(second, "dart-4-x64.so", true)

	write(second, "dart-2-x64.so", false)
	_, problems = Find(pins, dirs, false)
	expect(t, "in two places", problems, []string{"extra binary", filepath.Join(second, "dart-2-x64.so")})
	if err := os.Remove(filepath.Join(second, "dart-2-x64.so")); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(first, "dart-2-x64.so"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(second, "dart-1-arm64.so")); err != nil {
		t.Fatal(err)
	}
	bins, problems = Find(pins, dirs, false)
	expect(t, "changed", problems, []string{"changed binary", "dart-2-x64.so"})
	expect(t, "missing", problems, []string{"missing binary", "dart-1-arm64.so"})
	if len(problems) != 2 || len(bins) != 1 {
		t.Errorf("%+v, %q", bins, problems)
	}

	_, problems = Find(pins, []string{filepath.Join(first, "nowhere")}, false)
	expect(t, "no directory", problems, []string{"nowhere"})
}

// samples/ holds 95 binaries, of which wide takes 47. The others are no problem there, but one
// that is pinned and missing or changed is.
func TestWideSamplesInACorpus(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pins := map[string]string{}
	for _, name := range []string{"dart-1-gt-arm64.so", "dart-1-gt-x64.so", "dart-3-cmp-x64.so"} {
		write(name, name)
		pins[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
	}
	write("dart-1-arm64.so", "the stripped twin")
	write("dart-1-sampleapp2-x64.so", "a real app")

	bins, problems := Find(pins, []string{dir}, true)
	if len(problems) > 0 || len(bins) != 3 || bins[0].Sample != "dart-1-gt-arm64" || bins[2].Sample != "dart-3-cmp-x64" {
		t.Fatalf("%+v, %q", bins, problems)
	}
	write("dart-1-gt-x64.so", "changed")
	if err := os.Remove(filepath.Join(dir, "dart-1-gt-arm64.so")); err != nil {
		t.Fatal(err)
	}
	bins, problems = Find(pins, []string{dir}, true)
	expect(t, "changed", problems, []string{"changed binary", "dart-1-gt-x64.so"})
	expect(t, "missing", problems, []string{"missing binary", "dart-1-gt-arm64.so"})
	if len(problems) != 2 || len(bins) != 1 {
		t.Errorf("%+v, %q", bins, problems)
	}
	_, problems = Find(pins, []string{filepath.Join(dir, "samples")}, true)
	expect(t, "no samples", problems, []string{"missing binary", "dart-1-gt-arm64.so", "samples"})
}

// madeUp are 200 functions, of which every tenth has no name. offset moves them, as another
// build of the same source does.
func madeUp(offset uint64) []facts.Func {
	var out []facts.Func
	for n := range uint64(200) {
		name := fmt.Sprintf("C%d.m", n)
		if n%10 == 0 {
			name = ""
		}
		out = append(out, facts.Func{VA: 0x1000 + offset + 64*n, Size: 64, Name: name})
	}
	return out
}

func TestChooseIsStable(t *testing.T) {
	// Computed with sha256sum.
	if got := Rank("dart-3.13.0-gt-arm64", 0x1000); got != 0x71b8d9b68e75a9c7 {
		t.Errorf("rank %#x", got)
	}
	if got := Rank("dart-2.12.0-prenn-x64", 0x2f01b8); got != 0x02d69ef29709ea8e {
		t.Errorf("rank %#x", got)
	}
	for name, want := range map[string]bool{
		"Box4.open": true, "Box9.open": true, "Box5.open": false, "": false,
		"Box66.open": true, "Box484.open": false, // 0x1f and 0x20

		// The number is another one in every version.
		"_MixinApplication150&D&Mixin.run": true, "_MixinApplication7&D&Mixin.run": true, "_MixinApplication150&A&Mixin.run": false,
		// Held out by their hash, but somebody has read them.
		"Alignment.+": false, "Rect.contains": false,
	} {
		if IsHeldOut(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}

	names := func(funcs []facts.Func) map[string]bool {
		out := map[string]bool{}
		for _, f := range funcs {
			out[f.Name] = true
		}
		return out
	}
	wideNames, heldNames, nameless := map[string]bool{}, map[string]bool{}, 0
	for n, sample := range []string{"dart-2.19.0-gt-arm64", "dart-3.13.0-gt-x64", "dart-3.12.2-sampleapp-arm64"} {
		funcs := madeUp(uint64(n) * 0x100)
		full, quick := Quota{Wide: 60, HeldOut: 20}, Quota{Wide: 20, HeldOut: 8}
		wide, held := Choose(sample, funcs, full)
		if len(wide) != 60 || len(held) != 20 {
			t.Fatalf("%s: %d and %d functions", sample, len(wide), len(held))
		}
		for seed := range uint64(5) {
			r := rand.New(rand.NewPCG(seed, 1))
			r.Shuffle(len(funcs), func(a, b int) { funcs[a], funcs[b] = funcs[b], funcs[a] })
			w, h := Choose(sample, funcs, full)
			if !reflectEqual(w, wide) || !reflectEqual(h, held) {
				t.Errorf("%s: another choice when the functions come in another order", sample)
			}
			w, h = Choose(sample, funcs, quick)
			if !reflectEqual(w, wide[:20]) || !reflectEqual(h, held[:8]) {
				t.Errorf("%s: the quick choice is not the head of the full one", sample)
			}
		}
		maps.Copy(wideNames, names(wide))
		maps.Copy(heldNames, names(held))
		for _, f := range wide {
			if f.Name == "" {
				nameless++
			}
		}
	}
	for name := range heldNames {
		if wideNames[name] || name == "" {
			t.Errorf("%q is held out, and in wide of the same or another sample", name)
		}
	}
	if nameless == 0 {
		t.Error("no function without a name in wide")
	}
}

// What stands inside a function is as much part of its source as the rest: who may not look at
// the one may not look at the other.
func TestHeldOutWithAllThatIsInside(t *testing.T) {
	held := 0
	for n := range 80 {
		for outer, inside := range map[string][]string{
			"Box%d.open":        {"Box%d.dyn:open", "Box%d.open.<anonymous closure>", "Box%d.open.:async_op", "Box%d.open.<anonymous closure>.:sync_op_gen.<anonymous closure>", "Box%d.open.helper", "Box%d.open.helper.<anonymous closure>"},
			"_Box%d&A&B.get:x":  {"_Box%d&A&B.dyn:get:x", "_Box%d&A&B.get:x.<anonymous closure>"},
			"Box%d.<":           {"Box%d.dyn:<", "Box%d.<.<anonymous closure>"},
			"new Box%d":         {"new Box%d.<anonymous closure>"},
			"new Box%d.from":    {"new Box%d.from.<anonymous closure>", "new Box%d.from.helper"},
			"run%d":             {"run%d.<anonymous closure>", "run%d.:async_op", "run%d.helper", "run%d.helper.<anonymous closure>"},
			"_run%d":            {"_run%d.helper"},
			"init:_top%d":       {"init:_top%d.<anonymous closure>"},
			"Box%d.init:onOpen": {"Box%d.init:onOpen.<anonymous closure>"},
		} {
			want := IsHeldOut(fmt.Sprintf(outer, n))
			if want {
				held++
			}
			for _, name := range inside {
				if name = fmt.Sprintf(name, n); IsHeldOut(name) != want {
					t.Errorf("%s: %v", name, !want)
				}
			}
		}
	}
	if held < 40 || held > 180 {
		t.Errorf("%d of 720 are held out", held)
	}
	// The members of a class are functions of their own, also of one whose name is a type's.
	for _, name := range []string{"int.m%d", "double.m%d", "num.m%d", "bool.m%d", "Box.m%d", "new Box.m%d"} {
		members := 0
		for n := range 200 {
			if IsHeldOut(fmt.Sprintf(name, n)) {
				members++
			}
		}
		if members < 10 || members > 45 {
			t.Errorf("%s: %d of 200 are held out", name, members)
		}
	}
	// Alignment.+ has been read.
	for _, name := range []string{"Alignment.dyn:+", "Alignment.+.<anonymous closure>", "Rect.contains.helper"} {
		if IsHeldOut(name) {
			t.Errorf("%s", name)
		}
	}
}

func reflectEqual(a, b []facts.Func) bool {
	return slices.EqualFunc(a, b, func(x, y facts.Func) bool { return x.VA == y.VA && x.Name == y.Name })
}

func pinned(t *testing.T, name string) []string {
	t.Helper()
	file, err := os.Open(filepath.Join("..", "testdata", name+".sha256"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	pins, err := ReadPins(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, file := range slices.Sorted(maps.Keys(pins)) {
		out = append(out, strings.TrimSuffix(file, ".so"))
	}
	return out
}

// The sizes of the plan, decision 1.
func TestQuotas(t *testing.T) {
	wide, cmp, bw := pinned(t, "wide"), pinned(t, "held-out"), pinned(t, "bw")
	if len(wide) != 47 || len(cmp) != 2 || len(bw) != 48 {
		t.Errorf("%d, %d and %d binaries", len(wide), len(cmp), len(bw))
	}
	pairs := map[string]bool{}
	version := regexp.MustCompile(`^dart-([\d.]+)-(?:.*-)?(arm64|x64)$`)
	for _, sample := range wide {
		m := version.FindStringSubmatch(sample)
		if m == nil {
			t.Fatalf("%s says no version", sample)
		}
		if !IsRealApp(sample) {
			pairs[m[1]+m[2]] = true
		}
	}
	if len(pairs) != 46 {
		t.Errorf("%d pairs of version and architecture", len(pairs))
	}
	for _, sample := range slices.Concat(wide, cmp, bw) {
		if strings.Contains(sample, "sampleapp2") {
			t.Errorf("%s is pinned", sample)
		}
	}
	if !IsRealApp("dart-3.12.2-sampleapp-arm64") || !IsRealApp("dart-3.7.0-sampleapp2-x64") || IsRealApp("dart-3.12.2-arm64") {
		t.Error("which samples are real apps")
	}
	for all, want := range map[bool]Quota{false: {980, 468}, true: {2960, 1170}} {
		var sum Quota
		for _, sample := range slices.Concat(wide, cmp) {
			q := QuotaOf(sample, all)
			sum.Wide += q.Wide
			sum.HeldOut += q.HeldOut
		}
		if sum != want {
			t.Errorf("full tier %v: %+v, want %+v", all, sum, want)
		}
	}
	quick := 0
	for _, sample := range bw {
		if QuickBW(sample) {
			quick++
		}
	}
	if quick != 16 {
		t.Errorf("%d binaries of bw in the quick tier", quick)
	}
}

// corpus are the pinned binaries of wide and held-out on this machine, by sample.
func corpus(t *testing.T) map[string]string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, sample := range pinned(t, "wide") {
		out[sample] = filepath.Join("..", "..", "..", "samples", sample+".so")
	}
	for _, sample := range pinned(t, "held-out") {
		out[sample] = filepath.Join(home, "dev", "rsi_samples", sample+".so")
	}
	for _, path := range out {
		if _, err := os.Stat(path); err != nil {
			t.Skipf("%s is absent", path)
		}
	}
	return out
}

// What has been read cannot be held out any more: the names in the list, those that the
// self-test judges, and every member of a class that the rules or a test speak of. A new name
// that this finds goes into testdata/never-held-out.txt.
func TestNamesThatHaveBeenReadAreNotHeldOut(t *testing.T) {
	if n := strings.Count(semoracle.NeverHeldOut, "\n"); n < 178 {
		t.Errorf("only %d names in the list", n)
	}
	for line := range strings.Lines(semoracle.NeverHeldOut) {
		if name := strings.TrimSuffix(line, "\n"); IsHeldOut(name) || strings.TrimSpace(name) != name || name == "" {
			t.Errorf("%q", name)
		}
	}
	all, err := ReadCases(os.DirFS("testdata/selftest"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		if IsHeldOut(c.Func) && !strings.HasPrefix(strings.ToLower(c.Func), "bw") {
			t.Errorf("%s of the self-test", c.Func)
		}
	}

	var read bytes.Buffer
	files := []string{filepath.Join("..", "RULES.md")}
	if err := filepath.WalkDir("..", func(path string, _ os.DirEntry, err error) error {
		if strings.HasSuffix(path, "_test.go") {
			files = append(files, path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		read.Write(content)
	}
	stands := map[string]bool{"": false}
	for sample, path := range corpus(t) {
		img, err := facts.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range img.Funcs() {
			if !strings.Contains(f.Name, ".") || !IsHeldOut(f.Name) {
				continue
			}
			if _, known := stands[f.Name]; !known {
				stands[f.Name] = standsIn(read.String(), f.Name)
			}
			if !stands[f.Name] {
				continue
			}
			if IsRealApp(sample) {
				t.Errorf("%s %s stands in a test", sample, hiddenKey(sample, f))
			} else {
				t.Errorf("%s stands in the rules or in a test", f.Name)
				stands[f.Name] = false // said once
			}
		}
		_ = img.Close()
	}
}

var inName = regexp.MustCompile(`^[\w&$]`)

// standsIn reports whether a text has a name as it is, and not as a part of a longer one.
func standsIn(text, name string) bool {
	for at := 0; ; at++ {
		n := strings.Index(text[at:], name)
		if n < 0 {
			return false
		}
		at += n
		before := at > 0 && inName.MatchString(text[at-1:])
		if !before && !inName.MatchString(text[at+len(name):]) {
			return true
		}
	}
}

func TestResultsFile(t *testing.T) {
	results := recorded()
	results[0], results[4] = results[4], results[0]
	var out strings.Builder
	if err := WriteResults(&out, results); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 || !strings.Contains(lines[0], `"VA":4096`) || !strings.Contains(lines[0], "arm64") || !strings.Contains(lines[4], `"VA":8192`) || !strings.Contains(lines[4], "x64") {
		t.Errorf("%s", out.String())
	}
	if results[0].Sample != "dart-1-x64" {
		t.Error("the results of the caller are in another order now")
	}
	read, err := ReadResults(strings.NewReader(out.String()))
	if err != nil || len(read) != 5 || read[0].Func != "bwEqual" || read[4].Finding.Reason != "coverage" {
		t.Errorf("read again: %+v, %v", read, err)
	}
	for name, text := range map[string]string{"cut off": out.String()[:out.Len()/2], "other": "{\"Colour\":1}\n"} {
		if _, err := ReadResults(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSummary(t *testing.T) {
	results := append(recorded(), result("dart-1-x64", "g", 0x9000, judge.Unmodelled, "handlers"), result("dart-1-x64", "h", 0x9100, judge.Unreadable, "syntax"))
	got := Summary(results)
	for _, want := range []string{"arm64", "x64", "total", "honest args", "5 of 7", "71.4%"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if Summary(nil) == "" {
		t.Error("nothing about no functions")
	}
}
