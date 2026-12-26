//go:build semoracle

package run

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
)

func TestNames(t *testing.T) {
	for header, want := range map[string]string{
		"dynamic BwVec_1709dc_db217a988517ca2f2c1c6eecb2bc0ca2() {\n":                                   "BwVec",
		"// also: bwNBang\ndynamic bwCastLen_169100(dynamic arg0) {\n":                                  "bwCastLen",
		"// a (b)\nMap<int, (int, int)> bwPairs_16(dynamic arg0) {\n":                                   "bwPairs",
		"R bwGeneric_16a<R, T extends List<int>>(Map<R, T> arg0) {\n":                                   "bwGeneric",
		"List<T> bwListOf_16<T>(List<T> arg0, dynamic arg1) {\n":                                        "bwListOf",
		"(int, int) bwPair_16(dynamic arg0) {\n":                                                        "bwPair",
		"void Function(int) bwCallback_16() {\n":                                                        "bwCallback",
		"dynamic {\n":                                                                                   "",
		"bwNoType() {\n":                                                                                "bwNoType",
		"Uint8List WriteBuffer_init__zeroBuffer_40185525_1731ac_da413c579d71c7489325d5ecbcdecf20() {\n": "WriteBuffer_init__zeroBuffer_40185525",
		"": "",
	} {
		if got := headerName(header); got != want {
			t.Errorf("%q: %q, want %q", header, got, want)
		}
	}
	for name, want := range map[string]bool{
		"bwFib": true, "BwVec.plus": true, "new BwVec": true, "new BwVec.zero": true, "bwEvens.:sync_op_gen.:sync_op": true,
		"init:bwTable": true, "BwRegistry.init:last": true, "init:_bwTable": false, "WriteBuffer.init:bwTable": false, "new _BwVec": false, "": false, "WriteBuffer.bw": false,
	} {
		if inBW(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
}

// fakes is a runner over binaries of n functions each that do not exist.
func fakes(n, workers int, judged func(*binary, facts.Func) Result) *Runner {
	return &Runner{
		Workers: workers, Limit: 5 * time.Second, Log: io.Discard, judge: judged,
		open: func(b Binary) (*binary, error) {
			var funcs []facts.Func
			for f := range n {
				name := "bwF" + string(rune('a'+f))
				if f%2 == 1 {
					name = "other"
				}
				funcs = append(funcs, facts.Func{VA: uint64(0x1000 * (f + 1)), Size: 4, Name: name, Code: []byte{0xC0, 0x03, 0x5F, 0xD6}})
			}
			return &binary{Binary: b, img: facts.Synthetic("3.13.0", binfmt.ArchARM64, true, funcs, nil, nil)}, nil
		},
	}
}

func fine(b *binary, fn facts.Func) Result {
	return result(b.Sample, fn.Name, fn.VA, judge.Equal, "")
}

func TestRunnerTakesTheFunctionsOfThePopulation(t *testing.T) {
	var want string
	for _, workers := range []int{1, 7} {
		results, err := fakes(10, workers, fine).Run(twoBinaries())
		if err != nil || len(results) != 10 {
			t.Fatalf("%d results, %v", len(results), err)
		}
		var out bytes.Buffer
		if err := WriteResults(&out, results); err != nil {
			t.Fatal(err)
		}
		if want == "" {
			want = out.String()
		}
		if out.String() != want {
			t.Errorf("%d workers\n%s\nwant\n%s", workers, out.String(), want)
		}
	}
}

// Nothing that keeps a function from being judged passes for a result.
func TestRunnerFails(t *testing.T) {
	on := func(name string, do func() Result) func(*binary, facts.Func) Result {
		return func(b *binary, fn facts.Func) Result {
			if b.Sample == "dart-1-x64" && fn.Name == name {
				return do()
			}
			return fine(b, fn)
		}
	}
	hang := make(chan bool)
	defer close(hang)
	for name, c := range map[string]struct {
		runner *Runner
		want   []string
	}{
		"panic":  {fakes(4, 2, on("bwFc", func() Result { panic("the reason") })), []string{"dart-1-x64", "bwFc", "0x3000", "panic", "the reason"}},
		"limit":  {fakes(4, 2, on("bwFa", func() Result { <-hang; return Result{} })), []string{"dart-1-x64", "bwFa", "0x1000", "longer than"}},
		"engine": {fakes(4, 2, on("bwFa", func() Result { return result("", "", 0, judge.Unmodelled, "engine") })), []string{"dart-1-x64", "bwFa", "engine"}},
		"none":   {fakes(0, 2, fine), []string{"dart-1-x64", "no function"}},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "limit" {
				c.runner.Limit = 50 * time.Millisecond
			}
			results, err := c.runner.Run(twoBinaries())
			if err == nil || len(results) > 0 {
				t.Fatalf("%d results, %v", len(results), err)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("no %q in %v", want, err)
				}
			}
		})
	}

	r := fakes(4, 2, fine)
	open := r.open
	r.open = func(b Binary) (*binary, error) {
		if b.Sample == "dart-1-arm64" {
			return nil, errors.New("cut off")
		}
		return open(b)
	}
	if results, err := r.Run(twoBinaries()); err == nil || len(results) > 0 || !strings.Contains(err.Error(), "dart-1-arm64") || !strings.Contains(err.Error(), "cut off") {
		t.Errorf("a binary that does not load: %d results, %v", len(results), err)
	}
}

// A function that nothing names can be one of the population. If the decompiler gives no text
// for it either, or one whose header cannot be read, nobody knows, and the run has to say so.
func TestRunnerFailsOnAFunctionWithoutAName(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		err  error
		want string
	}{
		"no text":      {"", errors.New("decompiler panic: the reason"), "the reason"},
		"empty text":   {"", nil, "header"},
		"other header": {"// also: bwF\ndynamic bwF {\n}\n", nil, "dynamic bwF {"},
	} {
		t.Run(name, func(t *testing.T) {
			r := fakes(4, 2, fine)
			open := r.open
			r.open = func(b Binary) (*binary, error) {
				out, err := open(b)
				funcs := append(slices.Clone(out.img.Funcs()), facts.Func{VA: 0x9000, Size: 4, Code: []byte{0xC0, 0x03, 0x5F, 0xD6}})
				out.img = facts.Synthetic("3.13.0", binfmt.ArchARM64, true, funcs, nil, nil)
				out.emit = func(uint64) (string, error) { return c.text, c.err }
				return out, err
			}
			results, err := r.Run(twoBinaries()[1:])
			if err == nil || len(results) > 0 {
				t.Fatalf("%d results, %v", len(results), err)
			}
			for _, want := range []string{"dart-1-x64", "0x9000", c.want} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("no %q in %v", want, err)
				}
			}
		})
	}
}

// Function keeps something for every image. An image has to go when its sample is done.
func TestRunnerReleasesImages(t *testing.T) {
	var gone atomic.Int32
	r := fakes(4, 2, nil)
	r.judge = func(b *binary, fn facts.Func) Result {
		descriptorsFor(b.img, fn, 0)
		return fine(b, fn)
	}
	open := r.open
	r.open = func(b Binary) (*binary, error) {
		out, err := open(b)
		runtime.SetFinalizer(out.img, func(*facts.Image) { gone.Add(1) })
		return out, err
	}
	if _, err := r.Run(twoBinaries()); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		runtime.GC()
		if gone.Load() == 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%d of 2 images are gone", gone.Load())
}

// withFuncs replaces the functions of the binaries of a runner. Those at an address in stubs
// are stubs.
func withFuncs(r *Runner, funcs []facts.Func, stubs ...uint64) *Runner {
	r.open = func(b Binary) (*binary, error) {
		return &binary{
			Binary: b, img: facts.Synthetic("3.13.0", binfmt.ArchARM64, true, funcs, nil, nil),
			emit: func(uint64) (string, error) { return "", errors.New("a text was printed to choose functions") },
			stub: func(va uint64) bool { return slices.Contains(stubs, va) },
		}, nil
	}
	return r
}

// drawnFrom is a binary of wide and held-out that does not exist.
func drawnFrom(sample string) []Binary {
	return []Binary{{Sample: sample, Path: "/x/" + sample + ".so", SHA256: hashA, Populations: []string{Wide, HeldOut}}}
}

// A stub is Code of the VM's or of a class, and no function of the program.
func TestStubsAreInNoPopulation(t *testing.T) {
	funcs := madeUp(0)
	var stubs []uint64
	for n := range funcs {
		if n%2 == 1 {
			stubs = append(stubs, funcs[n].VA)
		}
	}
	const sample = "dart-3.13.0-gt-arm64"
	r := withFuncs(fakes(0, 4, fine), funcs, stubs...)
	results, err := r.Run(drawnFrom(sample))
	if err != nil {
		t.Fatal(err)
	}
	wide, held := 0, 0
	for _, x := range results {
		switch x.Population {
		case Wide:
			wide++
			if slices.Contains(stubs, x.VA) {
				t.Errorf("%#x is a stub", x.VA)
			}
		case HeldOut:
			held++
		}
	}
	if q := QuotaOf(sample, false); wide != q.Wide || held != q.HeldOut {
		t.Errorf("%d and %d functions", wide, held)
	}

	named := []facts.Func{{VA: 0x1000, Size: 4, Name: "bwFib"}, {VA: 0x2000, Size: 4, Name: "new BwVec"}, {VA: 0x3000, Size: 4}}
	results, err = withFuncs(fakes(0, 4, fine), named, 0x2000, 0x3000).Run(twoBinaries()[:1])
	if err != nil || len(results) != 1 || results[0].Func != "bwFib" || results[0].Population != BW {
		t.Errorf("%+v, %v", results, err)
	}
}

// The tiers, one binary for two populations, and what the runner tells of held-out.
func TestRunnerDraws(t *testing.T) {
	const sample = "dart-3.13.0-gt-arm64"
	opened := 0
	run := func(all bool, workers int) []Result {
		r := withFuncs(fakes(0, workers, func(b *binary, fn facts.Func) Result {
			out := secret(judge.Equal, "")
			out.Func, out.VA = fn.Name, fn.VA
			return out
		}), madeUp(0))
		open := r.open
		r.open = func(b Binary) (*binary, error) { opened++; return open(b) }
		r.All = all
		results, err := r.Run(drawnFrom(sample))
		if err != nil {
			t.Fatal(err)
		}
		return results
	}
	quick, full := run(false, 1), run(true, 7)
	if opened != 2 {
		t.Errorf("opened %d times", opened)
	}
	count := func(results []Result, population string, onlyQuick bool) (n int) {
		for _, r := range results {
			if r.Population == population && (r.Quick || !onlyQuick) {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		what      string
		got, want int
	}{
		{"wide", count(quick, Wide, false), 20}, {"held-out", count(quick, HeldOut, false), 8},
		{"wide, full", count(full, Wide, false), 60}, {"held-out, full", count(full, HeldOut, false), 20},
		{"wide, full, of the quick tier", count(full, Wide, true), 20}, {"held-out, full, of the quick tier", count(full, HeldOut, true), 8},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d functions, want %d", c.what, c.got, c.want)
		}
	}
	for _, r := range full {
		if r.Population == HeldOut && !reflect.DeepEqual(r, Result{Population: HeldOut, Quick: r.Quick, Finding: judge.Finding{Verdict: judge.Equal}}) {
			t.Errorf("the runner tells of a held-out function %+v", r)
		}
	}

	// Fewer functions than the tier has: something has not been looked at.
	r := withFuncs(fakes(0, 2, fine), madeUp(0)[:15])
	if results, err := r.Run(drawnFrom(sample)); err == nil || len(results) > 0 || !strings.Contains(err.Error(), sample) || !strings.Contains(err.Error(), "20") {
		t.Errorf("%d results, %v", len(results), err)
	}
	nobody := drawnFrom(sample)
	nobody[0].Populations = nil
	if results, err := withFuncs(fakes(0, 2, fine), madeUp(0)).Run(nobody); err == nil || len(results) > 0 {
		t.Errorf("a binary of no population: %d results, %v", len(results), err)
	}
}

// The runner breaks off on these, and may still not say what the function is called. The key
// is enough to repair the oracle with, and for the real app to find it again.
func TestErrorsOfHiddenFunctions(t *testing.T) {
	funcs := madeUp(0)
	for n := range funcs {
		funcs[n].VA = 0x5ec2e7000 + uint64(n)*64
		if funcs[n].Name != "" {
			funcs[n].Name = fmt.Sprintf("%s%d.m", secretName, n)
		}
	}
	hang := make(chan bool)
	defer close(hang)
	for _, sample := range []string{realApp, "dart-3.13.0-gt-arm64"} {
		for name, bad := range map[string]func(fn facts.Func) Result{
			"panic":  func(fn facts.Func) Result { panic(fmt.Sprintf("%s at %#x: %s", fn.Name, fn.VA, secretText)) },
			"limit":  func(facts.Func) Result { <-hang; return Result{} },
			"engine": func(fn facts.Func) Result { r := secret(judge.Unmodelled, "engine"); return r },
		} {
			r := withFuncs(fakes(0, 2, nil), funcs)
			r.Limit = 200 * time.Millisecond
			var log bytes.Buffer
			r.Log = &log
			r.judge = func(b *binary, fn facts.Func) Result {
				if IsHeldOut(fn.Name) || sample == realApp {
					return bad(fn)
				}
				return fine(b, fn)
			}
			results, err := r.Run(drawnFrom(sample))
			if err == nil || len(results) > 0 {
				t.Fatalf("%s %s: %d results, %v", sample, name, len(results), err)
			}
			noSecret(t, sample+" "+name, err.Error()+log.String())
			if !regexp.MustCompile(sample + ` #[0-9a-f]{16}\b`).MatchString(err.Error()) {
				t.Errorf("%s: no key in %v", name, err)
			}
			if name == "panic" && !strings.Contains(err.Error(), "runner_test.go") {
				t.Errorf("not said where the panic was: %v", err)
			}
			if name == "engine" && !strings.Contains(err.Error(), "engine") {
				t.Errorf("not said that it was the engine: %v", err)
			}
		}
	}
	// What the real app cannot be opened for can have its strings in it.
	r := fakes(0, 1, fine)
	r.open = func(Binary) (*binary, error) { return nil, errors.New(secretText) }
	if _, err := r.Run(drawnFrom(realApp)); err == nil || !strings.Contains(err.Error(), realApp) {
		t.Errorf("%v", err)
	} else {
		noSecret(t, "a binary that does not open", err.Error())
	}
}

func TestFindByKey(t *testing.T) {
	r := withFuncs(fakes(0, 1, fine), []facts.Func{{VA: 0x1000, Size: 4, Name: "a"}, {VA: 0x5ec2e7, Size: 4, Name: secretName, Code: []byte("code")}})
	b, err := r.open(Binary{Sample: realApp})
	if err != nil {
		t.Fatal(err)
	}
	if fn, err := b.find(secretKey); err != nil || fn.VA != 0x5ec2e7 || fn.Name != secretName {
		t.Errorf("%+v, %v", fn, err)
	}
	if r := b.judge(facts.Func{VA: 0x5ec2e7}); r.public().ID != secretKey {
		t.Errorf("judged as %q", r.public().ID)
	}
	// Whoever has no binary could try out all addresses, if the key were that of the address.
	for _, key := range []string{"#0000000000000000", "#zz", "#", fmt.Sprintf("#%016x", Rank(realApp, 0x5ec2e7))} {
		if _, err := b.find(key); err == nil {
			t.Errorf("%s: found", key)
		}
	}
}

// Nobody can look at a held-out function, whatever the binary: the same framework is in the
// stripped twins and in those of bw.
func TestExplainRefusesHeldOut(t *testing.T) {
	path := realBinary(t, arm313).Path
	img, err := openSample(arm313)
	if err != nil {
		t.Fatal(err)
	}
	tried, bw := 0, 0
	for _, fn := range img.Funcs() {
		if !IsHeldOut(fn.Name) || tried > 12 && !inBW(fn.Name) {
			continue
		}
		b := &binary{Binary: Binary{Sample: arm313, Path: path}, img: img, emit: func(uint64) (string, error) { return "", errors.New("no text") }}
		if inBW(fn.Name) {
			// A function of ours is no secret, whatever its hash says.
			bw++
			if _, err := b.find(fn.Name); err != nil {
				t.Errorf("%s: %v", fn.Name, err)
			}
			continue
		}
		tried++
		for _, how := range []string{fn.Name, fmt.Sprintf("%#x", fn.VA), fmt.Sprintf("%#x", fn.VA+uint64(fn.Size)-1), hiddenKey(arm313, fn)} {
			_, err := b.find(how)
			if !errors.Is(err, ErrHeldOut) {
				t.Errorf("%s is found", hiddenKey(arm313, fn))
			}
		}
	}
	if tried < 5 || bw == 0 {
		t.Errorf("only %d held-out functions, %d of bw", tried, bw)
	}
	// The name alone, without looking whether the binary has it.
	var out bytes.Buffer
	held := slices.IndexFunc(img.Funcs(), func(f facts.Func) bool { return IsHeldOut(f.Name) && !inBW(f.Name) })
	if err := Explain(&out, path, fmt.Sprintf("%#x", img.Funcs()[held].VA)); !errors.Is(err, ErrHeldOut) || out.Len() > 0 {
		t.Errorf("by its address: %v, %d bytes", err, out.Len())
	}
	if err := Explain(&out, path, "Box4.open"); !errors.Is(err, ErrHeldOut) || out.Len() > 0 {
		t.Errorf("%v, %q", err, out.String())
	}
	// Held out by its hash, but on the list.
	if err := Explain(&out, path, "Rect.contains"); err != nil || !strings.Contains(out.String(), "Rect.contains") {
		t.Errorf("%v", err)
	}
}

// An address or a key is no name, so its hash says nothing. What function it is, only the
// binary can say.
func TestExplainTakesAnyAddressAndKey(t *testing.T) {
	nowhere := filepath.Join(t.TempDir(), "dart-1-x64.so")
	for n := range uint64(500) {
		for _, what := range []string{fmt.Sprintf("%#x", 0x2e0000+4*n), fmt.Sprintf("#%016x", Rank("x", n))} {
			if err := Explain(io.Discard, nowhere, what); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: %v", what, err)
			}
		}
	}
	var out bytes.Buffer
	if err := Explain(&out, realBinary(t, x64313).Path, "0x2e7964"); err != nil || !strings.Contains(out.String(), "bwRIds") {
		t.Errorf("%v, %q", err, out.String())
	}
}

// Nor can anybody judge a text for one.
func TestSelfTestRefusesHeldOut(t *testing.T) {
	r := NewRunner(time.Minute, io.Discard)
	var out bytes.Buffer
	_, err := r.SelfTest(&out, []Case{{Name: "mine", Sample: "dart-1-arm64", Func: "Box4.open"}}, twoBinaries())
	if !errors.Is(err, ErrHeldOut) || !strings.Contains(err.Error(), "mine") || out.Len() > 0 {
		t.Errorf("%v, %q", err, out.String())
	}
	if !IsHeldOut("bwSwitchStr") {
		t.Error("the hash of bwSwitchStr does not hold it out, take another function of bw")
	}
	for _, name := range []string{"bwFib", "bwSwitchStr", "Rect.contains"} {
		if _, err := r.SelfTest(&out, []Case{{Name: "mine", Sample: "dart-9-arm64", Func: name}}, twoBinaries()); err == nil || errors.Is(err, ErrHeldOut) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func realBinary(t *testing.T, sample string) Binary {
	t.Helper()
	if _, err := os.Stat(samplePath(sample)); err != nil {
		t.Skipf("sample %s is absent", sample)
	}
	return Binary{Sample: sample, Path: samplePath(sample)}
}

func TestFunctionsOfRealBinaries(t *testing.T) {
	for sample, want := range map[string]struct {
		in, out []string
		count   int
	}{
		// No symbol table: the names are those of the snapshot, and for code that functions
		// share those in the header. The stub that allocates a BwVec is no function: it is
		// Code whose owner is the class (SDK @3.13.0 runtime/vm/raw_object.h:2049-2052).
		arm210: {in: []string{"bwFib", "BwVec.plus", "bwEvens.:sync_op_gen.<anonymous closure>", "init:bwTable"}, out: []string{"init_bwTable", "BwVec"}, count: 70},
		// The symbol table has the initialiser under the name of the global.
		arm313:              {in: []string{"bwFib", "BwVec.plus", "init:bwTable", "BwNLazy.init:label"}, out: []string{"bwTable", "BwNLazy.label", "new BwVec"}, count: 90},
		"dart-2.14.0-arm64": {in: []string{"init:bwTable", "init:bwNLateFinalTop"}, count: 80},
	} {
		b, err := openBinary(realBinary(t, sample))
		if err != nil {
			t.Fatal(err)
		}
		// With the stubs of the VM in it, for which there is no text.
		funcs, err := b.population()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, fn := range funcs {
			names = append(names, fn.Name)
			if !inBW(fn.Name) {
				t.Errorf("%s: %s", sample, fn.Name)
			}
		}
		if len(names) < want.count {
			t.Errorf("%s: only %d functions", sample, len(names))
		}
		for _, name := range want.in {
			if !slices.Contains(names, name) {
				t.Errorf("%s: no %s", sample, name)
			}
		}
		for _, name := range want.out {
			if slices.Contains(names, name) {
				t.Errorf("%s: %s", sample, name)
			}
		}
		b.close()
	}
}

func TestExplain(t *testing.T) {
	for _, c := range []struct {
		sample, name string
		want         []string
	}{
		{arm313, "bwPiTimes", []string{arm313, "differs result", "vector", "D0", "returns", "<-", "machine", "text", "RET"}},
		{arm313, "bwMakeTable", []string{"differs", "smi-literal", "AllocateArray", "new ", "<-"}},
		{x64313, "bwBumpCounter", []string{"differs", "store", "<-"}},
		// The same places have the same names on both sides.
		{arm313, "bwMakeTable", []string{"M1.f15 = ", "T1.f15 = 3"}},
		{x64313, "bwBumpCounter", []string{"line 2 store static field 0x11b0"}},
		// So many effects that some are left out, and an argument too many.
		{arm313, "ThemeData.copyWith", []string{"honest", "<-", "ThemeData", " more\n"}},
		{arm313, "ChannelBuffers.resize", []string{"differs argument-extra", "<-", "ChannelBuffers"}},
		{arm313, "bwFib", []string{"equal", "points"}},
		{arm313, "bwDoubleBranch", []string{"thin coverage", "not reached", "condition"}},
		{x64313, "DateTime._equivalentYear", []string{"thin coverage", "not reached", "coming from the block at 0x"}},
		// What the text asks has no address.
		{arm313, "bwDoubleBranch", []string{"a condition true in line 11 of the text"}},
		// Only other vectors show that this one proves a difference.
		{arm313, "_Utf8Encoder._writeSurrogate", []string{"differs store-missing", "first difference"}},
	} {
		b := realBinary(t, c.sample)
		var out bytes.Buffer
		if err := Explain(&out, b.Path, c.name); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: no %q in\n%s", c.name, want, out.String())
			}
		}
		// The search ends at a difference, so what it has reached by then says nothing.
		if strings.Contains(out.String(), "verdict   differs") && strings.Contains(out.String(), "points of the code") {
			t.Errorf("%s: coverage of a function that differs", c.name)
		}
		if lines := strings.Count(out.String(), "\n"); lines > 400 {
			t.Errorf("%s: %d lines", c.name, lines)
		}
	}

	b := realBinary(t, arm313)
	if err := Explain(io.Discard, b.Path, "bwNothing"); err == nil || !strings.Contains(err.Error(), "bwNothing") {
		t.Errorf("a function that is not there: %v", err)
	}
	_, fn := function(t, arm313, "bwPiTimes")
	var byName, byAddress bytes.Buffer
	if err := errors.Join(Explain(&byName, b.Path, "bwPiTimes"), Explain(&byAddress, b.Path, fmt.Sprintf("%#x", fn.VA))); err != nil {
		t.Fatal(err)
	}
	if byName.String() != byAddress.String() {
		t.Errorf("by address\n%s\nby name\n%s", byAddress.String(), byName.String())
	}
}
