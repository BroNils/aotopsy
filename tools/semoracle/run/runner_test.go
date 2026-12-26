//go:build semoracle

package run

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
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
		{x64313, "bwRMinMax", []string{"thin coverage", "not reached", "coming from the block at 0x"}},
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
