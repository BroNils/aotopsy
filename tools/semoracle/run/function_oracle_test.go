//go:build semoracle

package run

import (
	"errors"
	"io/fs"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
)

const (
	arm313 = "dart-3.13.0-arm64"
	x64313 = "dart-3.13.0-x64"
	arm210 = "dart-2.10.0-arm64"
	x64210 = "dart-2.10.0-x64"
)

func function(t *testing.T, sample, name string) (*facts.Image, facts.Func) {
	t.Helper()
	if _, err := os.Stat(samplePath(sample)); err != nil {
		t.Skipf("sample %s is absent", sample)
	}
	img, err := openSample(sample)
	if err != nil {
		t.Fatal(err)
	}
	n := slices.IndexFunc(img.Funcs(), func(f facts.Func) bool { return f.Name == name })
	if n < 0 {
		t.Fatalf("%s has no function %s", sample, name)
	}
	return img, img.Funcs()[n]
}

// searched is the search for a text as Function makes it.
func searched(t *testing.T, sample, name, src string) *search {
	t.Helper()
	img, fn := function(t, sample, name)
	s, f := newSearch(img, src, fn, Config{}.withDefaults())
	if s == nil {
		t.Fatalf("%s: %+v", name, f)
	}
	s.run()
	if s.err != nil {
		t.Fatal(s.err)
	}
	return s
}

// A check that the text prints is a statement of the text, so the vectors have to end in it.
// bwSmiConstStore stores into the elements 0 and 1: that takes lists with none, with one and
// with more elements.
func TestPrintedChecksCount(t *testing.T) {
	const (
		plain = "int f(dynamic arg0) {\n  final a = arg0.f15;\n  a.f15 = 21;\n  a.f19 = -5;\n  return arg0.f11.toSigned(32) >> 1;\n}\n"
		start = "int f(dynamic arg0) {\n  final n = arg0.f11.toSigned(32) >> 1;\n  if (n <= 0) {\n    RangeErrorSharedWithoutFPURegs();\n  }\n" +
			"  final a = arg0.f15;\n  a.f15 = 21;\n  if (n <= 1) {\n"
		end     = "    RangeErrorSharedWithoutFPURegs();\n  }\n  a.f19 = -5;\n  return n;\n}\n"
		checked = start + end
		damaged = start + "    a.f23 = 3;\n" + end
	)
	for _, sample := range []string{arm313, x64313} {
		without, with := searched(t, sample, "bwSmiConstStore", plain), searched(t, sample, "bwSmiConstStore", checked)
		if a, b := without.reachable(), with.reachable(); b <= a {
			t.Errorf("%s: %d points with the checks printed, %d without", sample, b, a)
		}
		stores := map[int]bool{} // in front of the end
		for _, j := range with.seen {
			n := 0
			for _, e := range j.tr.Events {
				if e.Kind == machine.Store {
					n++
				}
			}
			stores[n] = true
			if (n < 2) != (j.tr.Exit == machine.Threw) {
				t.Errorf("%s: %s behind %d stores", sample, j.tr.Exit, n)
			}
		}
		if len(stores) != 3 {
			t.Errorf("%s: the runs end behind %v stores, want 0, 1 and 2", sample, stores)
		}
		img, fn := function(t, sample, "bwSmiConstStore")
		if r := Function(img, plain, fn, Config{}); r.Finding.Verdict != judge.Equal {
			t.Errorf("%s: without checks %+v", sample, r)
		}
		// Which of the two places the machine has ended in, package judge may leave open.
		if r := Function(img, checked, fn, Config{}); r.Finding.Verdict == judge.Differs || r.Finding.Verdict == judge.Unmodelled {
			t.Errorf("%s: with checks %+v", sample, r)
		}
		if r := Function(img, damaged, fn, Config{}); r.Finding.Verdict == judge.Equal {
			t.Errorf("%s: with a store in front of a check %+v", sample, r)
		}
	}
}

// An operator that divides says that it throws for zero.
func TestDivisionByZeroCounts(t *testing.T) {
	for _, sample := range []string{arm313, x64313, arm210, x64210} {
		s := searched(t, sample, "bwDivVar", "int f(int arg0, int arg1) {\n  return arg0 ~/ arg1;\n}\n")
		if !slices.ContainsFunc(s.seen, func(j judged) bool { return j.tr.Exit == machine.Threw }) || s.reached() != s.reachable() {
			t.Errorf("%s: %d of %d covered in %d vectors", sample, s.reached(), s.reachable(), len(s.seen))
		}
		// So does the method, but none of them if the divisor is a number that is not zero.
		points := func(body string) int {
			img, fn := function(t, sample, "bwDivVar")
			s, _ := newSearch(img, "int f(int arg0, int arg1) {\n  "+body+"\n}\n", fn, Config{}.withDefaults())
			return s.reachable()
		}
		without := points("return arg0;")
		for body, throws := range map[string]bool{
			"return arg0.remainder(arg1);": true, "arg0 ~/= arg1; return arg0;": true, "arg0 %= arg1; return arg0;": true,
			"return arg0 ~/ 3;": false, "return arg0.remainder(3);": false,
		} {
			if n := points(body); (n > without) != throws {
				t.Errorf("%s: %s: %d points, %d without", sample, body, n, without)
			}
		}
	}
}

// The code turns an integer into a double and compares it. x86-64 does that without sign, but
// the integer is no index.
func TestComparedAsADouble(t *testing.T) {
	code := []byte{
		0xf2, 0x48, 0x0f, 0x2a, 0xc7, // cvtsi2sd xmm0, rdi
		0xb8, 0x08, 0, 0, 0, // mov eax, 8
		0xf2, 0x0f, 0x2a, 0xc8, // cvtsi2sd xmm1, eax
		0x66, 0x0f, 0x2f, 0xc1, // comisd xmm0, xmm1
		0x73, 0x05, // jae .+5
		0xb8, 0x28, 0, 0, 0, // mov eax, 40
		0xc3, // ret
	}
	fn := facts.Func{VA: 0x1000, Size: len(code), Name: "f", Code: code}
	img := facts.Synthetic("3.13.0", binfmt.ArchX86_64, true, []facts.Func{fn}, nil, nil)
	for seed := uint64(1); seed <= 8; seed++ {
		s, _ := newSearch(img, "int f(int arg0) {\n  goto nowhere;\n}\n", fn, Config{Seed: seed}.withDefaults())
		s.run()
		// The base vectors have small numbers.
		if !slices.ContainsFunc(s.seen, func(j judged) bool { return int64(s.memory(j.v).Value(s.params[0].at)) < -100 }) {
			t.Errorf("seed %d: no large negative number in %d vectors", seed, len(s.seen))
		}
	}
}

// The vectors reach everything that the code of these functions can do, whatever the text
// says: both sides of a bound, null and other values, each class of a sealed one, all
// cases of a switch, an argument that is even and one that is not.
func TestVectorsReachEverything(t *testing.T) {
	for _, sample := range []string{arm313, x64313, arm210, x64210} {
		for _, name := range []string{
			"bwSignOf", "bwPickConst", "bwSwitchSparse", "bwSwitchDense", "bwSwitchStr", "bwListGet", "bwListSet", "bwSumBytes", "bwDivVar",
			"bwPick", "bwAndOr", "bwSame", "bwDoubleLess", "bwNMaybe", "bwNNullSum", "bwNReadLate", "bwRArea", "bwRUshr", "bwRListPattern", "bwRMinMax",
		} {
			if _, err := os.Stat(samplePath(sample)); errors.Is(err, fs.ErrNotExist) {
				t.Skipf("sample %s is absent", sample)
			}
			img, err := openSample(sample)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(name, "bwN") || strings.HasPrefix(name, "bwR") {
				if img.WordSize == 8 && !img.Compressed {
					continue // the source needs Dart 2.12 or 3
				}
			}
			// The text gives up at once, so no vector ends the search by showing it to be wrong.
			s := searched(t, sample, name, "int f(dynamic arg0, dynamic arg1) {\n  goto nowhere;\n}\n")
			for g, counts := range s.points {
				if !counts && !slices.ContainsFunc(s.seen, func(j judged) bool {
					return slices.ContainsFunc(j.tr.Decisions, func(d machine.Decision) bool { return d.PC == g.pc && d.Held == g.held })
				}) {
					t.Errorf("%s %s: no vector with %#x %v, %d tried", sample, name, g.pc, g.held, len(s.seen))
				}
			}
			for va := range s.blocks {
				if !slices.ContainsFunc(s.seen, func(j judged) bool { return j.tr.Blocks[va] }) {
					t.Errorf("%s %s: no vector in the block %#x, %d tried", sample, name, va, len(s.seen))
				}
			}
		}
	}
}

// bwWithOpt(int a, [int b = 2]) is called with one and with two arguments. The code finds
// out from the descriptor that the caller passes.
func TestOptionalArguments(t *testing.T) {
	for _, sample := range []string{arm313, x64313, arm210, x64210} {
		s := searched(t, sample, "bwWithOpt", "int f(int arg0) {\n  goto nowhere;\n}\n")
		counts := map[int]bool{}
		for _, w := range s.descriptors {
			d, _ := s.img.ObjectAt(w)
			counts[d.ArgsDesc.Count] = true
		}
		if len(s.descriptors) != 2 || !counts[1] || !counts[2] {
			t.Errorf("%s: descriptors for %v arguments", sample, counts)
		}
		for va := range s.blocks {
			if !slices.ContainsFunc(s.seen, func(j judged) bool { return j.tr.Blocks[va] }) {
				t.Errorf("%s: no vector runs the block at %#x", sample, va)
			}
		}
	}
}

// Whether the stack limit is hit has nothing to do with the descriptor, so there is a vector
// for each combination.
func TestBasesCombineAllStates(t *testing.T) {
	s := searched(t, arm313, "bwWithOpt", "int f(int arg0) {\n  goto nowhere;\n}\n")
	for count := 1; count <= 3; count++ {
		s.descriptors = make([]uint64, count)
		for n := range s.descriptors {
			s.descriptors[n] = uint64(n + 1)
		}
		type state struct {
			limitHit, inline bool
			descriptor       uint64
		}
		states := map[state]bool{}
		for n := range bases * count {
			v := s.base(n)
			states[state{v.limitHit, v.inline, s.memory(v).Value(s.descriptorAt())}] = true
		}
		if len(states) != 4*count {
			t.Errorf("%d descriptors: %d combinations", count, len(states))
		}
	}
}

// The printer numbers doubles by their registers, and leaves out one that the code does not
// read. A vector sets the register that the replay reads.
func TestDoublesByTheirRegister(t *testing.T) {
	fn := facts.Func{VA: 0x1000, Size: 8, Name: "f", Code: []byte{0x20, 0x40, 0x60, 0x1e, 0xc0, 0x03, 0x5f, 0xd6}} // FMOV D0, D1; RET
	img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{fn}, nil, nil)
	const src = "double f(int arg0, double farg1) {\n  return farg1;\n}\n"
	s, _ := newSearch(img, src, fn, Config{}.withDefaults())
	if s.run(); s.params[1].at != (mem.Loc{Kind: mem.FPReg, N: 1}) || s.params[0].at.Kind != mem.Reg {
		t.Errorf("parameters %+v", s.params)
	}
	if v := s.verdict(); v != judge.Equal {
		t.Errorf("%s %+v", v, s.findings)
	}
}

// The loops compare an index with the length of a list, with sign. No program has a list of -1
// elements. That the word is a length shows only in a run that goes to an element.
func TestNoNegativeLength(t *testing.T) {
	for _, sample := range []string{arm313, x64313, arm210, x64210} {
		for _, name := range []string{"bwSumBytes", "bwFillFloats"} {
			s := searched(t, sample, name, "int f(dynamic arg0) {\n  goto nowhere;\n}\n")
			lengths := map[uint64]bool{}
			for n, j := range s.seen {
				for _, x := range j.tr.Sources {
					if object := latentObject(x.At.Addr); object == 0 || x.At.Addr != object-1+uint64(s.core.TypedDataBaseLengthOff) {
						continue
					}
					if lengths[x.Word] = true; signed(x.Word, x.At.Width) < 0 {
						t.Errorf("%s %s: vector %d has a list of length %#x", sample, name, n+1, x.Word)
					}
				}
			}
			if !lengths[0] || len(lengths) < 4 {
				t.Errorf("%s %s: only the lengths %v", sample, name, lengths)
			}
		}
	}
}

// The first six doubles are passed in registers. A text can print any number of arguments.
func TestExplainsManyDoubles(t *testing.T) {
	for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: "c0035fd6", binfmt.ArchX86_64: "c3"} {
		img, fn := assembled(t, arch, code)
		s, _ := newSearch(img, "dynamic f() {\n  return null;\n}\n", fn, Config{}.withDefaults())
		e := &explained{search: s, out: &strings.Builder{}}
		printed := make([]replay.Value, 20)
		for n := range printed {
			printed[n].Kind = replay.Double
		}
		register := map[binfmt.Arch]string{binfmt.ArchARM64: "D", binfmt.ArchX86_64: "XMM"}[arch]
		if got := e.event(&machine.Event{Kind: machine.Call}, printed); strings.Count(got, register) != 6 {
			t.Errorf("%s: %s", arch, got)
		}
	}
}

// Where the code fails to go through a word that two arguments have, nobody knows which one it
// was. If the index of a list counts as a tagged word for that, no odd one is ever tried, and
// nothing shows that it is no Smi.
func TestFaultBehindOneOfTwoWords(t *testing.T) {
	for _, sample := range []string{"dart-3.5.0-arm64", "dart-3.9.2-arm64"} {
		const text = "dynamic bwListSet(dynamic arg0, dynamic arg1, dynamic arg2) {\n  arg0.f15[arg1] = arg2;\n  return null;\n}\n"
		img, fn := function(t, sample, "bwListSet")
		if got := verdictsBySeed(img, text, fn); got[judge.Equal] != 30 {
			t.Errorf("%s: %v", sample, got)
		}
	}
}

// An explanation judges a vector as the search has, also where the text has compared objects and
// differs in one way only: this code compares a field of each.
func TestExplainsOpenComparisons(t *testing.T) {
	img, fn := assembled(t, binfmt.ArchARM64, "23b040b844b040b87f00046be100005423f040b844f040b87f00046b61000054800080d2c0035fd6600080d2c0035fd6")
	s, _ := newSearch(img, "dynamic f(dynamic arg0, dynamic arg1) {\n  return arg0 == arg1 ? 4 : 3;\n}\n", fn, Config{}.withDefaults())
	s.run()
	doubted := false
	for n, j := range s.seen {
		f := s.findings[n]
		f.Vector = n + 1
		doubted = doubted || strings.Contains(f.Detail, "another ==")
		if err := (&explained{search: s, out: &strings.Builder{}, finding: f}).vector(j); err != nil {
			t.Errorf("vector %d, %s %s %s: %v", n+1, f.Verdict, f.Reason, f.Detail, err)
		}
	}
	if !doubted {
		t.Error("no vector differs in one way only")
	}
}

// An object that has passed a test for an abstract class is of a class that extends or
// implements it, whatever its id is. If the program has none, nothing is known.
func TestClassOfAnAbstractOne(t *testing.T) {
	const base, lonely, far = 9000, 9001, 14000
	fn := facts.Func{VA: 0x1000, Size: 4, Name: "f", Code: []byte{0xc0, 0x03, 0x5f, 0xd6}}
	classes := []facts.Class{
		{ID: base, Name: "Base", Super: -1, Abstract: true, SizeBytes: 16}, {ID: lonely, Name: "Lonely", Super: -1, Abstract: true, SizeBytes: 16},
	}
	for want, more := range map[int32]facts.Class{
		8000: {ID: 8000, Name: "Low", Super: base, SizeBytes: 16},
		far:  {ID: far, Name: "Far", Super: base, SizeBytes: 16},
	} {
		img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{fn}, append(slices.Clone(classes), more), nil)
		s, _ := newSearch(img, "dynamic f() {\n  return null;\n}\n", fn, Config{}.withDefaults())
		v := s.base(0)
		for name, class := range map[string]int32{"Base": want, "Lonely": 0} {
			tr := &machine.Trace{Events: []machine.Event{{Kind: machine.Call, Target: machine.Target{Stub: "assert type is " + name}}}}
			tr.Events[0].Regs[0] = s.memory(v).Pointer(1)
			if got := s.ordinary(v, tr, tr.Events[0].Regs[0]); got != class {
				t.Errorf("%s: class %d, want %d", name, got, class)
			}
		}
	}
}

// The work on a function is bounded by what its runs have done, not by the clock.
func TestBudget(t *testing.T) {
	// A loop with calls, whose length nearly every vector makes a long one.
	const src = "int f(dynamic arg0, dynamic arg1, dynamic arg2) {\n  goto nowhere;\n}\n"
	s := searched(t, arm210, "_Utf8Decoder._makeUint8List", src)
	if most := budget*s.cfg.MaxSteps + s.cfg.MaxSteps; s.steps == 0 || s.steps > most {
		t.Errorf("%d steps, at most %d are allowed", s.steps, most)
	}
	if len(s.seen) == 0 {
		t.Error("no vector")
	}

	// With so few steps nearly no run of the loop comes to its end.
	img, fn := function(t, arm313, "bwFib")
	const fib = "int f(int arg0) {\n  a = 0; n = 0; b = 1;\n  while (n < arg0) {\n    n = n + 1;\n    final t = a;\n    a = b;\n    b = t + b;\n  }\n  return a;\n}\n"
	if r := Function(img, fib, fn, Config{}); r.Finding.Verdict != judge.Equal {
		t.Errorf("within the budget: %+v", r)
	}
	r := Function(img, fib, fn, Config{MaxSteps: 12, Vectors: 48})
	if r.Finding.Verdict != judge.Thin || r.Finding.Reason != "budget" {
		t.Errorf("behind the budget: %+v", r)
	}
	if again := Function(img, fib, fn, Config{MaxSteps: 12, Vectors: 48}); !reflect.DeepEqual(r, again) {
		t.Errorf("%+v\n%+v", r, again)
	}

	// Nor is a function equal behind the budget that has had everything but what it wanted to
	// try still.
	img, fn = function(t, x64313, "bwModVar")
	r = Function(img, "int f(int arg0, int arg1) {\n  return arg0 % arg1;\n}\n", fn, Config{MaxSteps: 70})
	if r.Finding.Verdict != judge.Thin || r.Finding.Reason != "budget" || r.Covered != r.Reachable {
		t.Errorf("with every point reached: %+v", r)
	}

	// This one turns a loop 100 times, goes through six objects, and then leaves the last one, so
	// that no vector is an input: ldur x1, [x1, #7] and ldrb w3, [x1, #4096].
	img, fn = assembled(t, binfmt.ArchARM64, "820c80d2420400d1e2ffffb5217040f8217040f8217040f8217040f8217040f8217040f82204409143004039600080d2c0035fd6")
	r = Function(img, "int f(dynamic arg0) {\n  return 3;\n}\n", fn, Config{MaxSteps: 220})
	if r.Vectors != 0 || r.Finding.Verdict != judge.Unmodelled || r.Finding.Reason != "no-input" {
		t.Errorf("without a vector: %+v", r)
	}
}

// A text is equal only when the search has tried everything that could still show a
// difference. The number of vectors for that grows with the number of points.
func TestVectorsRunOut(t *testing.T) {
	const src = "int f(int arg0, int arg1) {\n  return arg0 % arg1;\n}\n"
	img, fn := function(t, x64313, "bwModVar")
	if r := Function(img, src, fn, Config{}); r.Finding.Verdict != judge.Equal || r.Vectors <= 48 {
		t.Errorf("%+v", r)
	}
	// Every number that has to be tried brings vectors with it, so bwModVar cannot run out of them.
	// This one has comparisons above all.
	all := cases(t)
	c := all[slices.IndexFunc(all, func(c Case) bool { return c.Name == "record-positional" && c.Sample == x64313 })]
	for vectors, want := range map[int]string{6: "thin vectors", 48: "equal "} {
		r, err := c.Run(openSample, Config{Vectors: vectors})
		if err != nil {
			t.Fatal(err)
		}
		if got := string(r.Finding.Verdict) + " " + r.Finding.Reason; got != want || r.Covered != r.Reachable {
			t.Errorf("%d vectors: %+v, want %s", vectors, r, want)
		}
	}
}

// For a list of 1024 bytes the code calls memmove, which has no model. That does not hide
// what the text says about another one.
func TestDifferenceBesideAWayWithoutAModel(t *testing.T) {
	const src = "dynamic f(dynamic arg0) {\n  if (arg0.f19.toSigned(32) >> 1 == 100) {\n    return 5;\n  }\n  return nobody;\n}\n"
	img, fn := function(t, arm313, "bwCopyBytes")
	for seed := uint64(1); seed <= 8; seed++ {
		if r := Function(img, src, fn, Config{Seed: seed}); r.Finding.Verdict != judge.Differs {
			t.Errorf("seed %d: %+v", seed, r)
		}
	}
}

// Whether a class is one of a range the code asks with one comparison without sign too. A
// class in front of the range is the negative number there.
func TestClassInFrontOfARange(t *testing.T) {
	for _, sample := range []string{arm313, x64313} {
		s := searched(t, sample, "bwClassify", "int f(dynamic arg0) {\n  return nobody;\n}\n")
		reached := map[uint64]bool{}
		for _, j := range s.seen {
			for _, d := range j.tr.Decisions {
				if d.Unsigned && d.Kind == machine.Integers {
					reached[d.PC] = reached[d.PC] || int32(d.Left.Bits) < 0
				}
			}
		}
		if len(reached) == 0 {
			t.Errorf("%s: no comparison without sign", sample)
		}
		for pc, yes := range reached {
			if !yes {
				t.Errorf("%s: nothing negative at %#x", sample, pc)
			}
		}
	}
}

// What is known about the callers in an image goes when the image does.
func TestImagesAreNotKept(t *testing.T) {
	gone := make(chan bool, 1)
	func() {
		img, fn := Case{Func: "f", Code: []uint32{0xD65F03C0}}.image()
		descriptorsFor(img, fn, 1)
		runtime.SetFinalizer(img, func(*facts.Image) { gone <- true })
	}()
	for range 50 {
		runtime.GC()
		select {
		case <-gone:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Error("the image is still there")
}

// What a function is called with decides nothing about other functions, and the order and
// the number of workers nothing at all.
func TestSameResultInAnyOrder(t *testing.T) {
	names := []string{"bwFib", "bwDot", "bwPickConst", "bwSwitchSparse", "bwListGet", "bwIsNaN", "bwDivVar", "bwClassify", "bwNEqNullable", "bwWithOpt"}
	const src = "int f(int arg0, int arg1) {\n  return arg0;\n}\n"
	// All are looked up here: a skip or a failure inside a worker would only end that worker,
	// and nobody would take the rest of the work.
	for _, name := range names {
		function(t, arm313, name)
	}
	results := func(order []string, workers int) map[string]Result {
		out := map[string]Result{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		work := make(chan string)
		for range workers {
			wg.Go(func() {
				for name := range work {
					img, fn := function(t, arm313, name)
					r := Function(img, src, fn, Config{Vectors: 24})
					mu.Lock()
					out[name] = r
					mu.Unlock()
				}
			})
		}
		for _, name := range order {
			work <- name
		}
		close(work)
		wg.Wait()
		return out
	}
	first := results(names, 1)
	backwards := slices.Clone(names)
	slices.Reverse(backwards)
	if second := results(backwards, 4); !reflect.DeepEqual(first, second) {
		t.Errorf("%+v\n%+v", first, second)
	}
	img, fn := function(t, arm313, "bwFib")
	other := Function(img, src, fn, Config{Vectors: 24, Seed: 2})
	if again := Function(img, src, fn, Config{Vectors: 24, Seed: 2}); !reflect.DeepEqual(other, again) {
		t.Errorf("%+v\n%+v", other, again)
	}
}

// The code doubles arg0 and compares 32 bits of that with constants. The compiler does so
// only for a number that it knows to be a Smi, so 0x8000000000000001 is no input, for which
// the code would return 20.
func TestNumbersThatHaveToBeSmis(t *testing.T) {
	const src = `int bwSwitchSparse(int arg0) {
  switch (arg0) {
    case 1:
      return 10;
    case 10:
      return 20;
    case 100:
      return 30;
    case 1000:
      return 40;
    case 10000:
      return 50;
    default:
      return -1;
  }
}
`
	img, fn := function(t, "dart-2.17.6-x64", "bwSwitchSparse")
	// It is not equal, because no caller shows whether the result is a Smi.
	if r := Function(img, src, fn, Config{}); r.Finding.Verdict == judge.Differs || r.Covered != r.Reachable {
		t.Errorf("%+v", r)
	}
}

// The getter belongs to an abstract class, and bwClassify asks for the integers, in front of
// whose classes there is another one.
func TestNoObjectOfAnAbstractClass(t *testing.T) {
	for _, sample := range []string{arm313, x64313} {
		for name, params := range map[string]string{"ListBase.get:isNotEmpty": "dynamic arg0", "bwClassify": "dynamic arg0, dynamic arg1"} {
			s := searched(t, sample, name, "int f("+params+") {\n  return nobody;\n}\n")
			classes := map[int32]bool{}
			for _, j := range s.seen {
				for _, class := range j.v.classes {
					if c, _ := s.img.Class(class); c.Abstract {
						t.Errorf("%s %s: an object of the abstract class %s", sample, name, c.Name)
					}
					classes[class] = true
				}
			}
			if len(classes) < 3 {
				t.Errorf("%s %s: only the classes %v", sample, name, classes)
			}
		}
	}
}

// bwNEqNullable goes on only with a _Mint. That the object is one is known then. The class
// that the vector gives it otherwise is one of many.
func TestProvenClasses(t *testing.T) {
	all := cases(t)
	text := all[slices.IndexFunc(all, func(c Case) bool { return c.Name == "equal-nullable" })].Text
	for _, sample := range []string{arm313, "dart-3.1.0-x64"} {
		s := searched(t, sample, "bwNEqNullable", text)
		found := map[bool]int{}
		for n, j := range s.seen {
			m := s.memory(j.v)
			for object := range j.v.classes {
				if m.KnowsClass(object) {
					t.Errorf("%s: vector %d knows the class of %#x before the run", sample, n+1, object)
				}
			}
			s.prove(j.v, j.tr, m)
			for object, class := range j.v.classes {
				known := m.KnowsClass(object)
				if known && class != int32(s.ct.Mint) {
					t.Errorf("%s: vector %d knows that %#x is of class %d", sample, n+1, object, class)
				}
				found[known]++
			}
		}
		if found[true] == 0 || found[false] == 0 {
			t.Errorf("%s: classes %v", sample, found)
		}
	}
}

// The code of bwNEqNullable takes its first argument tagged and the second one as an integer.
// It tests both tags at once, so that it goes through the first one only if the second is no
// Smi, and until then only the comparison with the Smi of the second shows what the first is.
func TestTagOfTwoWordsAtOnce(t *testing.T) {
	for _, sample := range []string{
		"dart-2.12.0-x64", "dart-2.13.0-arm64", "dart-2.15.0-arm64", "dart-2.18.0-arm64", "dart-2.19.0-x64", "dart-3.1.0-x64", "dart-3.6.2-x64", "dart-3.9.2-arm64",
	} {
		s := searched(t, sample, "bwNEqNullable", "int f(dynamic arg0, dynamic arg1) {\n  goto nowhere;\n}\n")
		odd := 0
		for n, j := range s.seen {
			m := s.memory(j.v)
			a, b := m.Value(s.params[0].at), m.Value(s.params[1].at)
			if a&1 == 1 && !s.isObject(a) {
				t.Errorf("%s: vector %d has %#x for a tagged word", sample, n+1, a)
			}
			if b&1 == 1 {
				odd++
			}
			if b >= mem.HeapBase && b < machine.StackTop {
				t.Errorf("%s: vector %d has %#x for an integer", sample, n+1, b)
			}
		}
		if odd == 0 {
			t.Errorf("%s: no vector of %d has an odd integer", sample, len(s.seen))
		}
	}
}

// An object has a page of its own. A list says that it is as long as a vector likes, and the
// code then finds its element 600 in the next object.
func TestObjectsEndWithTheirPage(t *testing.T) {
	s := searched(t, x64210, "bwListGet", "int f(dynamic arg0, dynamic arg1) {\n  return arg0.f23[arg1];\n}\n")
	for _, c := range []struct {
		index uint64
		want  bool
	}{{7, true}, {600, false}} {
		v := s.base(0)
		list := s.pointerAt(v, s.params[0].at, chosen)
		s.assign(v, list)
		s.assign(v, assignment{at: s.params[1].at, trust: chosen, word: c.index})
		s.assign(v, assignment{at: mem.Loc{Kind: mem.MemSlot, Addr: list.word - 1 + 16, Width: 8}, trust: chosen, word: 2000})
		s.assign(v, assignment{at: mem.Loc{Kind: mem.MemSlot, Addr: list.word - 1 + 24, Width: 8}, trust: chosen, word: s.memory(v).Pointer(9)})
		tr, err := s.machine(s.memory(v), s.input(v))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.isPlausible(v, tr); tr.Exit != machine.Returned || got != c.want {
			t.Errorf("element %d: %v, plausible %v, want %v", c.index, tr.Exit, got, c.want)
		}
	}
}

// Integers for the code are never addresses of the oracle, an object never has the class of
// a Smi, and what a place holds follows from how the code uses it.
func TestVectorsAreInputsOfAProgram(t *testing.T) {
	for sample, names := range map[string][]string{
		arm313: {"bwFib", "bwDivVar", "bwListGet", "bwNEqNullable", "bwClassify", "bwBits", "bwNNullSum", "BwBox.scale"},
		x64313: {"bwFib", "bwDivVar", "bwListGet", "bwNEqNullable", "bwNMaybe"},
		arm210: {"bwFib", "bwListGet", "BwBox.scale", "bwModVar"},
	} {
		for _, name := range names {
			s := searched(t, sample, name, "int f(dynamic arg0, dynamic arg1) {\n  goto nowhere;\n}\n")
			smiClass := int32(snapshot.ProfileForVersion(s.img.Version).CIDs.Mint - 1)
			if limit := runsFor*s.cfg.Vectors + 2*maxRepairs; s.runs > limit {
				t.Errorf("%s: %d runs", name, s.runs)
			}
			for _, j := range s.seen {
				trusts := map[mem.Loc]trust{}
				for _, a := range j.v.assigned {
					if before, again := trusts[a.at]; again && a.trust <= before && a.trust != chosen {
						t.Errorf("%s: a repair of %+v has undone another", name, a.at)
					}
					trusts[a.at] = a.trust
				}
				for object, class := range j.v.classes {
					if class == smiClass {
						t.Errorf("%s: the object at %#x is a Smi", name, object)
					}
				}
				for _, e := range j.tr.Events {
					// The type is int. Nobody can see that the test passes for another class.
					if class, known := j.v.classes[e.Regs[0]]; known && e.Target.Stub == "assert type is ?" && class != smiClass+1 {
						t.Errorf("%s: an object of class %d has passed a test for int", name, class)
					}
				}
				u := s.uses(j.v, j.tr)
				for n, src := range j.tr.Sources {
					if object := latentObject(src.At.Addr); src.At.Kind == mem.MemSlot && j.v.classes[object] == smiClass+1 &&
						src.At.Addr == object-1+uint64(s.core.MintValueOff) && s.isSmi(int64(src.Word)) {
						t.Errorf("%s: a _Mint with %d, which is a Smi", name, int64(src.Word))
					}
					if f := s.formOf(u, n); (f == anyNumber || f == inMint) && src.Word >= mem.HeapBase && src.Word < machine.StackTop {
						t.Errorf("%s: the number %#x in %+v", name, src.Word, src.At)
					} else if f == smi && src.Word&1 == 1 && !s.isObject(s.full(src)) {
						t.Errorf("%s: %#x for a tagged word in %+v", name, src.Word, src.At)
					}
				}
			}
			if len(s.seen) == 0 {
				t.Errorf("%s %s: no vector", sample, name)
			}
		}
	}
}
