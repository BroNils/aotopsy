//go:build semoracle

package judge

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
	"aotopsy/tools/semoracle/text"
	"aotopsy/tools/semoracle/text/source"
)

var samples = []string{"dart-2.10.0-arm64", "dart-3.13.0-arm64", "dart-3.13.0-x64"}

// input puts the arguments where either calling convention looks for them.
func input(img *facts.Image, args []any) machine.Input {
	in := machine.Input{Regs: map[int]uint64{}, FP: map[int]uint64{}, Stack: make([]uint64, len(args))}
	cc, _ := sdk.DartRegisterCallingConvention(img.Version, img.Arch == binfmt.ArchARM64)
	general, fp := cc.GPR, 0
	if img.Arch == binfmt.ArchX86_64 {
		fp = 1
	}
	for n, a := range args {
		var w uint64
		switch a := a.(type) {
		case float64:
			w = math.Float64bits(a)
			in.FP[fp] = w
			fp++
		case uint64:
			w = a
		case int:
			w = uint64(int64(a))
		}
		if _, isDouble := a.(float64); !isDouble && len(general) > 0 {
			in.Regs[general[0]] = w
			general = general[1:]
		}
		in.Stack[len(args)-1-n] = w
	}
	return in
}

// judged runs a function of a sample on these vectors and compares it with a text that is
// written here, so that no change of the decompiler touches the test.
func judged(t *testing.T, sample, name, src string, vectors ...func(m *mem.Memory) []any) Finding {
	t.Helper()
	img := load(t, sample)
	fn := named(t, img, name)
	ast, err := text.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	reachable, slow, err := machine.Blocks(img, fn)
	if err != nil {
		t.Fatal(err)
	}
	loc := ReturnOf(img, fn)
	covered := map[uint64]bool{}
	var findings []Finding
	for n, vector := range vectors {
		m := mem.New(uint64(n+1), mem.Layout{Compressed: img.Compressed, WordSize: img.WordSize, DartVersion: img.Version})
		img.Populate(m)
		in := input(img, vector(m))
		in.Seed = uint64(n + 1)
		tr, err := machine.Run(img, fn, m, in, 20000)
		if err != nil {
			t.Fatal(err)
		}
		f := Compare(img, fn, m, tr, replay.Run(ast, tr, m, img, in, 0), loc)
		f.Vector = n + 1
		if f.Covers() {
			for va := range tr.Blocks {
				covered[va] = true
			}
		}
		findings = append(findings, f)
	}
	for _, va := range slow {
		covered[va] = true
	}
	return Combine(findings, len(covered), len(reachable))
}

func numbers(args ...any) func(*mem.Memory) []any {
	return func(*mem.Memory) []any { return args }
}

// The printer keeps the distance from the start of the code in the names of the functions
// near it. The start lies on a page in 2.13.0 and 3.13.0 only.
func TestSuffixesOfPrintedNames(t *testing.T) {
	suffixed := regexp.MustCompile(`((?:[\w$<>…]+(?: ?& ?|\.))*[\w$<>]+)_([0-9a-f]{2,3})\(`)
	for _, sample := range []string{
		"dart-2.13.0-arm64", "dart-2.16.0-arm64", "dart-2.16.0-x64", "dart-3.1.0-arm64", "dart-3.1.0-x64",
		"dart-3.7.0-arm64", "dart-3.7.0-x64", "dart-3.13.0-arm64", "dart-3.13.0-x64",
	} {
		t.Run(sample, func(t *testing.T) {
			img := load(t, sample)
			home, _ := os.UserHomeDir()
			texts, err := source.Open(filepath.Join(home, "dev", "backward_gt", "out", sample+".so"))
			if err != nil {
				t.Fatal(err)
			}
			defer texts.Close()
			near := map[string]facts.Func{}
			callers := map[uint64]bool{}
			r := newReader(img)
			for _, f := range img.Funcs() {
				if _, isStub := img.StubAt(f.VA); isStub || f.Name == "" || f.Offset >= 0x1000 {
					continue
				}
				near[fmt.Sprintf("%x", f.Offset)] = f
				for _, c := range r.callers(f) {
					callers[c.fn.VA] = true
				}
			}
			found := 0
			for va := range callers {
				src, err := texts.Emit(va)
				if err != nil {
					continue
				}
				for _, m := range suffixed.FindAllStringSubmatch(src, -1) {
					f, ok := near[m[2]]
					if !ok || !sameMember(m[1], f.Name) {
						continue
					}
					found++
					if compareNames(m[1]+"_"+m[2], f.Name, f.Offset, sameName) != sameFunction {
						t.Errorf("%#x prints %s_%s for %s at %#x", va, m[1], m[2], f.Name, f.VA)
					}
				}
			}
			t.Logf("%d printed", found)
			if found == 0 {
				t.Errorf("no suffix in %d callers of %d functions", len(callers), len(near))
			}
		})
	}
}

// What the source says is equal, and each damage to it is found.
func TestRealFunctions(t *testing.T) {
	objects := func(m *mem.Memory) []any {
		a, b := m.Pointer(1), m.Pointer(2)
		for n, v := range []float64{1.5, -2, 0.25, 8} {
			m.Set([]uint64{a, b}[n/2]+7+8*uint64(n%2), 8, math.Float64bits(v))
		}
		return []any{a, b}
	}
	const fib = "int f(int arg0) {\n  a = 0; n = 0; b = 1;\n  while (n < arg0) {\n    n = n + 1;\n    final t = a;\n    a = b;\n    b = t + b;\n  }\n  return a;\n}\n"
	for _, c := range []struct {
		name, src, want string
		vectors         []func(*mem.Memory) []any
	}{
		{"bwDivConst", "int f(int arg0) {\n  return arg0 ~/ 7;\n}\n", "equal", []func(*mem.Memory) []any{numbers(101), numbers(-7)}},
		{"bwDivConst", "int f(int arg0) {\n  return arg0 ~/ 8;\n}\n", "differs result", []func(*mem.Memory) []any{numbers(101), numbers(-7)}},
		{"bwDivConst", "int f(int arg0) {\n  return arg0 >> 3;\n}\n", "differs result", []func(*mem.Memory) []any{numbers(101)}},
		{"bwSignOf", "int f(int arg0) {\n  if (arg0 < 0) {\n    return -1;\n  }\n  if (arg0 != 0) {\n    return 1;\n  }\n  return 0;\n}\n", "equal",
			[]func(*mem.Memory) []any{numbers(5), numbers(-5), numbers(0)}},
		{"bwSignOf", "int f(int arg0) {\n  if (arg0 < 0) {\n    return -1;\n  }\n  return 1;\n}\n", "differs result",
			[]func(*mem.Memory) []any{numbers(5), numbers(-5), numbers(0)}},
		{"bwSignOf", "int f(int arg0) {\n  if (arg0 < 0) {\n    return -1;\n  }\n  return 1;\n}\n", "thin coverage", []func(*mem.Memory) []any{numbers(5), numbers(-5)}},
		{"bwFib", fib, "equal", []func(*mem.Memory) []any{numbers(1), numbers(7)}},
		// 11 * 11 + 1 is even, and nothing tells it from a Smi. 10 * 10 + 1 is odd.
		{"bwHelper", "int f(int arg0) {\n  return arg0 * arg0 + 1;\n}\n", "honest smi-notation", []func(*mem.Memory) []any{numbers(11)}},
		{"bwHelper", "int f(int arg0) {\n  return arg0 * arg0 + 1;\n}\n", "equal", []func(*mem.Memory) []any{numbers(11), numbers(10)}},
		{"bwHelper", "int f(int arg0) {\n  return arg0 * arg0;\n}\n", "differs result", []func(*mem.Memory) []any{numbers(11)}},
		{"bwDot", "double f(dynamic arg0, dynamic arg1) {\n  return arg0.f7 * arg1.f7 + arg0.f15 * arg1.f15;\n}\n", "equal", []func(*mem.Memory) []any{objects}},
		{"bwDot", "double f(dynamic arg0, dynamic arg1) {\n  return arg0.f7 * arg1.f15 + arg0.f15 * arg1.f7;\n}\n", "differs result", []func(*mem.Memory) []any{objects}},
		{"BwVec.plus", "dynamic f(dynamic arg0, dynamic arg1) {\n  final t1 = BwVec()..f7 = arg0.f7 + arg1.f7..f15 = arg0.f15 + arg1.f15;\n  return t1;\n}\n", "equal",
			[]func(*mem.Memory) []any{objects}},
		{"BwVec.plus", "dynamic f(dynamic arg0, dynamic arg1) {\n  final t1 = BwVec()..f7 = arg0.f7 + arg1.f7;\n  return t1;\n}\n", "differs object-slot",
			[]func(*mem.Memory) []any{objects}},
		{"BwVec.plus", "dynamic f(dynamic arg0, dynamic arg1) {\n  return arg0.f15 + arg1.f15;\n}\n", "differs result", []func(*mem.Memory) []any{objects}},
	} {
		for _, sample := range samples {
			expected := c.want
			if c.src == fib && sample == samples[0] {
				expected = "thin coverage" // the parameter is a tagged one, and no vector has a box
			}
			want(t, sample+" "+c.name+"\n"+c.src, judged(t, sample, c.name, c.src, c.vectors...), expected)
		}
	}
}

// The code compares the argument with 0.0 itself, and only then calls _Double.== for its
// box, which the text prints by name. The first comparison is not that call.
func TestComparisonInFrontOfACallOfTheSameOperator(t *testing.T) {
	src := func(last string) string {
		return "double f(dynamic arg0, dynamic arg1) {\n  if (arg0 > 2.5) {\n    return 2.5;\n  }\n  if (arg0 < 2.5) {\n    return arg0;\n  }\n  if (arg0 != 0.0) {\n" +
			"    final t1 = new _Double();\n    t1.f7 = arg0;\n    final t2 = _Double.==(t1, 0);\n    if (!t2) {\n      return arg0;\n    }\n" +
			"    final t3 = _Double.get:isNegative(2.5);\n    if (!t3) {\n      return arg0;\n    }\n    return " + last + ";\n  }\n  return (arg0 + 2.5) * arg0 * 2.5;\n}\n"
	}
	var vectors []func(*mem.Memory) []any
	for range 8 { // the calls answer in all ways
		vectors = append(vectors, func(m *mem.Memory) []any {
			for n := range 2 {
				m.SetKind(mem.Loc{Kind: mem.CallResult, N: n}, mem.SlotBool)
			}
			return []any{math.NaN(), 1.5}
		})
	}
	want(t, "the source", judged(t, "dart-2.10.0-x64", "bwDoubleMin", src("2.5"), vectors...), "thin coverage")
	want(t, "wrong behind the calls", judged(t, "dart-2.10.0-x64", "bwDoubleMin", src("3.5"), vectors...), "differs result")
}

// The same function as below, with a text that prints both of its checks. Whatever else the
// text does in front of a throw is found, also next to vectors that do not throw. 2.10.0
// is not here: nothing tells the text of its lengths from words.
func TestPrintedRangeErrors(t *testing.T) {
	const (
		name  = "bwSmiConstStore"
		throw = "    RangeErrorSharedWithoutFPURegs();\n  }\n"
		first = "  if (0 >= n) {\n"
	)
	vector := func(n uint64) func(m *mem.Memory) []any {
		return func(m *mem.Memory) []any {
			list, elements := m.Pointer(1), m.Pointer(2)
			m.Set(list+11, 4, n<<1)
			m.Set(list+15, 4, elements)
			m.Set(elements+11, 4, n<<1)
			return []any{list}
		}
	}
	all := []func(m *mem.Memory) []any{vector(3), vector(1), vector(0)}
	src := func(atFirst, atSecond string) string {
		return "int f(dynamic arg0) {\n  final n = arg0.f11.toSigned(32) >> 1;\n  final a = arg0.f15;\n" +
			first + atFirst + throw + "  a.f15 = 21;\n  if (1 >= n) {\n" + atSecond + throw + "  a.f19 = -5;\n  return n;\n}\n"
	}
	for _, sample := range []string{
		"dart-3.13.0-arm64", "dart-3.13.0-x64", "dart-3.4.3-arm64", "dart-3.4.3-x64", "dart-2.19.0-arm64", "dart-2.19.0-x64",
	} {
		want(t, sample, judged(t, sample, name, src("", ""), all...), "equal")
		for _, extra := range []string{"    arg0.f7 = 99;\n", "    bwHelper(3);\n"} {
			for _, damaged := range []string{src(extra, ""), src("", extra)} {
				if f := judged(t, sample, name, damaged, all...); f.Verdict != Differs {
					t.Errorf("%s: %+v\n%s", sample, f, damaged)
				}
			}
		}
		// With one of the checks printed nobody knows which one it is.
		one := strings.Replace(src("", ""), first+throw, "", 1)
		want(t, sample+", one check printed", judged(t, sample, name, one, all...), "honest implicit-check")
	}
}

// An operator that throws is the check that it stands for.
func TestDivisionByZero(t *testing.T) {
	for _, sample := range []string{"dart-3.13.0-arm64", "dart-3.13.0-x64", "dart-3.7.0-arm64", "dart-3.1.0-x64"} {
		src := func(before string) string {
			return "int f(int arg0, int arg1) {\n" + before + "  return arg0 ~/ arg1;\n}\n"
		}
		vectors := []func(*mem.Memory) []any{numbers(101, 7), numbers(5, 0), numbers(-9, 4)}
		if f := judged(t, sample, "bwDivVar", src(""), vectors...); f.Verdict != Equal && f.Reason != "coverage" {
			t.Errorf("%s: %+v", sample, f)
		}
		want(t, sample, judged(t, sample, "bwDivVar", src("  if (arg1 == 0) {\n    bwHelper(3);\n  }\n"), vectors...), "differs call-extra")
	}
}

// The function stores into elements 0 and 1 of a list, and checks both indexes. With one
// element it throws between the stores (R21).
func TestRangeErrorBetweenStores(t *testing.T) {
	for _, sample := range samples {
		length, data, slot := ".f15", ".f23", 8
		field, element := uint64(15), uint64(23)
		if sample != samples[0] {
			length, data, slot = ".f11.toSigned(32)", ".f15", 4
			field, element = 11, 15
		}
		array := uint32(snapshot.ProfileForVersion(load(t, sample).Version).CIDs.Array)
		vector := func(n int) func(m *mem.Memory) []any {
			return func(m *mem.Memory) []any {
				list, elements := m.Pointer(1), m.Pointer(2)
				m.SetClass(elements, array)
				m.Set(list+field, slot, uint64(n)<<1)
				m.Set(list+element, slot, elements)
				m.Set(elements+field, slot, uint64(n)<<1)
				return []any{list}
			}
		}
		src := func(first, second string) string {
			next := map[int]string{4: ".f19", 8: ".f31"}[slot]
			return "int f(dynamic arg0) {\n  final a = arg0" + data + ";\n  a" + data + " = " + first + ";\n  a" + next + " = " + second + ";\n  return arg0" + length + " >> 1;\n}\n"
		}
		const name = "bwSmiConstStore"
		want(t, sample+" both", judged(t, sample, name, src("21", "-5"), vector(3)), "equal")
		want(t, sample+" second wrong", judged(t, sample, name, src("21", "-6"), vector(3)), "differs store-value")
		want(t, sample+" throws", judged(t, sample, name, src("21", "-5"), vector(1)), "thin implicit-check")
		want(t, sample+" throws, second wrong", judged(t, sample, name, src("21", "-6"), vector(1)), "thin implicit-check")
		want(t, sample+" throws, first wrong", judged(t, sample, name, src("22", "-5"), vector(1)), "differs store-value")
		want(t, sample+" throws, first raw", judged(t, sample, name, src("42", "-5"), vector(1)), "differs smi-literal")
	}
}
