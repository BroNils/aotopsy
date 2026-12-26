package replay

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/text"
)

// Classes of the synthetic program. The predefined ones have the ids of 3.13.0.
const (
	classObject = 400 + iota
	classInt
	classString
	classShape
	classRect
	classCircle
	classFar
	classDouble
)

// Functions of the synthetic program, by address.
var functions = map[uint64]string{
	0x1000: "f", 0x2000: "g", 0x2100: "h", 0x2200: "_StringBase._interpolate", 0x2300: "_StringBase._interpolateSingle",
	0x2400: "_StringBase.[]", 0x2500: "BwList.get:length", 0x2600: "_OneByteString.==", 0x2700: "new Shape", 0x2800: "BwList.[]=",
	0x2900: "_IntegerImplementation.<", 0x2940: "_IntegerImplementation.-", 0x2a00: "_Double.get:isNaN", 0x2b00: "_Double.toInt",
	0x2c00: "_OneByteString.codeUnitAt", 0x2c40: "new String.fromCharCode", 0x2c80: "_LinkedHashMapMixin._getValueOrData",
}

func cids(version string) *snapshot.CIDTable { return snapshot.ProfileForVersion(version).CIDs }

// world is a hand-made run of the machine.
type world struct {
	t   *testing.T
	img *facts.Image
	m   *mem.Memory
	tr  *machine.Trace
	in  machine.Input
}

func newWorld(t *testing.T) *world { return newWorldFor(t, "3.13.0", true) }

func newWorldFor(t *testing.T, version string, compressed bool) *world {
	t.Helper()
	ct := cids(version)
	var funcs []facts.Func
	for va, name := range functions {
		funcs = append(funcs, facts.Func{VA: va, Offset: va - 0x2880, Size: 0x40, Name: name, Code: make([]byte, 0x40)})
	}
	classes := []facts.Class{
		{ID: classObject, Name: "Object", Super: -1}, {ID: classInt, Name: "int", Super: classObject},
		{ID: classString, Name: "String", Super: classObject},
		{ID: int32(ct.Mint - 1), Name: "_Smi", Super: classInt}, {ID: int32(ct.Mint), Name: "_Mint", Super: classInt},
		{ID: int32(ct.OneByteString), Name: "_OneByteString", Super: classString},
		{ID: classShape, Name: "Shape", Super: classObject, SizeBytes: 16, Fields: map[int]string{8: "side", 12: "length"}},
		{ID: classRect, Name: "Rect", Super: classShape, SizeBytes: 16}, {ID: classCircle, Name: "Circle", Super: classShape, SizeBytes: 16},
		{ID: classFar, Name: "Far", Super: classObject, SizeBytes: 16},
		{ID: classDouble, Name: "double", Super: classObject}, {ID: int32(ct.Double), Name: "_Double", Super: classDouble},
	}
	pool := []facts.PoolSlot{
		{IsStr: true, Str: "backward", Ref: 900, Class: int32(ct.OneByteString)}, {IsStr: true, Str: "alpha", Ref: 901, Class: int32(ct.OneByteString)},
		{Ref: 902, Class: classRect}, {IsSmi: true, Smi: 21, Class: -1},
		{Kind: cluster.PoolTagged, Class: int32(ct.Mint), Imm: 1 << 40, Ref: 903},
	}
	w := &world{t: t, img: facts.Synthetic(version, binfmt.ArchARM64, compressed, funcs, classes, pool), tr: &machine.Trace{Instructions: 100}}
	w.m = mem.New(1, mem.Layout{Compressed: compressed, WordSize: 8, DartVersion: version})
	w.img.Populate(w.m)
	w.in = machine.Input{Regs: map[int]uint64{}, FP: map[int]uint64{}}
	return w
}

// arg gives integer argument register n a word.
func (w *world) arg(n int, word uint64) *world {
	cc, _ := sdk.DartRegisterCallingConvention(w.img.Version, true)
	w.in.Regs[cc.GPR[n]] = word
	return w
}

func (w *world) reads(addr uint64, width int, fp bool) uint64 {
	w.m.Record(addr, width, fp)
	return w.m.Load(addr, width, w.m.Epoch(), mem.Machine)
}

// indexes says that the code goes to elements of the object p with an index.
func (w *world) indexes(p uint64, start int64, width int, fp bool) {
	if w.tr.Elements == nil {
		w.tr.Elements = map[uint64][]machine.Elements{}
	}
	w.tr.Elements[p] = append(w.tr.Elements[p], machine.Elements{Start: start, Width: width, FP: fp, Loaded: true})
}

// calls appends a call of the function at va, 0 for a dispatch table call, with the
// given argument registers.
func (w *world) calls(va uint64, args ...uint64) uint64 {
	n := len(slices.DeleteFunc(slices.Clone(w.tr.Events), func(e machine.Event) bool { return e.Kind != machine.Call }))
	e := machine.Event{Kind: machine.Call, Epoch: w.m.Epoch(), Target: machine.Target{VA: va, Slot: -1, Indirect: va == 0}}
	if va == 0 {
		e.Target.Slot = 7
	}
	e.Result = w.m.Value(mem.Loc{Kind: mem.CallResult, N: n})
	e.ResultFP = math.Float64bits(1.5 + float64(n))
	cc, _ := sdk.DartRegisterCallingConvention(w.img.Version, true)
	for i, a := range args {
		if len(cc.GPR) > 0 {
			e.Regs[cc.GPR[i]] = a
		} else {
			e.Stack[len(args)-1-i] = a
			e.Passed |= 1 << i
		}
	}
	w.tr.Events = append(w.tr.Events, e)
	w.m.Mutate()
	return e.Result
}

func (w *world) typeTest(stub string, result uint64) {
	w.tr.Events = append(w.tr.Events, machine.Event{
		Kind: machine.Call, Epoch: w.m.Epoch(), Target: machine.Target{VA: 0x9000, Slot: -1, Stub: stub}, Result: result,
	})
}

func (w *world) stores(addr uint64, width int, v uint64) {
	w.tr.Events = append(w.tr.Events, machine.Event{Kind: machine.Store, Epoch: w.m.Epoch(), Addr: addr, Width: width, Value: v})
	w.m.Store(addr, width, v, w.m.Epoch(), mem.Machine)
}

func (w *world) allocates(class int32, length int64) uint64 {
	at := facts.FreshBase + uint64(len(w.tr.Events))*256 + 1
	w.tr.Events = append(w.tr.Events, machine.Event{Kind: machine.Alloc, Epoch: w.m.Epoch(), Addr: at, Result: at, AllocClass: class, AllocLen: length})
	w.m.Protect(at-1, at-1+256)
	return at
}

// run replays a function with the given parameters and body.
func (w *world) run(params, body string) Outcome {
	w.t.Helper()
	fn, err := text.Parse("dynamic f(" + params + ") {\n" + body + "\n}\n")
	if err != nil {
		w.t.Fatalf("%v\n%s", err, body)
	}
	w.tr.Loads = w.m.Accesses()
	return Run(fn, w.tr, w.m, w.img, w.in, 0)
}

func (v Value) String() string {
	switch v.Kind {
	case Int:
		s := fmt.Sprint(int64(v.Bits))
		for _, a := range v.Alts {
			s += fmt.Sprintf("|%d", int64(a))
		}
		return s
	case Double:
		return fmt.Sprintf("%v", v.float())
	case Bool:
		return fmt.Sprint("bool ", v.Bits&0x10 == 0)
	case Null:
		return "null"
	case Ref:
		return fmt.Sprintf("ref %#x", v.Bits)
	case Str:
		return fmt.Sprintf("%q", v.Str)
	case Fresh:
		return fmt.Sprint("new ", v.Bits)
	case Tainted:
		return "tainted " + v.Why
	}
	return "none"
}

func (o Outcome) String() string {
	var b strings.Builder
	for _, e := range o.Effects {
		switch e.Kind {
		case machine.Call:
			fmt.Fprintf(&b, "%s%v; ", e.Callee, e.Args)
		case machine.Store:
			fmt.Fprintf(&b, "(%v)+%d = %v; ", e.Base, e.Offset, e.Val)
		case machine.Alloc:
			fmt.Fprintf(&b, "%v = %s; ", e.Base, e.Callee)
		}
	}
	fmt.Fprintf(&b, "%v", o.Exit)
	if o.Reason != "" {
		fmt.Fprintf(&b, " %s", o.Reason)
	}
	if o.Exit != machine.Steps {
		fmt.Fprintf(&b, " %v", o.Ret)
	}
	if o.Pair {
		fmt.Fprintf(&b, ", %v", o.Ret2)
	}
	return b.String()
}

func want(t *testing.T, got Outcome, s string) {
	t.Helper()
	if got.String() != s {
		t.Errorf("got  %s\nwant %s", got, s)
	}
}

func TestIntegers(t *testing.T) {
	for x, s := range map[string]string{
		"-9223372036854775807 - 1 ~/ 1":          "-9223372036854775808",
		"(-9223372036854775807 - 1) ~/ -1":       "-9223372036854775808",
		"(-9223372036854775807 - 1) % -1":        "0",
		"9223372036854775807 + 1":                "-9223372036854775808",
		"-9223372036854775807 - 2":               "9223372036854775807",
		"4611686018427387904 * 2":                "-9223372036854775808",
		"3037000500 * 3037000500":                "-9223372036709301616",
		"1 << 64":                                "0",
		"1 << 63":                                "-9223372036854775808",
		"-1 >> 64":                               "-1",
		"-8 >> 1":                                "-4",
		"-1 >>> 1":                               "9223372036854775807",
		"-1 >>> 64":                              "0",
		"-7 % 3":                                 "2",
		"-7 % -3":                                "2",
		"7 % -3":                                 "1",
		"-7 ~/ 2":                                "-3",
		"(-7).remainder(3)":                      "-1",
		"~5":                                     "-6",
		"-(-5)":                                  "5",
		"0xfffffff6.toSigned(32) >> 1":           "-5",
		"(-1).toUnsigned(16)":                    "65535",
		"(-5).abs()":                             "5",
		"mulHigh64(-2, 3)":                       "-1",
		"mulHigh64(4611686018427387904, 8)":      "2",
		"min(-1, 1)":                             "-1",
		"((!true ? 1 : 0) - 1 & 8) + 6 >> 1":     "7",
		"5 & 12 | 3 ^ 1":                         "6",
		"3 < 4 ? 10 : 20":                        "10",
		"-1 < 0":                                 "bool true",
		"0xffffffffffffffff == -1":               "bool true",
		"4 == 4.0":                               "bool true",
		"null == null":                           "bool true",
		"null ?? 3":                              "3",
		"true == false":                          "bool false",
		"\"a\" == \"a\"":                         "bool true",
		"\"a\" == null":                          "bool false",
		"(1 < 2 || 1 ~/ 0 == 1) && !(2 < 1)":     "bool true",
		"1 > 2 && 1 ~/ 0 == 1":                   "bool false",
		"(-9223372036854775807 - 1).toSigned(1)": "0",
	} {
		want(t, newWorld(t).run("", "return "+x+";"), "returned "+s)
	}
	want(t, newWorld(t).run("", "return 1 << -1;"), "threw ArgumentErrorUnboxedInt64 none")
	want(t, newWorld(t).run("", "return 1 ~/ 0;"), "threw IntegerDivisionByZeroException none")
	want(t, newWorld(t).run("", "return 1 % 0;"), "threw IntegerDivisionByZeroException none")
}

func TestDoubles(t *testing.T) {
	for x, s := range map[string]string{
		"0.1 + 0.2":                        "0.30000000000000004",
		"1.0 / 0":                          "+Inf",
		"0.0 / 0.0":                        "NaN",
		"double.nan == double.nan":         "bool false",
		"double.nan != double.nan":         "bool true",
		"double.nan < 1.0":                 "bool false",
		"double.nan >= 1.0":                "bool false",
		"!(double.nan >= 1.0)":             "bool true",
		"-0.0 == 0.0":                      "bool true",
		"-0.0":                             "-0",
		"1.0 / -0.0":                       "-Inf",
		"(-0.0).isNegative":                "bool true",
		"(-6.0) % 3.0":                     "0",
		"(-7.0) % 3.0":                     "2",
		"7.0 % -3.0":                       "1",
		"7.5 ~/ 2.0":                       "3",
		"(-7.9).toInt()":                   "-7",
		"3.toDouble() * 2":                 "6",
		"sqrt(2.25)":                       "1.5",
		"min(0.0, -0.0)":                   "-0",
		"min(double.nan, -1.0)":            "NaN",
		"max(double.infinity, double.nan)": "NaN",
		"double.nan.isNaN":                 "bool true",
		"(-1.5).abs()":                     "1.5",
		"double.infinity ~/ 1.0":           "tainted double out of the integer range",
	} {
		want(t, newWorld(t).run("", "return "+x+";"), "returned "+s)
	}
}

// A word that can be tagged is followed in both readings (R1).
func TestWordsHaveTwoReadings(t *testing.T) {
	load := func(t *testing.T, word uint64) *world {
		w := newWorld(t)
		w.arg(0, w.m.Pointer(5))
		at := w.m.Pointer(5) + 15
		w.m.Set(at, 4, word)
		w.reads(at, 4, false)
		return w
	}
	for body, s := range map[string]string{
		"return arg0.f15;":                                             "returned 12|6",
		"return arg0.f15 + 3;":                                         "returned 15|9",
		"return arg0.f15.toSigned(32) >> 1;":                           "returned 6",
		"return arg0.f15 >> 1;":                                        "returned 6|3",
		"return arg0.f15 >> 0 & 1;":                                    "returned 0",
		"return arg0.f15 < 100;":                                       "returned bool true",
		"if (arg0.f15 == 12) { return 1; } return 2;":                  "unmodelled tainted-branch tainted smi-notation",
		"if (arg0.f15 == 6) { return 1; } return 2;":                   "unmodelled tainted-branch tainted smi-notation",
		"if (arg0.f15 == 7) { return 1; } return 2;":                   "returned 2",
		"if (arg0.f15 > 5) { return 1; } return 2;":                    "returned 1",
		"final t1 = arg0.f15; return t1 - t1;":                         "returned 0",
		"if (arg0.f15 == arg0.f15) { return 1; } return 2;":            "returned 1",
		"var s; s = 0; for (; s < 40; s = s + arg0.f15) { } return s;": "unmodelled tainted-branch tainted smi-notation",
	} {
		want(t, load(t, 12).run("dynamic arg0", body), s)
	}
	// Both fields of a sum are tagged, but a parameter next to one can be a plain
	// integer.
	want(t, load(t, 12).run("dynamic arg0", "return arg0.f15 * arg0.f15;"), "returned 144|36")
	w := load(t, 12)
	w.arg(1, 4)
	want(t, w.run("dynamic arg0, dynamic arg1", "return arg0.f15 * arg1;"), "returned 48|24|12")
	// The upper half of a compressed Smi is undefined.
	want(t, load(t, 0xfffffff6).run("dynamic arg0", "return arg0.f15;"), "returned 4294967286|-10|-5")
	want(t, load(t, 0xfffffff6).run("dynamic arg0", "return arg0.f15 < 0;"), "returned bool false")

	// A sum over a loop has as many readings as places, not as steps.
	w = newWorld(t)
	for n := range 30 {
		w.m.SetKind(mem.Loc{Kind: mem.CallResult, N: n}, mem.SlotSmi)
		w.calls(0x2000)
	}
	o := w.run("", "var s; s = 0; for (i = 0; i < 30; i = i + 1) { final t1 = g(); s = s + t1; } return s;")
	if o.Exit != machine.Returned || o.Ret.Kind != Int || len(o.Ret.Alts) > 3 {
		t.Errorf("a sum of results is %v", o.Ret)
	}
}

func TestMintsAreNumbers(t *testing.T) {
	w := newWorld(t)
	mint := w.img.PoolWord(4)
	w.arg(0, mint)
	w.reads(mint+7, 8, false)
	o := w.run("dynamic arg0", "return arg0 * 2;")
	want(t, o, fmt.Sprintf("returned %d", int64(2)<<40))
	o = w.run("dynamic arg0", "return arg0 + 1;")
	want(t, o, fmt.Sprintf("returned %d|%d", mint+1, int64(1)<<40+1))
	// Where the machine does not unbox a parameter, it is a number that looks like a
	// pointer. A compressed field never is one.
	w = newWorld(t)
	w.arg(0, mint)
	want(t, w.run("dynamic arg0", "return arg0 * 2;"), fmt.Sprintf("returned %d", 2*mint))
	at := w.m.Pointer(5)
	w.arg(0, at)
	w.m.Set(at+15, 4, uint64(uint32(mint)))
	w.reads(at+15, 4, false)
	want(t, w.run("dynamic arg0", "return arg0.f15 * 2;"), "returned tainted no number for *")
	want(t, w.run("dynamic arg0", "return arg0.f15 & 1;"), "returned 1")
}

// The first field of an object can be a double without the object being a box.
func TestAddressesOfObjectsWithDoubles(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(3)
	w.arg(0, p)
	w.reads(p+7, 8, true)
	want(t, w.run("dynamic arg0", "return arg0 + 23 - arg0;"), "returned tainted class of a box")
	w.m.SetClass(p, classShape)
	w.reads(p-1, 8, false)
	want(t, w.run("dynamic arg0", "return arg0 + 23 - arg0;"), "returned 23")
	want(t, w.run("dynamic arg0", "return arg0 * 2.0;"), "returned tainted no double")
}

// No integer is null, whatever lies where a Mint would have its value.
func TestNullIsNoInteger(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(3)
	w.arg(0, p)
	w.m.SetClass(p, uint32(cids("3.13.0").Mint))
	w.m.Set(p+7, 8, w.img.Null())
	w.reads(p+7, 8, false)
	o := w.run("dynamic arg0", "if (arg0 == null || arg0 == true) { return 0; } return arg0 * 1;")
	want(t, o, "returned "+fmt.Sprint(w.img.Null()))
	if o.RawFrom != -1 {
		t.Errorf("RawFrom = %d", o.RawFrom)
	}
}

// A vector can put null or a bool where the code expects a boxed integer. Then the code
// computes with what lies behind that object, and the text cannot say with what.
func TestNullWhereANumberIsMeant(t *testing.T) {
	for _, word := range []uint64{newWorld(t).img.Null(), newWorld(t).img.Bool(true)} {
		w := newWorld(t).arg(0, word)
		w.reads(word+7, 8, false)
		for _, x := range []string{"arg0 + 4", "arg0 * 4", "arg0 < 4", "-arg0", "arg0"} {
			w.tr.X0 = 7
			if o := w.run("dynamic arg0", "return "+x+";"); o.Ret.Kind != Tainted {
				t.Errorf("%s of %#x: %v", x, word, o)
			}
		}
		w.tr.X0 = word
		if o := w.run("dynamic arg0", "return arg0;"); o.Ret.Bits != word || o.Ret.Kind == Tainted {
			t.Errorf("%#x itself: %v", word, o)
		}
		want(t, w.run("dynamic arg0", "return arg0 == 4;"), "returned bool false")
		want(t, w.run("dynamic arg0", "return arg0 == null || arg0 == true;"), "returned bool true")
		want(t, w.run("dynamic arg0", "return arg0 & 1;"), "returned tainted no number")
	}
}

func TestParametersAreRawWordsInBranches(t *testing.T) {
	run := func(word uint64) Outcome {
		return newWorld(t).arg(0, word).run("int arg0", "h(1);\nif (arg0 <= 10) { return 3; }\nreturn arg0;")
	}
	o := run(12) // 6 as a Smi
	want(t, o, "h[1]; returned 12")
	if o.RawFrom != 1 {
		t.Errorf("RawFrom = %d, want 1", o.RawFrom)
	}
	if o = run(40); o.RawFrom != -1 || o.String() != "h[1]; returned 40|20" {
		t.Errorf("RawFrom = %d of %v", o.RawFrom, o)
	}
	if o = run(11); o.RawFrom != -1 || o.String() != "h[1]; returned 11" {
		t.Errorf("RawFrom = %d of %v", o.RawFrom, o)
	}
}

func TestParameters(t *testing.T) {
	w := newWorld(t).arg(0, 7).arg(1, 9)
	w.in.FP[0], w.in.FP[1], w.in.FP[3] = math.Float64bits(0.5), math.Float64bits(2.5), math.Float64bits(3.5)
	want(t, w.run("double a, int b, double c, int d", "h(a, b, c, d);"), "h[0.5 7 2.5 9]; returned null")
	want(t, w.run("dynamic arg0, double farg3", "h(arg0, farg3);"), "h[7 3.5]; returned null")

	// The FP argument registers of x86-64 start at XMM1.
	x64 := newWorld(t)
	x64.img = facts.Synthetic("3.13.0", binfmt.ArchX86_64, true, nil, nil, nil)
	x64.in.FP[1], x64.in.Regs[7] = math.Float64bits(1.25), 3 // RDI
	want(t, x64.run("dynamic arg0, double farg0", "h(arg0, farg0);"), "h[3 1.25]; returned null")

	// Before 3.4 everything is on the stack, the last argument lowest. What the code
	// loads into an FP register is a double, whatever the signature says.
	w = newWorldFor(t, "2.10.0", false)
	w.in.Stack = []uint64{math.Float64bits(1.5), 21}
	args := machine.StackArguments(binfmt.ArchARM64)
	w.m.Record(args, 8, true)
	w.m.Record(args+8, 8, false)
	want(t, w.run("dynamic arg0, dynamic arg1", "return h(arg0, arg1) == null ? 0 : arg1 * 2.0;"), "h[21 1.5]; returned 3")

	// Both places can hold a parameter. They must agree if the machine reads the
	// stack, as a dynamic call forwarder does.
	w = newWorld(t).arg(0, 5)
	w.in.Stack = []uint64{5}
	w.m.Record(args, 8, false)
	want(t, w.run("int arg0", "return arg0;"), "returned 5")
	w.in.Stack = []uint64{6}
	want(t, w.run("int arg0", "return arg0;"), "returned tainted parameter-location")
}

func TestLoads(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(9)
	w.arg(0, p)
	w.m.Set(p+7, 8, math.Float64bits(1.5))
	w.reads(p+7, 8, true)
	w.m.Set(p+15, 8, 11)
	w.reads(p+15, 8, false)
	w.m.Set(p+23, 4, uint64(uint32(w.m.Pointer(3))))
	w.reads(p+23, 4, false)
	w.m.Set(p+27, 4, uint64(uint32(w.img.Null())))
	w.reads(p+27, 4, false)
	w.m.Set(p+31, 1, 200)
	w.reads(p+31, 1, false)
	w.reads(p+40, 4, false)
	w.reads(p+40, 8, false)
	w.m.Set(p+48, 4, uint64(math.Float32bits(0.25)))
	w.reads(p+48, 4, true)
	w.m.Set(p-9, 8, 8)
	w.reads(p-9, 8, false)
	for body, s := range map[string]string{
		"return arg0.f7 * 2;":       "returned 3",
		"return arg0.f15 * 2;":      "returned 22", // full width in a compressed heap: not tagged
		"return arg0.f23;":          fmt.Sprintf("returned ref %#x", w.m.Pointer(3)),
		"return arg0.f27 == null;":  "returned bool true",
		"return arg0.f31;":          "returned 200|-56",
		"return arg0.f40;":          "returned tainted load-width",
		"return arg0.f48;":          "returned 0.25",
		"return arg0.m9;":           "returned 8",
		"return *(arg0 + 15);":      "returned 11",
		"return arg0.f19;":          "returned tainted unread", // the machine never read it
		"return arg0.f19 + 1;":      "returned tainted unread",
		"return arg0.f23.f7;":       "returned tainted unread",
		"return null.f23;":          "returned tainted unread",
		"return arg0.nothing;":      "returned tainted field nothing",
		"return THR.object_null;":   "returned tainted unread",
		"return THR.no_such_field;": "returned tainted field no_such_field",
		"return Foo.bar;":           "returned tainted unknown name Foo.bar",
		"return x7;":                "returned tainted raw-register",
		"return x7 + 1;":            "returned tainted raw-register",
		"return t5;":                "returned tainted unknown name t5",
		"var a; return a;":          "returned tainted unassigned",
		"return (SP + 8).f8;":       "returned tainted stack-pointer",
		"return arg0?.f15;":         "returned 11",
	} {
		want(t, w.run("dynamic arg0", body), s)
	}
}

// A load sees memory as it is at its place in the text (R7).
func TestLoadsSeeTheirEpoch(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(4)
	w.arg(0, p)
	w.m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: p + 15, Width: 4}, mem.SlotSmi)
	w.reads(p+15, 4, false)
	for range 12 {
		w.calls(0x2000)
	}
	changed := false
	for epoch := range 13 {
		body := strings.Repeat("g();", epoch) + "final a = arg0.f15; return a;" + strings.Repeat("g();", 12-epoch)
		o := w.run("dynamic arg0", body)
		if v := w.m.Load(p+15, 4, epoch, mem.Machine); o.Ret.Bits != v {
			t.Errorf("behind %d calls the load gives %v, want %d", epoch, o.Ret, v)
		} else {
			changed = changed || v != w.m.Load(p+15, 4, 0, mem.Machine)
		}
	}
	if !changed {
		t.Error("no call changed the slot, so this test shows nothing")
	}
	// The left operand is loaded before the call on the right.
	first := w.m.Load(p+15, 4, 0, mem.Machine)
	o := w.run("dynamic arg0", "h(arg0.f15, g(), arg0.f15);")
	if a := o.Effects[1].Args; a[0].Bits != first || a[2].Bits != w.m.Load(p+15, 4, 1, mem.Machine) {
		t.Errorf("arguments %v", a)
	}
}

func TestStores(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(4)
	w.arg(0, p)
	w.m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: p + 15, Width: 4}, mem.SlotPointer)
	list := w.reads(p+15, 4, false) | mem.HeapBase
	w.stores(list+15, 4, 42)
	w.stores(list+19, 4, 10)
	base := fmt.Sprintf("(ref %#x)", list)
	// What comes back is the number the text has stored, or the Smi the code has.
	want(t, w.run("dynamic arg0", "arg0.f15.f15 = 21;\narg0.f15.f19 = -5;\nreturn arg0.f15.f15;"),
		base+"+15 = 21; "+base+"+19 = -5; returned 21|42")
	want(t, w.run("dynamic arg0", "arg0.f15.f15 = 21;\nif (arg0.f15.f15 == 42) { return 1; }"), base+"+15 = 21; unmodelled tainted-branch tainted smi-notation")
	// The index decides the address: elements of an Array start at 16 and have 4 bytes.
	want(t, w.run("dynamic arg0", "arg0.f15[1] = 21;"), "unmodelled tainted-store tainted element-layout")
	w.indexes(list, 16, 4, false)
	want(t, w.run("dynamic arg0", "arg0.f15[1] = 21;"), base+"+19 = 21; returned null")
	want(t, w.run("dynamic arg0", "arg0.f15[2] = 21;"), base+"+23 = 21; returned null")
	want(t, w.run("dynamic arg0", "arg0.f15.f15 = x7;\nreturn 1;"), base+"+15 = tainted raw-register; returned 1")
	want(t, w.run("dynamic arg0", "arg0.f15.f15 = 1;\nx7.f15 = 21;\narg0.f15.f15 = 2;"), base+"+15 = 1; unmodelled tainted-store tainted raw-register")
	want(t, w.run("dynamic arg0", "arg0.f15[x7] = 21;"), "unmodelled tainted-store tainted raw-register")
	want(t, w.run("dynamic arg0", "arg0.nothing = 21;"), "unmodelled tainted-store tainted field nothing")
	want(t, w.run("dynamic arg0", "arg0.f15.f15 = 21;\narg0.f15.f15 += 2;\nreturn arg0.f15.f15;"),
		base+"+15 = 21; "+base+"+15 = 23|44; returned 23|44|46|88")

	// A call overwrites what the text has stored where it overwrites memory.
	w.m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: list + 27, Width: 4}, mem.SlotSmi)
	w.reads(list+27, 4, false)
	for range 12 {
		w.calls(0x2000)
	}
	kept, lost := 0, 0
	for n := range 13 {
		o := w.run("dynamic arg0", "final a = arg0.f15; a.f27 = 1001;"+strings.Repeat("g();", n)+"return a.f27;")
		machineSide := w.m
		machineSide.Store(list+27, 4, 1001, 0, mem.Machine)
		if v := machineSide.Load(list+27, 4, n, mem.Machine); o.Ret.Bits != v {
			t.Errorf("behind %d calls: %v, want %d", n, o.Ret, v)
		} else if v == 1001 {
			kept++
		} else {
			lost++
		}
	}
	if kept == 0 || lost == 0 {
		t.Errorf("%d kept, %d overwritten", kept, lost)
	}
}

func TestElements(t *testing.T) {
	fields := func(w *world, p uint64) { w.reads(p+11, 4, false); w.reads(p+15, 4, false) }
	array := func(w *world, p uint64) { fields(w, p); w.indexes(p, 16, 4, false) }
	bytes := func(w *world, p uint64) {
		w.reads(p+19, 4, false)
		w.reads(p+23, 1, false)
		w.indexes(p, 24, 1, false)
	}
	doubles := func(w *world, p uint64) {
		w.reads(p+19, 4, false)
		w.reads(p+23+16, 8, true)
		w.indexes(p, 24, 8, true)
	}
	str := func(w *world, p uint64) {
		w.reads(p+7, 4, false)
		w.reads(p+15+3, 1, false)
		w.indexes(p, 16, 1, false)
	}
	for name, c := range map[string]struct {
		reads func(w *world, p uint64)
		index string
		off   uint64
		width int
		fail  string
	}{
		"array":              {array, "0", 15, 4, ""},
		"index not read":     {array, "1", 0, 0, "unread"},
		"bytes":              {bytes, "0", 23, 1, ""},
		"doubles":            {doubles, "2", 39, 8, ""},
		"string":             {str, "3", 0, 0, "string-element"}, // a String in Dart, and no code unit
		"parameter as index": {array, "arg1 - 3", 15, 4, ""},
		"unknown index":      {array, "x7", 0, 0, "raw-register"},
		"nothing read":       {func(*world, uint64) {}, "0", 0, 0, "element-layout"},
		// The object can be any with two fields there.
		"no index": {fields, "0", 0, 0, "element-layout"},
		"words of 32 bits": {func(w *world, p uint64) {
			w.reads(p+23, 4, false) // element 2 of an array, if the code did not say where they start
			w.indexes(p, 24, 4, false)
		}, "0", 23, 4, ""},
		"two doubles": {func(w *world, p uint64) {
			w.reads(p+23, 8, true)
			w.reads(p+31, 8, true)
			w.indexes(p, 24, 8, true)
		}, "1", 31, 8, ""},
		"both halves of a Float32x4": {func(w *world, p uint64) {
			w.reads(p+23, 8, true)
			w.reads(p+31, 8, true)
			w.indexes(p, 24, 16, true)
		}, "0", 0, 0, "load-width"},
		"no layout": {func(w *world, p uint64) {
			w.reads(p+15, 4, false)
			w.reads(p+18, 8, false)
			w.indexes(p, 16, 4, false)
		}, "0", 0, 0, "element-layout"},
		"no start": {func(w *world, p uint64) { fields(w, p); w.indexes(p, 12, 4, false) }, "0", 0, 0, "element-layout"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			p := w.m.Pointer(6)
			w.arg(0, p).arg(1, 3)
			c.reads(w, p)
			o := w.run("dynamic arg0, int arg1", "return arg0["+c.index+"];")
			if c.fail != "" {
				want(t, o, "returned tainted "+c.fail)
				return
			}
			v := w.m.Load(p+c.off, c.width, 0, mem.Machine)
			if c.width == 4 && c.off < 23 && v&1 == 1 {
				v |= mem.HeapBase
			}
			if o.Ret.Kind == Tainted || o.Ret.Bits != v {
				t.Errorf("got %v, want %#x", o.Ret, v)
			}
		})
	}
	// The class of the object settles what the accesses leave open, and the sign.
	w := newWorld(t)
	p := w.m.Pointer(6)
	w.arg(0, p)
	ct := cids("3.13.0")
	w.m.SetClass(p, uint32(ct.TypedDataInt8ArrayCid)) // Int8List
	w.reads(p-1, 8, false)
	w.m.Set(p+23, 1, 200)
	w.reads(p+23, 1, false)
	want(t, w.run("dynamic arg0", "return arg0[0];"), "returned -56")

	// Without a class the instruction that loads an element says whether it has a sign. A
	// class that the vector only assumes says nothing.
	for _, signed := range []bool{false, true} {
		w = newWorld(t)
		w.arg(0, p)
		w.m.AssumeClass(p, uint32(ct.TypedDataInt8ArrayCid))
		w.m.Set(p+23, 1, 200)
		w.reads(p+23, 1, false)
		want(t, w.run("dynamic arg0", "return arg0[0];"), "returned tainted element-layout")
		w.indexes(p, 24, 1, false)
		w.tr.Elements[p][0].Signed = signed
		want(t, w.run("dynamic arg0", "return arg0[0];"), map[bool]string{false: "returned 200", true: "returned -56"}[signed])
	}

	// A constant string has its characters, whatever the code reads of it. One of them is a
	// String in Dart.
	w = newWorld(t)
	at := w.img.PoolWord(0)
	w.arg(0, 4)
	w.reads(at+15+4, 1, false)
	want(t, w.run("int arg0", `return "backward"[arg0];`), `returned "w"`)
	want(t, w.run("int arg0", `return "backward"[arg0 + 1];`), `returned "a"`)
	want(t, w.run("int arg0", `return "forward"[arg0];`), "returned tainted string identity")
}

func TestCallsTakeTheEventAtTheirPosition(t *testing.T) {
	w := newWorld(t)
	var results []uint64
	for range 4 {
		w.typeTest("DefaultTypeTest", 0) // no result, but a position
		results = append(results, w.calls(0x2000))
	}
	w.tr.Events = append(w.tr.Events, machine.Event{Kind: machine.Alloc}) // no position
	o := w.run("", `
    assertAssignable(1, T);
    final t1 = g(1);
    assertAssignable(1, T);
    h(t1, t1, g(2));`)
	calls := o.Effects
	if len(calls) != 5 || calls[1].Callee != "g" || calls[3].Callee != "g" || calls[4].Callee != "h" {
		t.Fatalf("%v", o)
	}
	// h is the fifth call of the text, and passes the results of the second and the fourth.
	for n, want := range []uint64{results[0], results[0], results[1]} {
		if a := calls[4].Args[n]; a.Bits != want || a.Origin != FromCall || a.Call != []int{1, 1, 3}[n] {
			t.Errorf("argument %d is %+v, want %#x", n, a, want)
		}
	}
	if calls[1].At != 4 || calls[4].At != 6 {
		t.Errorf("lines %d and %d", calls[1].At, calls[4].At)
	}

	// Behind the machine's last call the text goes on with seeded results.
	o = newWorld(t).run("", "final t1 = g(); final t2 = g(); h(t2);")
	if v := newWorld(t).m.Value(mem.Loc{Kind: mem.CallResult, N: 1}); o.Effects[2].Args[0].Bits != v {
		t.Errorf("%v", o)
	}
}

// A text that leaves out a type test of the machine still takes the results of the calls
// it does print.
func TestTypeTestsThatTheTextLeavesOut(t *testing.T) {
	w := newWorld(t).arg(0, 4)
	w.calls(0x2000)
	w.typeTest("assert type is Shape", 0)
	w.typeTest("assert type is Rect", 0)
	result := w.calls(0x2500, 4)
	w.typeTest("assert type is Rect", 0)
	for _, body := range []string{"g(); return h(arg0);", "g(); return arg0.length;"} {
		o := w.run("dynamic arg0", body)
		if len(o.Effects) != 2 || o.Effects[0].Call != 0 || o.Effects[1].Call != 3 || o.Ret.Call != 3 || o.Ret.Bits != result {
			t.Errorf("%s: %+v", body, o)
		}
	}
	// A printed one takes the first of them.
	o := w.run("dynamic arg0", "g(); assertAssignable(arg0, T); h(arg0); g();")
	if len(o.Effects) != 4 || o.Effects[1].Call != 1 || o.Effects[2].Call != 3 || o.Effects[3].Call != 5 {
		t.Errorf("%+v", o)
	}
}

// What is thrown is an object. If it is a box, it is not the number in it either.
func TestThrownPointers(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(3)
	w.arg(0, p)
	w.m.SetClass(p, uint32(cids("3.13.0").Mint))
	w.reads(p+7, 8, false)
	o := w.run("dynamic arg0", "h(1); throw arg0;")
	if o.Exit != machine.Threw || o.Ret.Kind != Ref || o.Ret.Bits != p || len(o.Ret.Alts) != 0 || o.BoxFrom != -1 || o.RawFrom != -1 {
		t.Errorf("%+v", o)
	}
}

// An address that is computed from a parameter depends on how that is read, and a call
// says which arguments were pushed.
func TestWhatTheJudgeHasToKnow(t *testing.T) {
	w := newWorld(t)
	list := w.m.Pointer(2)
	data := w.m.Pointer(5)
	w.m.Set(list+7, 8, data)
	w.arg(0, list).arg(1, 12).reads(list+7, 8, false)
	o := w.run("dynamic arg0, int arg1", "h(1); *(arg0.f7 + arg1) = 8; push(1); h(2, 3); h(4);")
	if o.RawFrom != 1 || !slices.Equal(o.RawParams, []int{1}) || o.Effects[1].Base.Bits != data+12 {
		t.Errorf("RawFrom %d of %v in %v", o.RawFrom, o.RawParams, o)
	}
	if o.Effects[2].Pushed != 1 || len(o.Effects[2].Args) != 3 || o.Effects[3].Pushed != 0 {
		t.Errorf("%+v", o.Effects[2:])
	}
	if o.At != 2 {
		t.Errorf("ends on line %d", o.At)
	}
}

// Bits is the all raw reading; what that takes is said, by parameter.
func TestWhatAReadingRestsOn(t *testing.T) {
	w := newWorld(t).arg(0, 7).arg(1, 14).arg(2, 20)
	list := w.m.Pointer(2)
	w.m.Set(list+11, 4, 6)
	w.arg(3, list).reads(list+11, 4, false)
	for body, want := range map[string]string{
		"return arg0 + 1;":                         "[] false; []",
		"return arg1 + 1;":                         "[1] false; []",
		"return arg0 + arg2 + arg1;":               "[1 2] false; []",
		"return arg1 + arg3.f11;":                  "[1] true; []",
		"return arg3.f11;":                         "[] true; []",
		"if (arg2 > 15) { return 1; } return 2;":   "[] false; [2]",
		"if (arg2 > 5) { return arg2; } return 2;": "[2] false; []",
	} {
		o := w.run("dynamic arg0, dynamic arg1, dynamic arg2, dynamic arg3", body)
		if got := fmt.Sprint(o.Ret.RawParams, " ", o.Ret.Words, "; ", o.RawParams); got != want {
			t.Errorf("%s: %s, want %s", body, got, want)
		}
		if len(o.Params) != 4 || o.Params[1].Bits != 14 || o.Params[3].Kind != Ref {
			t.Errorf("parameters %v", o.Params)
		}
	}
}

// An effect names the line of its statement, in a condition that of the loop.
func TestEffectsNameTheirLine(t *testing.T) {
	const src = `// closure declared in: main
dynamic f() {
  var i;
  a();
  for (i = 0; i < 2; i = i + 1) {
    // a comment
    if (b() == null) {
    }
    c(d(),
        e());
  }
  while (g() == 1) {
  }
  switch (1) {
    case 1:
      h();
  }
  return _block_3(1);
}
dynamic _block_3(x) {
  k();
  return l();
}
`
	fn, err := text.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	for n := range 20 {
		w.m.SetKind(mem.Loc{Kind: mem.CallResult, N: n}, mem.SlotPointer)
	}
	o := Run(fn, w.tr, w.m, w.img, w.in, 0)
	var got []string
	for _, e := range o.Effects {
		got = append(got, fmt.Sprint(e.Callee, e.At))
	}
	if want := []string{"a4", "b7", "d9", "e9", "c9", "b7", "d9", "e9", "c9", "g12", "h16", "k21", "l22"}; !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// A call result that is learned as a bool decides a branch, one way or the other.
func TestScriptedBoolsDecideBranches(t *testing.T) {
	taken := map[string]int{}
	for seed := range uint64(16) {
		w := newWorld(t)
		w.m = mem.New(seed, mem.Layout{Compressed: true, WordSize: 8, DartVersion: "3.13.0"})
		w.img.Populate(w.m)
		w.m.SetKind(mem.Loc{Kind: mem.CallResult, N: 0}, mem.SlotBool)
		r := w.calls(0x2000)
		o := w.run("", "if (g()) {\n return 1;\n}\nreturn 2;")
		s := "g[]; returned 2"
		if r == w.img.Bool(true) {
			s = "g[]; returned 1"
		}
		want(t, o, s)
		taken[s]++
	}
	if len(taken) != 2 {
		t.Errorf("only one way is taken: %v", taken)
	}
}

func TestCallForms(t *testing.T) {
	for body, s := range map[string]string{
		// Arguments run from left to right, before the call.
		"f(a(), b(c()));":                          "a[]; c[]; b[ref R2]; f[ref R1 ref R3]; returned null",
		"push(1); push(2); f(3);":                  "f[1 2 3]; returned null",
		"dispatchCall(selector: 38, [1, 2]);":      "dispatchCall:38[1 2]; returned null",
		"arg0.compute(1);":                         "compute[7 1]; returned null",
		"Foo.bar(1);":                              "Foo.bar[1]; returned null",
		"new Foo.named(1);":                        "new Foo.named[1]; returned null",
		"new Far(1);":                              "new Far[1]; returned null",
		"g(1); // indirect via: indirectTarget_x2": "[1]; returned null",
		"final t1 = RangeErrorSharedWithoutFPURegs(); return 1;": "threw RangeErrorSharedWithoutFPURegs tainted argument of RangeErrorSharedWithoutFPURegs",
		"Throw(3);": "threw Throw 3",
		"throw 4;":  "threw 4",
		"boom(); // runtime entry, does not return": "boom[]; threw boom none",
		"await arg0;":      "unmodelled suspend none",
		"InitAsyncStar();": "unmodelled suspend tainted InitAsyncStar",
		"dynamicCall(dispatchTarget, [arg0, <SubtypeTestCache>]); f();": "f[]; returned null",
	} {
		w := newWorld(t).arg(0, 7)
		names := map[string]string{} // results by the call they come from
		for n := range 4 {
			w.m.SetKind(mem.Loc{Kind: mem.CallResult, N: n}, mem.SlotPointer)
			names[fmt.Sprintf("ref %#x", w.calls(0x2000))] = fmt.Sprintf("ref R%d", n+1)
		}
		got := w.run("dynamic arg0", body).String()
		for from, to := range names {
			got = strings.ReplaceAll(got, from, to)
		}
		if got != s {
			t.Errorf("%s\ngot  %s\nwant %s", body, got, s)
		}
	}
}

func TestUnknownCallConsumesOneEvent(t *testing.T) {
	w := newWorld(t).arg(0, 7)
	w.calls(0, 7)
	second := w.calls(0x2000)
	o := w.run("dynamic arg0", "dynamicCall(indirectTarget_x2, [arg0]);\nfinal t1 = g();\nreturn t1;")
	if len(o.Effects) != 2 || o.Effects[0].Callee != "" || o.Effects[0].Args[0].Bits != 7 || o.Ret.Bits != second {
		t.Errorf("%v", o)
	}
	// Some unknown calls of the text have no event. Then the next event does not fit.
	w = newWorld(t).arg(0, 7)
	w.calls(0x2000, 7)
	want(t, w.run("dynamic arg0", "dynamicCall(dispatchTarget, [arg0]); g();"), "unmodelled unknown-call none")
	w = newWorld(t).arg(0, 7)
	w.calls(0, 8)
	want(t, w.run("dynamic arg0", "dynamicCall(dispatchTarget, [arg0]); g();"), "unmodelled unknown-call none")
}

// The operands of a[b], a.name and a == b are a call exactly when the machine's next
// event is that call (R10).
func TestSyntaxThatCanBeACall(t *testing.T) {
	p := func(w *world) uint64 { return w.m.Pointer(6) }
	w := newWorld(t)
	w.arg(0, p(w)).arg(1, 3)
	r := w.calls(0x2400, p(w), 6)
	o := w.run("dynamic arg0, dynamic arg1", "final t1 = arg0[arg1]; return t1;")
	if len(o.Effects) != 1 || o.Effects[0].Callee != "[]" || o.Effects[0].Args[1].Bits != 3 || o.Ret.Bits != r || o.Ret.Origin != FromCall {
		t.Errorf("a[b] as a call: %v", o)
	}
	// The same call on another object is not this one.
	w = newWorld(t)
	w.arg(0, p(w))
	w.reads(p(w)+11, 4, false)
	w.reads(p(w)+15, 4, false)
	w.indexes(p(w), 16, 4, false)
	w.calls(0x2400, w.m.Pointer(8), 6)
	if o = w.run("dynamic arg0", "return arg0[0];"); len(o.Effects) != 0 || o.Ret.Origin != Loaded {
		t.Errorf("a[b] as a load: %v", o)
	}
	// Both fit.
	w = newWorld(t)
	w.arg(0, p(w))
	w.reads(p(w)+11, 4, false)
	w.reads(p(w)+15, 4, false)
	w.indexes(p(w), 16, 4, false)
	w.calls(0x2400, p(w), 0)
	if o = w.run("dynamic arg0", "return arg0[0];"); o.Reason != "call-or-load" {
		t.Errorf("a[b] as either: %v", o)
	}

	w = newWorld(t)
	w.arg(0, p(w))
	r = w.calls(0x2500, p(w))
	if o = w.run("dynamic arg0", "return arg0.length;"); len(o.Effects) != 1 || o.Effects[0].Callee != "length" || o.Ret.Bits != r {
		t.Errorf("a getter: %v", o)
	}
	w = newWorld(t)
	w.arg(0, p(w))
	w.m.SetClass(p(w), classShape)
	w.reads(p(w)-1, 8, false)
	v := w.reads(p(w)+11, 4, false)
	if o = w.run("dynamic arg0", "return arg0.length;"); len(o.Effects) != 0 || uint32(o.Ret.Bits) != uint32(v) {
		t.Errorf("a field: %v, want %#x", o, v)
	}
	// A subclass has it in the same place.
	w.m.SetClass(p(w), classRect)
	if o = w.run("dynamic arg0", "return arg0.length;"); uint32(o.Ret.Bits) != uint32(v) {
		t.Errorf("an inherited field: %v, want %#x", o, v)
	}
	// That the vector makes the object one with such a field says nothing about the program.
	w.m.AssumeClass(p(w), classShape)
	want(t, w.run("dynamic arg0", "return arg0.length;"), "returned tainted field length")
	// Nobody knows where this dispatch table call goes.
	w = newWorld(t)
	w.arg(0, p(w))
	w.calls(0, p(w))
	want(t, w.run("dynamic arg0", "return arg0.length;"), "unmodelled call-or-load tainted length")

	w = newWorld(t)
	w.arg(0, p(w))
	w.calls(0x2600, w.img.PoolWord(1), p(w))
	if o = w.run("dynamic arg0", `return "alpha" == arg0;`); len(o.Effects) != 1 || o.Effects[0].Callee != "==" {
		t.Errorf("== as a call: %v", o)
	}
	w.arg(0, p(w))
	if o = w.run("dynamic arg0", `return arg0 == null || "alpha" != arg0;`); len(o.Effects) != 1 || o.Effects[0].Callee != "==" {
		t.Errorf("!= as a call: %v", o)
	}
	w = newWorld(t)
	w.arg(0, 12)
	r = w.calls(0x2900, 12, 0)
	if o = w.run("dynamic arg0", "return arg0 < 0;"); len(o.Effects) != 1 || o.Effects[0].Callee != "<" || o.Ret.Bits != r {
		t.Errorf("< as a call: %v", o)
	}
	want(t, w.run("dynamic arg0", "return arg0 < 5;"), "returned bool false")
	// The VM looks the method up, so its name is not in the trace.
	w = newWorld(t)
	w.arg(0, p(w)).arg(1, w.m.Pointer(7))
	w.calls(0x2000, p(w), w.m.Pointer(7))
	w.tr.Events[0].Target.Stub = "MegamorphicCall"
	want(t, w.run("dynamic arg0, dynamic arg1", "return arg0 == arg1;"), "unmodelled call-or-load tainted ==")
	w = newWorld(t)
	w.arg(0, w.img.PoolWord(1))
	want(t, w.run("dynamic arg0", `return arg0 == "alpha";`), "returned bool true")
	want(t, w.run("dynamic arg0", `return arg0 != "backward";`), "returned bool true")

	w = newWorld(t)
	w.arg(0, p(w))
	w.calls(0x2800, p(w), 2, 4)
	if o = w.run("dynamic arg0", "arg0[1] = 2;"); len(o.Effects) != 1 || o.Effects[0].Callee != "[]=" || len(o.Effects[0].Args) != 3 {
		t.Errorf("[]= as a call: %v", o)
	}
}

// A text that prints the calls of a function by its name does not mean one of them where
// it has an operator, and an operator that is not the only one of its kind may be the
// wrong one.
func TestWhichOperatorIsTheCall(t *testing.T) {
	run := func(body string) Outcome {
		w := newWorld(t).arg(0, 12).arg(1, 12)
		w.calls(0x2900, 12, 12)
		return w.run("dynamic arg0, dynamic arg1", body)
	}
	o := run("if (arg0 < arg1) { return 1; } final t1 = _IntegerImplementation.<(arg0, arg1); return t1;")
	if len(o.Effects) != 1 || o.Effects[0].Callee != "_IntegerImplementation.<" || o.Effects[0].Unsure {
		t.Errorf("printed by name: %v", o)
	}
	// The printer puts the offset behind a name that several functions have.
	for callee, isIt := range map[string]bool{"_IntegerImplementation.-_c0": true, "_IntegerImplementation.-_d0": false} {
		w := newWorld(t).arg(0, 12).arg(1, 12)
		w.calls(0x2940, 12, 12)
		o := w.run("dynamic arg0, dynamic arg1", "if (arg0 - arg1 != 0) { return 1; } final t1 = "+callee+"(arg0, arg1); return t1;")
		if byName := len(o.Effects) == 1 && o.Effects[0].Callee == callee; byName != isIt {
			t.Errorf("%s: %v", callee, o)
		}
	}
	for body, unsure := range map[string]bool{
		"return arg0 < arg1;": false,
		"final t1 = arg0 < arg1; if (arg0 > arg1) { return 1; } return t1;":               false,
		"final t1 = arg0 < arg1; while (arg0 < arg1) { return 1; } return t1;":            true,
		"final t1 = arg0 < arg1; for (;;) { switch (arg1 < arg0) { default: return 1; }}": true,
		"final t1 = arg0 < arg1; return t1 ? [arg1 < 5] : 1;":                             true,
	} {
		if o := run(body); len(o.Effects) == 0 || o.Effects[0].Callee != "<" || o.Effects[0].Unsure != unsure {
			t.Errorf("%s: %+v", body, o.Effects)
		}
	}
	// Where each of them is a call of the machine, there is nothing to mix up.
	both := newWorld(t).arg(0, 12).arg(1, 14)
	both.calls(0x2900, 12, 14)
	both.calls(0x2900, 14, 12)
	o = both.run("dynamic arg0, dynamic arg1", "final t1 = arg0 < arg1; final t2 = arg1 < arg0; h(1); return t1;")
	if len(o.Effects) != 3 || o.Effects[0].Unsure || o.Effects[1].Unsure || o.Effects[1].Callee != "<" {
		t.Errorf("two calls: %+v", o.Effects)
	}
	// Two different literals are two different calls.
	w := newWorld(t)
	w.arg(0, w.m.Pointer(6))
	w.calls(0x2600, w.m.Pointer(6), w.img.PoolWord(1))
	o = w.run("dynamic arg0", `final t1 = arg0 == "alpha"; final t2 = arg0 != "backward"; return t1;`)
	if len(o.Effects) != 1 || o.Effects[0].Unsure {
		t.Errorf("another literal: %+v", o.Effects)
	}
}

// What a stub gets as an operand counts, even if the machine's operands are not known.
func TestOperandsOfStubsThatThrowOrBox(t *testing.T) {
	o := newWorld(t).run("", "ArgumentErrorUnboxedInt64(99);")
	if o.Exit != machine.Threw || len(o.Operands) != 1 || o.Operands[0].Bits != 99 {
		t.Errorf("%+v", o)
	}
	if o = newWorld(t).run("", "ArgumentErrorUnboxedInt64();"); len(o.Operands) != 0 {
		t.Errorf("%+v", o)
	}
	// The text says how many checks of a kind it prints.
	const checks = "if (arg0 > 9) { RangeErrorSharedWithoutFPURegs(); } if (arg0 > 8) { RangeErrorSharedWithFPURegs(); } if (arg0 > 7) { NullErrorSharedWithoutFPURegs(); } return 1;"
	for value, want := range map[uint64]int{11: 2, 9: 2, 1: 0} {
		if o := newWorld(t).arg(0, value).run("int arg0", checks); o.Checks != want {
			t.Errorf("arg0 = %d: %d checks in %+v", value, o.Checks, o)
		}
	}
	// A division prints one too, unless its divisor is a number. Where the printer repeats an
	// expression, it is the same check.
	for body, want := range map[string]int{
		"return arg0 ~/ arg1;":                                                     1,
		"return arg0 ~/ arg1 + arg0 ~/ arg1;":                                      1,
		"return arg0 ~/ arg1 + arg0 % 3 + arg0 ~/ 7;":                              1,
		"return arg0 % arg1 + arg1 ~/ arg0 + arg0.remainder(arg1);":                3,
		"final t1 = arg0; t1 ~/= arg1; t1 %= arg1; t1 ~/= 3; return t1;":           2,
		"if (arg1 == 0) { IntegerDivisionByZeroException(); } return arg0 ~/ 3;":   1,
		"if (arg1 == 0) { IntegerDivisionByZeroException(); } return arg1 % arg0;": 2,
	} {
		o := newWorld(t).arg(0, 5).arg(1, 0).run("int arg0, int arg1", body)
		if o.Exit != machine.Threw || o.Reason != "IntegerDivisionByZeroException" || o.Checks != want {
			t.Errorf("%s: %d checks in %+v", body, o.Checks, o)
		}
	}
	want(t, newWorld(t).run("", "return AllocateDouble(77);"), "returned tainted operand of AllocateDouble")
	want(t, newWorld(t).run("", "return AllocateDouble()..f7 = 2.5;"), "returned 2.5")
}

func TestInterpolation(t *testing.T) {
	w := newWorld(t).arg(0, 7)
	w.allocates(int32(cids("3.13.0").Array), 2)
	r := w.calls(0x2200)
	o := w.run("int arg0", `return "x$arg0";`)
	want(t, o, fmt.Sprintf(`new 1 = AllocateArray; (new 1)+15 = "x"; (new 1)+19 = 7; _StringBase._interpolate[new 1]; returned %v`, o.Ret))
	if o.Ret.Bits != r || o.Effects[0].Val.Bits != 2 {
		t.Errorf("result %v, length %v", o.Ret, o.Effects[0].Val)
	}
	w = newWorld(t).arg(0, 7)
	w.calls(0x2300)
	o = w.run("int arg0", `return "$arg0";`)
	want(t, o, fmt.Sprintf(`_StringBase._interpolateSingle[7]; returned %v`, o.Ret))
	want(t, newWorld(t).run("", `return "plain \$";`), `returned "plain $"`)
	// The calls inside come first, and the parts are read in their order.
	o = newWorld(t).run("", `final t1 = "a${g()}b${h()}";`)
	if len(o.Effects) != 8 || o.Effects[0].Callee != "g" || o.Effects[1].Callee != "h" || o.Effects[7].Callee != "_StringBase._interpolate" {
		t.Errorf("%v", o)
	}
}

func TestNewObjects(t *testing.T) {
	ct := cids("3.13.0")
	w := newWorld(t).arg(0, 7)
	w.allocates(int32(ct.Context), 2)
	want(t, w.run("int arg0", "final t1 = AllocateContext()..captured_0 = arg0..captured_1 = 2;\nreturn t1;"),
		"new 1 = AllocateContext; (new 1)+15 = 7; (new 1)+19 = 2; returned new 1")
	w = newWorld(t).arg(0, 7)
	o := w.run("int arg0", "final t1 = Shape(); t1.f7 = arg0; h(t1.f7, t1.f11, t1.side, t1.length, t1 == null, t1 == t1, t1 == arg0); return AllocateObject();")
	want(t, o, "new 1 = Shape; (new 1)+7 = 7; h[7|14 null 7|14 null bool false bool true bool false]; new 2 = AllocateObject; returned new 2")
	if o.Effects[0].Class != classShape || o.Effects[3].Class != -1 {
		t.Errorf("classes %d and %d", o.Effects[0].Class, o.Effects[3].Class)
	}
	// `C()` is the constructor where the machine calls it.
	w = newWorld(t)
	w.calls(0x2700)
	if o = w.run("", "Shape();"); o.Effects[0].Kind != machine.Call {
		t.Errorf("%v", o)
	}

	want(t, newWorld(t).run("", "final t1 = AllocateArray(); t1[1] = 5; *(t1 + 23) = 6; return t1[1] + t1[2];"),
		"new 1 = AllocateArray; (new 1)+19 = 5; (new 1)+23 = 6; returned 11|17|16|22")
	want(t, newWorld(t).run("", "final t1 = AllocateUint8Array(); t1[3] = 5; return t1[3] + t1[2];"),
		"new 1 = AllocateUint8Array; (new 1)+26 = 5; returned 5")
	want(t, newWorld(t).run("", "final t1 = AllocateArray(); return t1[0];"), "new 1 = AllocateArray; returned null")
	// What the allocation gets as an operand is not printed.
	want(t, newWorld(t).run("", "final t1 = AllocateArray(); return t1.length;"), "new 1 = AllocateArray; returned tainted operand of an allocation")
	want(t, newWorld(t).run("", "final t1 = CloneContext(); return t1.captured_0;"), "new 1 = CloneContext; returned tainted copied context")
	want(t, newWorld(t).run("", "final t1 = AllocateArray(); return t1 + 25;"), "new 1 = AllocateArray; returned tainted interior-pointer")
	want(t, newWorld(t).run("", "final t1 = AllocateObject(); t1.side = 5;"), "new 1 = AllocateObject; unmodelled tainted-store tainted field side")
}

// Boxes are numbers wherever they go (R2).
func TestBoxes(t *testing.T) {
	want(t, newWorld(t).run("", "return AllocateDouble()..f7 = 1.5 * 2.0;"), "returned 3")
	want(t, newWorld(t).run("", "final t1 = AllocateDouble();\nt1.f7 = 0.5;\nh(t1, t1.f7, t1 * 2.0);\nreturn (t1, AllocateDouble()..f7 = 2.5);"), "h[0.5 0.5 1]; returned 0.5, 2.5")
	want(t, newWorld(t).run("", "return AllocateDouble();"), "returned tainted operand of an allocation")
	// An object is a number only if it is a _Double. That the code reads a double
	// behind the pointer says nothing: with any other object the text has lost a
	// field, `arg0.f7 * 2.0`.
	double := uint32(cids("3.13.0").Double)
	p := newWorld(t).m.Pointer(3)
	for class, s := range map[uint32][]string{
		double:     {"returned 5", "returned bool true", "returned 6.25"},
		classShape: {"returned tainted no double", "returned tainted no double", fmt.Sprint("returned ", int64(p*p))},
		0:          {"returned tainted class of a box", "returned tainted class of a box", "returned tainted class of a box"},
	} {
		w := newWorld(t).arg(0, p)
		w.m.Set(p+7, 8, math.Float64bits(2.5))
		w.reads(p+7, 8, true)
		if class != 0 {
			w.m.SetClass(p, class)
		}
		for n, body := range []string{"return arg0 * 2.0;", "return arg0 < 2.75;", "return arg0 * arg0;"} {
			want(t, w.run("dynamic arg0", body), s[n])
		}
	}
	// The same for integers.
	for class, s := range map[uint32]string{
		uint32(cids("3.13.0").Mint): "returned 33", classShape: fmt.Sprint("returned ", 3*p), 0: "returned tainted class of a box",
	} {
		w := newWorld(t).arg(0, p)
		w.m.Set(p+7, 8, 11)
		w.reads(p+7, 8, false)
		if class != 0 {
			w.m.SetClass(p, class)
		}
		want(t, w.run("dynamic arg0", "return arg0 * 3;"), s)
	}
}

// boxed is a world whose first parameter points at an object of a class, 0 for one
// that the vector does not give, with 8 bytes that the machine reads where a box has
// its number.
func boxed(t *testing.T, class int, bits uint64, fp bool) (*world, uint64) {
	w := newWorld(t)
	p := w.m.Pointer(3)
	w.arg(0, p)
	if class != 0 {
		w.m.SetClass(p, uint32(class))
	}
	w.m.Set(p+7, 8, bits)
	w.reads(p+7, 8, fp)
	return w, p
}

// has reports whether s is what v is under one of its readings. The other readings of a
// pointer are integers.
func (v Value) has(s string) bool {
	alts := v.Alts
	v.Alts = nil
	if v.String() == s {
		return true
	}
	if v.Kind == Ref {
		v.Kind = Int
	}
	return slices.ContainsFunc(alts, func(a uint64) bool {
		v.Bits = a
		return v.String() == s
	})
}

// A text that uses a pointer as a number reads through a box. That is so only if the
// object is one: with any other class the text has lost a field, and without a class
// nobody knows. If only the vector says that it is one, the outcome is marked. The
// machine computes with the 11 or the 2.5 behind the pointer in all of these.
func TestNumbersInAssumedBoxes(t *testing.T) {
	ct := cids("3.13.0")
	check := func(o Outcome, x, right string, class, box int) {
		t.Helper()
		switch {
		case class == box && (!o.Ret.has(right) || o.BoxFrom != 0):
			t.Errorf("%s in a box: %v, BoxFrom %d, want %s and 0", x, o, o.BoxFrom, right)
		case class == 0 && (o.Ret.Kind != Tainted || o.Ret.Why != "class of a box"):
			t.Errorf("%s without a class: %v", x, o)
		case class != box && (o.Ret.has(right) || o.BoxFrom != -1):
			t.Errorf("%s in class %d: %v, BoxFrom %d", x, class, o, o.BoxFrom)
		}
	}
	for x, right := range map[string]string{
		"arg0 + 4": "15", "4 + arg0": "15", "arg0 - 4": "7", "arg0 * 4": "44", "arg0 ~/ 4": "2", "arg0 % 4": "3",
		"arg0 & 2": "2", "arg0 | 4": "15", "arg0 ^ 3": "8", "arg0 << 2": "44", "arg0 >> 2": "2", "arg0 >>> 2": "2",
		"-arg0": "-11", "~arg0": "-12", "arg0 < 12": "bool true", "arg0 <= 11": "bool true", "arg0 > 11": "bool false",
		"arg0 == 11": "bool true", "arg0 != 11": "bool false", "identical(arg0, 11)": "bool true", "arg0.toSigned(8)": "11",
		"arg0.toUnsigned(8)": "11", "arg0.abs()": "11", "arg0.toDouble()": "11", "arg0.remainder(4)": "3", "min(arg0, 20)": "11",
	} {
		for _, class := range []int{ct.Mint, classShape, 0} {
			w, _ := boxed(t, class, 11, false)
			o := w.run("dynamic arg0", "return "+x+";")
			if class == classShape && x == "arg0 > 11" { // an address is a larger number too
				continue
			}
			check(o, x, right, class, ct.Mint)
		}
	}
	for x, right := range map[string]string{
		"arg0 + 1.5": "4", "arg0 - 1.5": "1", "arg0 * arg0": "6.25", "arg0 / 2": "1.25", "-arg0": "-2.5", "arg0 < 3.0": "bool true",
		"arg0 == 2.5": "bool true", "identical(arg0, 2.5)": "bool true", "sqrt(arg0 * 2.5)": "2.5", "min(arg0, 3.0)": "2.5",
		"arg0.isNaN": "bool false", "arg0.abs()": "2.5", "arg0.toInt()": "2",
	} {
		for _, class := range []int{ct.Double, classShape, 0} {
			w, _ := boxed(t, class, math.Float64bits(2.5), true)
			check(w.run("dynamic arg0", "return "+x+";"), x, right, class, ct.Double)
		}
	}
	// The content of a header that the vector has not set can be the id of a class by
	// chance. It is none all the same.
	for _, class := range []uint32{uint32(ct.Mint), classShape} {
		w, p := boxed(t, 0, 11, false)
		pos, _, _ := snapshot.ClassIdTagLayout("3.13.0")
		for _, side := range []mem.Side{mem.Machine, mem.Text} {
			w.m.Store(p-1, 4, uint64(class)<<pos, 0, side)
		}
		check(w.run("dynamic arg0", "return arg0 + 4;"), "arg0 + 4 with a class by chance", "15", 0, ct.Mint)
		want(t, w.run("dynamic arg0", "return arg0.length;"), "returned tainted field length")
	}
	// A seeded word that lies outside the heap is an object too if the machine reads
	// behind it.
	far := newWorld(t).arg(0, 0x20ca0ff7d)
	want(t, far.run("dynamic arg0", "return arg0 + 4;"), fmt.Sprint("returned ", 0x20ca0ff7d+4))
	far.reads(0x20ca0ff7d+7, 8, false)
	want(t, far.run("dynamic arg0", "return arg0 + 4;"), "returned tainted class of a box")
	// An index is a number too.
	for _, class := range []int{ct.Mint, classShape, 0} {
		w, _ := boxed(t, class, 1, false)
		list := w.m.Pointer(5)
		w.arg(1, list)
		w.m.SetClass(list, uint32(ct.TypedDataInt8ArrayCid))
		w.m.Set(list+24, 1, 9)
		w.reads(list+24, 1, false)
		o := w.run("dynamic arg0, dynamic arg1", "return arg1[arg0];")
		if got := o.Ret.has("9"); got != (class == ct.Mint) || o.BoxFrom != map[bool]int{true: 0, false: -1}[got] {
			t.Errorf("an index of class %d: %v, BoxFrom %d", class, o, o.BoxFrom)
		}
	}
}

// Passing a pointer on uses it as a number where the machine passes the number.
func TestNumbersInAssumedBoxesPassedOn(t *testing.T) {
	ct := cids("3.13.0")
	bits := map[int]uint64{ct.Mint: 11, ct.Double: math.Float64bits(2.5)}
	for box, number := range bits {
		fp := box == ct.Double
		for _, class := range []int{box, classShape, 0} {
			for _, unboxes := range []bool{true, false} {
				run := func(how string) (Value, int) {
					w, p := boxed(t, class, number, fp)
					to := w.m.Pointer(6)
					w.arg(1, to)
					word := p
					if unboxes {
						word = number
					}
					body := "return arg0;"
					switch how {
					case "argument":
						body = "h(arg0); return 0;"
						w.calls(0x2100, word)
						if unboxes && fp {
							w.tr.Events[0].Regs[1], w.tr.Events[0].FP[0] = 7, number
						}
					case "store":
						body = "arg1.f15 = arg0; return 0;"
						w.stores(to+15, 8, word)
					default:
						w.tr.X0 = word
						if unboxes && fp {
							w.tr.X0, w.tr.D0 = 7, number
						}
					}
					o := w.run("dynamic arg0, dynamic arg1", body)
					switch how {
					case "argument":
						return o.Effects[0].Args[0], o.BoxFrom
					case "store":
						return o.Effects[0].Val, o.BoxFrom
					}
					return o.Ret, o.BoxFrom
				}
				for _, how := range []string{"argument", "store", "result"} {
					v, from := run(how)
					right := map[bool]string{true: "2.5", false: "11"}[fp]
					switch {
					case !unboxes:
						if v.Kind != Ref || len(v.Alts) > 0 || from != -1 {
							t.Errorf("%s: the machine passes the pointer to class %d: %v %v, BoxFrom %d", how, class, v, v.Alts, from)
						}
					case class == box:
						if !v.has(right) || from != 0 {
							t.Errorf("%s: box of class %d: %v, BoxFrom %d", how, class, v, from)
						}
					case class == 0:
						if v.Kind != Tainted || v.Why != "class of a box" || from != -1 {
							t.Errorf("%s: no class: %v, BoxFrom %d", how, v, from)
						}
					case v.Kind != Ref || v.has(right) || from != -1:
						t.Errorf("%s: another class: %v, BoxFrom %d", how, v, from)
					}
				}
			}
		}
	}
}

// The mark is on the first effect behind the place where the text reads the number, or on
// the exit, whether or not the effect uses it.
func TestWhereABoxIsAssumed(t *testing.T) {
	ct := cids("3.13.0")
	for body, from := range map[string]int{
		"return 1;": -1, "h(arg1); return arg1;": -1,
		"h(1); return arg0 * 2;":                              1,
		"h(1); final t1 = arg0 * 2; h(2); return 5;":          1,
		"h(1); final t1 = arg0 * 2; h(2); return t1;":         1,
		"h(1); h(2); final t1 = arg0 * 2; h(t1); return 5;":   2,
		"h(1); if (arg0 < 12) { h(2); } return 5;":            1,
		"h(1); return arg0 < 12 ? 3 : 4;":                     1,
		"h(1); arg1.f15 = arg0 * 2; return 5;":                1,
		"arg1.f15 = 3; arg1.f15 = arg0 * 2; h(1); return 5;":  1,
		"var x = arg0 * 2; x = 3; h(x); return 5;":            0,
		"arg0 * 2; h(1); return 5;":                           0,
		"h(1); return nobody || arg0 * 2 > 5;":                1,
		"h(1); return nobody && arg0 * 2 > 5;":                -1,
		"final t1 = AllocateMint(); t1.f7 = arg0; return t1;": 0,
		"h(1); throw arg0 * 2;":                               1,
		"h(1); switch (arg0 * 2) { case 22: h(2); }":          1,
		"h(1); return (arg1, arg0 * 2);":                      1,
		// A printed field and an address are what they are.
		"return arg0.f7 * 2;":                  -1,
		"h(arg0.f7); return arg0.f7;":          -1,
		"return *(arg0 + 7);":                  -1,
		"return (arg0 >> 0 & 1) != 0;":         -1,
		"return arg0 == null || arg0 == true;": -1,
	} {
		w, _ := boxed(t, ct.Mint, 11, false)
		w.arg(1, 21)
		if strings.Contains(body, "f15") {
			w.arg(1, w.m.Pointer(5))
		}
		w.tr.X0 = 11
		if o := w.run("dynamic arg0, dynamic arg1", body); o.BoxFrom != from {
			t.Errorf("%s: BoxFrom %d, want %d: %v", body, o.BoxFrom, from, o)
		}
	}
	// Neither needs the class.
	w, _ := boxed(t, 0, 11, false)
	want(t, w.run("dynamic arg0", "return *(arg0 + 7);"), "returned 11")
	want(t, w.run("dynamic arg0", "return (arg0 >> 0 & 1) != 0;"), "returned bool true")
}

// The mark survives whatever the text does with the number: boxing it, storing the box
// into an object, throwing because of it.
func TestAssumedBoxIsNotForgotten(t *testing.T) {
	ct := cids("3.13.0")
	const boxes = "h(1); final t1 = AllocateDouble(); t1.f7 = arg0 * 2.0; "
	const mints = "h(1); final t1 = AllocateMint(); t1.f7 = arg0 * 2; "
	for body, s := range map[string]string{
		boxes + "return t1 * 2.0;": "returned 10", boxes + "return t1 > 3.0;": "returned bool true",
		boxes + "return t1 == 5.0;": "returned bool true", boxes + "return sqrt(t1 * 5.0);": "returned 5",
		boxes + "return t1.isNaN;": "returned bool false", boxes + "return -t1;": "returned -5", boxes + "return t1;": "returned 5",
		boxes + "return min(t1, 7.0);": "returned 5", boxes + "return identical(t1, 5.0);": "returned bool true",
		boxes + "throw t1 * 2.0;": "threw 10",
	} {
		w, _ := boxed(t, ct.Double, math.Float64bits(2.5), true)
		if o := w.run("dynamic arg0", body); o.BoxFrom != 1 || o.String() != "h[1]; "+s {
			t.Errorf("%s: %v, BoxFrom %d, want %s and 1", body, o, o.BoxFrom, s)
		}
	}
	for body, s := range map[string]string{
		mints + "return t1 + 1;": "returned 23", mints + "return t1 * 2;": "returned 44", mints + "return -t1;": "returned -22",
		mints + "return t1 > 3;": "returned bool true", mints + "return t1 == 22;": "returned bool true", mints + "return t1.abs();": "returned 22",
		mints + "return 100 ~/ t1;": "returned 4", mints + "throw t1;": "threw 22",
	} {
		w, _ := boxed(t, ct.Mint, 11, false)
		if o := w.run("dynamic arg0", body); o.BoxFrom != 1 || o.String() != "h[1]; "+s {
			t.Errorf("%s: %v, BoxFrom %d, want %s and 1", body, o, o.BoxFrom, s)
		}
	}
	// Into an object and out of it again.
	w, _ := boxed(t, ct.Double, math.Float64bits(2.5), true)
	o := w.run("dynamic arg0", "final t2 = AllocateArray(); "+boxes+"t2[0] = t1; final t3 = t2[0]; return t3 * 2.0;")
	want(t, o, "new 1 = AllocateArray; h[1]; (new 1)+15 = 5; returned 10")
	if o.BoxFrom != 2 {
		t.Errorf("through an object: BoxFrom %d, want 2", o.BoxFrom)
	}

	for body, stub := range map[string]string{
		"10 ~/ arg0": machine.DivisionByZero, "10 % arg0": machine.DivisionByZero, "(10).remainder(arg0)": machine.DivisionByZero,
		"1 << arg0": negativeShift, "1 >> arg0": negativeShift, "1 >>> arg0": negativeShift,
	} {
		number := uint64(0)
		if stub == negativeShift {
			number = math.MaxUint64
		}
		w, _ := boxed(t, ct.Mint, number, false)
		o := w.run("dynamic arg0", "h(1); return "+body+";")
		// As an address arg0 would not make >> throw, so nobody knows whether it does.
		if body == "1 >> arg0" {
			if o.Ret.Why != "smi-notation" {
				t.Errorf("%s: %v", body, o)
			}
			continue
		}
		if o.Exit != machine.Threw || o.Reason != stub || o.BoxFrom != 1 {
			t.Errorf("%s: %v, BoxFrom %d, want a throw of %s and 1", body, o, o.BoxFrom, stub)
		}
	}
}

// Whether an operation throws can be open like its result. 42 can be the Smi 21, and nobody
// knows what is an object shifted by anything.
func TestOperationsThatMayThrow(t *testing.T) {
	for body, want := range map[string][]string{
		"return 9 >> 32 - arg0;":              {negativeShift},
		"return 9 << 32 - arg0;":              {negativeShift},
		"return nobody >>> -1;":               {negativeShift},
		"return 9 >> nobody;":                 {negativeShift},
		"return 9 ~/ nobody + 1 % nobody;":    {machine.DivisionByZero},
		"return 9 ~/ nobody + (1 >> nobody);": {negativeShift, machine.DivisionByZero},
		"return nobody >> 3;":                 nil,
		"return nobody ~/ 3;":                 nil,
		"return nobody + 1;":                  nil,
		"return 9 >> 64 - arg0;":              nil, // 22 or 43
		"return 9 >> 3;":                      nil,
	} {
		o := newWorld(t).arg(0, 42).run("dynamic arg0", body)
		if got := slices.Sorted(slices.Values(o.MayThrow)); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q, in %v", body, got, want, o)
		}
	}
}

// The right side of a condition whose left side is unknown counts only if it decides
// the result, but then with all that it assumes. A test that perhaps never runs proves
// nothing.
func TestMarksOfASideThatDecides(t *testing.T) {
	run := func(word uint64, body string) int {
		return newWorld(t).arg(0, word).run("dynamic arg0", body).RawFrom
	}
	for body, from := range map[string]int{
		"h(1); return nobody || (arg0 >= 10 ? true : false);": 1, // 12 or, as a Smi, 6
		"h(1); return nobody && (arg0 >= 10 ? true : false);": -1,
		"h(1); return nobody && (arg0 < 10 ? true : false);":  1,
	} {
		if got := run(12, body); got != from {
			t.Errorf("%s: RawFrom %d, want %d", body, got, from)
		}
	}
	ct := cids("3.13.0")
	for _, op := range []string{"&&", "||"} {
		w, p := boxed(t, ct.Double, math.Float64bits(2.5), true)
		w.reads(p-1, 8, false)
		o := w.run("dynamic arg0", "final t1 = nobody "+op+" arg0 is double; return arg0 * 2.0;")
		if o.BoxFrom != 0 {
			t.Errorf("a test behind %s: %v, BoxFrom %d", op, o, o.BoxFrom)
		}
	}
}

// What the snapshot, an allocation or a test of the text says is no assumption.
func TestKnownBoxes(t *testing.T) {
	ct := cids("3.13.0")
	check := func(what string, o Outcome, s string, from int) {
		t.Helper()
		if !o.Ret.has(s) || o.BoxFrom != from {
			t.Errorf("%s: %v, BoxFrom %d, want %s and %d", what, o, o.BoxFrom, s, from)
		}
	}
	w := newWorld(t)
	w.arg(0, w.img.PoolWord(4))
	w.reads(w.img.PoolWord(4)+7, 8, false)
	check("a constant", w.run("dynamic arg0", "return arg0 * 2;"), fmt.Sprint(int64(2)<<40), -1)

	// A test of the text makes the class known even if the vector has not set it.
	w, p := boxed(t, 0, math.Float64bits(2.5), true)
	w.m.Store(p-1, 4, uint64(ct.Double)<<12, 0, mem.Text)
	w.reads(p-1, 8, false)
	check("a tested object", w.run("dynamic arg0", "if (arg0 is double) { return arg0 * 2.0; } return 0;"), "5", -1)

	check("a box of the text", newWorld(t).run("", "final t1 = AllocateMint(); t1.f7 = 5; return t1 * 2;"), "10", -1)

	// The machine's own box comes back from a call.
	w = newWorld(t)
	at := facts.FreshBase + 257
	pos, _, _ := snapshot.ClassIdTagLayout("3.13.0")
	w.m.Store(at-1, 8, uint64(ct.Mint)<<pos, 0, mem.Machine)
	w.m.Store(at+7, 8, 11, 0, mem.Machine)
	w.m.Protect(at-1, at+15)
	w.calls(0x2000)
	w.tr.Events[0].Result = at
	w.reads(at+7, 8, false)
	check("a box of the machine", w.run("", "return g() * 2;"), "22", -1)

	for body, from := range map[string]int{
		"if (arg0 is double) { return arg0 * 2.0; } return 0;":                               -1,
		"if (arg0 is! double) { return 0; } return arg0 * 2.0;":                              -1,
		"return arg0 is double && arg0 * 2.0 > 1.0 ? arg0 * 2.0 : 0;":                        -1,
		"final t1 = classId(arg0); if (t1 != %d) { return 0; } return arg0 * 2.0;":           -1,
		"if (classId(arg0) - %d == 0) { return arg0 * 2.0; } return 0;":                      -1,
		"if (classId(arg0) == 5) { return 0; } return arg0 * 2.0;":                           0,
		"if (classId(arg0) > 5) { return arg0 * 2.0; } return 0;":                            0,
		"if (arg0 is! Shape) { return arg0 * 2.0; } return 0;":                               0,
		"final t1 = arg0 is double; return arg0 * 2.0;":                                      0,
		"final t1 = arg0 * 2.0; h(t1); if (arg0 is double) { return arg0 * 2.0; } return 0;": 0,
		"if (arg1 is double) { return arg0 * 2.0; } return arg0 * 2.0;":                      0,
	} {
		w, p := boxed(t, ct.Double, math.Float64bits(2.5), true)
		w.reads(p-1, 8, false)
		if strings.Contains(body, "%d") {
			body = fmt.Sprintf(body, ct.Double)
		}
		check(body, w.arg(1, 10).run("dynamic arg0, dynamic arg1", body), "5", from)
	}
}

// The printer masks what a compressed store writes. That is the lower half of the
// object's address, not a number out of the box. For a _Mint it can be either.
func TestMaskOfAStoredObject(t *testing.T) {
	w := newWorld(t)
	w.calls(0x2000)
	w.arg(0, w.m.Pointer(3))
	o := w.run("dynamic arg0", "final t1 = g(); final t2 = AllocateDouble(); t2.f7 = t1; arg0.f15 = t2 & 0xffffffff;")
	if n := len(o.Effects) - 1; n != 1 || o.Effects[n].Val.Origin != FromCall || o.Effects[n].Val.Kind == Tainted {
		t.Errorf("a box: %v", o)
	}
	want(t, newWorld(t).run("", "final t1 = AllocateArray(); h(t1 & 0xffffffff);"), "new 1 = AllocateArray; h[new 1]; returned null")
	want(t, newWorld(t).run("", "final t1 = AllocateMint(); t1.f7 = 5; return t1 & 0xffffffff;"), "returned tainted address of a new object")
}

// The machine allocates an object and then calls its constructor on it: `C()` is the
// allocation, whether or not the text writes `new`.
func TestAllocationBeforeItsConstructor(t *testing.T) {
	for _, form := range []string{"Shape()", "new Shape()", "Shape_b4()", "new Shape_1b4()"} {
		w := newWorld(t)
		w.allocates(classShape, -1)
		w.calls(0x2700)
		r := w.calls(0x2000)
		o := w.run("", "final t1 = "+form+";\nfinal t2 = new Shape.(t1, 3);\nfinal t3 = g();\nreturn t3;")
		if len(o.Effects) != 3 || o.Effects[0].Kind != machine.Alloc || o.Effects[1].Callee != "new Shape" || o.Ret.Bits != r {
			t.Errorf("%s: %v", form, o)
		}
		// An object that the machine allocates later is not this one.
		w = newWorld(t)
		w.calls(0x2700)
		w.allocates(classShape, -1)
		if o := w.run("", "final t1 = "+form+";"); o.Effects[0].Kind != machine.Call {
			t.Errorf("%s in front of the allocation: %v", form, o)
		}
	}
}

// The code asks for the name of a class that the text does not print.
func TestAllocationWithoutAClassIsNoneInParticular(t *testing.T) {
	w := newWorld(t)
	w.allocates(classRect, -1)
	w.allocates(classShape, -1)
	want(t, w.run("", "final t1 = AllocateObject(); final t2 = Shape(); return t1.side;"),
		"new 1 = AllocateObject; new 2 = Shape; returned tainted field side")
	want(t, w.run("", "final t1 = AllocateObject(); return t1.f7;"), "new 1 = AllocateObject; returned tainted class of a new object")
}

// The operands of a call lie in its argument registers or, in reverse, on top of the
// stack. A value found anywhere else is no operand.
func TestOperandsLieAtTheirPlaces(t *testing.T) {
	const compare = "return arg0 == arg1;"
	run := func(place func(w *world, e *machine.Event, a, b uint64)) Outcome {
		w := newWorld(t)
		a, b := w.m.Pointer(3), w.m.Pointer(4)
		w.arg(0, a).arg(1, b)
		w.calls(0x2600)
		place(w, &w.tr.Events[0], a, b)
		return w.run("dynamic arg0, dynamic arg1", compare)
	}
	for name, c := range map[string]struct {
		call  bool
		place func(w *world, e *machine.Event, a, b uint64)
	}{
		"registers":       {true, func(_ *world, e *machine.Event, a, b uint64) { e.Regs[1], e.Regs[2] = a, b }},
		"stack":           {true, func(_ *world, e *machine.Event, a, b uint64) { e.Stack[1], e.Stack[0], e.Passed = a, b, 3 }},
		"own frame":       {false, func(_ *world, e *machine.Event, a, b uint64) { e.Stack[1], e.Stack[0] = a, b }},
		"swapped":         {false, func(_ *world, e *machine.Event, a, b uint64) { e.Regs[1], e.Regs[2] = b, a }},
		"caller's frame":  {false, func(_ *world, e *machine.Event, a, b uint64) { e.Stack[8], e.Stack[9], e.Passed = b, a, 3<<8 }},
		"half and half":   {false, func(_ *world, e *machine.Event, a, b uint64) { e.Regs[1], e.Stack[0], e.Passed = a, b, 1 }},
		"receiver only":   {false, func(_ *world, e *machine.Event, a, _ uint64) { e.Regs[1] = a }},
		"other registers": {false, func(_ *world, e *machine.Event, a, b uint64) { e.Regs[5], e.Regs[6] = a, b }},
	} {
		if o := run(c.place); (len(o.Effects) == 1) != c.call {
			t.Errorf("%s: %v", name, o)
		}
	}

	// A pointer is a boxed integer only if its class says so.
	for class, call := range map[uint32]bool{uint32(cids("3.13.0").Mint): true, classShape: false} {
		w := newWorld(t).arg(0, 11)
		box := w.m.Pointer(5)
		w.m.SetClass(box, class)
		w.m.Set(box+7, 8, 11)
		w.calls(0x2900, box, 10)
		if o := w.run("dynamic arg0", "return arg0 < 5;"); (len(o.Effects) == 1) != call {
			t.Errorf("boxed in class %d: %v", class, o)
		}
	}

	// An integer that looks like a pointer is boxed like any other, and the upper half
	// of a register with a compressed Smi says nothing.
	for _, c := range []struct{ value, word uint64 }{{mem.HeapBase + 0x5001, 0}, {10, mem.HeapBase + 10}} {
		w := newWorld(t).arg(0, c.value)
		if c.word == 0 {
			c.word = w.m.Pointer(5)
			w.m.SetClass(c.word, uint32(cids("3.13.0").Mint))
			w.m.Set(c.word+7, 8, c.value)
		}
		w.calls(0x2900, c.word, 10)
		if o := w.run("dynamic arg0", "return arg0 < 5;"); len(o.Effects) != 1 {
			t.Errorf("%#x in %#x: %v", c.value, c.word, o)
		}
	}

	// Without compression a Smi has 63 bits, enough for such an integer.
	wide := newWorldFor(t, "2.10.0", false)
	like := wide.m.Pointer(5)
	wide.in.Stack = []uint64{like}
	wide.calls(0x2900, like<<1, 10)
	if o := wide.run("dynamic arg0", "return arg0 < 5;"); len(o.Effects) != 1 {
		t.Errorf("%#x as a Smi: %v", like, o)
	}

	// The result of a bit test and a literal are compared by the code itself.
	w := newWorld(t).arg(0, 0x11)
	w.calls(0x2600, 2, 0)
	want(t, w.run("dynamic arg0", "return (arg0 >> 4 & 1) == 0;"), "returned bool false")
	want(t, w.run("dynamic arg0", "return 1 == 0;"), "returned bool false")
	// So is anything with the constant null, but not with a value that is null.
	w = newWorld(t)
	w.arg(0, w.img.Null()).arg(1, w.m.Pointer(4))
	w.calls(0x2600, w.img.Null(), w.m.Pointer(4))
	want(t, w.run("dynamic arg0, dynamic arg1", "return arg1 == null;"), "returned bool false")
	if o := w.run("dynamic arg0, dynamic arg1", compare); len(o.Effects) != 1 || o.Effects[0].Callee != "==" {
		t.Errorf("a receiver that is null: %v", o)
	}
}

// Members of numbers can be calls too.
func TestConversionsThatAreCalls(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(3)
	w.arg(0, p)
	r := w.calls(0x2a00, p)
	if o := w.run("dynamic arg0", "return arg0.isNaN;"); len(o.Effects) != 1 || o.Effects[0].Callee != "isNaN" || o.Ret.Bits != r {
		t.Errorf("isNaN: %v", o)
	}
	w = newWorld(t)
	w.arg(0, p)
	w.calls(0x2b00, p)
	if o := w.run("dynamic arg0", "return arg0.toInt();"); len(o.Effects) != 1 || o.Effects[0].Callee != "toInt" {
		t.Errorf("toInt: %v", o)
	}
	w = newWorld(t)
	w.arg(0, p)
	w.calls(0, p)
	want(t, w.run("dynamic arg0", "return arg0.isNaN;"), "unmodelled call-or-load tainted isNaN")
	want(t, w.run("dynamic arg0", "return arg0.toInt();"), "unmodelled call-or-load tainted toInt")
	want(t, w.run("dynamic arg0", "return arg0.toSigned(1);"), "returned -1")
	// None of them takes these.
	w = newWorld(t)
	w.arg(0, p)
	w.calls(0, 5, 6)
	if o := w.run("dynamic arg0", "return arg0.round(arg0);"); len(o.Effects) != 1 || o.Effects[0].Callee != "round" || len(o.Effects[0].Args) != 2 {
		t.Errorf("round with an argument: %v", o)
	}
	// A double in a register is no argument on the stack.
	w = newWorld(t)
	w.in.FP[0] = math.Float64bits(1.5)
	w.calls(0x2a00, p)
	want(t, w.run("double farg0", "return farg0.isNaN;"), "returned bool false")
	w.tr.Events[0].FP[0] = w.in.FP[0]
	if o := w.run("double farg0", "return farg0.isNaN;"); len(o.Effects) != 1 {
		t.Errorf("isNaN of a double in a register: %v", o)
	}
}

// The next event can be the printed call around a getter of the same name, whose
// operand register still holds the getter's receiver.
func TestGetterInsideACallOfTheSameName(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(3)
	w.arg(0, p)
	w.calls(0x2500, p)
	want(t, w.run("dynamic arg0", "return BwList.get:length(arg0.length);"), "unmodelled call-or-load tainted length")
	if o := w.run("dynamic arg0", "return h(arg0.length);"); len(o.Effects) != 2 || o.Effects[0].Callee != "length" {
		t.Errorf("inside another call: %v", o)
	}
}

// The bounds of the allocation area are bookkeeping of the VM: the trace has the
// object, and text that writes them out does not say which.
func TestAllocationSpelledOut(t *testing.T) {
	want(t, newWorld(t).run("", "g(); THR.top = THR.top + 16; THR.top.f0 = 3;"), "g[]; unmodelled inline-allocation tainted top")
}

// Whatever a call writes over a literal, the text reads it as loaded.
func TestLiteralsDoNotSurviveACall(t *testing.T) {
	overwritten := 0
	for seed := range uint64(400) {
		w := newWorld(t)
		w.m = mem.New(seed, mem.Layout{Compressed: true, WordSize: 8, DartVersion: "3.13.0"})
		w.img.Populate(w.m)
		p := w.m.Pointer(4)
		w.arg(0, p)
		w.m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: p + 15, Width: 4}, mem.SlotSmi)
		w.reads(p+15, 4, false)
		w.m.Store(p+15, 4, 1001, 0, mem.Machine)
		w.calls(0x2000)
		v := w.m.Load(p+15, 4, 1, mem.Machine)
		o := w.run("dynamic arg0", "arg0.f15 = 6; g(); return arg0.f15;")
		if v == 1001 {
			want(t, Outcome{Exit: o.Exit, Ret: o.Ret}, "returned 6|12")
			continue
		}
		overwritten++
		if o.Ret.Origin != Loaded || o.Ret.Bits != v {
			t.Errorf("seed %d: the call wrote %d, the text reads %v %+v", seed, v, o.Ret, o.Ret)
		}
	}
	if overwritten < 100 {
		t.Errorf("%d of 400 calls wrote there", overwritten)
	}
}

// A field name means something only in a known class.
func TestFieldsOfUnknownClasses(t *testing.T) {
	w := newWorld(t)
	p := w.m.Pointer(4)
	w.arg(0, p)
	w.reads(p+7, 4, false) // the length of a string, or anything else
	want(t, w.run("dynamic arg0", "return arg0.length;"), "returned tainted field length")
	want(t, w.run("dynamic arg0", "arg0.length = 3;"), "unmodelled tainted-store tainted field length")
	// The header says it, whether the code looks at it or not.
	w.m.SetClass(p, uint32(cids("3.13.0").OneByteString))
	if o := w.run("dynamic arg0", "return arg0.length;"); o.Ret.Kind == Tainted || uint32(o.Ret.Bits) != uint32(w.m.Load(p+7, 4, 0, mem.Machine)) {
		t.Errorf("the length of a string is %v", o.Ret)
	}
	w.m.SetClass(p, classShape)
	want(t, w.run("dynamic arg0", "return arg0.length;"), "returned tainted unread") // at 12
}

func TestBoolLogic(t *testing.T) {
	for x, s := range map[string]string{
		"true & false": "bool false", "true & true": "bool true", "true | false": "bool true", "false | false": "bool false",
		"true ^ true": "bool false", "true ^ false": "bool true", "(1 < 2) & (3 < 2)": "bool false",
		"min(1, 1.0)": "1", "min(1.0, 1)": "1", "min(2, 1.0)": "1", "max(1, 1.0)": "1", "min(1, double.nan)": "NaN",
		"min(0, -0.0)": "-0", "max(-0.0, 0)": "0", "min(3, 4.5)": "3",
	} {
		o := newWorld(t).run("", "return "+x+";")
		want(t, o, "returned "+s)
		if k := map[string]Kind{"min(1, 1.0)": Int, "min(1.0, 1)": Double, "max(1, 1.0)": Int, "max(-0.0, 0)": Int, "min(3, 4.5)": Int}[x]; k != 0 && o.Ret.Kind != k {
			t.Errorf("%s has kind %d, want %d", x, o.Ret.Kind, k)
		}
	}
}

func TestIdentical(t *testing.T) {
	for x, s := range map[string]string{
		"double.nan, double.nan": "true", "0.0, -0.0": "false", "0.0, 0.0": "true", "1, 1.0": "false", "1.0, 1": "false",
		"1, 1": "true", "1, 2": "false", "null, null": "true", "null, 1": "false", "true, true": "true",
	} {
		want(t, newWorld(t).run("", "return identical("+x+");"), "returned bool "+s)
	}
	w := newWorld(t)
	a, b := w.m.Pointer(3), w.m.Pointer(4)
	w.arg(0, a).arg(1, b)
	for _, p := range []uint64{a, b} {
		w.m.SetClass(p, uint32(cids("3.13.0").Double))
		w.m.Set(p+7, 8, math.Float64bits(1.5))
		w.reads(p+7, 8, true)
	}
	want(t, w.run("dynamic arg0, dynamic arg1", "return identical(arg0, arg1);"), "returned bool true")
	want(t, w.run("dynamic arg0, dynamic arg1", "return identical(arg0, 1.5);"), "returned bool true")
	want(t, w.run("dynamic arg0, dynamic arg1", "return identical(arg0, null);"), "returned bool false")
}

// What push(...) leaves belongs to the next call, also when that is one without an
// event.
func TestPushedArgumentsGoToOneCall(t *testing.T) {
	want(t, newWorld(t).run("", "push(1); push(1); final a = identical(); f(a);"), "f[bool true]; returned null")
	want(t, newWorld(t).run("", "push(1); Subtype1TestCache(); f(2);"), "f[2]; returned null")
	want(t, newWorld(t).run("", "push(1); final t1 = Shape(); f(2);"), "new 1 = Shape; f[2]; returned null")
	want(t, newWorld(t).run("", "push(1); final t1 = AllocateArray(); f(2);"), "new 1 = AllocateArray; f[2]; returned null")
	// An interpolation passes only its parts.
	o := newWorld(t).run("", `push(1); f("a${2}");`)
	want(t, o, fmt.Sprintf(`new 1 = AllocateArray; (new 1)+15 = "a"; (new 1)+19 = 2; _StringBase._interpolate[new 1]; f[1 %v]; returned null`, o.Effects[4].Args[1]))
}

func TestResultOfATypeTestNamesItsCall(t *testing.T) {
	w := newWorld(t).arg(0, 7)
	w.calls(0x2000)
	w.typeTest("InstanceOf", w.img.Bool(true))
	if o := w.run("dynamic arg0", "g(); return InstanceOf(arg0, List<int>);"); o.Ret.Call != 1 || o.Ret.Origin != FromCall {
		t.Errorf("%+v", o.Ret)
	}
}

func TestClassOfAStringLiteral(t *testing.T) {
	ct := cids("3.13.0")
	want(t, newWorld(t).run("", `return classId("caf\u00e9");`), fmt.Sprint("returned ", ct.OneByteString))
	want(t, newWorld(t).run("", `return classId("\u03c0");`), fmt.Sprint("returned ", ct.TwoByteString))
}

// A call changes a new object that it can reach, as it does the machine's.
func TestCallsChangeNewObjects(t *testing.T) {
	w := newWorld(t)
	at := w.allocates(classShape, -1)
	w.m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: at + 7, Width: 4}, mem.SlotSmi)
	w.calls(0x2000)
	w.m.Unprotect(at-1, at-1+256)
	for range 12 {
		w.calls(0x2000)
	}
	w.reads(at+7, 4, false)
	w.m.Store(at+7, 4, 1001, 0, mem.Machine)
	kept, lost := 0, 0
	for n := range 14 {
		o := w.run("", "final t1 = Shape(); t1.f7 = 1001;"+strings.Repeat("g(t1);", n)+"return t1.f7;")
		v := w.m.Load(at+7, 4, n, mem.Machine)
		if o.Ret.Bits != v {
			t.Errorf("behind %d calls: %v, want %d", n, o.Ret, v)
		} else if v == 1001 {
			kept++
		} else {
			lost++
		}
	}
	if kept < 2 || lost == 0 {
		t.Errorf("%d kept, %d overwritten", kept, lost)
	}
	// Without an object of the machine only the escape is known.
	want(t, newWorld(t).run("", "final t1 = Shape(); t1.f7 = 5; g(); final a = t1.f7; g(t1); h(a, t1.f7);"),
		"new 1 = Shape; (new 1)+7 = 5; g[]; g[new 1]; h[5|10 tainted changed new object]; returned null")
}

func TestTaint(t *testing.T) {
	want(t, newWorld(t).arg(0, 3).run("int arg0", "return (x7 + 1) * arg0;"), "returned tainted raw-register")
	for body, s := range map[string]string{
		"if (x7 == null) { return 1; } return 2;":              "unmodelled tainted-branch tainted raw-register",
		"g(); while (/* cond */) { }":                          "g[]; unmodelled tainted-branch tainted unknown-condition",
		"return /* eq */ ? true : false;":                      "returned tainted flag-condition",
		"return x7 == 1 ? g() : 2;":                            "unmodelled tainted-branch tainted raw-register",
		"final a = x7 == 1 && 1 > 2; return a;":                "returned bool false",
		"final a = x7 == 1 || 1 > 2; return a;":                "returned tainted raw-register",
		"final a = x7 == 1 && g(); return a;":                  "unmodelled tainted-branch tainted raw-register",
		"final a = 1 > 2 && x7 == 1; return a;":                "returned bool false",
		"return true ? 1 : g();":                               "returned 1",
		"return 2 > 1 || g();":                                 "returned bool true",
		"switch (x7) { case 1: return 1; }":                    "unmodelled tainted-branch tainted raw-register",
		"if (3) { return 1; }":                                 "unmodelled tainted-branch tainted no bool",
		"return constInstance(Foo);":                           "returned tainted const-instance",
		"return bitField(3, 1, 2);":                            "returned tainted bitField",
		"for (final x in 3) { }":                               "unmodelled for-in none",
		"// indirect jump via x3 (target computed)\nreturn 1;": "unmodelled indirect-jump tainted // indirect jump via x3 (target computed)",
	} {
		want(t, newWorld(t).run("", body), s)
	}
}

func TestTypes(t *testing.T) {
	w := newWorld(t)
	latent := w.m.Pointer(6)
	w.m.SetClass(latent, classRect)
	w.reads(latent-1, 8, false)
	unread := w.m.Pointer(7)
	w.m.SetClass(unread, classRect)
	odd := w.m.Pointer(8)
	w.m.SetClass(odd, 99999)
	w.reads(odd-1, 8, false)
	mint, rect := w.img.PoolWord(4), w.img.PoolWord(2)
	for _, c := range []struct {
		word uint64
		x, s string
	}{
		{10, "arg0 is int", "bool true"}, {10, "arg0 is! int", "bool false"}, {10, "arg0 is Shape", "bool false"},
		{10, "arg0 is String", "bool false"}, {10, "arg0 is Object", "bool true"},
		{mint, "arg0 is int", "bool true"}, {mint, "arg0 is String", "bool false"},
		{latent, "arg0 is Shape", "bool true"}, {latent, "arg0 is Rect", "bool true"}, {latent, "arg0 is Circle", "bool false"},
		{latent, "arg0 is! int", "bool true"}, {latent, "arg0 is Shape?", "bool true"}, {latent, "arg0 is Far@123", "bool false"},
		{latent, "arg0 is Nothing", "tainted unknown name Nothing"}, {latent, "arg0 is Shape<int>", "tainted type arguments <int>"},
		{latent, "arg0 is Circle<int>", "bool false"},
		{unread, "arg0 is Shape", "tainted unread"}, {odd, "arg0 is Shape", "tainted unknown class"},
		{rect, "arg0 is Shape", "bool true"}, {rect, "arg0 is Circle", "bool false"},
		{w.img.Null(), "arg0 is Shape", "bool false"}, {w.img.Null(), "arg0 is Shape?", "bool true"}, {w.img.Null(), "arg0 is Object", "bool false"},
		{w.img.PoolWord(1), "arg0 is String", "bool true"},
		{10, "(arg0 as int) + 1", "11|6"}, {latent, "arg0 as Shape", fmt.Sprintf("ref %#x", latent)},
		{latent, "arg0 as Circle", "tainted cast to Circle"}, {unread, "arg0 as Shape", "tainted cast to Shape"},
		{latent, "classId(arg0)", fmt.Sprint(classRect)}, {rect, "classId(arg0)", fmt.Sprint(classRect)},
		{10, "classId(arg0)", fmt.Sprint(cids("3.13.0").Mint - 1)}, {unread, "classId(arg0)", "tainted unread"},
		{11, "classId(arg0)", fmt.Sprint(cids("3.13.0").Mint - 1)}, {1<<40 + 1, "classId(arg0)", fmt.Sprint(cids("3.13.0").Mint)},
		{1 << 40, "classId(arg0)", fmt.Sprintf("%d|%d", cids("3.13.0").Mint, cids("3.13.0").Mint-1)},
	} {
		w.arg(0, c.word)
		want(t, w.run("dynamic arg0", "return "+c.x+";"), "returned "+c.s)
	}

	// Where the machine asks the runtime, the answer is that of its event.
	for _, answer := range []bool{true, false} {
		w := newWorld(t).arg(0, latent)
		w.typeTest("InstanceOf", w.img.Bool(answer))
		o := w.run("dynamic arg0", "push(null); push(null); return arg0 is! List<int>;")
		want(t, o, fmt.Sprintf("InstanceOf[null null ref %#x tainted type-constant]; returned bool %v", latent, !answer))
		o = w.run("dynamic arg0", "return InstanceOf(arg0, List<int>);")
		want(t, o, fmt.Sprintf("InstanceOf[ref %#x tainted unknown name List<int>]; returned bool %v", latent, answer))
		// A test the class decides is not that event.
		o = w.run("dynamic arg0", "if (4 is int) { return arg0 is List<int>; }")
		want(t, o, fmt.Sprintf("InstanceOf[ref %#x tainted type-constant]; returned bool %v", latent, answer))
		want(t, w.run("dynamic arg0", "return arg0 is Shape;"), "unmodelled type-test tainted unread")
	}
	w = newWorld(t).arg(0, latent)
	w.typeTest("assert type is Shape", 0)
	want(t, w.run("dynamic arg0", "final a = arg0 as Shape; return a;"), fmt.Sprintf("as Shape[ref %#x]; returned ref %#x", latent, latent))
	want(t, w.run("dynamic arg0", "final a = assertAssignable(arg0, Shape); return a;"),
		fmt.Sprintf("assertAssignable[ref %#x tainted unknown name Shape]; returned ref %#x", latent, latent))
}

func TestControlFlow(t *testing.T) {
	for body, s := range map[string]string{
		"return;":        "null",
		"":               "null",
		"return (1, 2);": "1, 2",
		// Loops.
		"var i; var s; s = 0; for (i = 0; i < 5; i = i + 1) { if (i == 2) { continue; } s = s + i; } return s;":                       "8",
		"var i; i = 0; while (i < 5) { i = i + 1; if (i == 3) { break; } } return i;":                                                 "3",
		"var i; i = 0; do { i = i + 1; if (i == 2) { continue; } } while (i < 2); return i;":                                          "2",
		"var i; i = 9; do { i = i + 1; } while (i < 5); return i;":                                                                    "10",
		"var i; i = 0; loop_1: while (true) { while (true) { i = i + 1; if (i > 3) { break loop_1; } continue loop_1; } }  return i;": "4",
		"var i; var n; n = 0; outer: for (i = 0; i < 3; i = i + 1) { while (true) { n = n + 1; continue outer; } } return n;":         "3",
		// goto into and out of loops, branches and switches.
		"var i; i = 0; goto L1; while (i < 3) { i = i + 10; L1:; i = i + 1; } return i;":      "12",
		"var i; i = 0; while (true) { i = i + 1; if (i == 4) { goto L1; } } L1:; return i;":   "4",
		"var i; i = 0; L1:; i = i + 1; if (i < 3) { goto L1; } return i;":                     "3",
		"var a; if (1 > 2) { a = 1; L1:; a = 2; } else { goto L1; } return a;":                "2",
		"var i; i = 7; goto L1; for (i = 0; i < 9; i = i + 1) { L1:; } return i;":             "9",
		"var i; i = 7; goto L1; do { i = 0; L1:; i = i + 1; } while (i < 3); return i;":       "8",
		"var a; a = 0; goto L1; switch (a) { case 1: L1:; a = 5; default: a = 6; } return a;": "5",
		// A case ends the switch, several labels share a body.
		"switch (2) { case 1: case 2: return 12; case 3: return 3; default: return 0; }":                                                                   "12",
		"var a; a = 0; switch (1) { case 1: a = a + 1; case 2: a = a + 10; } return a;":                                                                    "1",
		"var a; a = 0; switch (9) { case 1: a = 1; default: a = 2; break; case 2: a = 3; } return a;":                                                      "2",
		"switch (9) { case 1: return 1; } return 4;":                                                                                                       "4",
		"var i; var s; s = 0; for (i = 0; i < 4; i = i + 1) { switch (i) { case 1: continue; case 2: break; default: s = s + 1; } s = s + 10; } return s;": "32",
		"switch (\"b\") { case \"a\": return 1; case \"b\": return 2; }":                                                                                   "2",
		// try.
		"try { return 1; } catch (e) { return 2; }":                                                       "1",
		"var a; try { a = 1; } on Foo catch (e, st) { return 2; } return a;":                              "1",
		"var i; i = 0; while (true) { try { i = i + 1; if (i > 2) { break; } } catch (e) { } } return i;": "3",
	} {
		want(t, newWorld(t).run("", body), "returned "+s)
	}
	for body, s := range map[string]string{
		"while (true) { }":                               "steps",
		"L1:; goto L1;":                                  "steps",
		"while (true) { g(); }":                          "",
		"try { throw 1; } catch (e) { return 2; }":       "unmodelled handlers none",
		"try { Throw(1); } catch (e) { return 2; }":      "unmodelled handlers none",
		"try { return 1 ~/ 0; } catch (e) { return 2; }": "unmodelled handlers none",
		"goto L1;":           "unmodelled goto-target tainted L1",
		"goto L1; L1:; L1:;": "unmodelled goto-target tainted L1",
		"if (true) { goto L1; } return 1; /* goto block_3: block not emitted */ L1:;": "returned null",
		"yield 3;": "unmodelled suspend none",
		// The code returns to moveNext whether there is another element.
		"if (true) { return; } yield 3;": "unmodelled suspend none",
	} {
		o := newWorld(t).run("", body)
		if s == "" {
			if o.Exit != machine.Steps {
				t.Errorf("%s ends as %v", body, o.Exit)
			}
			continue
		}
		want(t, o, s)
	}
}

// The budget is four times the machine's instructions, at least 1000, or more if the
// caller says so.
func TestBudget(t *testing.T) {
	const body = "var i; for (i = 0; i < 3000; i = i + 1) { } return i;" // 6000 steps and some
	want(t, newWorld(t).run("", body), "steps")
	w := newWorld(t)
	w.tr.Instructions = 3000
	want(t, w.run("", body), "returned 3000")
	fn, err := text.Parse("dynamic f() {\n" + body + "\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	want(t, Run(fn, &machine.Trace{Instructions: 100}, w.m, w.img, w.in, 9000), "returned 3000")
}

func TestHelpers(t *testing.T) {
	w := newWorld(t).arg(0, 4)
	fn, err := text.Parse(`dynamic f(int arg0) {
  if (arg0 > 3) {
    return _block_2(arg0, 1);
  }
  return 0;
}
dynamic _block_2(a, b) {
  if (a > 100) {
    return b;
  }
  return _block_2(a * 3, b + 1);
}
`)
	if err != nil {
		t.Fatal(err)
	}
	want(t, Run(fn, w.tr, w.m, w.img, w.in, 0), "returned 4")
	want(t, w.run("int arg0", "return _block_9(arg0);"), "unmodelled goto-target tainted _block_9")

	// Helpers that call each other are a loop. One that runs for longer than maxDepth is given
	// up, before the stack of the oracle itself is full.
	loop := func(turns int) Outcome {
		fn, err := text.Parse(fmt.Sprintf("dynamic f() {\n  return _block_2(0);\n}\ndynamic _block_2(a) {\n  if (a == %d) {\n    return a;\n  }\n  return _block_2(a + 1);\n}\n", turns))
		if err != nil {
			t.Fatal(err)
		}
		return Run(fn, w.tr, w.m, w.img, w.in, 100*maxDepth)
	}
	want(t, loop(maxDepth-1), fmt.Sprintf("returned %d", maxDepth-1))
	if o := loop(maxDepth); o.Exit != machine.Steps {
		t.Errorf("%d helpers in each other: %v", maxDepth+1, o)
	}
}

// A field lies in a superclass where it lies in the class. A cycle, which a damaged file can
// have, comes to an end, and so does a chain that is longer than any of a program.
func TestFieldsOfSuperclasses(t *testing.T) {
	const first = 5000
	for _, c := range []struct {
		name  string
		super func(n int) int32 // of class first+n
		found bool
	}{
		{"the last one within the limit", func(n int) int32 { return int32(first + n + 1) }, true},
		{"one beyond it", func(n int) int32 { return int32(first + max(n+1, 1)) }, false},
		{"a cycle", func(int) int32 { return first }, false},
	} {
		at := maxSupers - 1 // number of the class that has the field
		if !c.found {
			at = maxSupers
		}
		var classes []facts.Class
		for n := range maxSupers + 2 {
			class := facts.Class{ID: int32(first + n), Name: fmt.Sprintf("C%d", n), Super: c.super(n), SizeBytes: 16, Fields: map[int]string{}}
			if n == at {
				class.Fields[8] = "side"
			}
			classes = append(classes, class)
		}
		w := newWorld(t)
		w.img = facts.Synthetic("3.13.0", binfmt.ArchARM64, true, nil, classes, nil)
		p := w.m.Pointer(5)
		w.m.SetClass(p, first)
		w.m.Set(p+7, 4, 42)
		w.reads(p+7, 4, false)
		o := w.arg(0, p).run("dynamic arg0", "return arg0.side;")
		if found := o.Ret.Kind != Tainted; found != c.found {
			t.Errorf("%s: %v", c.name, o)
		}
	}
}

// The blocks behind the marker are printed, but nothing falls into them, and what a
// goto finds there is not known to be the block it means.
func TestOrphanSection(t *testing.T) {
	const marker = "// --- code omitted by the structured walk, shown verbatim ---"
	run := func(before string) Outcome {
		return newWorld(t).run("", before+"\n"+marker+"\n// orphan block 4 @ 0x1234\nblock_4:;\ng();\ngoto block_6;")
	}
	want(t, run("goto block_6; block_6:; return 1;"), "returned 1")
	want(t, run("g();"), "g[]; unmodelled orphan-section tainted "+marker)
	want(t, run("goto block_4;"), "unmodelled orphan-section tainted block_4")
}

func TestWhatIsNotReplayed(t *testing.T) {
	w := newWorld(t)
	want(t, Run(&text.Func{InlinedFrom: 0x1a286c}, w.tr, w.m, w.img, w.in, 0), "unmodelled inlined-continuation none")
	want(t, Run(&text.Func{}, &machine.Trace{Exit: machine.Unmodelled, Reason: "handlers"}, w.m, w.img, w.in, 0), "unmodelled handlers none")
}

func TestArgumentsDescriptor(t *testing.T) {
	w := newWorldFor(t, "2.10.0", false)
	at := w.m.Pointer(5)
	w.in.Regs[sdk.ARM64ArgsDesc] = at
	w.m.Set(at+31, 8, 4) // element 1 of an array with 8-byte elements: 2 arguments
	w.reads(at+31, 8, false)
	want(t, w.run("", "return argsDesc[1];"), "returned 4|2")
	want(t, w.run("", "return argsDesc[1] - 2 < 5;"), "returned bool true")
	want(t, w.run("", "return argsDesc[2];"), "returned tainted unread")
}
