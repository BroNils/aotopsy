package judge

import (
	"encoding/binary"
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
	"aotopsy/tools/semoracle/text"
)

// Classes of the synthetic program.
const (
	classObject = 400 + iota
	classNum
	classInt
	classShape
	classRect
	classBag
)

// ARM64 instructions of the synthetic functions.
const (
	ret       uint32 = 0xd65f03c0
	takeX1    uint32 = 0xaa0103e0 // MOV X0, X1
	takeX2    uint32 = 0xaa0203e0
	takeX3    uint32 = 0xaa0303e0
	takeD0    uint32 = 0x1e602801 // FADD D1, D0, D0
	setD0     uint32 = 0x1e602820 // FADD D0, D1, D1
	useX0     uint32 = 0xaa0003e4 // MOV X4, X0
	useBoth   uint32 = 0x8b010004 // ADD X4, X0, X1
	untagX1   uint32 = 0x93417c20 // SBFX X0, X1, #1, #31
	untagX0   uint32 = 0x93417c04 // SBFX X4, X0, #1, #31
	doubleX1  uint32 = 0x937f7820 // SBFIZ X0, X1, #1, #31
	oneInX0   uint32 = 0xd2800020 // MOV X0, #1
	oneInX1   uint32 = 0xd2800021
	readStack uint32 = 0xf94001e0 // LDR X0, [X15]
	callX9    uint32 = 0xd63f0120 // BLR X9
)

func words(w ...uint32) []byte {
	var out []byte
	for _, x := range w {
		out = binary.LittleEndian.AppendUint32(out, x)
	}
	return out
}

// bl is a call at address at.
func bl(at, to uint64) uint32 { return 0x94000000 | uint32(to-at)/4&0x3ffffff }

const (
	codeStart = 0xf40 // in most versions it is not on a page
	underTest = 0x1000
)

// functions of the synthetic program.
var functions = map[uint64]struct {
	name string
	code []byte
}{
	0x2000: {"none", words(ret)},
	0x2100: {"one", words(takeX1, ret)},
	0x2200: {"two", words(takeX1, takeX2, ret)},
	0x2300: {"fp", words(takeD0, ret)},
	0x2400: {"", words(takeX1, ret)},
	0x2500: {"smi", words(untagX1, ret)},
	0x2600: {"raw", words(doubleX1, ret)},
	0x2700: {"new Shape", words(takeX1, ret)},
	0x2800: {"Shape.area", words(takeX1, ret)},
	0x2900: {"stacked", words(readStack, ret)},
	0x2a00: {"_StringBase._interpolate", words(takeX1, ret)},
	0x2b00: {"_Mint.twice", words(takeX1, ret)},
}

// shared are those of them whose code is that of several functions.
var shared = map[uint64]bool{}

// world is a hand-made run of the machine, for a function whose text is replayed.
type world struct {
	t   *testing.T
	img *facts.Image
	fn  facts.Func
	m   *mem.Memory
	tr  *machine.Trace
	in  machine.Input
	loc ReturnLoc
}

func image(name string, code []byte) *facts.Image {
	ct := snapshot.ProfileForVersion("3.13.0").CIDs
	funcs := []facts.Func{{VA: underTest, Offset: underTest - codeStart, Size: len(code), Name: name, Code: code}}
	for va, f := range functions {
		funcs = append(funcs, facts.Func{VA: va, Offset: va - codeStart, Size: len(f.code), Name: f.name, Code: f.code, Shared: shared[va]})
	}
	classes := []facts.Class{
		{ID: classObject, Name: "Object", Super: -1}, {ID: classNum, Name: "num", Super: classObject}, {ID: classInt, Name: "int", Super: classNum},
		{ID: int32(ct.Mint), Name: "_Mint", Super: classInt}, {ID: int32(ct.Double), Name: "_Double", Super: classNum},
		{ID: int32(ct.Array), Name: "_List", Super: classObject}, {ID: int32(ct.OneByteString), Name: "_OneByteString", Super: classObject},
		{ID: classShape, Name: "Shape", Super: classObject, SizeBytes: 16, Fields: map[int]string{8: "side", 12: "next"}},
		{ID: classRect, Name: "Rect", Super: classShape, SizeBytes: 16},
		{ID: classBag, Name: "Bag", Super: classObject, SizeBytes: 16, TypeArgs: 8},
	}
	pool := []facts.PoolSlot{
		{IsStr: true, Str: "alpha", Ref: 900, Class: int32(ct.OneByteString)},
		{IsStr: true, Str: "beta", Ref: 901, Class: int32(ct.OneByteString)},
		{Kind: cluster.PoolTagged, Class: classShape, Ref: 902},
	}
	return facts.Synthetic("3.13.0", binfmt.ArchARM64, true, funcs, classes, pool)
}

// newWorld has a function under test that returns an untagged integer. Without code
// nothing says how it treats its parameters.
func newWorld(t *testing.T, code ...uint32) *world { return newWorldFor(t, "f", code...) }

func newWorldFor(t *testing.T, name string, code ...uint32) *world {
	img := image(name, words(append(code, ret)...))
	fn, _ := img.Func(underTest)
	w := &world{t: t, img: img, fn: fn, tr: &machine.Trace{Instructions: 100}, loc: ReturnLoc{Where: X0, Tagged: No}}
	w.m = mem.New(1, mem.Layout{Compressed: true, WordSize: 8, DartVersion: img.Version})
	img.Populate(w.m)
	w.in = machine.Input{Regs: map[int]uint64{}, FP: map[int]uint64{}}
	return w
}

var argumentRegisters = func() []int {
	cc, _ := sdk.DartRegisterCallingConvention("3.13.0", true)
	return cc.GPR
}()

func (w *world) arg(n int, word uint64) *world {
	w.in.Regs[argumentRegisters[n]] = word
	return w
}

const garbage = 0xdead<<48 | 0x1234

// call appends a call of the function at va. Registers without an argument have garbage.
func (w *world) call(va uint64, args ...uint64) uint64 {
	n := 0
	for _, e := range w.tr.Events {
		if e.Kind == machine.Call {
			n++
		}
	}
	e := machine.Event{Kind: machine.Call, PC: 0x1004, Epoch: w.m.Epoch(), Target: machine.Target{VA: va, Slot: -1}}
	for r := range e.Regs {
		e.Regs[r] = garbage
	}
	for r := range e.FP {
		e.FP[r] = garbage
	}
	for i, a := range args {
		e.Regs[argumentRegisters[i]] = a
	}
	e.Result = w.m.Value(mem.Loc{Kind: mem.CallResult, N: n})
	e.ResultFP = math.Float64bits(1.5 + float64(n))
	w.tr.Events = append(w.tr.Events, e)
	w.m.Mutate()
	return e.Result
}

func (w *world) last() *machine.Event { return &w.tr.Events[len(w.tr.Events)-1] }

func (w *world) typeTest(stub string) {
	w.tr.Events = append(w.tr.Events, machine.Event{Kind: machine.Call, Epoch: w.m.Epoch(), Target: machine.Target{VA: 0x9000, Slot: -1, Stub: stub}})
}

func (w *world) store(addr uint64, width int, v uint64) {
	w.tr.Events = append(w.tr.Events, machine.Event{Kind: machine.Store, PC: 0x1000 + uint64(len(w.tr.Events))*4, Epoch: w.m.Epoch(), Addr: addr, Width: width, Value: v})
	w.m.Store(addr, width, v, w.m.Epoch(), mem.Machine)
}

func (w *world) alloc(class int32, length int64) uint64 {
	at := facts.FreshBase + uint64(len(w.tr.Events))*256 + 1
	w.tr.Events = append(w.tr.Events, machine.Event{Kind: machine.Alloc, Epoch: w.m.Epoch(), Addr: at, Result: at, AllocClass: class, AllocLen: length})
	w.m.Protect(at-1, at-1+256)
	for off := uint64(8); off < 64; off += 4 {
		w.m.Store(at-1+off, 4, w.img.Null(), w.m.Epoch(), mem.Machine)
	}
	return at
}

// object is a Shape that was there before, whose fields the code reads.
func (w *world) object(n uint32) uint64 {
	p := w.m.Pointer(n)
	w.m.SetClass(p, classShape)
	return p
}

// text compares with a function of these parameters and this body. The machine returns x0.
func (w *world) text(x0 uint64, params, body string) Finding {
	w.t.Helper()
	fn, err := text.Parse("dynamic f(" + params + ") {\n" + body + "\n}\n")
	if err != nil {
		w.t.Fatalf("%v\n%s", err, body)
	}
	w.tr.X0 = x0
	w.tr.Loads = w.m.Accesses()
	return Compare(w.img, w.fn, w.m, w.tr, replay.Run(fn, w.tr, w.m, w.img, w.in, 0), w.loc)
}

func want(t *testing.T, name string, got Finding, s string) {
	t.Helper()
	if v := strings.TrimSpace(string(got.Verdict) + " " + got.Reason); v != s {
		t.Errorf("%s: %s (%s), want %s", name, v, got.Detail, s)
	}
}

func smi(n int64) uint64 { return uint64(n) << 1 }

// R1: a tagged word is the Dart integer, an untagged one is itself, and a literal in the
// wrong notation is a false statement.
func TestIntegers(t *testing.T) {
	for _, c := range []struct {
		name   string
		tag    uint8
		x0     uint64
		body   string
		result string
	}{
		{"literal, untagged", No, 7, "return 7;", "equal"},
		{"literal, tagged", Yes, smi(7), "return 7;", "equal"},
		{"the raw word of a Smi", Yes, smi(7), "return 14;", "differs smi-literal"},
		{"half of an untagged one", No, 14, "return 7;", "differs smi-literal"},
		{"twice an untagged one", No, 7, "return 14;", "differs smi-literal"},
		{"another literal", No, 7, "return 8;", "differs result"},
		{"another literal, tagged", Yes, smi(7), "return 8;", "differs result"},
		{"negative", Yes, 0xffff_fff2, "return -7;", "equal"},
		{"the raw word of a negative Smi", Yes, 0xffff_fffe, "return -2;", "differs smi-literal"},
		{"zero is zero", Unknown, 0, "return 0;", "equal"},
		{"an odd word is no Smi", Unknown, 7, "return 7;", "equal"},
		{"nobody knows, one way", Unknown, 14, "return 14;", "honest smi-notation"},
		{"nobody knows, the other", Unknown, 14, "return 7;", "honest smi-notation"},
		{"nobody knows, and neither fits", Unknown, 14, "return 5;", "differs result"},
		{"handed on", Unknown, 15, "return arg0;", "equal"},
		{"computed", No, 16, "return arg0 + 1;", "equal"},
		{"computed wrongly", No, 17, "return arg0 + 1;", "differs result"},
		{"bool for an integer", No, 1, "return true;", "differs result"},
		{"null for an integer", No, 7, "return null;", "differs result"},
		{"text knows nothing", No, 7, "return x9;", "honest result-open"},
	} {
		w := newWorld(t).arg(0, 15)
		w.loc.Tagged = c.tag
		want(t, c.name, Combine([]Finding{w.text(c.x0, "dynamic arg0", c.body)}, 1, 1), c.result)
	}

	// The two halves of a box: the number in it is the value.
	ct := snapshot.ProfileForVersion("3.13.0").CIDs
	w := newWorld(t)
	w.loc.Tagged = Yes
	box := w.m.Pointer(9)
	w.m.SetClass(box, uint32(ct.Mint))
	w.m.Set(box+7, 8, 1<<40)
	want(t, "boxed", w.text(box, "", "return 1099511627776;"), "equal")
	want(t, "boxed, wrong", w.text(box, "", "return 1099511627777;"), "differs result")
}

// What one vector takes for granted another can prove (R1).
func TestClaims(t *testing.T) {
	run := func(x0 uint64, body string) Finding {
		w := newWorld(t).arg(0, x0)
		w.loc.Tagged = Unknown
		return w.text(x0+2, "dynamic arg0", body)
	}
	even, odd := run(14, "return arg0 + 2;"), run(15, "return arg0 + 2;")
	want(t, "even", even, "honest smi-notation")
	want(t, "odd", odd, "equal")
	want(t, "both", Combine([]Finding{even, odd}, 1, 1), "equal")
	want(t, "even alone", Combine([]Finding{even, even}, 1, 1), "honest smi-notation")
	if !even.Covers() || !odd.Covers() || run(14, "return x9;").Covers() || run(14, "return arg0 + 1;").Covers() {
		t.Error("what counts as covered")
	}
	// A claim that was proved for the opposite too proves nothing.
	at := place{kind: result}
	both := Finding{Verdict: Equal, shows: []claim{{at, true}, {at, false}}}
	want(t, "contradiction", Combine([]Finding{{Verdict: Honest, Reason: "smi-notation", rests: []claim{{at, false}}}, both}, 1, 1), "honest smi-notation")
	// A run that ended early can only become thin.
	early := Finding{Verdict: Honest, Reason: "smi-notation", rests: []claim{{at, false}}, early: "implicit-check"}
	want(t, "early", Combine([]Finding{early, {Verdict: Thin, Reason: "implicit-check", shows: []claim{{at, false}}}}, 1, 1), "thin implicit-check")
}

// Behind RawFrom a difference counts only if the parameter is no Smi (R9).
func TestMarks(t *testing.T) {
	const body = "if (arg0 > 10) { return 1; } return 2;"
	for _, c := range []struct {
		name   string
		fn     string
		code   []uint32
		x0     uint64
		result string
	}{
		{"agrees, nobody knows the parameter", "f", nil, 1, "honest smi-notation"},
		{"differs, nobody knows the parameter", "f", nil, 2, "honest smi-notation"},
		{"agrees, the code takes it raw", "f", []uint32{doubleX1}, 1, "equal"},
		{"differs, the code takes it raw", "f", []uint32{doubleX1}, 5, "differs result"},
		{"agrees, the code untags it", "f", []uint32{untagX1}, 1, "honest smi-notation"},
		{"differs, the code untags it", "f", []uint32{untagX1}, 2, "honest smi-notation"},
	} {
		w := newWorldFor(t, c.fn, c.code...).arg(0, 12) // 12, or the Smi 6
		want(t, c.name, w.text(c.x0, "dynamic arg0", body), c.result)
	}

	// In front of the mark a difference is one.
	w := newWorld(t).arg(0, 12)
	w.call(0x2100, 5)
	want(t, "in front of the mark", w.text(1, "dynamic arg0", "one(7); "+body), "differs argument")

	// An odd parameter leaves no choice, and proves the reading for all vectors, but not
	// in a member of a number.
	even := func(name string) Finding {
		return newWorldFor(t, name).arg(0, 12).text(1, "dynamic arg0", body)
	}
	odd := func(name string) Finding {
		return newWorldFor(t, name).arg(0, 13).text(1, "dynamic arg0", body)
	}
	want(t, "with an odd vector", Combine([]Finding{even("f"), odd("f")}, 1, 1), "equal")
	// So a difference for an even one is a difference if an odd one proves the reading.
	wrong := newWorld(t).arg(0, 12).text(5, "dynamic arg0", body)
	want(t, "a difference on its own", Combine([]Finding{wrong}, 1, 1), "honest smi-notation")
	want(t, "a difference with an odd vector", Combine([]Finding{odd("f"), wrong}, 1, 1), "differs result")
	if wrong.Covers() {
		t.Error("a difference covers something")
	}
	member := newWorldFor(t, "_Mint.f").arg(0, 12).text(5, "dynamic arg0", body)
	want(t, "a difference in a member of a number", Combine([]Finding{odd("_Mint.f"), member}, 1, 1), "honest smi-notation")
	want(t, "member of a number", Combine([]Finding{even("_Mint.f"), odd("_Mint.f")}, 1, 1), "honest smi-notation")
	want(t, "differs for an odd one", newWorld(t).arg(0, 13).text(5, "dynamic arg0", body), "differs result")

	// BoxFrom: the vector has made the object a box.
	ct := snapshot.ProfileForVersion("3.13.0").CIDs
	boxed := func(x0 uint64, before string) Finding {
		w := newWorld(t)
		p := w.m.Pointer(3)
		w.m.SetClass(p, uint32(ct.Mint))
		w.m.Set(p+7, 8, 12)
		w.m.Record(p+7, 8, false)
		if before != "" {
			w.call(0x2100, 5)
		}
		return w.arg(0, p).text(x0, "dynamic arg0", before+body)
	}
	if f := boxed(1, ""); f.Verdict != Honest {
		t.Errorf("agrees on a box: %+v", f)
	}
	want(t, "differs in front of a box", boxed(1, "one(7); "), "differs argument")

	// AddressFrom: agreement rests on where the VM has put an object, and a difference is one.
	masked := func(x0 uint64, body string) Finding {
		w := newWorld(t)
		w.call(0x2100, 5)
		return w.arg(0, w.m.Pointer(3)).text(x0, "dynamic arg0", body)
	}
	const mask = "one(5); if (arg0 >> 4 & 1 != 0) { return 1; } return 2;"
	want(t, "bits of an address", masked(2, mask), "honest address-bits")
	want(t, "bits of an address, wrong", masked(3, mask), "differs result")
	want(t, "in front of them", masked(2, strings.Replace(mask, "5", "7", 1)), "differs argument")
	want(t, "the tag of an address", masked(2, "one(5); if ((arg0 >> 0 & 1) == 0) { return 1; } return 2;"), "equal")

	// ObjectsFrom: agreement is open wherever the text has asked, and a difference behind that is
	// one if the objects are not equal.
	pair := func(x0 uint64, body string) Finding {
		w := newWorld(t)
		if strings.HasPrefix(body, "one(") {
			w.call(0x2100, 5)
		}
		return w.arg(0, w.m.Pointer(3)).arg(1, w.m.Pointer(4)).arg(2, 12).text(x0, "dynamic arg0, dynamic arg1, dynamic arg2", body)
	}
	want(t, "two objects", pair(5, "return arg0 == arg1 ? 3 : 5;"), "honest object-equality")
	want(t, "two objects, and nothing comes of it", pair(5, "arg0 == arg1; return 5;"), "honest object-equality")
	want(t, "differs behind two objects", pair(7, "return arg0 == arg1 ? 3 : 5;"), "differs result")
	want(t, "the same question to identical", pair(5, "return identical(arg0, arg1) ? 3 : 5;"), "equal")
	for _, c := range []struct {
		body                 string
		isDifference, ifSame bool
	}{
		{"return arg0 == arg1 ? 3 : 5;", false, false},
		{"return arg0 == arg1 ? 3 : 7;", true, true},
		{"return identical(arg0, arg1) ? 3 : 7;", true, false},
		{"one(7); return arg0 == arg1 ? 3 : 5;", true, false},                     // in front of the mark
		{"if (arg2 > 10) { return arg0 == arg1 ? 3 : 7; } return 5;", true, true}, // if arg2 is 12 and not 6
	} {
		f := pair(5, c.body)
		if is, onObjects := f.Difference(); is != c.isDifference || onObjects != c.ifSame {
			t.Errorf("%s: %v %v, %+v", c.body, is, onObjects, f)
		}
	}
}

func TestArguments(t *testing.T) {
	for _, c := range []struct {
		name   string
		va     uint64
		args   []uint64
		body   string
		result string
	}{
		{"right", 0x2200, []uint64{5, 7}, "two(5, 7);", "equal"},
		{"swapped", 0x2200, []uint64{5, 7}, "two(7, 5);", "differs argument"},
		{"wrong", 0x2200, []uint64{5, 7}, "two(5, 9);", "differs argument"},
		{"missing", 0x2200, []uint64{5, 7}, "two(5);", "honest args"},
		{"missing the first", 0x2200, []uint64{5, 7}, "two(7);", "honest args"},
		{"missing and wrong", 0x2200, []uint64{5, 7}, "two(9);", "differs argument"},
		{"none printed", 0x2200, []uint64{5, 7}, "two();", "honest args"},
		{"surplus", 0x2100, []uint64{5}, "one(5, 7);", "differs argument-extra"},
		{"surplus, but the register holds it", 0x2100, []uint64{5, 7}, "one(5, 7);", "honest args"},
		{"unknown next to right", 0x2200, []uint64{5, 7}, "two(x9, 7);", "honest argument-open"},
		{"unknown next to wrong", 0x2200, []uint64{5, 7}, "two(x9, 9);", "differs argument"},
		{"wrong next to unknown", 0x2200, []uint64{5, 7}, "two(9, x9);", "differs argument"},
		{"Smi of a tagged parameter", 0x2500, []uint64{14}, "smi(7);", "equal"},
		{"raw word of a tagged parameter", 0x2500, []uint64{14}, "smi(14);", "differs smi-literal"},
		{"untagged parameter", 0x2600, []uint64{14}, "raw(14);", "equal"},
		{"half of an untagged parameter", 0x2600, []uint64{14}, "raw(7);", "differs smi-literal"},
		{"no arguments", 0x2000, nil, "none();", "equal"},
		{"one that nobody takes", 0x2000, nil, "none(5);", "differs argument-extra"},
	} {
		w := newWorld(t)
		w.call(c.va, c.args...)
		want(t, c.name, w.text(1, "", c.body+" return 1;"), c.result)
	}

	// A double goes into an FP register.
	fp := func(v float64, body string) Finding {
		w := newWorld(t)
		w.call(0x2300)
		w.last().FP[0] = math.Float64bits(v)
		return w.text(1, "", body)
	}
	want(t, "double", fp(2.5, "fp(2.5); return 1;"), "equal")
	want(t, "another double", fp(2.5, "fp(3.5); return 1;"), "differs argument")

	// On the stack only what the code has put there is an argument.
	stack := func(passed uint16, body string) Finding {
		w := newWorld(t)
		w.call(0x2900)
		w.last().Stack[0], w.last().Stack[1], w.last().Passed = 5, 7, passed
		return w.text(1, "", body)
	}
	want(t, "stack", stack(1, "stacked(5); return 1;"), "equal")
	want(t, "stack, wrong", stack(1, "stacked(9); return 1;"), "differs argument")
	want(t, "stack, more than passed", stack(1, "stacked(7, 5); return 1;"), "differs argument-extra")

	// Before 3.13 a factory takes type arguments first, and Dart does not write that there are none.
	factory := func(version, name string, first, second func(w *world) uint64, body string) Finding {
		w := newWorld(t)
		w.img = facts.Synthetic(version, binfmt.ArchARM64, true, []facts.Func{
			w.fn, {VA: 0x2200, Offset: 0x2200 - codeStart, Size: 12, Name: name, Code: words(takeX1, takeX2, ret)},
		}, nil, nil)
		w.call(0x2200, first(w), second(w))
		return w.text(1, "", body+" return 1;")
	}
	null, five := func(w *world) uint64 { return w.img.Null() }, func(w *world) uint64 { return 5 }
	object := func(w *world) uint64 { return w.m.Pointer(3) }
	want(t, "no type arguments", factory("3.12.2", "new Shape.of", null, five, "new Shape.of(5);"), "equal")
	want(t, "no type arguments, and null", factory("3.12.2", "new Shape.of", null, null, "new Shape.of(null);"), "equal")
	want(t, "no type arguments, wrong", factory("3.12.2", "new Shape.of", null, five, "new Shape.of(7);"), "differs argument")
	want(t, "no type arguments, nothing printed", factory("3.12.2", "new Shape.of", null, five, "new Shape.of();"), "honest args")
	want(t, "type arguments left out", factory("3.12.2", "new Shape.of", object, five, "new Shape.of(5);"), "honest args")
	want(t, "no factory", factory("3.12.2", "Shape.of", null, five, "Shape.of(5);"), "honest args")
	want(t, "an argument of a newer factory", factory("3.13.0", "new Shape.of", null, five, "new Shape.of(5);"), "honest args")
}

// What the callers of a function do to a register says whether it is an argument of it (R8).
func TestWhatCallersPass(t *testing.T) {
	const (
		caller, other = 0x3000, 0x3100
		moveX2        = 0xaa0403e2 // MOV X2, X4
		useX2         = 0xaa0203e5 // MOV X5, X2
	)
	run := func(body string, codes ...[]uint32) Finding {
		for n, code := range codes {
			functions[caller+0x100*uint64(n)] = struct {
				name string
				code []byte
			}{"caller", words(append(code, ret)...)}
			defer delete(functions, caller+0x100*uint64(n))
		}
		w := newWorld(t)
		w.call(0x2100, 5, 7)
		return w.text(1, "", body+" return 1;")
	}
	lost := []uint32{takeX1, bl(caller+4, 0x2000), oneInX1, bl(caller+12, 0x2100)}
	want(t, "a caller has lost it", run("one(5, 7);", lost), "differs argument-extra")
	want(t, "every caller sets it", run("one(5, 7);", []uint32{oneInX1, moveX2, bl(caller+8, 0x2100)}), "honest args")
	want(t, "set again", run("one(5, 7);", []uint32{bl(caller, 0x2000), oneInX1, moveX2, bl(caller+12, 0x2100)}), "honest args")
	want(t, "one of two callers has lost it", run("one(5, 7);", []uint32{oneInX1, moveX2, bl(caller+8, 0x2100)},
		[]uint32{bl(other, 0x2000), oneInX1, bl(other+8, 0x2100)}), "differs argument-extra")
	want(t, "lost on one of two paths", run("one(5, 7);", []uint32{moveX2, 0xb4000041, bl(caller+8, 0x2000), oneInX1, bl(caller+16, 0x2100)}), "differs argument-extra")
	want(t, "an argument that the callee reads", run("one(5);", lost), "equal")
	// Those who call the same code can mean another function, which takes other arguments.
	shared[0x2100] = true
	want(t, "a caller of shared code has lost it", run("one(5, 7);", lost), "honest args")
	want(t, "shared code, set just for the call", run("one(5);", []uint32{oneInX1, moveX2, bl(caller+8, 0x2100)}), "equal")
	delete(shared, 0x2100)

	// Left out of the text.
	want(t, "set just for the call", run("one(5);", []uint32{oneInX1, moveX2, bl(caller+8, 0x2100)}), "honest args")
	want(t, "set and used", run("one(5);", []uint32{oneInX1, moveX2, useX2, bl(caller+12, 0x2100)}), "equal")

	// The second field of a record that a call has returned is in X1.
	record := func(callee []uint32) Finding {
		functions[other] = struct {
			name string
			code []byte
		}{"record", words(append(callee, ret)...)}
		defer delete(functions, other)
		functions[caller] = struct {
			name string
			code []byte
		}{"caller", words(bl(caller, other), bl(caller+4, 0x2000), ret)}
		defer delete(functions, caller)
		w := newWorld(t)
		w.call(0x2000, 5)
		return w.text(1, "", "none(5); return 1;")
	}
	want(t, "behind a call that returns one value", record([]uint32{oneInX0}), "differs argument-extra")
	want(t, "behind a call that returns a record", record([]uint32{oneInX0, oneInX1}), "honest args")
}

// What is known about the callers of an image goes when the image does.
func TestImagesAreNotKept(t *testing.T) {
	gone := make(chan bool, 1)
	func() {
		img := image("f", words(ret))
		if passingOf(img) == nil {
			t.Error("no table")
		}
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

// A callee hands registers that it has not touched to somebody unknown, so they may hold
// arguments that the text does not print.
func TestArgumentsPassedThrough(t *testing.T) {
	functions[0x3000] = struct {
		name string
		code []byte
	}{"through", words(0xd1000400, 0xf87e7abe, 0xd63f03c0, ret)} // SUB X0,X0,#1; LDR X30,[X21,X30,LSL #3]; BLR X30
	defer delete(functions, 0x3000)
	w := newWorld(t)
	w.call(0x3000, 5)
	want(t, "a register that the caller has set", w.text(1, "", "through(); return 1;"), "honest args")
	w = newWorld(t)
	w.call(0x3000)
	want(t, "none is set", w.text(1, "", "through(); return 1;"), "equal")
}

func TestCallees(t *testing.T) {
	call := func(va uint64, args []uint64, body string) Finding {
		w := newWorld(t)
		w.call(va, args...)
		return w.text(1, "", body+" return 1;")
	}
	five := []uint64{5}
	want(t, "another function", call(0x2100, five, "raw(5);"), "differs callee")
	// The printer tells functions of one name apart by their distance from the start of
	// the code.
	want(t, "with the printer's suffix", call(0x2100, five, "one_11c0(5);"), "equal")
	want(t, "with the printer's suffix, in a class", call(0x2800, five, "Shape.area_18c0(5);"), "equal")
	want(t, "with the printer's suffix, the member only", call(0x2800, five, "area_18c0(5);"), "equal")
	want(t, "a twin", call(0x2100, five, "one_11c4(5);"), "differs callee")
	want(t, "a twin on another page", call(0x2100, five, "one_1c0(5);"), "differs callee")
	want(t, "the address itself", call(0x2100, five, "one_2100(5);"), "differs callee")
	want(t, "a twin in a class", call(0x2800, five, "Shape.area_900(5);"), "differs callee")
	want(t, "a twin by its member only", call(0x2800, five, "area_900(5);"), "differs callee")
	want(t, "member of a known class", call(0x2800, five, "Shape.area(5);"), "equal")
	want(t, "by its member only", call(0x2800, five, "area(5);"), "equal")
	want(t, "of another class", call(0x2800, five, "Rect.area(5);"), "honest callee-open")
	want(t, "a selector for a function", call(0x2100, five, "dispatchCall(selector: 3, [5]);"), "differs callee")
	want(t, "guessed", call(0x2100, five, "x9.one(); // indirect via: x9\n"), "honest callee-open")

	f := call(0x2400, five, "anything(5);")
	want(t, "nobody knows the name", f, "equal")
	if !f.NamesUnverified || !Combine([]Finding{{Verdict: Equal}, f}, 1, 1).NamesUnverified || call(0x2100, five, "one(5);").NamesUnverified {
		t.Errorf("names: %+v", f)
	}

	dispatch := func(body string) Finding {
		w := newWorld(t)
		w.call(0, 5)
		w.last().Target = machine.Target{Slot: 7, Indirect: true}
		return w.text(1, "", body+" return 1;")
	}
	want(t, "another selector", dispatch("dispatchCall(selector: 8, [5]);"), "differs selector")
	want(t, "the selector, whose targets nobody knows", dispatch("dispatchCall(selector: 7, [5]);"), "honest args")
	want(t, "a name for a selector", dispatch("one(5);"), "honest callee-open")
	want(t, "the selector with a wrong argument", dispatch("dispatchCall(selector: 7, [9]);"), "differs argument")

	// More or fewer calls.
	want(t, "none printed", call(0x2100, five, ""), "differs call-missing")
	want(t, "one more", call(0x2000, nil, "none(); none();"), "differs call-extra")
	want(t, "not reached", call(0x2100, five, "if (x9) { return 2; } one(5);"), "honest tainted-branch")
}

// Behind an operator that may be the wrong one for the machine's call, a difference proves
// nothing. Agreement does.
func TestDifferencesBehindAnUnsureCall(t *testing.T) {
	functions[0x3000] = struct {
		name string
		code []byte
	}{"_Mint.<", words(takeX1, takeX2, ret)}
	defer delete(functions, 0x3000)
	run := func(body string) Finding {
		w := newWorld(t).arg(0, 12).arg(1, 13)
		w.call(0x3000, 12, 13)
		w.last().Result = w.img.Bool(true)
		w.call(0x2000)
		return w.text(1, "dynamic arg0, dynamic arg1", "final a = arg0 < arg1; "+body)
	}
	want(t, "the only one", run("none(); none(); return 1;"), "differs call-extra")
	const rival = "if (a) { none(); } else { return arg0 < arg1 ? 1 : 2; } "
	want(t, "one of two", run(rival+"return 1;"), "equal")
	want(t, "one of two, a call too many", run(rival+"none(); return 1;"), "honest call-or-load")
	want(t, "one of two, another result", run(rival+"return 3;"), "honest call-or-load")

	// If each of them is a call of the machine, none can be the wrong one.
	both := func(calls int, body string) Finding {
		w := newWorld(t).arg(0, 12).arg(1, 13)
		for n := range calls {
			w.call(0x3000, 12+uint64(n), 13-uint64(n))
			w.last().Result = w.img.Bool(true)
		}
		return w.text(1, "dynamic arg0, dynamic arg1", "final a = arg0 < arg1; final b = arg1 < arg0; "+body+"return 1;")
	}
	want(t, "both", both(2, ""), "equal")
	want(t, "both, a call too many", both(2, "none(); "), "differs call-extra")
	want(t, "both, a call missing", both(3, ""), "differs call-missing")
	want(t, "one of them inline, a call too many", both(1, "none(); "), "honest call-or-load")
}

// Stores between two calls can be printed in any order, but not across a call, and not
// those to one address.
func TestStores(t *testing.T) {
	for _, c := range []struct {
		name   string
		body   string
		result string
	}{
		{"as they are", "arg0.side = 3; arg0.next = 4; one(1); arg0.side = 5; arg0.side = 6;", "equal"},
		{"independent ones swapped", "arg0.next = 4; arg0.side = 3; one(1); arg0.side = 5; arg0.side = 6;", "equal"},
		{"across a call", "arg0.side = 3; one(1); arg0.next = 4; arg0.side = 5; arg0.side = 6;", "differs store-missing"},
		{"two to one address swapped", "arg0.side = 3; arg0.next = 4; one(1); arg0.side = 6; arg0.side = 5;", "differs store-value"},
		{"one that a later one hides", "arg0.side = 3; arg0.next = 4; one(1); arg0.side = 6;", "differs store-value"},
		{"one missing", "arg0.side = 3; one(1); arg0.side = 5; arg0.side = 6;", "differs store-missing"},
		{"one too many", "arg0.side = 3; arg0.next = 4; one(1); arg0.side = 5; arg0.side = 6; arg0.next = 7;", "differs store-extra"},
		{"raw word", "arg0.side = 6; arg0.next = 4; one(1); arg0.side = 5; arg0.side = 6;", "differs smi-literal"},
		{"unknown value, wrong one behind it", "arg0.side = x9; arg0.next = 7; one(1); arg0.side = 5; arg0.side = 6;", "differs store-value"},
		{"unknown value", "arg0.side = x9; arg0.next = 4; one(1); arg0.side = 5; arg0.side = 6;", "honest store-open"},
	} {
		w := newWorld(t)
		p := w.object(3)
		w.arg(0, p)
		w.store(p+7, 4, smi(3))
		w.store(p+11, 4, smi(4))
		w.call(0x2100, 1)
		w.store(p+7, 4, smi(5))
		w.store(p+7, 4, smi(6))
		want(t, c.name, w.text(1, "dynamic arg0", c.body+" return 1;"), c.result)
	}

	// On the other side of a type test, which throws if it fails.
	tested := func(body string) Finding {
		w := newWorld(t)
		p := w.object(3)
		w.arg(0, p).arg(1, p)
		w.typeTest("DefaultTypeTest")
		w.last().Regs[0] = p
		w.store(p+7, 4, smi(3))
		return w.text(1, "dynamic arg0, dynamic arg1", body+" return 1;")
	}
	want(t, "in front of a type test", tested("arg0.side = 3; DefaultTypeTest(arg1);"), "honest store-order")
	want(t, "type test left out", tested("arg0.side = 3;"), "honest type-test")
	want(t, "type test left out, store wrong", tested("arg0.side = 4;"), "differs store-value")

	// Whether an element is tagged says the place where the elements start, or the class if it
	// is known, and not one that the vector assumes.
	array := uint32(snapshot.ProfileForVersion("3.13.0").CIDs.Array)
	for _, c := range []struct {
		name         string
		start        int64
		class        func(m *mem.Memory, p uint64)
		dart, asWord string
	}{
		{"nothing known", 0, func(*mem.Memory, uint64) {}, "honest smi-notation", "honest smi-notation"},
		{"elements of a list of objects", 16, func(*mem.Memory, uint64) {}, "equal", "differs smi-literal"},
		{"elements of typed data", 24, func(*mem.Memory, uint64) {}, "differs smi-literal", "equal"},
		{"a known class", 0, func(m *mem.Memory, p uint64) { m.SetClass(p, array) }, "equal", "differs smi-literal"},
		{"an assumed class", 0, func(m *mem.Memory, p uint64) { m.AssumeClass(p, array) }, "honest smi-notation", "honest smi-notation"},
	} {
		run := func(value string) Finding {
			w := newWorld(t)
			p := w.m.Pointer(3)
			c.class(w.m, p)
			w.arg(0, p)
			w.store(p+23, 4, smi(21))
			if c.start != 0 {
				w.tr.Elements = map[uint64][]machine.Elements{p: {{Start: c.start, Width: 4}}}
			}
			return Combine([]Finding{w.text(1, "dynamic arg0", "arg0.f23 = "+value+"; return 1;")}, 1, 1)
		}
		want(t, c.name+", the integer", run("21"), c.dart)
		want(t, c.name+", its word", run("42"), c.asWord)
	}

	// The run ends in a check between two stores.
	checked := func(body string) Finding {
		w := newWorld(t)
		p := w.object(3)
		w.arg(0, p)
		w.store(p+7, 4, smi(3))
		w.tr.Exit, w.tr.ExitStub = machine.Threw, "RangeErrorSharedWithoutFPURegs"
		return w.text(0, "dynamic arg0", body+" return 1;")
	}
	want(t, "store behind an implicit check", checked("arg0.side = 3; arg0.next = 4;"), "thin implicit-check")
	want(t, "wrong store in front of an implicit check", checked("arg0.side = 4; arg0.next = 4;"), "differs store-value")

	// An index that no program would have can lead from an old object among the new ones.
	wild := newWorld(t)
	old := wild.object(3)
	wild.arg(0, old).arg(1, facts.FreshBase-old+0x8001)
	want(t, "a wild index", wild.text(1, "dynamic arg0, int arg1", "*(arg0 + arg1) = 5; return 1;"), "honest store-open")

	// Two stores that overlap.
	w := newWorld(t)
	p := w.object(3)
	w.arg(0, p)
	w.store(p+7, 4, 6)
	w.store(p+9, 2, 1)
	if f := w.text(1, "dynamic arg0", "arg0.side = 3; return 1;"); f.Verdict == Equal {
		t.Errorf("overlapping stores: %+v", f)
	}
}

// R2: new objects are the same if what can be reached is, whatever the order.
func TestNewObjects(t *testing.T) {
	ct := snapshot.ProfileForVersion("3.13.0").CIDs
	// A Shape with a Rect in it.
	graph := func(body string) Finding {
		w := newWorld(t)
		w.loc.Tagged = Yes
		outer := w.alloc(classShape, -1)
		w.store(outer+7, 4, smi(3))
		inner := w.alloc(classRect, -1)
		w.store(inner+7, 4, smi(4))
		w.store(outer+11, 4, inner)
		return w.text(outer, "", body)
	}
	want(t, "the same", graph("final a = Shape(); a.f7 = 3; final b = Rect(); b.f7 = 4; a.f11 = b; return a;"), "equal")
	want(t, "in another order", graph("final b = Rect(); b.f7 = 4; final a = Shape(); a.f11 = b; a.f7 = 3; return a;"), "equal")
	want(t, "stored twice", graph("final a = Shape(); a.f7 = 9; a.f7 = 3; final b = Rect(); b.f7 = 4; a.f11 = b; return a;"), "equal")
	want(t, "a store dropped", graph("final a = Shape(); final b = Rect(); b.f7 = 4; a.f11 = b; return a;"), "differs object-slot")
	want(t, "an inner store dropped", graph("final a = Shape(); a.f7 = 3; final b = Rect(); a.f11 = b; return a;"), "differs object-slot")
	want(t, "a store too many", graph("final a = Shape(); a.f7 = 3; final b = Rect(); b.f7 = 4; b.f11 = 1; a.f11 = b; return a;"), "differs object-slot")
	want(t, "another class", graph("final a = Shape(); a.f7 = 3; final b = Shape(); b.f7 = 4; a.f11 = b; return a;"), "differs object-class")
	want(t, "the inner one returned", graph("final a = Shape(); a.f7 = 3; final b = Rect(); b.f7 = 4; a.f11 = b; return b;"), "differs object-class")
	want(t, "no class", graph("final a = AllocateObject(); a.f7 = 3; final b = Rect(); b.f7 = 4; a.f11 = b; return a;"), "honest object-open")
	want(t, "a new object for an old one", graph("final a = Shape(); a.f7 = 3; a.f11 = 4; return a;"), "differs object-slot")

	// One object in two places is not two objects.
	w := newWorld(t)
	w.loc.Tagged = Yes
	outer, inner := w.alloc(classShape, -1), w.alloc(classRect, -1)
	w.store(outer+7, 4, inner)
	w.store(outer+11, 4, inner)
	want(t, "shared", w.text(outer, "", "final a = Shape(); final b = Rect(); a.f7 = b; a.f11 = b; return a;"), "equal")
	want(t, "not shared", w.text(outer, "", "final a = Shape(); final b = Rect(); final c = Rect(); a.f7 = b; a.f11 = c; return a;"), "differs object")

	// What a call can see is compared as it is then.
	seen := func(body string) Finding {
		w := newWorld(t)
		a := w.alloc(classShape, -1)
		w.store(a+7, 4, smi(3))
		w.call(0x2100, a)
		w.store(a+7, 4, smi(4))
		return w.text(1, "", body)
	}
	want(t, "seen by a call", seen("final a = Shape(); a.f7 = 3; one(a); a.f7 = 4; return 1;"), "equal")
	want(t, "stored too early", seen("final a = Shape(); a.f7 = 4; one(a); return 1;"), "differs object-slot")
	want(t, "stored too late", seen("final a = Shape(); one(a); a.f7 = 3; a.f7 = 4; return 1;"), "differs object-slot")
	// Nobody sees what is thrown away.
	w = newWorld(t)
	w.store(w.alloc(classShape, -1)+7, 4, smi(3))
	want(t, "never seen", w.text(1, "", "return 1;"), "equal")

	// The type arguments that an allocation gets are not printed.
	bag := func(typeArgs uint64) Finding {
		w := newWorld(t)
		w.loc.Tagged = Yes
		a := w.alloc(classBag, -1)
		w.m.Store(a+7, 4, typeArgs, w.m.Epoch(), mem.Machine)
		return w.text(a, "", "return Bag();")
	}
	want(t, "without type arguments", bag(mem.Null), "equal")
	want(t, "with type arguments", bag(mem.HeapBase+0x5001), "honest object-open")

	// Lengths.
	list := func(made int64, body string) Finding {
		w := newWorld(t).arg(0, 5)
		array := w.alloc(int32(ct.Array), made)
		w.m.Store(array+11, 4, uint64(made)<<1, 0, mem.Machine)
		w.m.Set(w.img.PoolBase(), 8, w.m.Load(w.img.PoolBase(), 8, 0, mem.Machine))
		for n := range made {
			w.store(array+15+4*uint64(n), 4, []uint64{w.img.PoolWord(0), 10}[n])
		}
		w.call(0x2a00, array)
		return w.text(1, "int arg0", body+" return 1;")
	}
	want(t, "interpolation", list(2, `final s = "alpha$arg0";`), "equal")
	want(t, "wrong part", list(2, `final s = "beta$arg0";`), "differs object-slot")
	want(t, "a part too many", list(2, `final s = "alpha${arg0}x";`), "differs object-length")
	want(t, "unknown part", list(2, `final s = "alpha${x9}";`), "honest object-open")
	want(t, "unknown part next to a wrong one", list(2, `final s = "beta${x9}";`), "differs object-slot")
	// The machine has a constant string at that place, which joins the one in front of it.
	want(t, "unknown part that is a literal", list(1, `final s = "al${x9}";`), "honest object-open")
}

func TestExits(t *testing.T) {
	exit := func(kind machine.ExitKind, stub, body string) Finding {
		w := newWorld(t).arg(0, 5)
		w.call(0x2000)
		w.tr.Exit, w.tr.ExitStub = kind, stub
		return w.text(1, "dynamic arg0", "none(); "+body)
	}
	const implicit = "RangeErrorSharedWithoutFPURegs"
	want(t, "both return", exit(machine.Returned, "", "return 1;"), "equal")
	want(t, "an implicit check", exit(machine.Threw, implicit, "none(); return 1;"), "thin implicit-check")
	want(t, "what lies behind an implicit check", exit(machine.Threw, implicit, "return 2;"), "thin implicit-check")
	want(t, "the text throws, the machine returns", exit(machine.Returned, "", "Throw(arg0);"), "differs throw-extra")
	want(t, "the machine throws, the text returns", exit(machine.Threw, "Throw", "return 1;"), "differs throw-missing")
	want(t, "another error", exit(machine.Threw, "ArgumentErrorUnboxedInt64", "throw arg0;"), "differs thrown")
	want(t, "the text does not end", exit(machine.Returned, "", "while (true) { }"), "differs text-steps")
	want(t, "the machine does not end", exit(machine.Steps, "", "return 1;"), "thin machine-steps")
	want(t, "neither ends", exit(machine.Steps, "", "while (true) { }"), "thin machine-steps")
	want(t, "behind a call that does not return", exit(machine.Threw, "", "return 1;"), "honest no-return")
	want(t, "the machine has given up", exit(machine.Unmodelled, "", "return 1;"), "unmodelled")
	want(t, "a fault says nothing", exit(machine.Fault, "", "return 1;"), "fault")
	want(t, "no value for a result", exit(machine.Returned, "", "return;"), "differs result")

	// Both throw.
	w := newWorld(t)
	w.tr.Exit, w.tr.ExitStub = machine.Threw, "Throw"
	want(t, "the same object", w.text(w.img.PoolWord(0), "", `throw "alpha";`), "equal")
	want(t, "another object", w.text(w.img.PoolWord(1), "", `throw "alpha";`), "differs thrown")
	want(t, "an unknown object", w.text(w.img.PoolWord(1), "", `throw x9;`), "honest thrown-open")
	// The text prints a check of its own.
	w = newWorld(t).arg(0, 5)
	w.tr.Exit, w.tr.ExitStub = machine.Threw, "ArgumentErrorUnboxedInt64"
	want(t, "a printed check", w.text(0, "int arg0", "if (arg0 < 7) { ArgumentErrorUnboxedInt64(); } return 1;"), "equal")
	want(t, "with an operand", w.text(0, "int arg0", "if (arg0 < 7) { ArgumentErrorUnboxedInt64(99); } return 1;"), "honest thrown-open")
	w = newWorld(t)
	w.loc = ReturnLoc{Where: D0}
	w.tr.D0 = math.Float64bits(2.5)
	want(t, "a box", w.text(1, "", "return AllocateDouble()..f7 = 2.5;"), "equal")
	want(t, "a box with an operand", w.text(1, "", "return AllocateDouble(77)..f7 = 2.5;"), "honest tainted-store")
	w = newWorld(t)
	w.loc.Tagged = Yes
	made := w.alloc(int32(snapshot.ProfileForVersion("3.13.0").CIDs.Array), 2)
	want(t, "a list with an operand", w.text(made, "", "return AllocateArray(77);"), "honest object-open")

	// What the run did before it stopped counts in any case.
	w = newWorld(t)
	w.call(0x2100, 5)
	w.tr.Exit, w.tr.ExitStub = machine.Threw, implicit
	want(t, "wrong in front of an implicit check", w.text(0, "", "one(9); return 1;"), "differs argument")
}

// divisionError is what 3.13.0 calls when a divisor is zero: LDR X5, [X26, #1152], the
// runtime entry; LDR X30, [X26, #528]; BLR X30.
var divisionError = []uint32{0xf9424345, 0xf9410b5e, 0xd63f03c0}

// A run that ends in an implicit check has done all that the function does if the text
// prints that check. If it does not, what the machine did before it still has to be there.
func TestImplicitChecks(t *testing.T) {
	const (
		check   = "IntegerDivisionByZeroException"
		printed = "if (arg1 < 7) { IntegerDivisionByZeroException(); } "
	)
	thrower := newWorld(t, divisionError...)
	d, err := machine.Decode(thrower.img, thrower.fn)
	if err != nil {
		t.Fatal(err)
	}
	if i, _ := d.At(underTest + 8); i.Stub != check {
		t.Fatalf("the code calls %q", i.Stub)
	}
	// The machine stores a new Shape with 3 in it into an old object, if it is to.
	run := func(body string, stores bool, code ...uint32) Finding {
		w := newWorld(t, code...)
		p := w.object(3)
		w.arg(0, p).arg(1, 5)
		if stores {
			a := w.alloc(classShape, -1)
			w.store(a+7, 4, smi(3))
			w.store(p+11, 4, a)
		}
		w.tr.Exit, w.tr.ExitStub = machine.Threw, check
		return w.text(0, "dynamic arg0, int arg1", body+"return 1;")
	}
	want(t, "nothing happens", run(printed, false), "equal")
	want(t, "a store too many", run("arg0.side = 3; "+printed, false), "differs store-extra")
	want(t, "a call too many", run("none(); "+printed, false), "differs call-extra")
	want(t, "with operands", run("if (arg1 < 7) { IntegerDivisionByZeroException(99); } ", false), "honest thrown-open")
	object := func(value string) string {
		return "final a = Shape(); a.f7 = " + value + "; arg0.next = a; "
	}
	want(t, "a new object", run(object("3")+printed, true), "equal")
	want(t, "a new object with another content", run(object("4")+printed, true), "differs object-slot")

	// A second place in the code that ends in the same stub can be the one that has thrown.
	want(t, "one place", run("arg0.side = 3; "+printed, false, divisionError...), "differs store-extra")
	const skipThrow = 0xb4000081 // CBZ X1, +16
	twice := slices.Concat([]uint32{skipThrow}, divisionError, divisionError)
	want(t, "a store that another check can have stopped", run("arg0.side = 3; "+printed, false, twice...), "honest implicit-check")
	want(t, "a call that another check can have stopped", run("none(); "+printed, false, twice...), "honest implicit-check")
	want(t, "two places, and the same up to there", run(printed, false, twice...), "honest implicit-check")
	want(t, "two places, content stored again", run(object("3")+"a.f7 = 9; "+printed, true, twice...), "honest implicit-check")
	want(t, "two places, another content", run(object("4")+printed, true, twice...), "differs object-slot")
	// If the text prints both, it is one of them.
	const second = "if (arg1 > 100) { IntegerDivisionByZeroException(); } "
	want(t, "both printed", run(printed+second, false, twice...), "equal")
	want(t, "both printed, a store too many", run("arg0.side = 3; "+printed+second, false, twice...), "differs store-extra")
	want(t, "both printed, a call too many", run("none(); "+printed+second, false, twice...), "differs call-extra")
	want(t, "both printed, content stored again", run(object("3")+"a.f7 = 9; "+printed+second, true, twice...), "differs object-slot")
	want(t, "one printed three times", run("arg0.side = 3; "+printed+second+second, false, twice...), "honest implicit-check")
	if f := Combine([]Finding{run("arg0.side = 3; "+printed, false, twice...), {Verdict: Equal}}, 1, 1); f.Verdict != Honest {
		t.Errorf("next to a vector that is equal: %+v", f)
	}

	// Printed, but the text does not end there.
	const elsewhere = "if (arg1 > 7) { IntegerDivisionByZeroException(); } "
	want(t, "under a wrong condition", run(elsewhere, false), "differs throw-missing")
	want(t, "under a wrong condition, a call behind it", run(elsewhere+"none(); ", false), "differs throw-missing")
	want(t, "one of two places, and not reached", run(elsewhere, false, twice...), "honest implicit-check")
	want(t, "one of two places, and not reached in front of a call", run(elsewhere+"none(); ", false, twice...), "honest implicit-check")
	want(t, "both places, and none reached", run(elsewhere+elsewhere, false, twice...), "differs throw-missing")
	want(t, "under an unknown condition", run("if (x9) { IntegerDivisionByZeroException(); } ", false), "honest tainted-branch")
	// It ends there too if the shift throws, which the text does not decide.
	shift := func(body string) Finding {
		w := newWorld(t)
		w.arg(0, 42)
		w.tr.Exit, w.tr.ExitStub = machine.Threw, "ArgumentErrorUnboxedInt64"
		return w.text(0, "dynamic arg0", "if (arg0 == 1) { ArgumentErrorUnboxedInt64(); } "+body)
	}
	want(t, "a shift by -10 or by 11", shift("return 9 >> 32 - arg0;"), "honest implicit-check")
	want(t, "a shift by an unknown number", shift("return 9 >> x9;"), "honest implicit-check")
	want(t, "a shift by 22 or 43", shift("return 9 >> 64 - arg0;"), "differs throw-missing")
	want(t, "a division", shift("return 9 ~/ x9;"), "differs throw-missing")
	want(t, "another check instead", run(elsewhere+"RangeErrorSharedWithoutFPURegs(); ", false), "differs thrown")

	// Not printed.
	want(t, "another check, printed", run("RangeErrorSharedWithoutFPURegs(); ", false), "thin implicit-check")
	want(t, "not printed", run(object("3")+"arg0.side = 5; ", true), "thin implicit-check")
	want(t, "not printed, another content", run(object("4"), true), "differs object-slot")
	want(t, "not printed, content missing", run("final a = Shape(); arg0.next = a; ", true), "differs object-slot")
	want(t, "not printed, stored again behind it", run(object("3")+"a.f7 = 9; a.f11 = 1; ", true), "thin implicit-check")
	want(t, "not printed, unknown content", run(object("x9"), true), "honest object-open")
}

// The callers say where the result is; without them only a value that is in neither place
// is wrong (R3).
func TestResultPlaces(t *testing.T) {
	at := func(loc ReturnLoc, x0, x1 uint64, d0 float64, body string) Finding {
		w := newWorld(t)
		w.loc = loc
		w.tr.X1, w.tr.D0 = x1, math.Float64bits(d0)
		return w.text(x0, "", body)
	}
	nowhere, pair := ReturnLoc{}, ReturnLoc{Where: Pair, Tagged: Yes}
	want(t, "D0", at(ReturnLoc{Where: D0}, 9, 0, 2.5, "return 2.5;"), "equal")
	want(t, "D0, wrong", at(ReturnLoc{Where: D0}, 9, 0, 2.5, "return 9;"), "differs result")
	want(t, "unknown, in X0", at(nowhere, 9, 0, 2.5, "return 9;"), "honest return-location")
	want(t, "unknown, in D0", at(nowhere, 9, 0, 2.5, "return 2.5;"), "honest return-location")
	want(t, "unknown, in neither", at(nowhere, 9, 0, 2.5, "return 3.5;"), "differs result")
	want(t, "pair", at(pair, smi(3), smi(4), 0, "return (3, 4);"), "honest record-shape")
	want(t, "pair, second wrong", at(pair, smi(3), smi(4), 0, "return (3, 5);"), "differs result")
	want(t, "pair, second wrong behind an unknown", at(pair, smi(3), smi(4), 0, "return (x9, 5);"), "differs result")
	want(t, "one value for a pair", at(pair, smi(3), smi(4), 0, "return 3;"), "differs result-kind")
	want(t, "a pair that nobody takes", at(ReturnLoc{Where: X0, Tagged: Yes}, smi(3), smi(4), 0, "return (3, 4);"), "honest return-location")
}

func TestCombine(t *testing.T) {
	order := []Verdict{Differs, Unmodelled, Unreadable, Honest, Thin, Equal}
	for i, a := range order {
		for j, b := range order {
			best := order[min(i, j)]
			if min(i, j) == 4 && max(i, j) == 5 {
				best = Equal // some runs ended early, others did not
			}
			if f := Combine([]Finding{{Verdict: a}, {Verdict: b, Vector: 1}}, 3, 3); f.Verdict != best {
				t.Errorf("%s and %s give %s", a, b, f.Verdict)
			}
		}
		// Too few blocks only take away from equal.
		covered := a
		if a == Equal {
			covered = Thin
		}
		if f := Combine([]Finding{{Verdict: a}}, 2, 3); f.Verdict != covered || a == Equal && f.Reason != "coverage" {
			t.Errorf("%s with 2 of 3 blocks gives %s %s", a, f.Verdict, f.Reason)
		}
	}
	first := Combine([]Finding{{Verdict: Equal}, {Verdict: Differs, Reason: "a", Vector: 1}, {Verdict: Differs, Reason: "b", Vector: 2}}, 1, 1)
	if first.Reason != "a" || first.Vector != 1 {
		t.Errorf("the first of a kind decides: %+v", first)
	}
	fault := Finding{Reason: "fault", Detail: "0x10 reads 0x7 through 0x0"}
	want(t, "a fault next to equal", Combine([]Finding{fault, {Verdict: Equal}}, 1, 1), "equal")
	if f := Combine([]Finding{fault, fault}, 1, 1); f.Verdict != Unmodelled || f.Reason != "no-input" || f.Detail != fault.Detail {
		t.Errorf("only faults: %+v", f)
	}
	want(t, "no vector at all", Combine(nil, 0, 1), "unmodelled no-input")
}

func TestReturnOf(t *testing.T) {
	const caller, second = 0x3000, 0x3100
	for _, c := range []struct {
		name    string
		fn      string
		code    []uint32
		callers map[uint64][]uint32
		loc     ReturnLoc
	}{
		{"only X0 is written", "f", []uint32{takeX1}, nil, ReturnLoc{X0, Unknown}},
		{"an odd constant", "f", []uint32{oneInX0}, nil, ReturnLoc{X0, No}},
		{"only D0 is written", "f", []uint32{setD0}, nil, ReturnLoc{Where: D0}},
		{"both, and nobody calls", "f", []uint32{takeX1, setD0}, nil, ReturnLoc{}},
		{"both, the caller reads X0", "f", []uint32{takeX1, setD0}, map[uint64][]uint32{caller: {bl(caller, underTest), untagX0, ret}}, ReturnLoc{X0, Yes}},
		{"both, the caller reads D0", "f", []uint32{takeX1, setD0}, map[uint64][]uint32{caller: {bl(caller, underTest), takeD0, ret}}, ReturnLoc{Where: D0}},
		{"the caller hands it on", "f", []uint32{takeX1, setD0},
			map[uint64][]uint32{caller: {bl(caller, underTest), ret}, second: {bl(second, caller), takeD0, ret}}, ReturnLoc{Where: D0}},
		{"a caller ignores it", "f", []uint32{takeX1, setD0}, map[uint64][]uint32{caller: {bl(caller, underTest), oneInX0, ret}}, ReturnLoc{}},
		{"callers contradict each other", "f", []uint32{takeX1, setD0},
			map[uint64][]uint32{caller: {bl(caller, underTest), useX0, ret}, second: {bl(second, underTest), takeD0, ret}}, ReturnLoc{}},
		{"a record", "f", []uint32{takeX1}, map[uint64][]uint32{caller: {bl(caller, underTest), useBoth, ret}}, ReturnLoc{Pair, Yes}},
		{"a closure", "f.<anonymous closure>", []uint32{takeX1, setD0}, nil, ReturnLoc{X0, Yes}},
		{"a forwarder", "A.dyn:f", []uint32{takeX1, setD0}, nil, ReturnLoc{X0, Yes}},
	} {
		for va, code := range c.callers {
			functions[va] = struct {
				name string
				code []byte
			}{"caller", words(code...)}
		}
		img := image(c.fn, words(append(slices.Clone(c.code), ret)...))
		fn, _ := img.Func(underTest)
		if loc := ReturnOf(img, fn); loc != c.loc {
			t.Errorf("%s: %+v, want %+v", c.name, loc, c.loc)
		}
		delete(functions, caller)
		delete(functions, second)
	}
}
