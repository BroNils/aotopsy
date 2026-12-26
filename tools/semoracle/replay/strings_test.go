package replay

import (
	"fmt"
	"slices"
	"testing"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/text"
)

// latentString is a world whose first argument points at a string with the given code units.
// known says that its class is, else the code only goes to its elements with an index.
func latentString(t *testing.T, class, width int, known bool, units ...uint64) (*world, uint64) {
	w := newWorld(t)
	p := w.m.Pointer(6)
	w.arg(0, p)
	if known {
		w.m.SetClass(p, uint32(class))
		w.reads(p-1, 8, false)
	}
	w.indexes(p, 16, width, false)
	for n, u := range units {
		w.m.Set(p+15+uint64(n*width), width, u)
		w.reads(p+15+uint64(n*width), width, false)
	}
	return w, p
}

// An index on a String gives a String of one character, and codeUnitAt the number of it.
func TestIndexOnAString(t *testing.T) {
	ct := cids("3.13.0")
	literal := func() *world { return newWorld(t).arg(0, 4) }
	for body, s := range map[string]string{
		`return "backward"[0];`:                         `returned "b"`,
		`return "backward"[arg0] == "w";`:               "returned bool true",
		`return "backward"[arg0] == 119;`:               "returned bool false",
		`return "backward"[arg0] + 1;`:                  "returned tainted no number for +",
		`return "backward"[8];`:                         "returned tainted index out of range",
		`return "backward"[-1];`:                        "returned tainted index out of range",
		`return "backward"[arg0][0];`:                   `returned "w"`,
		`return "backward"[arg0].codeUnitAt(0);`:        "returned 119",
		`return "backward".codeUnitAt(arg0);`:           "returned 119",
		`return "backward".codeUnitAt(arg0) + 1;`:       "returned 120",
		`return "forward".codeUnitAt(arg0);`:            "returned tainted string identity", // not in the pool
		`return "backward".codeUnitAt(arg0, 1);`:        "",
		`return arg0 == 4 ? "alpha".codeUnitAt(0) : 0;`: "returned 97",
	} {
		o := literal().run("int arg0", body)
		if s == "" {
			if len(o.Effects) != 1 || o.Effects[0].Callee != "codeUnitAt" {
				t.Errorf("%s: %v, want a call", body, o)
			}
			continue
		}
		if o.String() != s {
			t.Errorf("%s: %v, want %s", body, o, s)
		}
	}

	for _, c := range []struct {
		name         string
		class, width int
		units        []uint64
		first        string // printed
	}{
		{"one byte", ct.OneByteString, 1, []uint64{'x', 0xe9}, `"x"`},
		{"two bytes", ct.TwoByteString, 2, []uint64{0x3c0, 'x'}, `"π"`},
	} {
		w, _ := latentString(t, c.class, c.width, true, c.units...)
		want(t, w.run("dynamic arg0", "return arg0[0];"), "returned "+c.first)
		w, _ = latentString(t, c.class, c.width, true, c.units...)
		if o := w.run("dynamic arg0", "return arg0.codeUnitAt(1);"); o.Ret.Kind != Int || o.Ret.Bits != c.units[1] || len(o.Effects) != 0 {
			t.Errorf("%s: %v", c.name, o)
		}

		// Only the code says that it is a string: the class decides what the index gives, and
		// nobody knows it for certain. codeUnitAt says itself that it is one.
		w, _ = latentString(t, c.class, c.width, false, c.units...)
		want(t, w.run("dynamic arg0", "return arg0[0];"), "returned tainted string-element")
		w, _ = latentString(t, c.class, c.width, false, c.units...)
		if o := w.run("dynamic arg0", "return arg0.codeUnitAt(1);"); o.Ret.Kind != Int || o.Ret.Bits != c.units[1] || len(o.Effects) != 0 {
			t.Errorf("%s without a class: %v", c.name, o)
		}
	}
	// Half a surrogate pair is no character that a Go string can hold.
	w, _ := latentString(t, ct.TwoByteString, 2, true, 0xd800)
	want(t, w.run("dynamic arg0", "return arg0[0];"), "returned tainted string-content")

	// What has other elements has no code units, so this is a call that the code does not make.
	w = newWorld(t)
	p := w.m.Pointer(6)
	w.arg(0, p).indexes(p, 24, 1, false)
	w.reads(p+23, 1, false)
	if o := w.run("dynamic arg0", "return arg0.codeUnitAt(0);"); len(o.Effects) != 1 {
		t.Errorf("codeUnitAt on bytes: %v", o)
	}
}

// Where the code calls the method, that is what the text says.
func TestStringMethodsAreCalls(t *testing.T) {
	w := newWorld(t)
	r := w.calls(0x2400, w.img.PoolWord(0), 4) // _StringBase.[]
	o := w.run("", `return "backward"[2];`)
	if len(o.Effects) != 1 || o.Effects[0].Callee != "[]" || o.Ret.Bits != r {
		t.Errorf("%v, want the call of _StringBase.[]", o)
	}

	w = newWorld(t)
	r = w.calls(0x2c00, w.img.PoolWord(0), 4) // _OneByteString.codeUnitAt
	for _, body := range []string{`return "backward".codeUnitAt(2);`, `return "backward".codeUnitAt(3);`} {
		if o := w.run("", body); len(o.Effects) != 1 || o.Effects[0].Callee != "codeUnitAt" || o.Ret.Bits != r {
			t.Errorf("%s: %v, want the call of _OneByteString.codeUnitAt", body, o)
		}
	}

	// The code has thrown in the range check in front of the load, so nothing is known, and
	// the text makes no call that the code does not.
	w, _ = latentString(t, 0, 1, false)
	w.tr.Elements = nil
	w.tr.Exit, w.tr.ExitStub = machine.Threw, "RangeErrorSharedWithoutFPURegs"
	want(t, w.run("dynamic arg0", "return arg0.codeUnitAt(9);"), "returned tainted element-layout")
}

// Where the code makes no call, a string of one character comes out of the VM's table.
func TestStringFromCharCode(t *testing.T) {
	for body, s := range map[string]string{
		"return String.fromCharCode(arg0);":       `returned "a"`,
		"return String.fromCharCode(0x3c0);":      `returned "π"`,
		"return String.fromCharCode(0xdc00);":     "returned tainted string-content",
		"return String.fromCharCode(0x110000);":   "returned tainted string-content",
		"return String.fromCharCode(nobody);":     "returned tainted unknown name nobody",
		"return new String.fromCharCode(arg0);":   `returned "a"`,
		"return String.fromCharCode(arg0, arg0);": "",
	} {
		o := newWorld(t).arg(0, 97).run("int arg0", body)
		if s == "" {
			if len(o.Effects) != 1 {
				t.Errorf("%s: %v, want a call", body, o)
			}
			continue
		}
		want(t, o, s)
	}
	w := newWorld(t).arg(0, 97)
	w.calls(0x2c40, w.img.Null(), 97)
	if o := w.run("int arg0", "return String.fromCharCode(null, arg0);"); len(o.Effects) != 1 {
		t.Errorf("%v, want the call", o)
	}
}

// A list of narrow numbers keeps only the lower bits of what is stored into it.
func TestElementsAreNarrow(t *testing.T) {
	ct := cids("3.13.0")
	kind := func(n int) int { return ct.TypedDataInt8ArrayCid + n*ct.TypedDataCidStride }
	for _, c := range []struct {
		name  string
		class int
		width int
		fp    bool
		value string
		want  string
	}{
		{"Int8List", kind(0), 1, false, "300", "44"},
		{"Int8List", kind(0), 1, false, "200", "-56"},
		{"Uint8List", kind(1), 1, false, "300", "44"},
		{"Uint8List", kind(1), 1, false, "-1", "255"},
		{"Uint8List", kind(1), 1, false, "7", "7"},
		{"Uint8ClampedList", kind(2), 1, false, "300", "255"},
		{"Uint8ClampedList", kind(2), 1, false, "-3", "0"},
		{"Uint16List", kind(4), 2, false, "65536 + 5", "5"},
		{"Int32List", kind(5), 4, false, "1 << 31", "-2147483648"},
		{"Int64List", kind(7), 8, false, "1 << 40", "1099511627776"},
		{"Float32List", kind(9), 4, true, "0.1", "0.10000000149011612"},
		{"Float64List", kind(10), 8, true, "0.1", "0.1"},
	} {
		w := newWorld(t)
		p := w.m.Pointer(6)
		w.arg(0, p)
		w.m.SetClass(p, uint32(c.class))
		w.reads(p-1, 8, false)
		w.stores(p+23, c.width, 0)
		if o := w.run("dynamic arg0", "arg0[0] = "+c.value+"; return arg0[0];"); o.Ret.String() != c.want {
			t.Errorf("%s with %s: %v, want %s", c.name, c.value, o.Ret, c.want)
		}
	}

	// Nor does the class of the list have to be known, if the instruction says the sign.
	w := newWorld(t)
	p := w.m.Pointer(6)
	w.arg(0, p).indexes(p, 24, 1, false)
	w.stores(p+23, 1, 0)
	want(t, w.run("dynamic arg0", "arg0[0] = 300; return arg0[0] + 1;"), fmt.Sprintf("(ref %#x)+23 = 300; returned 45", p))

	// A new list is no different.
	for stub, want := range map[string]string{"AllocateUint8Array": "44", "AllocateInt8Array": "44", "AllocateUint8ClampedArray": "255"} {
		w := newWorld(t)
		if o := w.run("", "final t1 = "+stub+"(); t1[2] = 300; return t1[2];"); o.Ret.String() != want {
			t.Errorf("%s: %v, want %s", stub, o.Ret, want)
		}
	}
}

// `a == b` calls a method that the class of a can define. Where the code compares the two
// pointers instead, that is identical(a, b), and nobody knows whether it is the same. But there
// are always two objects that are not equal, so the text goes on with that.
func TestEqualityOfObjects(t *testing.T) {
	open := "returned bool false"
	for body, s := range map[string]string{
		"return arg0 == arg1;":                                open,
		"return arg0 != arg1;":                                "returned bool true",
		"return arg0 == arg0;":                                "returned bool true",
		"return identical(arg0, arg1);":                       "returned bool false",
		"return arg0 == null;":                                "returned bool false",
		"return arg0 == true;":                                "returned bool false",
		"return arg0 == 5;":                                   "returned bool false",
		`return arg0 == "alpha";`:                             open,
		`return "alpha" == arg0;`:                             open,
		`return identical(arg0, "alpha");`:                    "returned bool false",
		`return arg2 == "alpha";`:                             "returned bool true",
		`return arg2 == "backward";`:                          "returned bool false", // both are constants
		`switch (arg0) { case "alpha": return 1; } return 2;`: "returned 2",
	} {
		w := newWorld(t)
		w.arg(0, w.m.Pointer(6)).arg(1, w.m.Pointer(7)).arg(2, w.img.PoolWord(1))
		want(t, w.run("dynamic arg0, dynamic arg1, dynamic arg2", body), s)
	}
	for body, s := range map[string]string{
		"final t1 = Rect(); return t1 == t1;":            "new 1 = Rect; returned bool true",
		"final t1 = Rect(); return t1 == arg0;":          "new 1 = Rect; " + open,
		"final t1 = Rect(); return identical(t1, arg0);": "new 1 = Rect; returned bool false",
		"final t1 = Rect(); return t1 == null;":          "new 1 = Rect; returned bool false",
	} {
		w := newWorld(t)
		want(t, w.arg(0, w.m.Pointer(6)).run("dynamic arg0", body), s)
	}
}

// The outcome says from where on the text rests on what the class of an object says is equal.
func TestObjectsFrom(t *testing.T) {
	for body, from := range map[string]int{
		"g(1); return arg0 == arg1;":                  1,
		"g(1); if (arg0 == arg1) { h(2); } return 0;": 1,
		"g(1); return arg0 == arg0;":                  1, // the class can say no
		"g(1); return identical(arg0, arg1);":         -1,
		"g(1); return arg0 == null;":                  -1,
		"g(1); return nobody && arg0 == arg1;":        1,  // false, whatever nobody is
		"g(1); return nobody && arg0 != arg1;":        -1, // nothing comes of it
		"return arg0 == arg1 && g(1) == 2;":           0,
		`g(1); g(2); return arg0 == "alpha" ? 1 : 0;`: 2,
		"g(1); return arg0 != arg1 && arg0 != 5;":     1,
	} {
		w := newWorld(t)
		o := w.arg(0, w.m.Pointer(6)).arg(1, w.m.Pointer(7)).run("dynamic arg0, dynamic arg1", body)
		if o.ObjectsFrom != from {
			t.Errorf("%s: from %d, want %d", body, o.ObjectsFrom, from)
		}
	}
	// Dart says what is equal to a number.
	for class, isFP := range map[int]bool{cids("3.13.0").Mint: false, cids("3.13.0").Double: true} {
		w := newWorld(t)
		p := w.m.Pointer(6)
		w.m.SetClass(p, uint32(class))
		w.m.Set(p+7, 8, 0x4014000000000000)
		w.reads(p+7, 8, isFP)
		if o := w.arg(0, p).run("dynamic arg0", "return arg0 == arg0;"); o.ObjectsFrom != -1 {
			t.Errorf("class %d: from %d", class, o.ObjectsFrom)
		}
	}
}

// Others are all the other ways in which the open comparisons can come out, each of them once,
// and none knows what an earlier one has stored.
func TestOthers(t *testing.T) {
	for body, s := range map[string][]string{
		"return arg0 == arg1 ? 4 : 3;":          {"returned 3", "returned 4"},
		"return arg0 != arg1 ? 4 : 3;":          {"returned 4", "returned 3"},
		"return identical(arg0, arg1) ? 4 : 3;": {"returned 3"},
		// The second is only asked if the first is false.
		"return arg0 == arg1 ? 4 : (arg0 == arg2 ? 5 : 3);":                 {"returned 3", "returned 5", "returned 4"},
		"return (arg0 == arg1 ? 4 : 0) + (arg0 == arg2 ? 1 : 0);":           {"returned 0", "returned 1", "returned 4", "returned 5"},
		"return nobody && arg0 != arg1;":                                    {"returned tainted unknown name nobody"}, // open as it is
		"var n = 0; while (n < 3 && arg0 != arg1) { n = n + 1; } return n;": {"returned 3", "returned 2", "returned 1", "returned 0"},
		"if (arg0 != arg1) { arg2.f7 = 5; } return arg2.f7;":                {"(ref 0x110008001)+7 = 5; returned 5|10", "returned 6|3"},
	} {
		w := newWorld(t)
		w.arg(0, w.m.Pointer(6)).arg(1, w.m.Pointer(7)).arg(2, w.m.Pointer(8))
		w.m.Set(w.m.Pointer(8)+7, 4, 6)
		w.reads(w.m.Pointer(8)+7, 4, false)
		w.tr.Loads = w.m.Accesses()
		fn, err := text.Parse("dynamic f(dynamic arg0, dynamic arg1, dynamic arg2) {\n" + body + "\n}\n")
		if err != nil {
			t.Fatal(err)
		}
		first := Run(fn, w.tr, w.m, w.img, w.in, 0)
		got := []string{first.String()}
		for o := range Others(first, fn, w.tr, w.m, w.img, w.in, 0) {
			got = append(got, o.String())
		}
		if !slices.Equal(got, s) {
			t.Errorf("%s: %q, want %q", body, got, s)
		}
	}
}

// The fields of a record lie in the order of their names, behind those without one.
func TestRecords(t *testing.T) {
	for body, s := range map[string]string{
		"return (1, 2);":                             "returned 1, 2",
		"return (x: 1, y: 2);":                       "returned 1, 2",
		"return (y: g(5), x: h(6));":                 "g[5]; h[6]; returned second, first",
		"return (x: 1, 2);":                          "returned 2, 1",
		"return (1, 2, x: 3);":                       "returned tainted record",
		"final t1 = (y: 1, x: 2); return t1.x;":      "returned 2",
		"final t1 = (y: 1, x: 2); return t1.$1;":     "returned tainted field $1",
		"final t1 = (7, x: 2); return t1.$1 + t1.x;": "returned 9",
	} {
		w := newWorld(t)
		if body == "return (y: g(5), x: h(6));" {
			first, second := w.calls(0x2000, 5), w.calls(0x2100, 6)
			o := w.run("", body)
			if !o.Pair || o.Ret.Bits != second || o.Ret2.Bits != first || len(o.Effects) != 2 || o.Effects[0].Callee != "g" {
				t.Errorf("%s: %v", body, o)
			}
			continue
		}
		want(t, w.run("", body), s)
	}
}

// Nothing of a program is equal to the VM's sentinel, however the text gets at it.
func TestEqualityWithTheSentinel(t *testing.T) {
	for _, body := range []string{"return arg0 == THR.object_sentinel;", "final t1 = THR.object_sentinel; return t1 == arg0;"} {
		w := newWorld(t)
		off, ok := (&replayer{img: w.img}).threadField("object_sentinel")
		if !ok {
			t.Fatal("no field object_sentinel")
		}
		w.reads(w.img.ThrBase()+uint64(off), 8, false)
		want(t, w.arg(0, w.m.Pointer(6)).run("dynamic arg0", body), "returned bool false")
	}
}

// A selector behind `?.` is not evaluated if the null-aware one has found null.
func TestNullAwareChains(t *testing.T) {
	for body, s := range map[string]string{
		"return arg0?.f7;":                   "returned null",
		"return arg0?.f7.f11;":               "returned null",
		"return arg0?.f7[g()];":              "returned null",
		"return arg0?.f7.foo(g());":          "returned null",
		"return arg0?.foo(g()).bar().x;":     "returned null",
		"return arg0?.f7(g());":              "returned null",
		"return arg0?.f7.f11 == null;":       "returned bool true",
		"arg0?.f7 = g(); return 1;":          "returned 1",
		"arg0?.f7.f11 = g(); return 1;":      "returned 1",
		"return (arg0?.f7 == null) ? 5 : 6;": "returned 5",
	} {
		o := newWorld(t).arg(0, mem.Null).run("dynamic arg0", body)
		if o.String() != s {
			t.Errorf("%s: %v, want %s", body, o, s)
		}
	}
	// With an object the whole chain is.
	w := newWorld(t)
	p := w.m.Pointer(6)
	o := w.arg(0, p).run("dynamic arg0", "return arg0?.foo(g()).bar();")
	if len(o.Effects) != 3 {
		t.Errorf("%v, want three calls", o)
	}
}

// What a block declares is gone behind it.
func TestVariablesOfABlock(t *testing.T) {
	for body, s := range map[string]string{
		"var x = 1; if (arg0 == 4) { var x = 2; g(x); } return x;":                           "g[2]; returned 1",
		"var x = 1; if (arg0 == 4) { x = 2; } return x;":                                     "returned 2",
		"if (arg0 == 4) { final x = 2; } return x;":                                          "returned tainted out of scope",
		"var n = 0; while (true) { var x = n; n = n + 1; if (x == 2) { break; } } return x;": "returned tainted out of scope",
		"if (arg0 == 4) { phi_b1_x0 = 2; } return phi_b1_x0;":                                "returned 2",
		"if (arg0 == 4) { var x = 1; if (true) { x = 3; } return x; }":                       "returned 3",
	} {
		want(t, newWorld(t).arg(0, 4).run("int arg0", body), s)
	}
}

// Nobody knows which argument a printed name or a type argument is.
func TestNamedArguments(t *testing.T) {
	w := newWorld(t)
	w.calls(0x2000, 1, 2)
	o := w.run("", "g(1, b: 2);")
	if a := o.Effects[0].Args; len(a) != 2 || a[0].Bits != 1 || a[1].Kind != Tainted || a[1].Why != "named argument" {
		t.Errorf("%v", o)
	}
	w = newWorld(t)
	w.calls(0x2000, 1)
	o = w.run("", "g<int>(1);")
	if a := o.Effects[0].Args; len(a) != 2 || a[0].Kind != Tainted || a[1].Bits != 1 {
		t.Errorf("%v", o)
	}
}

// An integer that does not fit a Smi is none.
func TestTypesOfIntegers(t *testing.T) {
	for body, s := range map[string]string{
		"return 1 << 40 is int;":   "returned bool true",
		"return 1 << 40 is _Smi;":  "returned bool false",
		"return 1 << 40 is _Mint;": "returned bool true",
		"return 7 is _Smi;":        "returned bool true",
		"return 7 is _Mint;":       "returned bool false",
	} {
		want(t, newWorld(t).run("", body), s)
	}
}
