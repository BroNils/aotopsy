package replay

import (
	"fmt"
	"strings"
	"testing"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
)

// A String is compared by the == of a String, and the compiler calls that of either side.
func TestEqualityWithAStringIsACall(t *testing.T) {
	for _, body := range []string{
		`return arg0 == "alpha" ? 1 : 0;`, `return "alpha" == arg0 ? 1 : 0;`, `return arg0 != "alpha" ? 0 : 1;`,
		`switch (arg0) { case "alpha": return 1; } return 0;`, `if (arg0 == "alpha") { return 1; } return 0;`,
	} {
		for _, constantFirst := range []bool{true, false} {
			for _, result := range []bool{true, false} {
				w := newWorld(t)
				p, alpha := w.m.Pointer(6), w.img.PoolWord(1)
				if constantFirst {
					w.calls(0x2600, alpha, p)
				} else {
					w.calls(0x2600, p, alpha)
				}
				w.tr.Events[0].Result = w.img.Bool(result)
				o := w.arg(0, p).run("dynamic arg0", body)
				if len(o.Effects) != 1 || o.Effects[0].Callee != "==" || o.Ret.Bits != map[bool]uint64{true: 1, false: 0}[result] || o.ObjectsFrom != -1 {
					t.Errorf("%s, the constant first %v, %v: %v", body, constantFirst, result, o)
				}
			}
		}
	}
	// Another String, or another object, is not this call.
	for _, args := range [][2]string{{"backward", "arg0"}, {"alpha", "arg1"}} {
		w := newWorld(t)
		p, other := w.m.Pointer(6), w.m.Pointer(7)
		word := map[string]uint64{"backward": w.img.PoolWord(0), "alpha": w.img.PoolWord(1), "arg0": p, "arg1": other}
		w.calls(0x2600, word[args[0]], word[args[1]])
		if o := w.arg(0, p).arg(1, other).run("dynamic arg0, dynamic arg1", `return arg0 == "alpha" ? 1 : 0;`); len(o.Effects) != 0 {
			t.Errorf("%v: %v", args, o)
		}
	}
}

// A field, or a static, whose initializer the code runs first is what that gives.
func TestReadsOfLateFields(t *testing.T) {
	initializes := func(w *world, stub string, object uint64) uint64 {
		r := w.calls(0x9000)
		e := &w.tr.Events[len(w.tr.Events)-1]
		e.Target.Stub, e.Regs[1] = stub, object
		return r
	}
	sentinel := func(w *world) uint64 {
		off, _ := (&replayer{img: w.img}).threadField("object_sentinel")
		return w.m.Load(w.img.ThrBase()+uint64(off), 8, 0, mem.Machine)
	}
	object := func(knownClass, isInitialized bool) (*world, uint64) {
		w := newWorld(t)
		p := w.m.Pointer(6)
		if knownClass {
			w.m.SetClass(p, classShape)
		}
		if !isInitialized {
			w.m.Set(p+7, 4, sentinel(w))
		}
		w.reads(p+7, 4, false)
		return w.arg(0, p), p
	}

	w, p := object(true, false)
	r := initializes(w, "InitLateFinalInstanceField", p)
	if o := w.run("dynamic arg0", "return arg0.side;"); len(o.Effects) != 1 || o.Ret.Bits != r || o.Ret.Kind == Tainted {
		t.Errorf("a late field: %v, want the result of the initializer %#x", o, r)
	}
	// Of an object of a class that nobody knows it is some field, and the call still belongs to it.
	w, p = object(false, false)
	initializes(w, "InitLateFinalInstanceField", p)
	if o := w.run("dynamic arg0", "return arg0.side;"); len(o.Effects) != 1 || o.Ret.Kind != Tainted {
		t.Errorf("a late field of an unknown class: %v", o)
	}
	// The call for another object is none of this one.
	w, _ = object(true, false)
	initializes(w, "InitLateFinalInstanceField", w.m.Pointer(9))
	if o := w.run("dynamic arg0", "return arg0.side;"); len(o.Effects) != 0 {
		t.Errorf("the initializer of another object: %v", o)
	}
	// Nor does a field with a value call anything.
	w, p = object(true, true)
	initializes(w, "InitLateFinalInstanceField", p)
	if o := w.run("dynamic arg0", "return arg0.side;"); len(o.Effects) != 0 {
		t.Errorf("a field with a value: %v", o)
	}
	// A text that prints the call itself reads the field and nothing else.
	w, p = object(true, false)
	off, _ := (&replayer{img: w.img}).threadField("object_sentinel")
	w.reads(w.img.ThrBase()+uint64(off), 8, false)
	r = initializes(w, "InitLateFinalInstanceField", p)
	o := w.run("dynamic arg0", "if (arg0.side != THR.object_sentinel) { return arg0.side; } return InitLateFinalInstanceField();")
	if len(o.Effects) != 1 || o.Effects[0].Callee != "InitLateFinalInstanceField" || o.Ret.Bits != r || o.Exit != machine.Returned {
		t.Errorf("a printed initializer: %v", o)
	}
}

// Map.[] of the VM's maps is contained as a lookup and a comparison (SDK @3.13.0
// sdk/lib/_internal/vm_shared/lib/compact_hash.dart:670-700). The lookup belongs to `m[k]`, and
// what the rest makes of it is open.
func TestLookupInAMap(t *testing.T) {
	for body, calls := range map[string]int{
		"return arg0[arg1];":                       1,
		"return arg0[arg1] ?? -1;":                 1,
		"return arg1[arg0];":                       0,
		"_getValueOrData(arg0, arg1); return 3;":   1, // the text prints it
		"return arg0._getValueOrData(arg1) ?? -1;": 1,
		"return arg0.containsKey(arg1);":           1, // compact_hash.dart:695
	} {
		w := newWorld(t)
		m, k := w.m.Pointer(6), w.m.Pointer(7)
		w.calls(0x2c80, m, k)
		o := w.arg(0, m).arg(1, k).run("dynamic arg0, dynamic arg1", body)
		if len(o.Effects) != calls || (strings.Contains(body, "[arg1]") || strings.Contains(body, "containsKey")) && (o.Ret.Kind != Tainted || o.Effects[0].Callee != "") {
			t.Errorf("%s: %v", body, o)
		}
	}
}

// Dart has no operation on the address of an object. The test of a tag, and the half of an
// address that a compressed field holds, are notations of the printer.
func TestBitsOfAddresses(t *testing.T) {
	for body, from := range map[string]int{
		"g(1); return (arg0 >> 4 & 1) != 0;":                                    1,
		"g(1); return arg0 & 7;":                                                1,
		"g(1); return arg0 | 1;":                                                1,
		"g(1); return arg0 << 2;":                                               1,
		"var t = arg0; g(1); t >>= 4; return t & 1;":                            1,
		"g(1); return arg1 & arg0;":                                             1,
		"g(1); return arg0.toSigned(32) & 1;":                                   -1,
		"g(1); return ((arg0 & 0xffffffff) >> 0 & 1) == 0;":                     -1,
		"g(1); return arg0 | arg1 & 1;":                                         1,
		"g(1); return ((arg0 | arg1) >> 0 & 1) == 0;":                           -1,
		"g(1); return (arg0 >> 0 & 1) << 3;":                                    -1, // of what the test says
		"g(1); return (arg0 == arg1 ? 1 : 0) << 3;":                             -1,
		"g(1); return arg0.toSigned(32) == 7;":                                  -1,
		"if (arg0 >> 4 & 1 == 0) { g(1); } return 0;":                           0,
		"g(1); return nobody && arg0 >> 4 & 1 != 0;":                            1, // false, whatever nobody is
		"g(1); return nobody && arg0 >> 4 & 1 == 0;":                            -1,
		"g(1); return (arg0 >> 0 & 1) != 0;":                                    -1,
		"g(1); return arg0 & 1;":                                                -1,
		"g(1); return (arg0 & 0xffffffff) == 7;":                                -1,
		"g(1); return ((arg0 & 0xffffffff & arg0 & 0xffffffff) >> 0 & 1) == 0;": -1,
		"g(1); return arg1 >> 4 & 1;":                                           -1, // a number
		"g(1); return *(arg0 + 7);":                                             -1,
		"g(1); return arg0;":                                                    -1,
	} {
		for what, word := range map[string]func(w *world) uint64{
			"an object": func(w *world) uint64 { return w.m.Pointer(6) },
			"true":      func(w *world) uint64 { return w.img.Bool(true) },
			"null":      func(w *world) uint64 { return w.img.Null() },
		} {
			w := newWorld(t)
			o := w.arg(0, word(w)).arg(1, 21).run("dynamic arg0, dynamic arg1", body)
			undecided := strings.Contains(body, "nobody") && o.Ret.Kind == Tainted
			if o.AddressFrom != from && !(undecided && o.AddressFrom == -1) {
				t.Errorf("%s of %s: from %d, want %d: %v", body, what, o.AddressFrom, from, o)
			}
		}
	}
	// Other notations in front of the shift or the mask do not make a number of a bool. But a vector
	// can have a pointer where the code takes the tag off without a test, or adds, and right text goes
	// on with a number there.
	for _, body := range []string{
		"return arg0.toSigned(32) >> 4 & 1;", "return (arg0 & 0xffffffff) >> 4 & 1;", "return arg0.toUnsigned(5) >> 4;",
		"return arg0 ~/ 16 & 1;", "return arg0 ~/ 16 & 0xffffffff;", "return ~arg0 & 16;", "final t = arg0.toSigned(32); return t & 7;",
		"return arg0.toSigned(32) >> 1;", "return arg0.toSigned(32) >> 1 >> 3 & 1;", "return arg0 + arg1 ^ 3;", "return arg0 * 2 & 32;",
	} {
		for word, from := range map[uint64]int{newWorld(t).img.Bool(true): 0, newWorld(t).m.Pointer(6): -1} {
			w := newWorld(t)
			if o := w.arg(0, word).arg(1, 21).run("dynamic arg0, dynamic arg1", body); o.AddressFrom != from {
				t.Errorf("%s of %#x: from %d, want %d: %v", body, word, o.AddressFrom, from, o)
			}
		}
	}
	// The text means a number where it declares one, even if the vector has another object there.
	for params, from := range map[string]int{"int arg0": -1, "num arg0": -1, "bool arg0": 0, "String arg0": 0} {
		w := newWorld(t)
		if o := w.arg(0, w.img.Null()).run(params, "final t = arg0; return t & 7;"); o.AddressFrom != from {
			t.Errorf("%s: from %d, want %d", params, o.AddressFrom, from)
		}
	}
	// `&` of two bools is Dart.
	w := newWorld(t)
	if o := w.arg(0, w.img.Bool(true)).arg(1, w.img.Bool(false)).run("dynamic arg0, dynamic arg1", "return arg0 & arg1;"); o.AddressFrom != -1 {
		t.Errorf("a logical and: %v", o)
	}
}

// Code that knows a result to be a Smi takes the tag off without asking for it (SDK @3.13.0
// runtime/vm/compiler/backend/il_arm64.cc:3627-3653), also off an odd word of the vector.
func TestResultsTakenForSmis(t *testing.T) {
	w := newWorld(t)
	w.calls(0x2000)
	w.tr.Events[0].Result = 559
	want(t, w.run("", "return g() ^ 0;"), "g[]; returned 559|279")
	want(t, w.run("", "return g();"), "g[]; returned 559|279")

	// A pointer is one only where the text computes with it, and a loop reads all results in the
	// same way.
	w = newWorld(t)
	r := w.calls(0x2000)
	w.tr.Events[0].Result = w.m.Pointer(6)
	want(t, w.run("", "return g() ^ 0;"), fmt.Sprintf("g[]; returned %d|%d", w.m.Pointer(6), int64(int32(w.m.Pointer(6)))>>1))
	want(t, w.run("", "return g();"), fmt.Sprintf("g[]; returned ref %#x", w.m.Pointer(6)))
	w.tr.Events[0].Result = w.img.Bool(true)
	want(t, w.run("", "return g() ^ 0;"), fmt.Sprintf("g[]; returned %d|%d", w.img.Bool(true), int64(int32(w.img.Bool(true)))>>1))
	// The bit in which true and false differ, the tag, and the half of a word that a compressed
	// field holds are those of the word itself.
	for body, results := range map[string][2]string{ // of true, and of a pointer
		"return (g() >> 4 & 1) != 0 ? 3 : 7;":     {"7", ""},
		"var t = g(); t >>= 4; return t & 1;":     {"0", ""},
		"return (g() >> 0 & 1) != 0 ? 3 : 7;":     {"3", "3"},
		"return g() & 1;":                         {"1", "1"},
		"return (g() & 0xffffffff) >> 4 & 1;":     {"0", "0"},
		"return g().toSigned(32) >> 4 & 1;":       {"0", "0"},
		"return (g() & 0xffffffff) == 7 ? 3 : 7;": {"7", "7"},
	} {
		for n, word := range []uint64{w.img.Bool(true), w.m.Pointer(6)} {
			if w.tr.Events[0].Result = word; results[n] != "" {
				want(t, w.run("", body), "g[]; returned "+results[n])
			}
		}
	}
	for range 5 {
		w.calls(0x2000)
	}
	for n := range w.tr.Events {
		w.tr.Events[n].Result = r
	}
	w.tr.Events[1].Result, w.tr.Events[3].Result = w.m.Pointer(6), 7
	if o := w.run("", "var s = 0; var i = 0; while (i < 6) { s = s ^ g(); i = i + 1; } return s;"); o.Ret.Kind != Int || len(o.Ret.Alts) != 1 {
		t.Errorf("a sum of results: %v", o)
	}
	want(t, newWorld(t).arg(0, 559).run("int arg0", "return arg0 ^ 0;"), "returned 559")
}

// Null and a Smi are equal to themselves. But where the text does not know that it compares
// numbers, the code can be an == that says no to both.
func TestObjectsThatMayBeNumbers(t *testing.T) {
	for _, c := range []struct {
		params, body string
		from         int
	}{
		{"dynamic arg0, dynamic arg1", "return arg0 == arg1;", 0},
		{"dynamic arg0, dynamic arg1", "return arg0 != arg1;", 0},
		{"dynamic arg0, dynamic arg1", "final a = arg0; return a == arg1;", 0},
		{"int arg0, int arg1", "return arg0 == arg1;", -1},
		{"dynamic arg0, int arg1", "return arg0 == arg1;", -1},
		{"dynamic arg0, dynamic arg1", "return arg0 == arg1 ? arg0 + 1 : 0;", -1},
		{"dynamic arg0, dynamic arg1", "return arg0 < 5 && arg0 == arg1;", -1},
		{"dynamic arg0, dynamic arg1", "return arg0.toSigned(32) >> 1 == 5 || arg0 == arg1;", -1},
		{"dynamic arg0, dynamic arg1", "return (arg0 >> 0 & 1) == 0 && arg0 == arg1;", 0}, // which asks whether it is one
		{"dynamic arg0, dynamic arg1", "return identical(arg0, arg1);", -1},
		{"dynamic arg0, dynamic arg1", "return arg0 == 10;", -1},
		{"dynamic arg0, dynamic arg1", "switch (arg0) { case 10: return 1; } return 0;", -1},
		{"dynamic arg0, dynamic arg1", "return 5 == 5;", -1},
	} {
		if o := newWorld(t).arg(0, 10).arg(1, 10).run(c.params, c.body); o.ObjectsFrom != c.from {
			t.Errorf("%s, %s: from %d, want %d", c.params, c.body, o.ObjectsFrom, c.from)
		}
	}
	for _, word := range []uint64{newWorld(t).img.Null(), newWorld(t).img.Bool(true)} {
		for body, from := range map[string]int{
			"return arg0 == arg1;": 0, "return arg0 == null;": -1, "return null == null;": -1, "return arg0 == true;": -1, "return identical(arg0, arg1);": -1,
		} {
			if o := newWorld(t).arg(0, word).arg(1, word).run("dynamic arg0, dynamic arg1", body); o.ObjectsFrom != from {
				t.Errorf("%#x: %s: from %d, want %d", word, body, o.ObjectsFrom, from)
			}
		}
	}
	// Two that are not the same are not equal: neither has a method of its own that says yes.
	if o := newWorld(t).arg(0, 10).arg(1, 12).run("dynamic arg0, dynamic arg1", "return arg0 == arg1;"); o.ObjectsFrom != -1 {
		t.Errorf("two Smis: %v", o)
	}
}
