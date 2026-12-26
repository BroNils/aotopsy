package replay

import (
	"math"
	"testing"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/text"
)

// replayed is w.run for a whole function, signature included.
func replayed(t *testing.T, w *world, src string) Outcome {
	t.Helper()
	fn, err := text.Parse(src)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	w.tr.Loads = w.m.Accesses()
	return Run(fn, w.tr, w.m, w.img, w.in, 0)
}

func TestDartPrecedenceAndShortCircuit(t *testing.T) {
	// Bitwise `&` binds tighter than `==`: `x & 1 == 0` is `(x & 1) == 0`.
	precedence := "int f(Map<String, int> m, int x) {\n  if (x & 1 == 0) {\n    return 10;\n  }\n  return 20;\n}"
	for x, s := range map[uint64]string{4: "returned 10", 5: "returned 20"} {
		want(t, replayed(t, newWorld(t).arg(0, 0).arg(1, x), precedence), s)
	}

	// `-7 % 3` is 2, `>>>=`, and a short-circuit `?:` and `&&`, which neither divides by
	// zero nor reads through null.
	const operators = `int f(int x, int p) {
  var a = -7 % 3;
  var b = -8;
  b >>>= 1;
  var c = x != 0 ? (10 ~/ x) : 0;
  var d = (p != null && p.f15 == 1) ? 1 : 0;
  return a + (b > 0 ? 1 : 0) + c + d;
}`
	w := newWorld(t)
	want(t, replayed(t, w.arg(0, 0).arg(1, w.img.Null()), operators), "returned 3")
}

// The replay follows Dart's int operators and not the CPU instructions that implement
// them, so that `a / b` for an `sdiv` or `x << y` for an unguarded `lslv` is not blessed.
//
// SDK @3.12.2:
//   - sdk/lib/_internal/vm/lib/integers.dart:32-34: `double operator /(num other)`
//     returns `this.toDouble() / other.toDouble()`, never an int.
//   - runtime/lib/integers.cc:206-213 ShiftOperationHelper: a negative shift count
//     throws ArgumentError.
//   - runtime/vm/object.cc:24131-24149 Integer::ShiftOp: `<<` uses
//     Utils::ShiftLeftWithTruncation (runtime/platform/utils.h:367-374, 0 for counts
//     >= 64), `>>` shifts by min(count, Mint::kBits), `>>>` yields 0 for counts >= 64.
func TestIntOperatorsFollowDart(t *testing.T) {
	integer := func(src string, n int64) {
		t.Helper()
		o := replayed(t, newWorld(t), src)
		if o.Exit != machine.Returned || o.Ret.Kind != Int || int64(o.Ret.Bits) != n || len(o.Ret.Alts) != 0 {
			t.Errorf("%q: %v, want %d", src, o, n)
		}
	}
	for expr, n := range map[string]int64{
		"1 << 63":           math.MinInt64,
		"1 << 64":           0,
		"1 << 65":           0,
		"(0 - 8) >> 63":     -1,
		"(0 - 8) >> 64":     -1,
		"8 >> 70":           0,
		"(0 - 1) >>> 63":    1,
		"(0 - 1) >>> 64":    0,
		"(0 - 1) >>> 200":   0,
		"7 ~/ 2":            3,
		"(0 - 7) ~/ 2":      -3,
		"(0 - 7) % (0 - 3)": 2,
		"7 % (0 - 3)":       1,
		"(0 - 9223372036854775807 - 1) ~/ (0 - 1)": math.MinInt64,
		"9223372036854775807 + 1":                  math.MinInt64,
	} {
		integer("int f() {\n  return "+expr+";\n}", n)
	}

	// Compound assignments follow the same rules as their binary operators.
	for stmt, n := range map[string]int64{"v <<= 64;": 0, "v >>= 64;": -1, "v >>>= 64;": 0, "v ~/= 2;": -2} {
		integer("int f() {\n  var v = 0 - 5;\n  "+stmt+"\n  return v;\n}", n)
	}

	// `/` of ints is a double, so it can never pass for the quotient of `~/`.
	for _, src := range []string{
		"int f() {\n  return 7 / 2;\n}",
		"int f() {\n  var v = 7;\n  v /= 2;\n  return v;\n}",
	} {
		if o := replayed(t, newWorld(t), src); o.Exit != machine.Returned || o.Ret.Kind != Double || o.Ret.float() != 3.5 {
			t.Errorf("%q: %v, want the double 3.5", src, o)
		}
	}
	for _, src := range []string{
		"int f() {\n  return 1 << (0 - 1);\n}",
		"int f() {\n  return 1 >> (0 - 1);\n}",
		"int f() {\n  return 1 >>> (0 - 1);\n}",
		"int f() {\n  var v = 1;\n  v <<= 0 - 1;\n  return v;\n}",
	} {
		if o := replayed(t, newWorld(t), src); o.Exit != machine.Threw || o.Reason != negativeShift {
			t.Errorf("%q: %v, want a throw of %s", src, o, negativeShift)
		}
	}
}
