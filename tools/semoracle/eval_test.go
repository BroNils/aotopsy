package semoracle

import (
	"math"
	"strings"
	"testing"
)

func TestEvalDartSemantics(t *testing.T) {
	// 1. Dart precedence: bitwise `&` binds tighter than `==` (`x & 1 == 0` -> `(x & 1) == 0`).
	srcPrec := "int f(Map<String, int> m, int x) {\n  if (x & 1 == 0) {\n    return 10;\n  }\n  return 20;\n}"
	if got, err := EvalDartSource(srcPrec, EvalConfig{Args: []int64{0, 4}}); err != nil || got != 10 {
		t.Fatalf("Dart precedence x=4: got (%d, %v), want (10, nil)", got, err)
	}
	if got, err := EvalDartSource(srcPrec, EvalConfig{Args: []int64{0, 5}}); err != nil || got != 20 {
		t.Fatalf("Dart precedence x=5: got (%d, %v), want (20, nil)", got, err)
	}

	// 2. Dart Euclidean modulo (`-7 % 3 == 2`), `>>>=`, and short-circuit `?:` & `&&`.
	srcOps := `int f(int x, int p) {
  var a = -7 % 3;
  var b = -8;
  b >>>= 1;
  var c = x != 0 ? (10 ~/ x) : 0;
  var d = (p != null && p.f15 == 1) ? 1 : 0;
  return a + (b > 0 ? 1 : 0) + c + d;
}`
	if got, err := EvalDartSource(srcOps, EvalConfig{Args: []int64{0, 0}}); err != nil || got != 3 {
		t.Fatalf("Euclidean mod / >>>= / short-circuit: got (%d, %v), want (3, nil)", got, err)
	}

	// 3. Reject non-identifier LHS (e.g. field store) rather than silently writing bogus env key.
	if _, err := EvalDartSource("void f(dynamic a) {\n  a.f15 = 42;\n}", EvalConfig{Args: []int64{1}}); err == nil {
		t.Fatalf("expected error on unsupported field-store assignment, got nil")
	}
}

// TestEvalDartIntOperatorSemantics pins the evaluator to Dart's native int
// operators rather than to the CPU instructions that implement them, so the
// oracle cannot bless `a / b` for an `sdiv` or `x << y` for an unguarded `lslv`.
//
// SDK @3.12.2 ground truth:
//   - sdk/lib/_internal/vm/lib/integers.dart:32-34: `double operator /(num other)`
//     returns `this.toDouble() / other.toDouble()` — never an int.
//   - runtime/lib/integers.cc:206-213 ShiftOperationHelper: a negative shift
//     count throws ArgumentError.
//   - runtime/vm/object.cc:24131-24149 Integer::ShiftOp: `<<` uses
//     Utils::ShiftLeftWithTruncation (runtime/platform/utils.h:367-374, 0 for
//     counts >= 64), `>>` shifts by min(count, Mint::kBits) (sign fill), `>>>`
//     yields 0 for counts >= 64.
func TestEvalDartIntOperatorSemantics(t *testing.T) {
	cases := []struct {
		expr string
		want int64
	}{
		{"1 << 63", math.MinInt64},
		{"1 << 64", 0},
		{"1 << 65", 0},
		{"(0 - 8) >> 63", -1},
		{"(0 - 8) >> 64", -1},
		{"8 >> 70", 0},
		{"(0 - 1) >>> 63", 1},
		{"(0 - 1) >>> 64", 0},
		{"(0 - 1) >>> 200", 0},
		{"7 ~/ 2", 3},
		{"(0 - 7) ~/ 2", -3},
		{"(0 - 7) % (0 - 3)", 2},
		{"7 % (0 - 3)", 1},
		{"(0 - 9223372036854775807 - 1) ~/ (0 - 1)", math.MinInt64},
		{"9223372036854775807 + 1", math.MinInt64},
	}
	for _, c := range cases {
		src := "int f() {\n  return " + c.expr + ";\n}"
		got, err := EvalDartSource(src, EvalConfig{})
		if err != nil || got != c.want {
			t.Errorf("%s: got (%d, %v), want (%d, nil)", c.expr, got, err, c.want)
		}
	}

	// Compound assignments follow the same rules as their binary operators.
	compound := []struct {
		stmt string
		want int64
	}{
		{"v <<= 64;", 0},
		{"v >>= 64;", -1},
		{"v >>>= 64;", 0},
		{"v ~/= 2;", -2},
	}
	for _, c := range compound {
		src := "int f() {\n  var v = 0 - 5;\n  " + c.stmt + "\n  return v;\n}"
		got, err := EvalDartSource(src, EvalConfig{})
		if err != nil || got != c.want {
			t.Errorf("%s: got (%d, %v), want (%d, nil)", c.stmt, got, err, c.want)
		}
	}

	rejected := []struct {
		src  string
		want string
	}{
		{"int f() {\n  return 7 / 2;\n}", "double"},
		{"int f() {\n  var v = 7;\n  v /= 2;\n  return v;\n}", "double"},
		{"int f() {\n  return 1 << (0 - 1);\n}", "negative shift"},
		{"int f() {\n  return 1 >> (0 - 1);\n}", "negative shift"},
		{"int f() {\n  return 1 >>> (0 - 1);\n}", "negative shift"},
		{"int f() {\n  var v = 1;\n  v <<= 0 - 1;\n  return v;\n}", "negative shift"},
	}
	for _, c := range rejected {
		got, err := EvalDartSource(c.src, EvalConfig{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got (%d, %v), want an error mentioning %q", c.src, got, err, c.want)
		}
	}
}
