package text

import (
	"fmt"
	"slices"
	"testing"
)

// spelled is a short form of the operands that the test has.
func spelled(x Expr) string {
	switch x := x.(type) {
	case *Ident:
		return x.Name
	case *Int:
		return fmt.Sprint(x.Value)
	case *Str:
		return x.Parts[0].Text
	case *Binary:
		return spelled(x.L) + x.Op + spelled(x.R)
	case *Field:
		return spelled(x.X) + "." + x.Name
	case *Assign:
		return spelled(x.Target) + x.Op
	}
	return fmt.Sprintf("%T", x)
}

func TestConditions(t *testing.T) {
	for body, want := range map[string][]string{
		"if (a < 3) { f(); }":                        {"a<3 false", "a<3 true"},
		"if (!(a == 1)) { f(); } else { g(); }":      {"a==1 false", "a==1 true"},
		"while (a) { } do { } while (b);":            {"a false", "a true", "b false", "b true"},
		"for (a = 0; a < n; a = a + 1) { }":          {"a<n false", "a<n true"},
		"while (true) { f(); } for (;;) { }":         nil,
		"return a > 1 ? b : c;":                      {"a>1 false", "a>1 true"},
		"if (a < 0 || !(a > 9 && b)) { return 1; }":  {"a<0 false", "a<0 true", "a>9 false", "a>9 true", "b false", "b true"},
		"return a < 0 || a > 9;":                     {"a<0 false", "a<0 true"}, // the other one is the result
		"return a ?? b;":                             {"a??b false", "a??b true"},
		"a ??= 3; return b?.length;":                 {"a??= false", "a??= true", "b.length false", "b.length true"},
		"return 1; ":                                 nil,
		"if (a.isNaN || b || a.isNaN) { return 1; }": {"a.isNaN false", "a.isNaN true", "b false", "b true"},
		// The second a says something else.
		"if (a && b || a) { return 1; }":                                       {"a false", "a false", "a true", "a true", "b false", "b true"},
		"switch (a) { case 1: case 2: return 5; case 7: return 6; } return 0;": {"1 true", "2 true", "7 false", "7 true"},
		"switch (a) { case 1: return 5; default: return 6; }":                  {"1 false", "1 true"},
	} {
		fn, err := Parse("int f(int a, int b) {\n  " + body + "\n}\n")
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		var got []string
		for _, c := range Conditions(fn) {
			got = append(got, fmt.Sprintf("%s %v", spelled(c.X), c.Held))
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}

	fn, err := Parse("int f(int a, int b) {\n  if (a < 3) {\n    return b > 1 ? 2 : 3;\n  }\n  while (b < 9) {\n    b = b + 1;\n  }\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, c := range Conditions(fn) {
		lines = append(lines, c.Line)
	}
	if want := []int{2, 2, 3, 3, 5, 5}; !slices.Equal(lines, want) {
		t.Errorf("the lines are %d, want %d", lines, want)
	}
}
