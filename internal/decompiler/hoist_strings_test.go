package decompiler

import (
	"strings"
	"testing"
)

func TestHoistStringLiterals(t *testing.T) {
	long := `"` + strings.Repeat("A", 60) + `"`
	src := "dynamic f() {\n" +
		"  foo(" + long + ");\n" +
		"  bar(" + long + ");\n" +
		"}"
	out := hoistStringLiterals(src)
	// The repeated literal is hoisted to one const and referenced by name.
	if strings.Count(out, long) != 1 {
		t.Errorf("literal should appear once (the const decl), got %d:\n%s", strings.Count(out, long), out)
	}
	if !strings.Contains(out, "const _str0 = "+long+";") {
		t.Errorf("expected const decl, got:\n%s", out)
	}
	if strings.Count(out, "_str0") != 3 { // 1 decl + 2 refs
		t.Errorf("expected 3 _str0 tokens (decl + 2 refs), got %d", strings.Count(out, "_str0"))
	}
}

// A literal appearing only once is left inline (nothing to gain).
func TestHoistStringLiteralsSingleOccurrenceUntouched(t *testing.T) {
	long := `"` + strings.Repeat("B", 60) + `"`
	src := "dynamic f() {\n  foo(" + long + ");\n}"
	if out := hoistStringLiterals(src); out != src {
		t.Errorf("single-occurrence literal must be untouched, got:\n%s", out)
	}
}

// Short repeated strings are not worth hoisting.
func TestHoistStringLiteralsShortUntouched(t *testing.T) {
	src := "dynamic f() {\n  foo(\"hi\");\n  bar(\"hi\");\n}"
	if out := hoistStringLiterals(src); out != src {
		t.Errorf("short literal must be untouched, got:\n%s", out)
	}
}

func TestHoistStringLiteralsSkipsInterpolationsAndComments(t *testing.T) {
	interp := `"user=$userName, payload=` + strings.Repeat("X", 40) + `"`
	src := "dynamic f(dynamic userName) {\n" +
		"  foo(" + interp + ");\n" +
		"  bar(" + interp + ");\n" +
		"}"
	if out := hoistStringLiterals(src); out != src {
		t.Errorf("interpolated string must not be hoisted to const, got:\n%s", out)
	}

	long := `"` + strings.Repeat("C", 50) + `"`
	commentSrc := "dynamic f() {\n" +
		"  foo(" + long + "); // comment mentioning " + long + "\n" +
		"}"
	if out := hoistStringLiterals(commentSrc); out != commentSrc {
		t.Errorf("comment occurrence must not trigger hoisting or be rewritten, got:\n%s", out)
	}
}

func TestHoistStringLiteralsRespectsEnclosingQuotesAndNestedInterpolations(t *testing.T) {
	inner := strings.Repeat("Z", 50)
	long := `"` + inner + `"`
	// The same literal text appears inside an enclosing string with escaped quotes:
	// hoisting must rewrite only the standalone top-level occurrences, never
	// splice `_str0` inside the enclosing string literal.
	enclosing := `"prefix \"` + inner + `\" suffix"`
	src := "dynamic f() {\n" +
		"  foo(" + long + ");\n" +
		"  bar(" + long + ");\n" +
		"  baz(" + enclosing + ");\n" +
		"}"
	out := hoistStringLiterals(src)
	if !strings.Contains(out, "baz("+enclosing+");") {
		t.Errorf("enclosing string literal was corrupted by hoisting:\n%s", out)
	}
	if !strings.Contains(out, "foo(_str0);") || !strings.Contains(out, "bar(_str0);") {
		t.Errorf("top-level literals were not hoisted:\n%s", out)
	}

	// Nested `${"x // y"}` contains `//` inside an interpolated string; it must
	// not split the line into a fake comment before the real repeated literal.
	interpWithSlashes := `"prefix ${"x // y"} "`
	src2 := "dynamic g() {\n" +
		"  a(" + interpWithSlashes + ", " + long + ");\n" +
		"  b(" + long + ");\n" +
		"}"
	out2 := hoistStringLiterals(src2)
	if !strings.Contains(out2, "a("+interpWithSlashes+", _str0);") {
		t.Errorf("literal after nested interpolation with // was not hoisted:\n%s", out2)
	}
}
