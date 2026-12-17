package stmt

import (
	"strings"
	"testing"
)

func TestTypedDeclarationsStmtDoesNotPromoteMutableVar(t *testing.T) {
	src := []string{
		"  var count = 0;",
		"  count = count + 1;",
		"  final label = \"hello\";",
	}
	tree := ParseStmts(src)
	outTree, changed := TypedDeclarationsStmt(tree)
	if !changed {
		t.Fatal("expected final label to be typed")
	}
	out := strings.Join(PrintStmts(outTree), "\n")
	if !strings.Contains(out, "var count = 0;") {
		t.Fatalf("mutable var declaration was promoted to final:\n%s", out)
	}
	if !strings.Contains(out, `final String label = "hello";`) {
		t.Fatalf("final String declaration was not typed:\n%s", out)
	}
}

func TestCascadeIdiomStmtSkipsSelfReferenceAndFoldsMultipleCascades(t *testing.T) {
	t.Run("self-reference not folded into return cascade", func(t *testing.T) {
		src := []string{
			"  final p = new Node();",
			"  p.self = p;",
			"  return p;",
		}
		outTree, _ := CascadeIdiomStmt(ParseStmts(src))
		out := strings.Join(PrintStmts(outTree), "\n")
		if strings.Contains(out, "return Node()..self = p;") {
			t.Fatalf("self-referencing cascade dropped declaration of p:\n%s", out)
		}
	})

	t.Run("multiple cascades in one block", func(t *testing.T) {
		src := []string{
			"  final a = new Paint();",
			"  a.color = red;",
			"  final b = new Paint();",
			"  b.strokeWidth = 2;",
			"  return b;",
		}
		outTree, changed := CascadeIdiomStmt(ParseStmts(src))
		if !changed {
			t.Fatal("expected both cascades to fold")
		}
		out := strings.Join(PrintStmts(outTree), "\n")
		if !strings.Contains(out, "final a = Paint()..color = red;") {
			t.Fatalf("first cascade missing:\n%s", out)
		}
		if !strings.Contains(out, "return Paint()..strokeWidth = 2;") {
			t.Fatalf("second cascade skipped by premature break:\n%s", out)
		}
	})
}

func TestClosureInliningStmtChecksWholeFunctionUses(t *testing.T) {
	src := []string{
		"  final t0 = AllocateClosure(print, null);",
		"  items.forEach(t0);",
		"  other.forEach(t0);",
	}
	outTree, changed := ClosureInliningStmt(ParseStmts(src))
	if changed {
		t.Fatalf("inlined closure temp that is still used on line 3:\n%s", strings.Join(PrintStmts(outTree), "\n"))
	}
}

func TestLinearizeAsyncStmtBalancedArgsAndIterVarMatch(t *testing.T) {
	t.Run("nested comma expression in _SuspendState._await and _returnAsync", func(t *testing.T) {
		src := []string{
			"  final t1 = _SuspendState._await(state, fetch(url, headers));",
			"  _SuspendState._returnAsync(state, Pair(t1, 42));",
		}
		outTree, changed := LinearizeAsyncStmt(ParseStmts(src))
		if !changed {
			t.Fatal("expected _SuspendState calls to linearize")
		}
		out := strings.Join(PrintStmts(outTree), "\n")
		if !strings.Contains(out, "final t1 = await fetch(url, headers);") {
			t.Fatalf("nested call argument was truncated:\n%s", out)
		}
		if !strings.Contains(out, "return Pair(t1, 42);") {
			t.Fatalf("nested return argument was truncated:\n%s", out)
		}
	})

	t.Run("does not fold await-for when current comes from different iterator", func(t *testing.T) {
		src := []string{
			"  final it = new _StreamIterator(streamA);",
			"  while (await it.moveNext()) {",
			"    final item = otherIter.current;",
			"    print(item);",
			"  }",
		}
		outTree, changed := LinearizeAsyncStmt(ParseStmts(src))
		if changed {
			t.Fatalf("folded await-for with mismatched iterator current:\n%s", strings.Join(PrintStmts(outTree), "\n"))
		}
	})

	t.Run("handles escaped backslash before closing quote in args", func(t *testing.T) {
		src := []string{
			`  _SuspendState._returnAsync(state, Pair("C:\\", 1));`,
		}
		outTree, changed := LinearizeAsyncStmt(ParseStmts(src))
		if !changed {
			t.Fatal("expected _returnAsync with escaped backslash to linearize")
		}
		out := strings.Join(PrintStmts(outTree), "\n")
		if !strings.Contains(out, `return Pair("C:\\", 1);`) {
			t.Fatalf("escaped backslash broke argument splitting:\n%s", out)
		}
	})
}

func TestTypedDeclarationsStmtRejectsCompoundExpressions(t *testing.T) {
	src := []string{
		`  final eq = "a" == "b";`,
		`  final elem = [1, 2][0];`,
		`  final res = new Foo().bar();`,
	}
	outTree, changed := TypedDeclarationsStmt(ParseStmts(src))
	if changed {
		t.Fatalf("compound RHS expressions must not be mistyped as String/List/Foo:\n%s", strings.Join(PrintStmts(outTree), "\n"))
	}
}

func TestClosureInliningStmtSkipsReassignedVar(t *testing.T) {
	src := []string{
		"  var t0 = AllocateClosure(print, null);",
		"  t0 = other;",
		"  items.forEach(t0);",
	}
	outTree, changed := ClosureInliningStmt(ParseStmts(src))
	if changed {
		t.Fatalf("reassigned closure var must not be inlined:\n%s", strings.Join(PrintStmts(outTree), "\n"))
	}
}
