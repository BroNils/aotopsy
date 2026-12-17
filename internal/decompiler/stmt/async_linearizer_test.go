package stmt

import (
	"strings"
	"testing"
)

func TestLinearizePre218AsyncStmt(t *testing.T) {
	t.Run("folds _awaitHelper, _completeOnAsyncReturn, and _completeOnAsyncError in async", func(t *testing.T) {
		src := strings.Join([]string{
			"dynamic f() {",
			"  try {",
			"    if (cond) {",
			"      final t8 = _awaitHelper(foo(a, b), ctx.f63, ctx.f71);",
			"      return null;",
			"    } else {",
			"      final t10 = _completeOnAsyncReturn(ctx.f31, res + 1, ctx.f39);",
			"      return null;",
			"    }",
			"  } catch (e, st) {",
			"    final t14 = _completeOnAsyncError(ctx.f31, e, st, ctx.f39);",
			"    return null;",
			"  }",
			"}",
		}, "\n")
		tree := ParseStmts(strings.Split(src, "\n"))
		gotTree, changed := LinearizePre218AsyncStmt(tree, "async", false)
		if !changed {
			t.Fatalf("expected LinearizePre218AsyncStmt to rewrite pre-2.18 async helpers")
		}
		got := strings.Join(PrintStmts(gotTree), "\n")
		for _, want := range []string{"await foo(a, b);", "return res + 1;", "throw e;"} {
			if !strings.Contains(got, want) {
				t.Errorf("expected %q in output, got:\n%s", want, got)
			}
		}
		for _, forbidden := range []string{"_awaitHelper", "_completeOnAsyncReturn", "_completeOnAsyncError", "return null;"} {
			if strings.Contains(got, forbidden) {
				t.Errorf("unexpected %q remaining in output:\n%s", forbidden, got)
			}
		}
		// Finding #1 regression: running LinearizeAsyncStmt after LinearizePre218AsyncStmt
		// must NOT corrupt `await foo(a, b);` into `final foo = await a, b;`.
		gotTree2, changed2 := LinearizeAsyncStmt(gotTree)
		if changed2 {
			t.Fatalf("LinearizeAsyncStmt corrupted pre-2.18 await call:\n%s", strings.Join(PrintStmts(gotTree2), "\n"))
		}
	})

	t.Run("folds _completeWithNoFutureOnAsyncReturn", func(t *testing.T) {
		src := "dynamic f() {\n  final t1 = _completeWithNoFutureOnAsyncReturn(fut, 42, isSync);\n  return null;\n}"
		tree := ParseStmts(strings.Split(src, "\n"))
		gotTree, changed := LinearizePre218AsyncStmt(tree, "async", false)
		if !changed {
			t.Fatalf("expected change")
		}
		got := strings.Join(PrintStmts(gotTree), "\n")
		if !strings.Contains(got, "return 42;") || strings.Contains(got, "return null;") {
			t.Fatalf("expected clean `return 42;`, got:\n%s", got)
		}
	})

	t.Run("folds _AsyncStarStreamController add/addStream/addError/close and cancel-check if in async*", func(t *testing.T) {
		src := strings.Join([]string{
			"dynamic f() {",
			"  if (a) {",
			"    final t1 = _AsyncStarStreamController.add(ctrl, x * 3);",
			"    if ((t1 >> 4 & 1) != 0) {",
			"      local_m104.f15 = 1;",
			"      return null;",
			"    } else {",
			"      local_m112.f15 = null;",
			"      return;",
			"    }",
			"  } else if (b) {",
			"    final t2 = _AsyncStarStreamController.addStream(ctrl, other);",
			"    return null;",
			"  } else if (c) {",
			"    final t3 = _AsyncStarStreamController.addError(ctrl, err, st);",
			"    return null;",
			"  } else {",
			"    final t4 = _AsyncStarStreamController.close(ctrl);",
			"    return local_m16.f15;",
			"  }",
			"}",
		}, "\n")
		tree := ParseStmts(strings.Split(src, "\n"))
		gotTree, changed := LinearizePre218AsyncStmt(tree, "async*", true)
		if !changed {
			t.Fatalf("expected change for async*")
		}
		got := strings.Join(PrintStmts(gotTree), "\n")
		for _, want := range []string{"yield x * 3;", "yield* other;", "throw err;", "return;"} {
			if !strings.Contains(got, want) {
				t.Errorf("expected %q in async* output, got:\n%s", want, got)
			}
		}
		if strings.Contains(got, "_AsyncStarStreamController") || strings.Contains(got, "t1") {
			t.Errorf("controller helper or cancel-if temp leaked:\n%s", got)
		}
	})

	t.Run("preserves live resVar and non-trivial return after close (finding #4)", func(t *testing.T) {
		src := strings.Join([]string{
			"dynamic f() {",
			"  final t1 = _AsyncStarStreamController.add(ctrl, x);",
			"  if (t1 == false) {",
			"    userSideEffect();",
			"  }",
			"  final t2 = _completeOnAsyncReturn(fut, val, isSync);",
			"  use(t2);",
			"  final t3 = _AsyncStarStreamController.close(ctrl);",
			"  return cleanup();",
			"}",
		}, "\n")
		tree := ParseStmts(strings.Split(src, "\n"))
		gotTree, _ := LinearizePre218AsyncStmt(tree, "async*", true)
		got := strings.Join(PrintStmts(gotTree), "\n")
		for _, want := range []string{
			"final t1 = _AsyncStarStreamController.add(ctrl, x);",
			"final t2 = _completeOnAsyncReturn(fut, val, isSync);",
			"return cleanup();",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("expected %q preserved, got:\n%s", want, got)
			}
		}
	})

	t.Run("rejects trailing expressions and handles comments with parens (finding #3)", func(t *testing.T) {
		src := strings.Join([]string{
			"dynamic f() {",
			"  _awaitHelper(a, b) ?? foo(c);",
			"  _awaitHelper(a, b).bar();",
			"  _completeOnAsyncReturn(f, x) + bar(z);",
			"  _awaitHelper(fut, t, e); // see foo();",
			"}",
		}, "\n")
		tree := ParseStmts(strings.Split(src, "\n"))
		gotTree, changed := LinearizePre218AsyncStmt(tree, "async", false)
		if !changed {
			t.Fatalf("expected comment-suffixed _awaitHelper to fold")
		}
		got := strings.Join(PrintStmts(gotTree), "\n")
		for _, want := range []string{
			"_awaitHelper(a, b) ?? foo(c);",
			"_awaitHelper(a, b).bar();",
			"_completeOnAsyncReturn(f, x) + bar(z);",
			"await fut;",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("expected %q, got:\n%s", want, got)
			}
		}
	})

	t.Run("distinguishes compressed vs uncompressed _SyncIterator fields and preserves labels/side effects (findings #2 and #5)", func(t *testing.T) {
		// Compressed: f23 = _current (yield), f27 = _yieldEachIterable (yield*)
		compSrc := strings.Join([]string{
			"bool f(dynamic arg0, _SyncIterator arg1, dynamic arg2, dynamic arg3) {",
			"  if (i >= n) {",
			"    return false;",
			"  } else if (each) {",
			"    arg1.f27 = other & 0xffffffff;",
			"    local_m16.f15 = 2;",
			"    return true;",
			"  } else {",
			"    arg1.f23 = i << 1;",
			"    block_28:;",
			"    local_m16.f15 = 1;",
			"    local_m16.f19 = ctx;",
			"    return true;",
			"  }",
			"}",
		}, "\n")
		gotComp, changed := LinearizePre218AsyncStmt(ParseStmts(strings.Split(compSrc, "\n")), "sync*", true)
		if !changed {
			t.Fatalf("expected compressed sync* rewrite")
		}
		gotStr := strings.Join(PrintStmts(gotComp), "\n")
		for _, want := range []string{"yield* other;", "yield i << 1;", "block_28:;", "return;"} {
			if !strings.Contains(gotStr, want) {
				t.Errorf("expected %q in compressed sync* output, got:\n%s", want, gotStr)
			}
		}

		// Uncompressed: f39 = _current (yield), f47 = _yieldEachIterable (yield*),
		// while f23 = _yieldEachIterator MUST NOT be rewritten!
		uncompSrc := strings.Join([]string{
			"bool f(dynamic arg0, _SyncIterator arg1) {",
			"  if (a) {",
			"    arg1.f23 = iter;",
			"    return true;",
			"  } else if (b) {",
			"    arg1.f47 = iterable;",
			"    return true;",
			"  } else if (c) {",
			"    arg1.f39 = val;",
			"    obj.field = sideEffect();",
			"    return true;",
			"  } else {",
			"    arg1.f39 = val2;",
			"    return true;",
			"  }",
			"}",
		}, "\n")
		gotUncomp, _ := LinearizePre218AsyncStmt(ParseStmts(strings.Split(uncompSrc, "\n")), "sync*", false)
		uStr := strings.Join(PrintStmts(gotUncomp), "\n")
		for _, want := range []string{
			"arg1.f23 = iter;",
			"yield* iterable;",
			"obj.field = sideEffect();",
			"yield val2;",
		} {
			if !strings.Contains(uStr, want) {
				t.Errorf("expected %q in uncompressed sync* output, got:\n%s", want, uStr)
			}
		}
	})

	t.Run("no-op when kind is empty", func(t *testing.T) {
		src := "bool f(dynamic arg0, dynamic arg1) {\n  arg1.f23 = 1;\n  return true;\n}"
		tree := ParseStmts(strings.Split(src, "\n"))
		_, changed := LinearizePre218AsyncStmt(tree, "", true)
		if changed {
			t.Fatalf("empty kind must never rewrite statements")
		}
	})
}
