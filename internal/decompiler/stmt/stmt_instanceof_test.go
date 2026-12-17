package stmt

import (
	"strings"
	"testing"
)

func TestFoldInstanceOfStmt(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "arm64_stc_diamond_and_null_smi_guard",
			in: strings.Join([]string{
				"dynamic f(dynamic arg0) {",
				"  var phi_b14_x0;",
				"  if (arg0 == null || (arg0 >> 0 & 1) == 0) {",
				"    phi_b14_x0 = false;",
				"  } else {",
				"    final t1 = Subtype2TestCache(arg0);",
				"    if (t1 == null) {",
				"      phi_b14_x0 = InstanceOf(arg0, List<int>);",
				"    } else if (!t1) {",
				"      phi_b14_x0 = false;",
				"    } else {",
				"      phi_b14_x0 = true;",
				"    }",
				"  }",
				"  return phi_b14_x0;",
				"}",
			}, "\n"),
			want: "  phi_b14_x0 = arg0 is List<int>;",
		},
		{
			name: "x64_stc_diamond_generic_map",
			in: strings.Join([]string{
				"dynamic f(dynamic arg0) {",
				"  var phi_b14_rax;",
				"  if (arg0 == null || (arg0 >> 0 & 1) == 0) {",
				"    phi_b14_rax = false;",
				"  } else {",
				"    final t1 = Subtype2TestCache(arg0);",
				"    if (t1 == null) {",
				"      phi_b14_rax = InstanceOf(arg0, Map<Object, Object>);",
				"    } else if (t1) {",
				"      phi_b14_rax = true;",
				"    } else {",
				"      phi_b14_rax = false;",
				"    }",
				"  }",
				"  return phi_b14_rax;",
				"}",
			}, "\n"),
			want: "  phi_b14_rax = arg0 is Map<Object, Object>;",
		},
		{
			name: "interface_decl_type_hash_fast_path",
			in: strings.Join([]string{
				"dynamic f(dynamic arg0) {",
				"  var phi_b25_x0;",
				"  if (arg0 == null || (arg0 >> 0 & 1) == 0 || (*(THR.isolate_group.f24 + (classId(arg0) << 3))).f43 == null) {",
				"    phi_b25_x0 = false;",
				"  } else if ((*(THR.isolate_group.f24 + (classId(arg0) << 3))).f43.f15 >>> 3 == 2187) {",
				"    phi_b25_x0 = true;",
				"  } else {",
				"    final t1 = Subtype1TestCache(arg0);",
				"    if (t1 == null) {",
				"      phi_b25_x0 = InstanceOf(arg0, List<Object>);",
				"    } else if (!t1) {",
				"      phi_b25_x0 = false;",
				"    } else {",
				"      phi_b25_x0 = true;",
				"    }",
				"  }",
				"  return phi_b25_x0;",
				"}",
			}, "\n"),
			want: "  phi_b25_x0 = arg0 is List<Object>;",
		},
		{
			name: "nullable_type_null_guard_true",
			in: strings.Join([]string{
				"dynamic f(dynamic arg0) {",
				"  var r;",
				"  if (arg0 == null) {",
				"    r = true;",
				"  } else {",
				"    final t1 = Subtype2TestCache(arg0);",
				"    if (t1 == null) {",
				"      r = InstanceOf(arg0, List<int>?);",
				"    } else if (!t1) {",
				"      r = false;",
				"    } else {",
				"      r = true;",
				"    }",
				"  }",
				"  return r;",
				"}",
			}, "\n"),
			want: "  r = arg0 is List<int>?;",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := ParseStmts(strings.Split(tc.in, "\n"))
			for i := 0; i < 4; i++ {
				var ch bool
				tree, ch = FoldInstanceOfStmt(tree)
				if !ch {
					break
				}
			}
			got := strings.Join(PrintStmts(tree), "\n")
			if !strings.Contains(got, tc.want) {
				t.Errorf("got:\n%s\nwant substring: %q", got, tc.want)
			}
			for _, bad := range []string{"Subtype", "InstanceOf"} {
				if strings.Contains(got, bad) {
					t.Errorf("unexpected %q left in:\n%s", bad, got)
				}
			}
		})
	}
}

func TestFoldInstanceOfStmtSoundnessRefusals(t *testing.T) {
	// Must NOT fold when t1 is still referenced afterwards.
	in := strings.Join([]string{
		"dynamic f(dynamic arg0) {",
		"  var r;",
		"  final t1 = Subtype2TestCache(arg0);",
		"  if (t1 == null) {",
		"    r = InstanceOf(arg0, List<int>);",
		"  } else if (!t1) {",
		"    r = false;",
		"  } else {",
		"    r = true;",
		"  }",
		"  return t1;",
		"}",
	}, "\n")
	tree := ParseStmts(strings.Split(in, "\n"))
	tree, ch := FoldInstanceOfStmt(tree)
	if ch {
		t.Errorf("folded despite live t1:\n%s", strings.Join(PrintStmts(tree), "\n"))
	}

	// Must NOT drop outer `if (arg0 == null) { r = false; }` when T is nullable.
	inNullable := strings.Join([]string{
		"dynamic f(dynamic arg0) {",
		"  var r;",
		"  if (arg0 == null) {",
		"    r = false;",
		"  } else {",
		"    r = arg0 is List<int>?;",
		"  }",
		"  return r;",
		"}",
	}, "\n")
	tree2 := ParseStmts(strings.Split(inNullable, "\n"))
	tree2, ch2 := FoldInstanceOfStmt(tree2)
	if ch2 {
		t.Errorf("wrongly folded nullable guard with false branch:\n%s", strings.Join(PrintStmts(tree2), "\n"))
	}
}

func TestRemoveEmptyIfStmt(t *testing.T) {
	in := strings.Join([]string{
		"dynamic f(dynamic local_m8) {",
		"  if ((local_m8 >> 0 & 1) != 0) {",
		"  }",
		"  if (foo(local_m8) != 0) {",
		"  }",
		"  if ((local_m8 >> 0 & 1) != 0) {",
		"    // keep comment",
		"  }",
		"  return local_m8;",
		"}",
	}, "\n")
	tree := ParseStmts(strings.Split(in, "\n"))
	tree, changed := CompactTree(tree)
	if !changed {
		t.Fatal("expected CompactTree to drop pure empty if")
	}
	got := strings.Join(PrintStmts(tree), "\n")
	if strings.Count(got, "if ((local_m8 >> 0 & 1) != 0)") != 1 {
		t.Errorf("expected pure empty if dropped and commented one kept, got:\n%s", got)
	}
	if !strings.Contains(got, "if (foo(local_m8) != 0)") {
		t.Errorf("side-effectful empty if must be kept, got:\n%s", got)
	}
}

func TestFoldCoreOperatorIdiomsStmtAndGenerics(t *testing.T) {
	in := strings.Join([]string{
		"dynamic f(dynamic s, dynamic i) {",
		"  final t1 = _StringBase.[](s, i);",
		`  final t2 = "_StringBase.[](a, b)";`,
		"  final t3 = InstanceOf(s, Map<Object, Object>);",
		"  return t1;",
		"}",
	}, "\n")
	tree := ParseStmts(strings.Split(in, "\n"))
	tree, ch := FoldCoreOperatorIdiomsStmt(tree)
	if !ch {
		t.Fatal("expected _StringBase.[] to fold")
	}
	CleanExprs(tree)
	got := strings.Join(PrintStmts(tree), "\n")
	if !strings.Contains(got, "final t1 = s[i];") {
		t.Errorf("expected s[i], got:\n%s", got)
	}
	if !strings.Contains(got, `final t2 = "_StringBase.[](a, b)";`) {
		t.Errorf("string literal was mutated:\n%s", got)
	}
	if !strings.Contains(got, "InstanceOf(s, Map<Object, Object>)") {
		t.Errorf("generic type argument mangled by CleanExprs:\n%s", got)
	}
	// Earlier string literal containing `_StringBase.[](` must not stop a later real call on the same line,
	// and `(a) + (b)` must be wrapped as `((a) + (b))[i]`, and `"a\\"` must not confuse arg splitting.
	inEdge := strings.Join([]string{
		"dynamic g(dynamic a, dynamic b, dynamic i) {",
		`  final t1 = foo("_StringBase.[](x, y)", _StringBase.[]((a) + (b), i));`,
		`  final t2 = _StringBase.[](a, "x\\");`,
		"  return t1;",
		"}",
	}, "\n")
	tree2 := ParseStmts(strings.Split(inEdge, "\n"))
	tree2, ch2 := FoldCoreOperatorIdiomsStmt(tree2)
	if !ch2 {
		t.Fatal("expected edge _StringBase.[] to fold")
	}
	got2 := strings.Join(PrintStmts(tree2), "\n")
	if !strings.Contains(got2, `final t1 = foo("_StringBase.[](x, y)", ((a) + (b))[i]);`) {
		t.Errorf("expected second call folded with balanced parens, got:\n%s", got2)
	}
	if !strings.Contains(got2, `final t2 = a["x\\"];`) {
		t.Errorf("expected escaped backslash arg handled cleanly, got:\n%s", got2)
	}
}

func TestM5ReviewSoundnessRegressions(t *testing.T) {
	// Finding #5: phi_1 used in enclosing sibling or do-while Closer must NOT be deleted.
	inCloser := strings.Join([]string{
		"dynamic f(dynamic arg0) {",
		"  var phi_1;",
		"  do {",
		"    phi_1 = arg0 is int;",
		"    if (phi_1) {",
		"      foo();",
		"    }",
		"  } while (phi_1);",
		"  return 0;",
		"}",
	}, "\n")
	tree := ParseStmts(strings.Split(inCloser, "\n"))
	tree, ch := FoldInstanceOfStmt(tree)
	if ch {
		t.Errorf("inlined/dropped phi_1 that is live in do-while Closer:\n%s", strings.Join(PrintStmts(tree), "\n"))
	}

	// Finding #6: runtime Type variable `t2` in InstanceOf(arg0, t2) must NOT fold to `arg0 is t2`.
	inDynType := strings.Join([]string{
		"dynamic f(dynamic arg0, dynamic t2) {",
		"  var r;",
		"  final t1 = Subtype2TestCache(arg0);",
		"  if (t1 == null) {",
		"    r = InstanceOf(arg0, t2);",
		"  } else if (!t1) {",
		"    r = false;",
		"  } else {",
		"    r = true;",
		"  }",
		"  return r;",
		"}",
	}, "\n")
	tree2 := ParseStmts(strings.Split(inDynType, "\n"))
	tree2, ch2 := FoldInstanceOfStmt(tree2)
	if ch2 {
		t.Errorf("folded runtime Type var into invalid `is t2`:\n%s", strings.Join(PrintStmts(tree2), "\n"))
	}

	// Finding #7a: FutureOr<int?> is nullable; `if (arg0 == null) { r = false; }` must NOT be dropped.
	inFutureOr := strings.Join([]string{
		"dynamic f(dynamic arg0) {",
		"  var r;",
		"  if (arg0 == null) {",
		"    r = false;",
		"  } else {",
		"    r = arg0 is FutureOr<int?>;",
		"  }",
		"  return r;",
		"}",
	}, "\n")
	tree3 := ParseStmts(strings.Split(inFutureOr, "\n"))
	tree3, ch3 := FoldInstanceOfStmt(tree3)
	if ch3 {
		t.Errorf("wrongly folded FutureOr<int?> null-false guard:\n%s", strings.Join(PrintStmts(tree3), "\n"))
	}

	// Finding #7b: Pattern C must reject unrelated/side-effectful conditions in c0/c1.
	inSideEff := strings.Join([]string{
		"dynamic f(dynamic arg0) {",
		"  var r;",
		"  if (arg0 == null || sideEffect() || (*(THR.isolate_group.f24 + (classId(arg0) << 3))).f43 == null) {",
		"    r = false;",
		"  } else if ((*(THR.isolate_group.f24 + (classId(arg0) << 3))).f43.f15 >>> 3 == 2187) {",
		"    r = true;",
		"  } else {",
		"    r = arg0 is List<Object>;",
		"  }",
		"  return r;",
		"}",
	}, "\n")
	tree4 := ParseStmts(strings.Split(inSideEff, "\n"))
	tree4, ch4 := FoldInstanceOfStmt(tree4)
	if ch4 {
		t.Errorf("Pattern C dropped side-effectful guard:\n%s", strings.Join(PrintStmts(tree4), "\n"))
	}

	// Finding #8: isPureCondition must reject indirect calls, member classId, ++, as, await, throw.
	for _, impure := range []string{
		"(fn)(x) != 0",
		"obj.classId(x) == 1",
		"i++ < 10",
		"(x as int) == 1",
		"await fut()",
		"throw err",
	} {
		if isPureCondition(impure) {
			t.Errorf("isPureCondition(%q) = true, want false", impure)
		}
	}
	if !isPureCondition("classId(arg0) == 60") {
		t.Errorf("isPureCondition(classId(arg0) == 60) = false, want true")
	}

	// Finding #9: matchGenericAngles must NOT mis-parse lowercase comparisons or shifts.
	if parts := splitArgList("a<b, c>d"); len(parts) != 2 {
		t.Errorf("splitArgList(`a<b, c>d`) = %v, want 2 args", parts)
	}
	if parts := splitArgList("x<0, y>0"); len(parts) != 2 {
		t.Errorf("splitArgList(`x<0, y>0`) = %v, want 2 args", parts)
	}
	if _, ok := matchGenericAngles("x<1>>2", 1); ok {
		t.Errorf("matchGenericAngles(`x<1>>2`) matched shift expression")
	}
	if end, ok := matchGenericAngles("Map<String, List<int>>", 3); !ok || end != len("Map<String, List<int>>")-1 {
		t.Errorf("matchGenericAngles failed on valid nested generic: end=%d ok=%v", end, ok)
	}

	// Re-audit #1: `a || b is int` has lower-precedence `||` at top level and must NOT become `(a || b) is int`.
	inLowPrec := strings.Join([]string{
		"dynamic f(dynamic a, dynamic b) {",
		"  var phi_1;",
		"  phi_1 = a || b is int;",
		"  if (phi_1) {",
		"    foo();",
		"  }",
		"  return 0;",
		"}",
	}, "\n")
	tree5 := ParseStmts(strings.Split(inLowPrec, "\n"))
	tree5, ch5 := FoldInstanceOfStmt(tree5)
	if ch5 {
		t.Errorf("misparsed lower-precedence `a || b is int`:\n%s", strings.Join(PrintStmts(tree5), "\n"))
	}
}

func TestNormalizeWhileTrueBreakStmt(t *testing.T) {
	inFor := strings.Join([]string{
		"void f(dynamic n) {",
		"  phi_b1_x1 = 0;",
		"  while (true) {",
		"    if (phi_b1_x1 >= n) {",
		"      break;",
		"    }",
		"    work(phi_b1_x1);",
		"    phi_b1_x1 = phi_b1_x1 + 1;",
		"  }",
		"}",
	}, "\n")
	tree := ParseStmts(strings.Split(inFor, "\n"))
	tree, ch := CompactTree(tree)
	if !ch {
		t.Fatal("expected while(true){if(phi>=n){break;}} to fold into for-loop")
	}
	got := strings.Join(PrintStmts(tree), "\n")
	if !strings.Contains(got, "for (phi_b1_x1 = 0; phi_b1_x1 < n; phi_b1_x1 = phi_b1_x1 + 1) {") {
		t.Errorf("expected for-loop recovery, got:\n%s", got)
	}

	inCompound := strings.Join([]string{
		"void g(dynamic a, dynamic b) {",
		"  while (true) {",
		"    if (a || b) {",
		"      break;",
		"    }",
		"    work();",
		"  }",
		"}",
	}, "\n")
	tree2 := ParseStmts(strings.Split(inCompound, "\n"))
	tree2, _ = CompactTree(tree2)
	got2 := strings.Join(PrintStmts(tree2), "\n")
	if !strings.Contains(got2, "while (true) {") {
		t.Errorf("compound break guard should stay while (true), got:\n%s", got2)
	}

	inFloat := strings.Join([]string{
		"void h(dynamic d0) {",
		"  while (true) {",
		"    if (d0 >= 10.0) {",
		"      break;",
		"    }",
		"    work();",
		"  }",
		"}",
	}, "\n")
	tree3 := ParseStmts(strings.Split(inFloat, "\n"))
	tree3, _ = CompactTree(tree3)
	got3 := strings.Join(PrintStmts(tree3), "\n")
	if !strings.Contains(got3, "while (true) {") {
		t.Errorf("float ordered break guard must not be flipped (NaN semantics), got:\n%s", got3)
	}
}
