package stmt

import (
	"strings"
	"testing"
)

func collapseRejoin(t *testing.T, src string) (string, bool) {
	t.Helper()
	tree := ParseStmts(strings.Split(src, "\n"))
	out, changed := collapseSmiTestRejoinStmt(tree)
	// descend like CompactTree would
	out, c2 := mapBodies(out, collapseSmiTestRejoinStmt)
	return strings.Join(PrintStmts(out), "\n"), changed || c2
}

// `if (c) { L: X } else { goto L }` is X when c is a Smi test with no side
// effect: both paths run X. This is what remains of an array-store
// Smi/write-barrier check once the barrier stub call itself has been elided.
func TestSmiTestRejoinIsCollapsed(t *testing.T) {
	src := "void f() {\n" +
		"  if (((t10 & 0xff) >> 0 & 1) == 0) {\n" +
		"    block_4:;\n" +
		"    g();\n" +
		"  } else {\n" +
		"    goto block_4;\n" +
		"  }\n" +
		"}"
	got, changed := collapseRejoin(t, src)
	if !changed || got != "void f() {\n  block_4:;\n  g();\n}" {
		t.Fatalf("changed=%v got:\n%s", changed, got)
	}
}

// The exact SmiTag rendering (`sbfiz x, y, #1, #31` is y.toSigned(31) << 1) is
// a pure method call, not a side effect; taking it for one left 24 of these
// diamonds in the 3.9.2 arm64 fidelity functions.
func TestSmiTestRejoinAllowsPureIntMethods(t *testing.T) {
	src := "void f() {\n" +
		"  if (((local_m16.toSigned(31) << 1 & 0xffffffff) >> 0 & 1) == 0) {\n" +
		"    block_11:;\n" +
		"    continue;\n" +
		"  } else {\n" +
		"    goto block_11;\n" +
		"  }\n" +
		"}"
	got, changed := collapseRejoin(t, src)
	if !changed || got != "void f() {\n  block_11:;\n  continue;\n}" {
		t.Fatalf("changed=%v got:\n%s", changed, got)
	}
}

// A branch that does anything besides rejoining, or a condition that is not a
// side-effect-free Smi test, is a real branch.
func TestSmiTestRejoinLeavesRealBranches(t *testing.T) {
	for name, src := range map[string]string{
		"extra statement":   "void f() {\n  if ((v >> 0 & 1) == 0) {\n    block_3:;\n    a();\n  } else {\n    log();\n    goto block_3;\n  }\n}",
		"other goto":        "void f() {\n  if ((v >> 0 & 1) == 0) {\n    block_3:;\n    a();\n  } else {\n    goto block_9;\n  }\n}",
		"call in condition": "void f() {\n  if ((probe() >> 0 & 1) == 0) {\n    block_3:;\n    a();\n  } else {\n    goto block_3;\n  }\n}",
		// A bool bit test (`enabled ? "on" : "off"`) is a real branch whose join
		// value differs by path: it must stay visible.
		"bool bit test":   "void f() {\n  if ((((e.f19 & 0xffffffff) >> 4 & 1) != 0) {\n    block_6:;\n    s = \"off\";\n  } else {\n    goto block_6;\n  }\n}",
		"plain condition": "void f() {\n  if (c) {\n    block_3:;\n    a();\n  } else {\n    goto block_3;\n  }\n}",
	} {
		if _, changed := collapseRejoin(t, src); changed {
			t.Errorf("%s: a real branch was collapsed", name)
		}
	}
}
