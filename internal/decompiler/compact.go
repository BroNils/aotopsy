package decompiler

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"aotopsy/internal/decompiler/stmt"
)

// compactLines runs the structural readability passes to a fixed point.
//
// The passes operate on the statement tree (stmt.go), not on lines: the text
// is parsed once, rewritten as a tree, and printed once. Every pass used to
// re-derive nesting for itself by counting braces and dividing leading spaces
// by two, and four defects were measured on that implementation:
//
//   - merging continue-guards deleted the else branch of an if-with-else,
//     leaving the braces balanced so nothing downstream noticed;
//   - copy propagation carried a temp from one branch into a sibling branch,
//     which is a different scope that may never have run;
//   - CSE emitted a reference to a `final` temp declared inside a branch,
//     from a statement after that branch;
//   - a `"{"` in a string literal made the block finder overshoot a loop's
//     closing brace onto the function's, so unwrapping pushed the rest of the
//     function to top level.
//
// Each is recorded next to the pass that had it, in stmt_passes.go and
// stmt_dataflow.go, with the input that reproduced it.
//
// The full ~20-pass flutterdec pipeline (retry-loop synthesis and the rest)
// is still a documented, not-yet-ported subset -- see
// knowledge/SESSION_HANDOFF_2026-07-17_AOTOPSY_UNIVERSAL_RE_PLATFORM.md.
func compactLines(source, pre218Kind string, compressed bool) string {
	tree := stmt.ParseStmts(strings.Split(source, "\n"))
	for pass := 0; pass < 16; pass++ {
		var changed bool
		tree, changed = stmt.CompactTree(tree)
		var c0, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15 bool
		// Before the cascade/inline passes, while the array element stores are
		// still separate lines.
		tree, c12 = stmt.FoldInterpolationArrayStmt(tree)
		tree, c14 = stmt.FoldInstanceOfStmt(tree)
		tree, c15 = stmt.FoldCoreOperatorIdiomsStmt(tree)
		tree, c9 = stmt.LinearizeAsyncStmt(tree)
		if pre218Kind != "" {
			tree, c13 = stmt.LinearizePre218AsyncStmt(tree, pre218Kind, compressed)
		}
		tree, c6 = stmt.ForInLoopRecoveryStmt(tree)
		tree, c10 = stmt.ClosureInliningStmt(tree)
		tree, c0 = stmt.CollectionIdiomsStmt(tree)
		tree, c5 = stmt.StringInterpolationIdiomStmt(tree)
		tree, c7 = stmt.NullAwareIdiomStmt(tree)
		c1 := stmt.CopyPropagationStmt(tree)
		c2 := stmt.CommonSubexpressionEliminationStmt(tree)
		tree, c4 = stmt.InlineSingleUseTempsStmt(tree)
		tree, c8 = stmt.CascadeIdiomStmt(tree)
		tree, c11 = stmt.TypedDeclarationsStmt(tree)
		c3 := stmt.CleanExprs(tree)
		if !changed && !c0 && !c1 && !c2 && !c3 && !c4 && !c5 && !c6 && !c7 && !c8 && !c9 && !c10 && !c11 && !c12 && !c13 && !c14 && !c15 {
			break
		}
	}
	return strings.Join(stmt.PrintStmts(tree), "\n")
}

func leadingIndent(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n / 2
}

func trimmed(line string) string {
	return strings.TrimSpace(line)
}

// Pre-compiled regexes for the text-based annotation passes. These were
// previously compiled inside loops (regex.MustCompile called per line),
// which is both slow and a Go anti-pattern. Each regex is compiled once
// at package init and reused across all calls.
var (
	// localTypeInference / applyLocalTypeHints
	localAssignArgRe = regexp.MustCompile(`^(local_\w+) = (arg\d+);`)
	finalAssignRe    = regexp.MustCompile(`^final (t\d+) = (.+);`)
	doubleLitRe      = regexp.MustCompile(`^-?\d+\.\d+$`)
	stringLitRe      = regexp.MustCompile(`^'[^']*'$`)
	// applyLocalTypeHints: "final tN = ..."
	finalPrefixRe = regexp.MustCompile(`^final (t\d+) =`)
)

// This file ports additional readability passes from flutterdec's
// compaction.rs, expr_cleanup.rs, and naming.rs that were not in the
// original 5-pass compactLines.

// --- Compaction passes (from compaction.rs) ---

// NOTE: retryLoopSynthesis was removed. It searched for
//   var retry = false; while (retry) { ...body...; retry = true; }
// and unwrapped the body, but (a) this emitter never generates that pattern
// (it emits `while (true) { ... break; }`, handled by unwrapDeadWhileTrue),
// so the pass never fired, and (b) the logic was wrong: `while (false)` runs
// zero times, but unwrapping makes the body run once -- a semantic reversal.
// The pattern was ported from flutterdec's Rust emitter which produced it;
// it does not apply here.

// --- Expression cleanup passes (from expr_cleanup.rs) ---

// --- Naming passes (from naming.rs) ---

// Parameters keep their `argN` names. Positional parameter names are not in a
// Full-AOT snapshot in ANY supported version: >=2.14.0 does not serialize them
// and 2.10.0..2.13.0 overwrite them with `<optimized out>` (program_visitor.cc
// PrepareParameterNames), so a type-derived name (`str0`, `flag2`, `callback3`)
// would invent a role the binary does not carry (AUDIT-2026-10 section 9.1).

// Expression simplification is now performed directly on the typed ir.Expr AST
// (internal/decompiler/ir/opt.go: ir.Simplify) and statement-tree cleanup
// (stmt.CleanExprs); the legacy regex-based simplifyExpressions pass has been
// removed.

// --- Enum Reconstruction ---

// enumReconstruction was REMOVED, for the same reason and on the same evidence
// as retryLoopSynthesis above: this emitter does not generate the shape it
// looked for.
//
// It matched chains of `if (x == N) { return 'Name'; }` and, on three or more,
// inserted a `// enum reconstruction: N cases detected` comment. Measured over
// 371773 lines of real output from 700 functions of the 3.12.2 arm64 sample:
// that marker appears ZERO times, and the marker is its only effect -- with no
// match it rebuilds the input line for line. So it was inert, not merely rare.
//
// The two passes beside it were measured the same way and KEPT, because they
// do fire: nullSafetyAnnotation 3 times over those lines, localTypeInference
// 43 (as `// local_m8: List` comments -- proven by diffing the output with the
// call disabled, after a grep for typed declarations wrongly suggested zero).

// The null-safety annotation pass ("x == null seen => x is nullable") was
// removed: a comparison with null does not prove a declared type is nullable.
// The compiler emits null compares for caller-side assert-assignable checks
// (flow_graph_compiler.cc GenerateCallerChecksForAssertAssignable), for `??`/`?.`
// lowering and for defensive checks on non-nullable values (AUDIT-2026-10 9.2).

// --- Local Variable Type Inference (heuristic) ---

// localTypeInference annotates local variables with inferred types based on
// usage patterns. When IR-level hints are available (from typetrack
// KnownClass), they take priority over heuristic inference from ParamTypeNames.
// This consolidates the former localTypeInference + applyLocalTypeHints pair
// into a single pass that does one strings.Split + one strings.Join instead
// of two.
func localTypeInference(source string, paramTypes []string, irHints map[string]string) string {
	if len(paramTypes) == 0 && len(irHints) == 0 {
		return source
	}
	lines := strings.Split(source, "\n")
	var out []string
	varTypes := map[string]string{}
	irAnnotated := map[string]bool{}

	// Heuristic: arg types from ParamTypeNames.
	argTypes := map[string]string{}
	for i, t := range paramTypes {
		if t != "" {
			argTypes[fmt.Sprintf("arg%d", i)] = t
		}
	}

	for _, line := range lines {
		t := trimmed(line)

		// IR-level hints take priority: annotate "local_NN = argN;" and
		// "final tN = ..." with the hint type.
		if len(irHints) > 0 {
			if m := localAssignArgRe.FindStringSubmatch(t); m != nil {
				if typeName, ok := irHints[m[2]]; ok && typeName != "" {
					indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
					out = append(out, indent+"// "+m[1]+": "+typeName)
					irAnnotated[m[1]] = true
				}
			}
			if m := finalPrefixRe.FindStringSubmatch(t); m != nil {
				if typeName, ok := irHints[m[1]]; ok && typeName != "" {
					indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
					out = append(out, indent+"// "+m[1]+": "+typeName)
					irAnnotated[m[1]] = true
				}
			}
		}

		// Heuristic inference (lower priority than IR hints: a variable the IR
		// already annotated is not listed again).
		if m := localAssignArgRe.FindStringSubmatch(t); m != nil {
			if typ, ok := argTypes[m[2]]; ok && !irAnnotated[m[1]] {
				varTypes[m[1]] = typ
			}
		}
		if m2 := finalAssignRe.FindStringSubmatch(t); m2 != nil {
			val := m2[1]
			expr := m2[2]
			// Only literals that are pool OBJECTS name a type. A bare integer is
			// not listed: it may be a raw machine immediate (a Smi tag, a size,
			// a bool-from-null offset) rather than a Dart int.
			switch {
			case doubleLitRe.MatchString(expr):
				varTypes[val] = "double"
			case stringLitRe.MatchString(expr):
				varTypes[val] = "String"
			case expr == "true" || expr == "false":
				varTypes[val] = "bool"
			}
		}

		out = append(out, line)
	}

	// Emit heuristic type annotation at the top (IR hints are inline).
	if len(varTypes) > 0 {
		var annotations []string
		for v, t := range varTypes {
			annotations = append(annotations, fmt.Sprintf("%s: %s", v, t))
		}
		sort.Strings(annotations)
		annotation := "  // local types: " + strings.Join(annotations, ", ")
		insertIdx := -1
		for i, l := range out {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "//") {
				continue
			}
			if strings.HasSuffix(t, "{") {
				insertIdx = i + 1
			}
			break
		}
		if insertIdx < 0 && len(out) > 0 {
			insertIdx = 1
			annotation = "// local types: " + strings.Join(annotations, ", ")
		}
		if insertIdx >= 0 {
			next := make([]string, 0, len(out)+1)
			next = append(next, out[:insertIdx]...)
			next = append(next, annotation)
			next = append(next, out[insertIdx:]...)
			out = next
		}
	}

	return strings.Join(out, "\n")
}
