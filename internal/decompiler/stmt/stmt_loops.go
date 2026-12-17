package stmt

import (
	"regexp"
	"strings"
)

// Loop and guard reshaping on the statement tree.

// guardTerminators are the bodies a guard may have for two adjacent guards to
// be merged. Each leaves the enclosing block, so `if (a) { X } if (b) { X }`
// and `if (a || b) { X }` do the same thing -- `||` stops evaluating exactly
// where the original stopped, since b was only reached when a was false.
func isMergeableGuardBody(body []Stmt) (string, bool) {
	var found string
	for _, s := range body {
		if !isCode(s) {
			continue
		}
		l := asLine(s)
		if l == nil || found != "" || !l.isTerminator() {
			return "", false
		}
		found = l.Text
	}
	return found, found != ""
}

// mergeGuardsStmt merges consecutive single-clause guards whose bodies are the
// SAME terminator statement:
//
//	if (a) { continue; } if (b) { continue; }  ->  if (a || b) { continue; }
//	if (x < 0) { return; } if (x >= n) { return; } -> if (x < 0 || x >= n) { return; }
//
// The bodies must be identical text. Two guards that return DIFFERENT values
// are not interchangeable and are left alone.
//
// This replaces two separate text passes. The `continue` one located an if's
// body as "the lines up to the matching brace", which for an if-with-else is
// the THEN branch alone, so an if-with-else looked mergeable and its else
// branch was deleted -- measured, `if (a) { continue; } else { important(); }`
// lost important() entirely. The `return` one (rangeGuardMerging) matched a
// fixed six-line window and so only ever fired on `return;` with no value,
// despite its doc comment claiming it also merged `throw` guards.
func mergeGuardsStmt(body []Stmt) ([]Stmt, bool) {
	guard := func(s Stmt) (*Construct, string, bool) {
		c := asConstruct(s)
		if c == nil || !c.isIf() || len(c.Clauses) != 1 || c.cond() == "" {
			return nil, "", false
		}
		text, ok := isMergeableGuardBody(c.body())
		if !ok {
			return nil, "", false
		}
		return c, text, true
	}
	for i := range body {
		first, action, ok := guard(body[i])
		if !ok {
			continue
		}
		conds := []string{first.cond()}
		j := i + 1
		for j < len(body) {
			if !isCode(body[j]) {
				break
			}
			c, act, ok := guard(body[j])
			if !ok || act != action {
				break
			}
			conds = append(conds, c.cond())
			j++
		}
		if len(conds) < 2 {
			continue
		}
		merged := &Construct{
			Ind:    first.Ind,
			Closer: "}",
			Clauses: []Clause{{
				Header: "if (" + strings.Join(conds, " || ") + ") {",
				Body:   []Stmt{&Line{Ind: first.Ind + 1, Text: action}},
			}},
		}
		out := append([]Stmt{}, body[:i]...)
		out = append(out, merged)
		out = append(out, body[j:]...)
		return out, true
	}
	return body, false
}

// simpleAssignToRe matches `name = <anything>;` and captures the target.
var simpleAssignToRe = regexp.MustCompile(`^([A-Za-z_]\w*)\s*=\s*.+;$`)

// assignTarget returns the variable a line assigns to, or "".
func assignTarget(l *Line) string {
	if l == nil {
		return ""
	}
	m := simpleAssignToRe.FindStringSubmatch(l.Text)
	if m == nil {
		return ""
	}
	return m[1]
}

// normalizeWhileTrueBreakStmt rewrites a `while (true)` whose very first
// statement is a single-clause `if (cond) { break; }` into `while (!cond)`,
// exposing counted loops to `forLoopRecoveryStmt` right after.
func normalizeWhileTrueBreakStmt(body []Stmt) ([]Stmt, bool) {
	changed := false
	for _, s := range body {
		c := asConstruct(s)
		if c == nil || !c.isWhileTrue() || len(c.Clauses) != 1 {
			continue
		}
		inner := c.body()
		firstIdx := -1
		for idx, st := range inner {
			if isCode(st) {
				firstIdx = idx
				break
			}
		}
		if firstIdx < 0 {
			continue
		}
		guard := asConstruct(inner[firstIdx])
		if guard == nil || !guard.isIf() || len(guard.Clauses) != 1 {
			continue
		}
		// Require the guard body to be solely `break;` with no comments lost.
		if len(guard.Clauses[0].Body) != 1 {
			continue
		}
		bl := asLine(guard.Clauses[0].Body[0])
		if bl == nil || bl.Text != "break;" {
			continue
		}
		cond := guard.cond()
		if cond == "" || cond == "true" {
			continue
		}
		tree, ok := parseExpr(cond)
		if !ok {
			continue
		}
		var negTree Expr
		switch n := tree.(type) {
		case *Binary:
			flipped, okFlip := negatedComparison[n.Op]
			if !okFlip {
				continue
			}
			// Ordered comparisons (<, <=, >, >=) invert NaN semantics when flipped:
			// `if (NaN >= 10.0) break;` continues, while `while (NaN < 10.0)` exits.
			if n.Op != "==" && n.Op != "!=" && (looksFloatExpr(n.L) || looksFloatExpr(n.R)) {
				continue
			}
			negTree = &Binary{Op: flipped, L: n.L, R: n.R}
		case *Unary:
			if n.Op != "!" {
				continue
			}
			negTree = n.X
		default:
			continue
		}
		negCond := printExpr(negTree)
		if negCond == "" {
			continue
		}
		c.Clauses[0].Header = "while (" + negCond + ") {"
		newBody := make([]Stmt, 0, len(inner)-1)
		newBody = append(newBody, inner[:firstIdx]...)
		newBody = append(newBody, inner[firstIdx+1:]...)
		c.Clauses[0].Body = newBody
		changed = true
	}
	return body, changed
}

func looksFloatExpr(e Expr) bool {
	switch n := e.(type) {
	case *Atom:
		t := strings.TrimSpace(n.Text)
		if t == "double.nan" || t == "double.infinity" || t == "double.negativeInfinity" ||
			strings.HasSuffix(t, ".toDouble()") {
			return true
		}
		// Float literal (`10.0`, `3.14`, `1e5`) or FP register (`d0`, `s0`, `xmm0`).
		if len(t) >= 3 && (t[0] >= '0' && t[0] <= '9') && strings.ContainsAny(t, ".eE") && !strings.HasPrefix(t, "0x") && !strings.HasPrefix(t, "0X") {
			return true
		}
		if strings.HasPrefix(t, "xmm") && len(t) > 3 && isAllDigitsStmt(t[3:]) {
			return true
		}
		if len(t) >= 2 && (t[0] == 'd' || t[0] == 's') && isAllDigitsStmt(t[1:]) {
			return true
		}
		return false
	case *Unary:
		return looksFloatExpr(n.X)
	case *Binary:
		return n.Op == "/" || looksFloatExpr(n.L) || looksFloatExpr(n.R)
	case *Paren:
		return looksFloatExpr(n.X)
	}
	return false
}

func isAllDigitsStmt(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// forLoopRecoveryStmt rewrites a counted while-loop into a for-loop:
//
//	v = 0;
//	while (v < n) { ...; v = v + 1; }
//	->
//	for (v = 0; v < n; v = v + 1) { ...; }
//
// Three preconditions, each of which the text version got wrong. All three
// were measured on it:
//
//   - The increment must be the loop body's LAST TOP-LEVEL statement. The
//     text version took the first `v = v + 1;` anywhere in the body at any
//     depth, so `while (v < 10) { if (c) { v = v + 1; } }` became
//     `for (v = 0; v < 10; v = v + 1) { if (c) { } }` -- a conditional
//     increment made unconditional, and an if left empty.
//
//   - The init must be the loop's IMMEDIATELY PRECEDING SIBLING. The text
//     version scanned back up to ten lines with no regard for blocks, so
//     `if (p) { v = 0; } while (v < 10) {...}` hoisted the init out of the
//     conditional and left `if (p) { }` behind.
//
//   - The body must contain no `continue;` of this loop's own. `continue` in
//     a for runs the increment; in a while it skips it. The text version
//     rewrote `while (v < 10) { if (c) { continue; } v = v + 1; }` -- an
//     infinite loop when c holds -- into a for-loop that terminates. A
//     decompiler that repairs the program is not describing the binary.
func forLoopRecoveryStmt(body []Stmt) ([]Stmt, bool) {
	for i, s := range body {
		c := asConstruct(s)
		if c == nil || len(c.Clauses) != 1 || !strings.HasPrefix(c.Clauses[0].Header, "while (") {
			continue
		}
		cond := c.cond()
		if cond == "" || cond == "true" {
			continue
		}
		iter := ExtractIterVarFromCond(cond)
		if iter == "" {
			continue
		}
		inner := c.body()
		last := asLine(lastCode(inner))
		if assignTarget(last) != iter || !strings.HasPrefix(last.Text, iter+" = "+iter+" ") {
			continue
		}
		if containsContinueForThisLoop(inner) {
			continue
		}
		// The init is the previous sibling, and must not itself be an
		// increment of the same variable.
		prevIdx := prevCodeIndex(body, i)
		if prevIdx < 0 {
			continue
		}
		initLine := asLine(body[prevIdx])
		if assignTarget(initLine) != iter || strings.HasPrefix(initLine.Text, iter+" = "+iter+" ") {
			continue
		}
		init := strings.TrimSuffix(initLine.Text, ";")
		incr := strings.TrimSuffix(last.Text, ";")

		// Drop the increment from the body, keeping any trailing comments.
		newInner := make([]Stmt, 0, len(inner))
		for _, st := range inner {
			if st == Stmt(last) {
				continue
			}
			newInner = append(newInner, st)
		}
		loop := &Construct{
			Ind:     c.Ind,
			Closer:  c.Closer,
			Clauses: []Clause{{Header: "for (" + init + "; " + cond + "; " + incr + ") {", Body: newInner}},
		}
		out := append([]Stmt{}, body[:prevIdx]...)
		out = append(out, body[prevIdx+1:i]...)
		out = append(out, loop)
		out = append(out, body[i+1:]...)
		return out, true
	}
	return body, false
}

// prevCodeIndex returns the index of the last statement-carrying sibling
// before i, or -1.
func prevCodeIndex(body []Stmt, i int) int {
	for j := i - 1; j >= 0; j-- {
		if isCode(body[j]) {
			return j
		}
	}
	return -1
}

// There is deliberately no null-check-hoisting pass here.
//
// The text version annotated `if (x == null) { return; }` at a function's
// entry with a `// null-check guard` comment. It never fired, for a reason
// that only became visible once NULL_REG was decoded: before that, the
// condition read `x == x22` and the string "== null" appeared nowhere in the
// output at all.
//
// With `null` now rendered, the 2.12 sample has 14814 `== null` conditions --
// and still zero functions where one is a TOP-LEVEL guard among the first
// statements of the body. Measured across both ARM64 samples: 1892 functions,
// 0 hits. The emitter always emits a prologue first and puts guards inside
// branch structure, so an "entry precondition" in the source is never an
// entry-level statement here.
//
// Relaxing it to any depth would annotate all 14814, which is noise rather
// than information. So the pass has no shape that earns its place, and
// carrying it would be carrying code that cannot fire.
