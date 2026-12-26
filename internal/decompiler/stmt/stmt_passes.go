package stmt

import "strings"

// Structural readability passes, working on the statement tree from stmt.go.
//
// Each of these previously re-derived nesting for itself by counting braces
// and dividing leading spaces by two. Two of them could emit unbalanced
// braces as a result -- see collapseIfElseReturnStmt and mergeGuardsStmt,
// where the specific defect is recorded. A Construct knows its own
// clauses and its own extent, so "the else branch" is a field rather than
// something to be re-discovered, and dropping a clause by accident is not
// expressible.

// compactTree runs the structural passes to a fixed point.
func CompactTree(stmts []Stmt) ([]Stmt, bool) {
	anyChanged := false
	for pass := 0; pass < 16; pass++ {
		changed := false
		for _, fn := range []func([]Stmt) ([]Stmt, bool){
			removeDeadCodeAfterTerminatorStmt,
			removeSelfAssignStmt,
			collapseSmiTestRejoinStmt,
			removeEmptyElseStmt,
			removeEmptyIfStmt,
			collapseIdenticalIfElseStmt,
			collapseElseIfStmt,
			collapseRedundantGuardedReturnStmt,
			collapseDuplicateReturnsStmt,
			unwrapDeadWhileTrueStmt,
			collapseIfElseReturnStmt,
			mergeGuardsStmt,
			normalizeWhileTrueBreakStmt,
			forLoopRecoveryStmt,
			deadStoreEliminationStmt,
		} {
			var c bool
			stmts, c = mapBodies(stmts, fn)
			changed = changed || c
		}
		if stmts2, c := dropUnusedSpillTempsStmt(stmts); c {
			stmts = stmts2
			changed = true
		}
		anyChanged = anyChanged || changed
		if !changed {
			break
		}
	}
	return stmts, anyChanged
}

// dropUnusedSpillTempsStmt drops `final _tN = <pure>;` declarations whose
// temporary name is never referenced anywhere else in the function.
func dropUnusedSpillTempsStmt(root []Stmt) ([]Stmt, bool) {
	if !treeContainsAny(root, "final _t") {
		return root, false
	}
	counts := countPrefixedIdents(root, "_t")
	return mapBodies(root, func(body []Stmt) ([]Stmt, bool) {
		var out []Stmt
		changed := false
		for i, s := range body {
			l := asLine(s)
			if l != nil && strings.HasPrefix(l.Text, "final _t") && strings.HasSuffix(l.Text, ";") {
				eq := strings.Index(l.Text, " = ")
				if eq > 6 {
					name := l.Text[6:eq]
					rhs := l.Text[eq+3 : len(l.Text)-1]
					if isSpillTempName(name) && !HasSideEffect(rhs) && counts[name] <= 1 {
						if out == nil {
							out = make([]Stmt, 0, len(body)-1)
							out = append(out, body[:i]...)
						}
						changed = true
						continue
					}
				}
			}
			if out != nil {
				out = append(out, s)
			}
		}
		if !changed {
			return body, false
		}
		return out, true
	})
}

func countPrefixedIdents(stmts []Stmt, prefix string) map[string]int {
	counts := make(map[string]int)
	addText := func(text string) {
		if !strings.Contains(text, prefix) {
			return
		}
		if strings.ContainsAny(text, `'"/`) {
			// Preserve Dart string interpolations ($ident / ${expr}) while
			// stripping literal string contents and comments.
			text = CodeOutsideStrings(text)
			if !strings.Contains(text, prefix) {
				return
			}
		}
		n := len(text)
		for i := 0; i < n; {
			c := text[i]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' {
				start := i
				i++
				for i < n && isWordByte(text[i]) {
					i++
				}
				id := text[start:i]
				if strings.HasPrefix(id, prefix) {
					counts[id]++
				}
				continue
			}
			i++
		}
	}
	var walk func([]Stmt)
	walk = func(body []Stmt) {
		for _, s := range body {
			switch n := s.(type) {
			case *Line:
				addText(n.Text)
			case *Construct:
				for _, cl := range n.Clauses {
					addText(cl.Header)
					walk(cl.Body)
				}
				addText(n.Closer)
			case *Verbatim:
				addText(n.Raw)
			}
		}
	}
	walk(stmts)
	return counts
}

func isSpillTempName(s string) bool {
	if len(s) < 3 || s[0] != '_' || s[1] != 't' {
		return false
	}
	for i := 2; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func treeContainsAny(stmts []Stmt, needles ...string) bool {
	for _, s := range stmts {
		switch n := s.(type) {
		case *Line:
			for _, nd := range needles {
				if strings.Contains(n.Text, nd) {
					return true
				}
			}
		case *Construct:
			for _, cl := range n.Clauses {
				for _, nd := range needles {
					if strings.Contains(cl.Header, nd) {
						return true
					}
				}
				if treeContainsAny(cl.Body, needles...) {
					return true
				}
			}
			for _, nd := range needles {
				if strings.Contains(n.Closer, nd) {
					return true
				}
			}
		case *Verbatim:
			for _, nd := range needles {
				if strings.Contains(n.Raw, nd) {
					return true
				}
			}
		}
	}
	return false
}

// collapseIdenticalIfElseStmt replaces `if (cond) { A } else { A }` with `A`
// when cond has no side effects and both arms render identically with no labels.
func collapseIdenticalIfElseStmt(body []Stmt) ([]Stmt, bool) {
	for i, s := range body {
		c := asConstruct(s)
		if c == nil || !c.isIf() || len(c.Clauses) != 2 || c.Clauses[1].Header != "} else {" {
			continue
		}
		cond := headerCond(c.Clauses[0].Header)
		if cond == "" || !isPureCondition(cond) {
			continue
		}
		a := c.Clauses[0].Body
		b := c.Clauses[1].Body
		if len(a) == 0 || len(a) != len(b) || bodyHasLabelOrGoto(a) || bodyHasLabelOrGoto(b) {
			continue
		}
		pa, pb := PrintStmts(a), PrintStmts(b)
		if len(pa) != len(pb) {
			continue
		}
		same := true
		for k := range pa {
			if pa[k] != pb[k] {
				same = false
				break
			}
		}
		if !same {
			continue
		}
		for _, st := range a {
			st.shift(-1)
		}
		out := make([]Stmt, 0, len(body)-1+len(a))
		out = append(out, body[:i]...)
		out = append(out, a...)
		out = append(out, body[i+1:]...)
		return out, true
	}
	return body, false
}

func bodyHasLabelOrGoto(stmts []Stmt) bool {
	for _, s := range stmts {
		switch n := s.(type) {
		case *Line:
			if n.isLabel() || strings.HasPrefix(strings.TrimSpace(n.Text), "goto ") {
				return true
			}
		case *Construct:
			for _, cl := range n.Clauses {
				if bodyHasLabelOrGoto(cl.Body) {
					return true
				}
			}
		}
	}
	return false
}

// removeDeadCodeAfterTerminatorStmt drops the statements that follow an
// unconditional return/continue/break in the same block.
//
// The text version approximated "same block" with "same indent, until a
// close-brace at a lower indent", which made it depend on the very
// indentation the other passes were rewriting. Siblings in a body are exactly
// the statements that follow in the same block, so no such rule is needed --
// with one exception the indent rule got for free and this one must state:
// a LABEL can be jumped to, so it ends the dead region. A switch body is a
// flat list of `case N:` labels and statements, and `break;` is a terminator,
// so without this every switch collapsed to its first case. That is a
// regression this pass caused when it first moved to the tree; it showed up
// on the compare_sample sweep as a 45-line switch losing cases 1 through 3
// and its default.
func removeDeadCodeAfterTerminatorStmt(body []Stmt) ([]Stmt, bool) {
	for i, s := range body {
		l := asLine(s)
		if l == nil || !l.isTerminator() {
			continue
		}
		rest := body[i+1:]
		kept := make([]Stmt, 0, len(rest))
		dropped := false
		for j, r := range rest {
			if rl := asLine(r); rl != nil && rl.isLabel() {
				kept = append(kept, rest[j:]...) // reachable again
				break
			}
			// Keep comments -- they annotate the terminator, and dropping
			// them loses the emitter's own notes about omitted control flow.
			if isCode(r) {
				dropped = true
				continue
			}
			kept = append(kept, r)
		}
		if !dropped {
			continue
		}
		return append(append([]Stmt{}, body[:i+1]...), kept...), true
	}
	return body, false
}

// collapseElseIfStmt rewrites an else branch whose whole body is one `if`
// into an `else if` clause on the outer construct:
//
//	} else {          ->   } else if (c) {
//	  if (c) {               ...
//	    ...
//	  }
//	}
//
// The emitter nests instead of chaining, which costs a level of indentation
// per alternative and buries long chains: 14357 of these on the 3.x ARM64
// sample and 30993 on the x86_64 one.
//
// Only fires when the else body is EXACTLY one if-construct and nothing
// else, so no statement or comment can be lost. The inner construct's own
// else/else-if clauses come along, and its closing brace is dropped because
// the outer one now closes the whole chain.
func collapseElseIfStmt(body []Stmt) ([]Stmt, bool) {
	changed := false
	for _, s := range body {
		c := asConstruct(s)
		if c == nil || len(c.Clauses) == 0 {
			continue
		}
		last := len(c.Clauses) - 1
		if c.Clauses[last].Header != "} else {" {
			continue
		}
		inner := onlyConstruct(c.Clauses[last].Body)
		if inner == nil || !inner.isIf() {
			continue
		}
		// The inner clauses move up one nesting level.
		for i := range inner.Clauses {
			for _, st := range inner.Clauses[i].Body {
				st.shift(-1)
			}
		}
		merged := make([]Clause, 0, last+len(inner.Clauses))
		merged = append(merged, c.Clauses[:last]...)
		merged = append(merged, Clause{
			Header: "} else " + inner.Clauses[0].Header,
			Body:   inner.Clauses[0].Body,
		})
		merged = append(merged, inner.Clauses[1:]...)
		c.Clauses = merged
		changed = true
	}
	return body, changed
}

// onlyConstruct returns the body's single statement when it is a Construct
// and nothing else carries code, else nil.
func onlyConstruct(body []Stmt) *Construct {
	var found *Construct
	for _, s := range body {
		if !isCode(s) {
			return nil // a comment or blank would be lost by merging
		}
		c := asConstruct(s)
		if c == nil || found != nil {
			return nil
		}
		found = c
	}
	return found
}

// removeEmptyElseStmt drops an else clause with no statements in it.
func removeEmptyElseStmt(body []Stmt) ([]Stmt, bool) {
	changed := false
	for _, s := range body {
		c := asConstruct(s)
		if c == nil || len(c.Clauses) < 2 {
			continue
		}
		last := len(c.Clauses) - 1
		if c.Clauses[last].Header != "} else {" {
			continue
		}
		if len(c.Clauses[last].Body) != 0 {
			continue
		}
		c.Clauses = c.Clauses[:last]
		changed = true
	}
	return body, changed
}

// removeEmptyIfStmt drops a single-clause `if (cond) {}` whose body is
// completely empty (not even a comment) and whose condition has no side effects.
// These arise when the CFG structurer elides a runtime slow-path block (such as
// a write-barrier Smi check) inside a diamond branch.
func removeEmptyIfStmt(body []Stmt) ([]Stmt, bool) {
	for i, s := range body {
		c := asConstruct(s)
		if c == nil || !c.isIf() || len(c.Clauses) != 1 || len(c.Clauses[0].Body) != 0 {
			continue
		}
		cond := c.cond()
		if cond == "" || !isPureCondition(cond) {
			continue
		}
		return append(append([]Stmt{}, body[:i]...), body[i+1:]...), true
	}
	return body, false
}

// isPureCondition reports whether a branch condition expression cannot have
// side effects: it contains no function/method/indirect calls (except pure
// top-level `classId(...)`), no assignment/inc/dec operators, and no `as`,
// `await`, or `throw` keywords (which may trap or suspend).
func isPureCondition(cond string) bool {
	code := CodeOutsideStrings(cond)
	if strings.Contains(code, "++") || strings.Contains(code, "--") {
		return false
	}
	for _, kw := range []string{"as", "await", "throw"} {
		if ReferencesIdent(code, kw) {
			return false
		}
	}
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(':
			// A `(` immediately after an identifier char, `]`, or `)` is a call
			// (including `(fn)(x)`), except pure top-level intrinsics
			// `classId(...)`, `isSmi(...)`, `isNotSmi(...)` (never `obj.classId(...)`).
			if i > 0 && (IsIdentChar(code[i-1]) || code[i-1] == ']' || code[i-1] == ')') {
				pureIntrinsic := false
				for _, name := range []string{"classId", "isSmi", "isNotSmi"} {
					if i >= len(name) && code[i-len(name):i] == name &&
						(i == len(name) || (!IsIdentChar(code[i-len(name)-1]) && code[i-len(name)-1] != '.')) {
						pureIntrinsic = true
						break
					}
				}
				if !pureIntrinsic {
					return false
				}
			}
		case '=':
			prev := byte(0)
			if i > 0 {
				prev = code[i-1]
			}
			next := byte(0)
			if i+1 < len(code) {
				next = code[i+1]
			}
			if prev == '=' || prev == '!' || prev == '<' || prev == '>' || next == '=' {
				continue
			}
			return false
		}
	}
	return true
}

// singleReturn returns the body's only statement when it is a `return ...;`,
// else "".
func singleReturn(body []Stmt) string {
	var found string
	for _, s := range body {
		if !isCode(s) {
			continue
		}
		l := asLine(s)
		if l == nil || found != "" || !strings.HasPrefix(l.Text, "return") {
			return ""
		}
		found = l.Text
	}
	return found
}

// collapseRedundantGuardedReturnStmt drops `if (c) { return X; }` when the
// very next statement is the same `return X;` -- the guard cannot change the
// outcome.
func collapseRedundantGuardedReturnStmt(body []Stmt) ([]Stmt, bool) {
	for i := 0; i+1 < len(body); i++ {
		c := asConstruct(body[i])
		if c == nil || !c.isIf() || len(c.Clauses) != 1 {
			continue
		}
		ret := singleReturn(c.body())
		if ret == "" {
			continue
		}
		next := asLine(body[i+1])
		if next == nil || next.Text != ret {
			continue
		}
		return append(append([]Stmt{}, body[:i]...), body[i+1:]...), true
	}
	return body, false
}

// collapseDuplicateReturnsStmt removes an immediately repeated `return X;`.
func collapseDuplicateReturnsStmt(body []Stmt) ([]Stmt, bool) {
	for i := 0; i+1 < len(body); i++ {
		a, b := asLine(body[i]), asLine(body[i+1])
		if a == nil || b == nil || a.Text != b.Text || !strings.HasPrefix(a.Text, "return") {
			continue
		}
		return append(append([]Stmt{}, body[:i]...), body[i+1:]...), true
	}
	return body, false
}

// containsContinue reports whether the body has a `continue;` that belongs to
// THIS loop -- one not swallowed by a nested loop.
//
// The text version tested `indent >= loop indent`, which is every continue in
// the body including those inside a nested `while`, where the keyword targets
// the inner loop and says nothing about the outer one. That direction is
// conservative -- it declined to unwrap loops it safely could have -- so this
// is a coverage gain, not a correctness fix. The tree lets the nested loop
// actually be skipped.
func containsContinueForThisLoop(body []Stmt) bool {
	for _, s := range body {
		switch n := s.(type) {
		case *Line:
			if n.Text == "continue;" {
				return true
			}
		case *Construct:
			if isLoopHeader(n.Clauses[0].Header) {
				continue // a `continue;` in there belongs to the inner loop
			}
			for i := range n.Clauses {
				if containsContinueForThisLoop(n.Clauses[i].Body) {
					return true
				}
			}
		}
	}
	return false
}

func isLoopHeader(header string) bool {
	return strings.HasPrefix(header, "while (") ||
		strings.HasPrefix(header, "for (") ||
		header == "do {"
}

// bodyTerminatesStmt reports whether the body's last statement transfers
// control out of the block.
func bodyTerminatesStmt(body []Stmt) bool {
	last := lastCode(body)
	if last == nil {
		return false
	}
	l := asLine(last)
	if l == nil {
		return false
	}
	for _, kw := range []string{"return", "break", "continue", "throw", "rethrow"} {
		if l.Text == kw || strings.HasPrefix(l.Text, kw+" ") || strings.HasPrefix(l.Text, kw+";") {
			return true
		}
	}
	return false
}

// unwrapDeadWhileTrueStmt removes a `while (true) { ... }` whose body cannot
// loop: it has no `continue;` of its own and always terminates.
func unwrapDeadWhileTrueStmt(body []Stmt) ([]Stmt, bool) {
	for i, s := range body {
		c := asConstruct(s)
		if c == nil || !c.isWhileTrue() {
			continue
		}
		inner := c.body()
		if containsContinueForThisLoop(inner) || !bodyTerminatesStmt(inner) {
			continue
		}
		for _, n := range inner {
			n.shift(-1)
		}
		out := append([]Stmt{}, body[:i]...)
		out = append(out, inner...)
		out = append(out, body[i+1:]...)
		return out, true
	}
	return body, false
}

// collapseIfElseReturnStmt collapses an if whose branches both return the
// same value:
//
//	if (c) { return X; } else { return X; }  ->  return X;
//	if (c) { return X; } return X;           ->  return X;
//
// The text version could only ever do the second of these. Its else handling
// looked for a line reading `else {`, which this emitter never writes -- it
// writes `} else {` -- so that half was unreachable. And because its
// brace-counting treated `} else {` as net zero, "the if's block" ran to the
// END of the whole if-else, making the then-branch look like it held both
// branches' statements. A clause is a field here, so both shapes are decided
// by asking rather than by counting.
func collapseIfElseReturnStmt(body []Stmt) ([]Stmt, bool) {
	for i, s := range body {
		c := asConstruct(s)
		if c == nil || !c.isIf() {
			continue
		}
		thenRet := singleReturn(c.Clauses[0].Body)
		if thenRet == "" {
			continue
		}
		ind := c.Ind
		// Both branches return the same value.
		if len(c.Clauses) == 2 && c.Clauses[1].Header == "} else {" {
			if singleReturn(c.Clauses[1].Body) != thenRet {
				continue
			}
			out := append([]Stmt{}, body[:i]...)
			out = append(out, &Line{Ind: ind, Text: thenRet})
			out = append(out, body[i+1:]...)
			return out, true
		}
		// A guard followed by the same return.
		if len(c.Clauses) != 1 {
			continue
		}
		var next *Line
		for _, r := range body[i+1:] {
			if isCode(r) {
				next = asLine(r)
				break
			}
		}
		if next == nil || next.Text != thenRet {
			continue
		}
		out := append([]Stmt{}, body[:i]...)
		out = append(out, &Line{Ind: ind, Text: thenRet})
		out = append(out, body[i+1:]...)
		return out, true
	}
	return body, false
}

// deadStoreEliminationStmt removes an assignment whose variable is reassigned
// by the very next statement without being read in between, provided the
// dropped right-hand side cannot do anything but compute a value.
//
// "The next statement" is a sibling here. The text version used the next
// LINE, which meant a store immediately followed by a nested block's first
// line was compared against a statement in a different scope.
func deadStoreEliminationStmt(body []Stmt) ([]Stmt, bool) {
	for i := 0; i+1 < len(body); i++ {
		a, b := asLine(body[i]), asLine(body[i+1])
		if a == nil || b == nil {
			continue
		}
		lhsA, rhsA, ok := splitSimpleAssign(a.Text)
		if !ok || HasSideEffect(rhsA) {
			continue
		}
		lhsB, rhsB, ok := splitSimpleAssign(b.Text)
		if !ok || lhsB != lhsA {
			continue
		}
		if ReferencesIdent(rhsB, lhsA) {
			continue
		}
		return append(append([]Stmt{}, body[:i]...), body[i+1:]...), true
	}
	return body, false
}

// splitSimpleAssign splits `name = expr;` into its parts. It rejects
// declarations, compound assignments and comparisons.
func splitSimpleAssign(text string) (lhs, rhs string, ok bool) {
	n := len(text)
	if n < 4 || text[n-1] != ';' {
		return "", "", false
	}
	// Scan leading \w+ identifier.
	i := 0
	for i < n && isWordByte(text[i]) {
		i++
	}
	if i == 0 {
		return "", "", false
	}
	lhsEnd := i
	for i < n && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	if i >= n || text[i] != '=' {
		return "", "", false
	}
	i++
	if i < n && text[i] == '=' {
		return "", "", false
	}
	for i < n && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	if i >= n-1 {
		return "", "", false
	}
	return text[:lhsEnd], text[i : n-1], true
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// removeSelfAssignStmt removes redundant self-assignments like `x = x;`.
func removeSelfAssignStmt(body []Stmt) ([]Stmt, bool) {
	for i, s := range body {
		l := asLine(s)
		if l == nil {
			continue
		}
		lhs, rhs, ok := splitSimpleAssign(l.Text)
		if ok && lhs == rhs {
			return append(append([]Stmt{}, body[:i]...), body[i+1:]...), true
		}
	}
	return body, false
}
