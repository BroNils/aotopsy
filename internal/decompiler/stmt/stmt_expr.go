package stmt

import (
	"strconv"
	"strings"
)

// Expression-level cleanup, driven off the statement tree and the expression
// tree instead of line regexes.
//
// The regex versions had to guess where an expression started and ended, and
// each guess was a separate hazard: the constant folder matched `(1 + 2)`
// inside `foo(1 + 2)` and turned the call into `foo3`, and the negation
// rewriter matched across `||` and applied De Morgan to one conjunct, turning
// `!(a == b || c == d)` into `a != b || c == d`. Both were fixed by narrowing
// the patterns, which is a way of saying the patterns could not tell an
// expression from its surroundings.
//
// Here the statement tree says which text IS an expression, and the
// expression parser either understands that text completely or refuses it. A
// pass that refuses leaves the text byte-for-byte alone.

// splitAssignOrReturnLine matches `[final ]LHS = RHS;` or `return RHS;` without
// regex backtracking.
func splitAssignOrReturnLine(text string) (prefix, rhs string, ok bool) {
	n := len(text)
	if n < 4 || text[n-1] != ';' {
		return "", "", false
	}
	// Fast path: `return RHS;`
	if strings.HasPrefix(text, "return") && (text[6] == ' ' || text[6] == '\t') {
		i := 6
		for i < n-1 && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		if i < n-1 {
			return text[:i], text[i : n-1], true
		}
		return "", "", false
	}
	// `[final ][A-Za-z_][\w.]*(?:\[[^\]]*\])?\s*=\s*(.+);`
	i := 0
	if strings.HasPrefix(text, "final") && (text[5] == ' ' || text[5] == '\t') {
		i = 5
		for i < n && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
	}
	if i >= n || !((text[i] >= 'A' && text[i] <= 'Z') || (text[i] >= 'a' && text[i] <= 'z') || text[i] == '_') {
		return "", "", false
	}
	i++
	for i < n && (isWordByte(text[i]) || text[i] == '.') {
		i++
	}
	if i < n && text[i] == '[' {
		i++
		for i < n && text[i] != ']' {
			i++
		}
		if i >= n {
			return "", "", false
		}
		i++
	}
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
	return text[:i], text[i : n-1], true
}

// rewriteExprs applies fn to every expression slot in the tree, replacing the
// slot when fn returns a different expression. Slots whose text the
// expression parser cannot model are skipped untouched.
func rewriteExprs(stmts []Stmt, fn func(Expr) Expr) bool {
	changed := false
	rewrite := func(src string) (string, bool) {
		out := rewriteExprText(src, fn)
		return out, out != src
	}
	var walk func([]Stmt)
	walk = func(body []Stmt) {
		for _, s := range body {
			switch n := s.(type) {
			case *Line:
				if prefix, rhs, ok := splitAssignOrReturnLine(n.Text); ok {
					if got, ch := rewrite(rhs); ch {
						n.Text = prefix + got + ";"
						changed = true
					}
				}
			case *Construct:
				for i := range n.Clauses {
					h := n.Clauses[i].Header
					cond := headerCond(h)
					if cond == "" || cond == "true" {
						walk(n.Clauses[i].Body)
						continue
					}
					// Only rewrite conditions of constructs whose header is
					// a single expression. A `for (init; cond; step)` header
					// holds three, and headerCond would hand back all of it.
					if strings.HasPrefix(h, "for (") || strings.Contains(cond, ";") {
						walk(n.Clauses[i].Body)
						continue
					}
					if got, ch := rewrite(cond); ch {
						open := strings.Index(h, "(")
						n.Clauses[i].Header = h[:open+1] + got + ") {"
						changed = true
					}
					walk(n.Clauses[i].Body)
				}
			}
		}
	}
	walk(stmts)
	return changed
}

// rewriteExprText applies fn to an expression AND to every expression nested
// inside the parts the expression tree keeps opaque: call arguments, index
// subscripts, and parenthesised groups that carry a suffix.
//
// Those parts have to be reached explicitly. `(PP + (11 << 12)).f504` parses
// as a single Atom -- a parenthesised group with a `.f504` suffix binds
// tighter than any operator, so the tree deliberately does not decompose it
// -- and without this the inner `11 << 12` never reached the constant folder.
// The regex version folded it, by virtue of not knowing what an expression
// was; losing that would have been a real regression, measured as
// `(PP + 45056)` turning back into `(PP + (11 << 12))` on the compare_sample
// sweep.
func rewriteExprText(src string, fn func(Expr) Expr) string {
	if tree, ok := parseExpr(src); ok {
		res := fn(descendAtoms(tree, fn))
		resText := printExpr(res)
		if resText != src {
			return resText
		}
	}
	// The whole expression is one opaque atom: descend into its bracket
	// groups instead.
	return rewriteBrackets(src, fn)
}

// descendAtoms rewrites the inside of every Atom in a tree.
//
// An atom can still contain expressions -- `(PP + (11 << 12)).f416` is one
// atom, because the `.f416` suffix binds tighter than any operator -- and
// when such an atom is an OPERAND rather than the whole slot, rewriteExprText
// takes the tree path and would otherwise never look inside it. That left 28
// unfolded `11 << 12` in the compare_sample sweep where the regex version had
// none.
//
// Termination: each descent works on the strict inside of a bracket, so the
// text being processed shrinks at every level.
func descendAtoms(e Expr, fn func(Expr) Expr) Expr {
	switch n := e.(type) {
	case *Atom:
		if got := rewriteBrackets(n.Text, fn); got != n.Text {
			return &Atom{Text: got, P: n.P}
		}
		return n
	case *Unary:
		return &Unary{Op: n.Op, X: descendAtoms(n.X, fn)}
	case *Binary:
		return &Binary{Op: n.Op, L: descendAtoms(n.L, fn), R: descendAtoms(n.R, fn)}
	case *Paren:
		return &Paren{X: descendAtoms(n.X, fn)}
	}
	return e
}

// rewriteBrackets rewrites each top-level comma-separated expression inside
// every bracket group of s, recursively.
func rewriteBrackets(s string, fn func(Expr) Expr) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		switch c := s[i]; c {
		case '"', '\'':
			end := skipStringLiteral(s, i)
			out.WriteString(s[i : end+1])
			i = end + 1
		case '(', '[':
			end, ok := matchBracket(s, i)
			if !ok {
				out.WriteString(s[i:])
				return out.String()
			}
			out.WriteByte(c)
			inner := s[i+1 : end]
			for j, part := range splitArgList(inner) {
				if j > 0 {
					out.WriteString(", ")
				}
				out.WriteString(rewriteExprText(strings.TrimSpace(part), fn))
			}
			out.WriteByte(s[end])
			i = end + 1
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

// matchGenericAngles matches a Dart generic type-argument list `<...>` attached
// directly to a Dart type identifier (e.g. `List<int>`, `Map<String, dynamic>`,
// `_GrowableList<int>`). Returns (closeIndex, true) when balanced and
// containing only valid type syntax, never matching comparisons like `a<b, c>d`
// or shift expressions like `x<1>>2`.
func matchGenericAngles(s string, start int) (int, bool) {
	if start <= 0 || start >= len(s) || s[start] != '<' || !IsIdentChar(s[start-1]) {
		return -1, false
	}
	// Walk back to the start of the identifier immediately preceding `<`.
	idStart := start - 1
	for idStart > 0 && IsIdentChar(s[idStart-1]) {
		idStart--
	}
	// Dart generic type names begin with an uppercase letter (or `_` + uppercase).
	// Lowercase variables (`a<b`) and numeric literals (`0<1`) are comparisons.
	first := s[idStart]
	if first == '_' {
		if idStart+1 >= start || s[idStart+1] < 'A' || s[idStart+1] > 'Z' {
			return -1, false
		}
	} else if first < 'A' || first > 'Z' {
		return -1, false
	}
	if start+1 < len(s) && (s[start+1] == '<' || s[start+1] == '=' || s[start+1] == '>') {
		return -1, false
	}
	depth, parenDepth, braceDepth := 0, 0, 0
	for i := start; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '<':
			if i+1 < len(s) && (s[i+1] == '<' || s[i+1] == '=' || s[i+1] == '>') {
				return -1, false
			}
			depth++
		case c == '>':
			if i+1 < len(s) && s[i+1] == '=' {
				return -1, false
			}
			depth--
			if depth == 0 {
				if parenDepth != 0 || braceDepth != 0 {
					return -1, false
				}
				if i+1 < len(s) && (IsIdentChar(s[i+1]) || s[i+1] == '>') {
					return -1, false
				}
				return i, true
			}
		case c == '(':
			parenDepth++
		case c == ')':
			parenDepth--
			if parenDepth < 0 {
				return -1, false
			}
		case c == '{':
			braceDepth++
		case c == '}':
			braceDepth--
			if braceDepth < 0 {
				return -1, false
			}
		case IsIdentChar(c) || c == ',' || c == ' ' || c == '?' || c == '.':
			// valid inside Dart generic / record / function type arguments
		default:
			return -1, false
		}
	}
	return -1, false
}

// splitArgList splits an argument list on commas that are not inside a nested bracket,
// generic type-argument list, or string literal. An empty input yields no parts.
func splitArgList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\'':
			i = skipStringLiteral(s, i)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '<':
			if depth == 0 {
				if end, ok := matchGenericAngles(s, i); ok {
					i = end
				}
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// negatedComparison maps a comparison to its negation. Only these six can be
// negated by flipping the operator: negating anything else is not a per-node
// rewrite.
var negatedComparison = map[string]string{
	">": "<=", "<": ">=", ">=": "<", "<=": ">", "==": "!=", "!=": "==",
}

// rewriteNegatedComparisonsExpr rewrites `!(a > b)` to `a <= b`.
//
// The regex version needed a hand-tuned operand charset to avoid spanning
// `&&`/`||`, because `!(a == b || c == d)` is NOT `a != b || c == d` -- De
// Morgan flips the connective too, and applying it to one conjunct inverts
// the meaning. Here the operand of `!` is a parsed node, so a comparison is
// distinguishable from a compound expression by its type, and only the
// comparison is rewritten.
func rewriteNegatedComparisonsExpr(e Expr) Expr {
	switch n := e.(type) {
	case *Unary:
		x := rewriteNegatedComparisonsExpr(n.X)
		if n.Op == "!" {
			if b, ok := x.(*Binary); ok {
				if flipped, ok2 := negatedComparison[b.Op]; ok2 {
					return &Binary{Op: flipped, L: b.L, R: b.R}
				}
			}
		}
		return &Unary{Op: n.Op, X: x}
	case *Binary:
		return &Binary{Op: n.Op, L: rewriteNegatedComparisonsExpr(n.L), R: rewriteNegatedComparisonsExpr(n.R)}
	case *Paren:
		return &Paren{X: rewriteNegatedComparisonsExpr(n.X)}
	}
	return e
}

// intLiteral parses an atom as an integer literal, decimal or hex.
func intLiteral(e Expr) (int64, bool) {
	a, ok := e.(*Atom)
	if !ok {
		return 0, false
	}
	t := a.Text
	if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
		v, err := strconv.ParseInt(t[2:], 16, 64)
		return v, err == nil
	}
	v, err := strconv.ParseInt(t, 10, 64)
	return v, err == nil
}

// constantFoldExpr evaluates integer-only subexpressions.
//
// Only operators that are exact on Dart's 64-bit integers are folded. `/` is
// excluded: in Dart it produces a double even for integer operands, so
// folding it would change both the value and the type. Shifts are folded only
// for a count in [0, 63); the SDK's own behaviour outside that range is not
// something to reproduce from memory.
func constantFoldExpr(e Expr) Expr {
	switch n := e.(type) {
	case *Binary:
		l, r := constantFoldExpr(n.L), constantFoldExpr(n.R)
		// Numeric identity folding only: x+0, 0+x, x-0, x*1, 1*x -> x.
		// These hold for any value (integer or tagged pointer), so they never
		// fabricate.
		//
		// The NULL_REG arithmetic fold (null/x22 +/- N -> N) that used to live
		// here was REMOVED: verified against dart-lang/sdk
		// (runtime/vm/constants_arm64.h) `NULL_REG = R22 // Caches NullObject()`
		// -- x22 holds a POINTER to the null object, not the integer 0, so
		// `x22 + N` is field/address arithmetic on the null object, not `N`.
		// Folding it invents a value (a section-A2 audit finding). The x86_64
		// null-object register is handled the same way (never folded).
		if a, aok := l.(*Atom); aok {
			if a.Text == "0" && n.Op == "+" {
				return r
			}
			if a.Text == "1" && n.Op == "*" {
				return r
			}
		}
		if b, bok := r.(*Atom); bok {
			if b.Text == "0" && (n.Op == "+" || n.Op == "-") {
				return l
			}
			if b.Text == "1" && n.Op == "*" {
				return l
			}
		}
		if n.Op == "||" {
			if simplified := simplifyLogicalOr(l, r); simplified != nil {
				return simplified
			}
		}
		a, aok := intLiteral(l)
		b, bok := intLiteral(r)
		if aok && bok {
			if v, ok := foldInt(n.Op, a, b); ok {
				return &Atom{Text: strconv.FormatInt(v, 10), P: precSelector}
			}
		}
		return &Binary{Op: n.Op, L: l, R: r}
	case *Unary:
		x := constantFoldExpr(n.X)
		if n.Op == "-" {
			if v, ok := intLiteral(x); ok {
				return &Atom{Text: strconv.FormatInt(-v, 10), P: precSelector}
			}
		}
		return &Unary{Op: n.Op, X: x}
	case *Paren:
		return &Paren{X: constantFoldExpr(n.X)}
	}
	// NOTE: the `<Array>`/`<GrowableObjectArray>` -> `[]` normalization that
	// used to live here was REMOVED (section-A1 audit finding). `<Array>` is the
	// honest "an Array-typed pool object whose value we could not resolve"
	// placeholder (from `<CidName>` in ResolvePoolDisplay); rewriting it to an
	// empty list literal `[]` asserts a concrete, usually-wrong value and hides
	// the uncertainty -- exactly the fabrication the project forbids. An
	// unresolved placeholder must stay a placeholder.
	return e
}

func isNumericConstExpr(e Expr) bool {
	switch n := e.(type) {
	case *Paren:
		return isNumericConstExpr(n.X)
	case *Unary:
		if n.Op == "-" {
			return isNumericConstExpr(n.X)
		}
		return false
	case *Atom:
		if _, ok := intLiteral(n); ok {
			return true
		}
		if _, err := strconv.ParseFloat(n.Text, 64); err == nil {
			// Guard against NaN text just in case.
			return !strings.EqualFold(n.Text, "nan")
		}
	}
	return false
}

func flattenLogicalOr(e Expr, out *[]Expr) {
	if b, ok := e.(*Binary); ok && b.Op == "||" {
		flattenLogicalOr(b.L, out)
		flattenLogicalOr(b.R, out)
		return
	}
	*out = append(*out, e)
}

func simplifyLogicalOr(l, r Expr) Expr {
	var raw []Expr
	flattenLogicalOr(l, &raw)
	flattenLogicalOr(r, &raw)

	changed := false
	seen := make(map[string]bool, len(raw))
	terms := make([]Expr, 0, len(raw))
	for _, t := range raw {
		txt := printExpr(t)
		if txt == "false" {
			changed = true
			continue
		}
		if HasSideEffect(txt) {
			// A side-effecting disjunct may mutate fields/globals read by
			// earlier pure-looking terms; never deduplicate across it.
			clear(seen)
		} else {
			if seen[txt] {
				changed = true
				continue
			}
			seen[txt] = true
		}
		terms = append(terms, t)
	}
	if len(terms) == 0 {
		return &Atom{Text: "false", P: precSelector}
	}

	// Fold IEEE-754 x64 `ucomisd; jp; jne` disjunction:
	//   `a.isNaN || [b.isNaN ||] a < b || a > b`  -->  `a != b`
	// Sound only when the matched disjuncts are contiguous (never reordering or
	// short-circuiting across any intervening disjunct) and both operands are pure.
	nanIdx := make(map[string]int)
	for i, t := range terms {
		if a, ok := t.(*Atom); ok && strings.HasSuffix(a.Text, ".isNaN") {
			base := strings.TrimSuffix(a.Text, ".isNaN")
			if strings.HasPrefix(base, "(") && strings.HasSuffix(base, ")") {
				base = base[1 : len(base)-1]
			}
			nanIdx[base] = i
		}
	}
	for i := 0; i < len(terms); i++ {
		lt, ok := terms[i].(*Binary)
		if !ok || lt.Op != "<" {
			continue
		}
		lTxt, rTxt := printExpr(lt.L), printExpr(lt.R)
		if HasSideEffect(lTxt) || HasSideEffect(rTxt) {
			continue
		}
		gtIdx := -1
		for j, t := range terms {
			if j == i {
				continue
			}
			if gt, ok2 := t.(*Binary); ok2 && gt.Op == ">" && printExpr(gt.L) == lTxt && printExpr(gt.R) == rTxt {
				gtIdx = j
				break
			}
		}
		if gtIdx < 0 {
			continue
		}
		lNan, hasLNan := nanIdx[lTxt]
		rNan, hasRNan := nanIdx[rTxt]
		lOk := hasLNan || isNumericConstExpr(lt.L)
		rOk := hasRNan || isNumericConstExpr(lt.R)
		if !lOk || !rOk || (!hasLNan && !hasRNan) {
			continue
		}
		drop := map[int]bool{i: true, gtIdx: true}
		first, last := min(i, gtIdx), max(i, gtIdx)
		if hasLNan {
			drop[lNan] = true
			if lNan < first {
				first = lNan
			}
			if lNan > last {
				last = lNan
			}
		}
		if hasRNan {
			drop[rNan] = true
			if rNan < first {
				first = rNan
			}
			if rNan > last {
				last = rNan
			}
		}
		// Require strict contiguity so no intervening disjunct is reordered.
		if last-first+1 != len(drop) {
			continue
		}
		neq := &Binary{Op: "!=", L: lt.L, R: lt.R}
		next := make([]Expr, 0, len(terms)-len(drop)+1)
		for k, t := range terms {
			if k == first {
				next = append(next, neq)
			} else if !drop[k] {
				next = append(next, t)
			}
		}
		terms = next
		changed = true
		break
	}

	if !changed {
		return nil
	}
	res := terms[0]
	for _, t := range terms[1:] {
		res = &Binary{Op: "||", L: res, R: t}
	}
	return res
}

func foldInt(op string, a, b int64) (int64, bool) {
	switch op {
	case "+":
		return a + b, true
	case "-":
		return a - b, true
	case "*":
		return a * b, true
	case "&":
		return a & b, true
	case "|":
		return a | b, true
	case "^":
		return a ^ b, true
	case "<<":
		if b < 0 || b >= 63 {
			return 0, false
		}
		return a << uint(b), true
	case ">>":
		if b < 0 || b >= 63 {
			return 0, false
		}
		return a >> uint(b), true
	case ">>>":
		if b < 0 || b >= 63 {
			return 0, false
		}
		return int64(uint64(a) >> uint(b)), true
	case "%", "~/":
		if b == 0 {
			return 0, false // a runtime error, not a constant
		}
		if op == "%" {
			// Dart's `%` is Euclidean: the result is never negative
			// (int.operator% in sdk/lib/core/int.dart; the VM's BinarySmiOp/
			// BinaryInt64Op add |b| back when the remainder is negative). Go's
			// `%` truncates, so -7 % 3 is -1 in Go and 2 in Dart.
			r := a % b
			if r < 0 {
				if b < 0 {
					r -= b
				} else {
					r += b
				}
			}
			return r, true
		}
		return a / b, true
	}
	return 0, false
}

// cleanExprs runs the expression passes over a tree to a fixed point.
// Parenthesis normalisation is not a separate pass: printExpr emits the
// minimum parentheses Dart's grammar allows, so it happens whenever any slot
// is rewritten.
func CleanExprs(stmts []Stmt) bool {
	any := false
	for i := 0; i < 8; i++ {
		changed := rewriteExprs(stmts, func(e Expr) Expr {
			return constantFoldExpr(rewriteNegatedComparisonsExpr(e))
		})
		any = any || changed
		if !changed {
			break
		}
	}
	return any
}
