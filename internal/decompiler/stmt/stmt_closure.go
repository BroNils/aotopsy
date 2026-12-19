package stmt

import (
	"regexp"
	"strings"
)

var (
	// allocateClosureRe matches `final t0 = AllocateClosure(fn, ctx);`,
	// `final t0 = _Closure(fn, ctx);`, `final t0 = new _Closure(fn, ctx);`.
	// Group 2 is the function/target, group 3 (optional) the captured context.
	allocateClosureRe = regexp.MustCompile(`^(?:final\s+)?([A-Za-z_]\w*)\s*=\s*(?:new\s+)?(?:_?AllocateClosure\d*|_?Closure)\(([^,)]+)(?:,\s*([^)]*))?\);?$`)
)

// closureInliningStmt inlines a closure ALLOCATION temporary into its immediate
// single use, but ONLY when doing so cannot change meaning:
//
//	final t0 = AllocateClosure(print, null);   // no captured context
//	items.forEach(t0);
//	->
//	items.forEach(print);
//
// Two hard rules keep this from fabricating (audit sections A3/A4):
//
//  1. It only fires when the captured context (group 3) is absent or `null`.
//     `AllocateClosure(fn, ctx)` binds `ctx` into the closure; reducing it to
//     the bare tear-off `fn` would silently DROP that binding, so a closure
//     with a real context is left exactly as emitted.
//
//  2. It NEVER synthesizes a lambda body. The body of an `<anonymous closure>`
//     lives in a separate function that is not examined here, so inventing
//     `(item) => fn(item)` would be a guess. The closure reference is moved
//     verbatim; an anonymous-closure reference stays an honest
//     `Owner.method.<anonymous closure>`.
func ClosureInliningStmt(stmts []Stmt) ([]Stmt, bool) {
	if !treeContainsAny(stmts, "Closure") {
		return stmts, false
	}
	anyChanged := false

	var walk func([]Stmt) ([]Stmt, bool)
	walk = func(body []Stmt) ([]Stmt, bool) {
		bodyChanged := false
		for i := 0; i < len(body); i++ {
			// Recurse into nested constructs.
			if c := asConstruct(body[i]); c != nil {
				for ci := range c.Clauses {
					var cChanged bool
					c.Clauses[ci].Body, cChanged = walk(c.Clauses[ci].Body)
					bodyChanged = bodyChanged || cChanged
				}
				continue
			}

			line := asLine(body[i])
			if line == nil {
				continue
			}

			mAlloc := allocateClosureRe.FindStringSubmatch(strings.TrimSpace(line.Text))
			if mAlloc == nil {
				continue
			}
			tmpVar := mAlloc[1]
			fnTarget := strings.TrimSpace(mAlloc[2])
			ctx := strings.TrimSpace(mAlloc[3])

			// Rule 1: a captured context cannot be dropped.
			if ctx != "" && ctx != "null" {
				continue
			}
			if fnTarget == "" {
				continue
			}

			// Inline into the immediately following single use ONLY when tmpVar
			// is never referenced anywhere else in the function (total whole-
			// tree references == 2: this declaration + the single use next).
			if i+1 < len(body) {
				nextLine := asLine(body[i+1])
				if nextLine != nil {
					if ma := AnyAssignRe.FindStringSubmatch(strings.TrimSpace(nextLine.Text)); ma != nil && ma[1] == tmpVar {
						continue
					}
				}
				if nextLine != nil &&
					countIdentOccurrences(nextLine.Text, tmpVar) == 1 &&
					countIdentInStmts(stmts, tmpVar) == 2 {
					newText := ReplaceIdent(nextLine.Text, tmpVar, fnTarget)
					if newText != nextLine.Text {
						nextLine.Text = newText
						body = append(body[:i], body[i+1:]...)
						bodyChanged = true
						anyChanged = true
						i--
						continue
					}
				}
			}
		}
		return body, bodyChanged
	}

	res, changed := walk(stmts)
	return res, changed || anyChanged
}

func countIdentInStmts(stmts []Stmt, ident string) int {
	total := 0
	for _, s := range stmts {
		switch st := s.(type) {
		case *Line:
			total += countIdentOccurrences(st.Text, ident)
		case *Verbatim:
			total += countIdentOccurrences(st.Raw, ident)
		case *Construct:
			for _, cl := range st.Clauses {
				total += countIdentOccurrences(cl.Header, ident)
				total += countIdentInStmts(cl.Body, ident)
			}
		}
	}
	return total
}

func countIdentOccurrences(text, ident string) int {
	if ident == "" || !strings.Contains(text, ident) {
		return 0
	}
	code := CodeOutsideStrings(text)
	firstWord := isWordChar(ident[0])
	lastWord := isWordChar(ident[len(ident)-1])
	count := 0
	pos := 0
	for pos < len(code) {
		idx := strings.Index(code[pos:], ident)
		if idx < 0 {
			break
		}
		abs := pos + idx
		end := abs + len(ident)
		prevWord := abs > 0 && isWordChar(code[abs-1])
		nextWord := end < len(code) && isWordChar(code[end])
		if prevWord != firstWord && nextWord != lastWord {
			count++
		}
		pos = end
	}
	return count
}
