package stmt

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	// rawAwaitCallRe matches the legacy `await t1(fut); // await` placeholder form
	// only (strictly a `tN` temp with a single argument and `// await` comment),
	// so ordinary Dart `await fn(a, b);` calls emitted by LinearizePre218AsyncStmt
	// are never misread as `final fn = await a, b;` on subsequent passes.
	rawAwaitCallRe = regexp.MustCompile(`^await\s+(t\d+)\(([^,]*)\);\s*//\s*await\s*$`)

	// suspendStateAwaitRe matches `_SuspendState._await(fut)` or `_SuspendState._await(state, fut)`
	suspendStateAwaitRe = regexp.MustCompile(`^(?:final\s+([A-Za-z_]\w*)\s*=\s*)?_SuspendState\._await\((.*)\);?$`)

	// suspendStateReturnRe matches `_SuspendState._returnAsync(future, res);` or `_SuspendState._returnAsyncNotFuture(future, res);`
	suspendStateReturnRe = regexp.MustCompile(`^_SuspendState\._returnAsync(?:NotFuture)?\((.*)\);?$`)

	// streamIteratorInitRe matches `final it = new _StreamIterator(stream);` or `it = new _StreamIterator(stream);`
	streamIteratorInitRe = regexp.MustCompile(`^(?:final\s+)?([A-Za-z_]\w*)\s*=\s*new\s+_StreamIterator\((.+?)\);?$`)

	// streamMoveNextCondRe matches `await it.moveNext()` or `await it.moveNext() == true`
	streamMoveNextCondRe = regexp.MustCompile(`^await\s+([A-Za-z_]\w*)\.moveNext\(\)(?:\s*==\s*true)?$`)
)

// LinearizeAsyncStmt rewrites async helper idioms whose source meaning is
// explicit in the emitted text (await helper calls and StreamIterator await-for
// loops). It deliberately does NOT flatten `if (state == 0/1/...)` trees.
//
// Compact SuspendState lowering stores a resume PC, not a small source-level
// state ordinal. More importantly, an async function may contain ordinary user
// branches comparing an integer named `state`; removing those branches changes
// program semantics. Structural control flow is therefore preserved unless a
// separate lowering-specific proof exists.
func LinearizeAsyncStmt(stmts []Stmt) ([]Stmt, bool) {
	if !treeContainsAny(stmts, "await ", "_SuspendState.", "_StreamIterator(") {
		return stmts, false
	}
	anyChanged := false

	var walk func([]Stmt) ([]Stmt, bool)
	walk = func(body []Stmt) ([]Stmt, bool) {
		bodyChanged := false
		for i := 0; i < len(body); i++ {
			// First, rewrite individual raw await/return calls in lines
			if line := asLine(body[i]); line != nil {
				t := strings.TrimSpace(line.Text)
				if m := rawAwaitCallRe.FindStringSubmatch(t); m != nil {
					tmpVar := m[1]
					arg := strings.TrimSpace(m[2])
					if arg != "" {
						line.Text = fmt.Sprintf("final %s = await %s;", tmpVar, arg)
					} else {
						line.Text = fmt.Sprintf("await %s;", tmpVar)
					}
					bodyChanged = true
					anyChanged = true
					continue
				}
				if m := suspendStateAwaitRe.FindStringSubmatch(t); m != nil {
					resVar := m[1]
					arg := strings.TrimSpace(m[2])
					if parts := splitInterpolationParts(arg); len(parts) > 1 {
						arg = strings.TrimSpace(parts[len(parts)-1])
					}
					if resVar != "" {
						line.Text = fmt.Sprintf("final %s = await %s;", resVar, arg)
					} else {
						line.Text = fmt.Sprintf("await %s;", arg)
					}
					bodyChanged = true
					anyChanged = true
					continue
				}
				if m := suspendStateReturnRe.FindStringSubmatch(t); m != nil {
					arg := strings.TrimSpace(m[1])
					if parts := splitInterpolationParts(arg); len(parts) > 1 {
						arg = strings.TrimSpace(parts[len(parts)-1])
					}
					line.Text = fmt.Sprintf("return %s;", arg)
					bodyChanged = true
					anyChanged = true
					continue
				}
			}

			// Check for Stream `await for` loop pattern
			if c := asConstruct(body[i]); c != nil {
				if len(c.Clauses) == 1 && strings.HasPrefix(c.Clauses[0].Header, "while (") {
					cond := strings.TrimSpace(c.cond())
					if mStream := streamMoveNextCondRe.FindStringSubmatch(cond); mStream != nil {
						iterVar := mStream[1]
						prevIdx := prevCodeIndex(body, i)
						if prevIdx >= 0 {
							if initLine := asLine(body[prevIdx]); initLine != nil {
								if mInit := streamIteratorInitRe.FindStringSubmatch(strings.TrimSpace(initLine.Text)); mInit != nil && mInit[1] == iterVar {
									streamExpr := strings.TrimSpace(mInit[2])
									inner := c.body()
									if len(inner) > 0 {
										if firstLine := asLine(firstCode(inner)); firstLine != nil {
											if mCurr := currentAssignRe.FindStringSubmatch(strings.TrimSpace(firstLine.Text)); mCurr != nil && currentAssignIterVar(mCurr) == iterVar {
												itemVar := mCurr[1]
												newInner := make([]Stmt, 0, len(inner)-1)
												firstFound := false
												for _, st := range inner {
													if !firstFound && st == Stmt(firstLine) {
														firstFound = true
														continue
													}
													newInner = append(newInner, st)
												}
												declPrefix := "final "
												if !strings.HasPrefix(firstLine.Text, "final ") && !strings.HasPrefix(firstLine.Text, "var ") {
													declPrefix = ""
												}
												awaitForLoop := &Construct{
													Ind:     c.Ind,
													Closer:  c.Closer,
													Clauses: []Clause{{Header: "await for (" + declPrefix + itemVar + " in " + streamExpr + ") {", Body: newInner}},
												}
												out := append([]Stmt{}, body[:prevIdx]...)
												out = append(out, body[prevIdx+1:i]...)
												out = append(out, awaitForLoop)
												out = append(out, body[i+1:]...)

												body = out
												bodyChanged = true
												anyChanged = true
												break
											}
										}
									}
								}
							}
						}
					}
				}
			}

			// Recurse into ordinary control-flow constructs, but preserve their
			// structure. Async evidence elsewhere in the function is not proof that
			// this particular branch is compiler suspension machinery.
			if c := asConstruct(body[i]); c != nil {
				for ci := range c.Clauses {
					var cChanged bool
					c.Clauses[ci].Body, cChanged = walk(c.Clauses[ci].Body)
					bodyChanged = bodyChanged || cChanged
				}
			}
		}
		return body, bodyChanged
	}

	res, changed := walk(stmts)
	return res, changed || anyChanged
}

var (
	pre218HelperNames = []string{
		"_completeWithNoFutureOnAsyncReturn",
		"_completeOnAsyncReturn",
		"_completeOnAsyncError",
		"_awaitHelper",
		"_AsyncStarStreamController.addStream",
		"_AsyncStarStreamController.addError",
		"_AsyncStarStreamController.add",
		"_AsyncStarStreamController.close",
	}

	// _SyncIterator field assignment in sync* :sync_op.
	// Verified in SDK sdk/lib/_internal/vm/lib/core_patch.dart across all
	// pre-2.18 releases (2.10.0..2.17.6):
	//   uncompressed (8B slots): _current = +40 (f39), _yieldEachIterable = +48 (f47)
	//   compressed   (4B slots): _current = +24 (f23), _yieldEachIterable = +28 (f27)
	syncIterFieldAssignRe = regexp.MustCompile(`^arg1\.([A-Za-z_]\w*)\s*=\s*(.+);$`)

	// Continuation state-machine bookkeeping store between `_current`/`_yieldEachIterable`
	// and `return true;`: `<ctx>.<field> = <const|ident|ident & 0xffffffff>;`.
	// Rejects `arg1.*`, `global.*`, and any side-effecting call/operator RHS.
	syncStateStoreRe = regexp.MustCompile(`^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*=\s*(-?\d+|null|true|false|[A-Za-z_]\w*(?:\s*&\s*0xffffffff)?);$`)

	// Pure return expression after `_AsyncStarStreamController.close(...)`
	// (e.g. `return local_m112.f15;` returning `:controller_stream`).
	pureReturnExprRe = regexp.MustCompile(`^(?:null|true|false|-?\d+|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)$`)

	// Simple terminal throw/rethrow line after `_AsyncStarStreamController.close(...)`.
	rethrowLineRe = regexp.MustCompile(`^(?:final\s+[A-Za-z_]\w*\s*=\s*)?(?:ReThrow|Throw)\(.*\);$`)
)

// LinearizePre218AsyncStmt folds Dart < 2.18 continuation.dart helper calls
// inside `:async_op` / `:sync_op` bodies into source-level `await`, `return`,
// `throw`, `yield`, and `yield*` statements. kind must be "async", "async*",
// or "sync*"; an empty or unrecognized kind is a strict no-op so ordinary
// functions are never rewritten. compressed selects the exact `_SyncIterator`
// field layout (compressed f23/f27 vs uncompressed f39/f47).
func LinearizePre218AsyncStmt(stmts []Stmt, kind string, compressed bool) ([]Stmt, bool) {
	if kind != "async" && kind != "async*" && kind != "sync*" {
		return stmts, false
	}
	allLines := PrintStmts(stmts)
	anyChanged := false

	var walk func([]Stmt) ([]Stmt, bool)
	walk = func(body []Stmt) ([]Stmt, bool) {
		bodyChanged := false
		for i := 0; i < len(body); i++ {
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
			t := strings.TrimSpace(line.Text)

			if kind == "async" || kind == "async*" {
				if resVar, fnName, args, ok := parsePre218HelperCall(t); ok {
					rewritten := ""
					dropNextReturn := false
					dropNextCancelIf := false

					resRefs := 0
					if resVar != "" {
						resRefs = countLinesReferencingIdent(allLines, resVar)
					}
					nextReturnsRes := false
					if resVar != "" && i+1 < len(body) {
						if nl := asLine(body[i+1]); nl != nil && strings.TrimSpace(nl.Text) == "return "+resVar+";" {
							nextReturnsRes = true
						}
					}
					resUnusedOrNextRet := resVar == "" || resRefs <= 1 || (resRefs == 2 && nextReturnsRes)

					switch fnName {
					case "_awaitHelper":
						if len(args) >= 1 && args[0] != "" {
							if resVar != "" && resRefs > 1 && !(resRefs == 2 && nextReturnsRes) {
								rewritten = fmt.Sprintf("final %s = await %s;", resVar, args[0])
							} else {
								rewritten = fmt.Sprintf("await %s;", args[0])
							}
							dropNextReturn = true
						}
					case "_completeOnAsyncReturn", "_completeWithNoFutureOnAsyncReturn":
						if resUnusedOrNextRet && len(args) >= 2 && args[1] != "" {
							rewritten = fmt.Sprintf("return %s;", args[1])
							dropNextReturn = true
						}
					case "_completeOnAsyncError":
						if resUnusedOrNextRet && len(args) >= 2 && args[1] != "" {
							rewritten = fmt.Sprintf("throw %s;", args[1])
							dropNextReturn = true
						}
					case "_AsyncStarStreamController.add", "_AsyncStarStreamController.addStream":
						if kind == "async*" && len(args) >= 2 && args[1] != "" {
							kw := "yield"
							if fnName == "_AsyncStarStreamController.addStream" {
								kw = "yield*"
							}
							if resUnusedOrNextRet {
								rewritten = fmt.Sprintf("%s %s;", kw, args[1])
								dropNextReturn = true
							} else if resVar != "" && resRefs == 2 && i+1 < len(body) && isAsyncStarYieldCancelIf(body[i+1], resVar) {
								// continuation.dart:1322-1326 wraps every async* yield/yield*
								// in `if (:controller.add(expr)) return null; else <suspend/close>;`.
								rewritten = fmt.Sprintf("%s %s;", kw, args[1])
								dropNextCancelIf = true
							}
						}
					case "_AsyncStarStreamController.addError":
						if kind == "async*" && resUnusedOrNextRet && len(args) >= 2 && args[1] != "" {
							rewritten = fmt.Sprintf("throw %s;", args[1])
							dropNextReturn = true
						}
					case "_AsyncStarStreamController.close":
						if kind == "async*" && resUnusedOrNextRet && len(args) >= 1 {
							// Do not emit `return;` right in front of `ReThrow()` / `Throw()`
							// inside a finally unwind block (that would make the rethrow dead).
							if i+1 < len(body) {
								if nl := asLine(body[i+1]); nl != nil && rethrowLineRe.MatchString(strings.TrimSpace(nl.Text)) {
									continue
								}
							}
							rewritten = "return;"
							dropNextReturn = true
						}
					}
					if rewritten != "" {
						line.Text = rewritten
						bodyChanged = true
						anyChanged = true
						if dropNextCancelIf && i+1 < len(body) {
							body = append(body[:i+1], body[i+2:]...)
							continue
						}
						if dropNextReturn && i+1 < len(body) {
							if nextLine := asLine(body[i+1]); nextLine != nil {
								nt := strings.TrimSpace(nextLine.Text)
								drop := nt == "return null;" || nt == "return;" || (resVar != "" && nt == "return "+resVar+";")
								if !drop && fnName == "_AsyncStarStreamController.close" {
									if rest, ok := strings.CutPrefix(nt, "return "); ok {
										if expr, ok2 := strings.CutSuffix(strings.TrimSpace(rest), ";"); ok2 && pureReturnExprRe.MatchString(strings.TrimSpace(expr)) {
											drop = true
										}
									}
								}
								if drop {
									body = append(body[:i+1], body[i+2:]...)
								}
							}
						}
						continue
					}
				}
			}

			if kind == "sync*" {
				if t == "return false;" {
					line.Text = "return;"
					bodyChanged = true
					anyChanged = true
					continue
				}
				if t == "return true;" {
					// Look back past at most 3 pure continuation state stores
					// (`:await_jump_var` / `:await_ctx_var`) for `arg1.<_current|_yieldEachIterable> = val;`.
					storeIdx := -1
					yieldKw := ""
					yieldVal := ""
					stateCount := 0
					stateIndices := map[int]bool{}
					for j := i - 1; j >= 0; j-- {
						prev := asLine(body[j])
						if prev == nil {
							break
						}
						pt := strings.TrimSpace(prev.Text)
						if pt == "" || strings.HasPrefix(pt, "//") {
							continue
						}
						if lbl, isLbl := strings.CutSuffix(pt, ":;"); isLbl && strings.HasPrefix(lbl, "block_") {
							// Never cross a referenced jump target; unreferenced labels are
							// skipped during lookback and preserved in output below.
							if countLinesReferencingIdent(allLines, lbl) <= 1 {
								continue
							}
							break
						}
						if kw, val, matched := matchSyncIteratorYieldAssign(pt, compressed); matched {
							storeIdx = j
							yieldKw = kw
							yieldVal = val
							break
						}
						if stateCount < 3 && isSyncStateStore(pt) {
							stateIndices[j] = true
							stateCount++
							continue
						}
						break
					}
					if storeIdx >= 0 {
						yieldVal = strings.TrimSuffix(strings.TrimSpace(yieldVal), " & 0xffffffff")
						yieldLine := &Line{Ind: line.Ind, Text: fmt.Sprintf("%s %s;", yieldKw, yieldVal)}
						// Preserve any comments or labels between storeIdx and i so orphan
						// CFG barriers and annotations are never silently dropped.
						kept := make([]Stmt, 0, i-storeIdx)
						for k := storeIdx + 1; k < i; k++ {
							if !stateIndices[k] {
								kept = append(kept, body[k])
							}
						}
						out := make([]Stmt, 0, len(body)-(i-storeIdx)+len(kept))
						out = append(out, body[:storeIdx]...)
						out = append(out, kept...)
						out = append(out, yieldLine)
						out = append(out, body[i+1:]...)
						body = out
						i = storeIdx + len(kept)
						bodyChanged = true
						anyChanged = true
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

// matchSyncIteratorYieldAssign matches exact `_SyncIterator._current` (`yield`)
// and `_SyncIterator._yieldEachIterable` (`yield*`) assignments on `arg1`.
// Other `_SyncIterator` fields (`_moveNextFn`, `_yieldEachIterator`, `_stack`)
// are deliberately rejected.
func matchSyncIteratorYieldAssign(line string, compressed bool) (kw, val string, ok bool) {
	m := syncIterFieldAssignRe.FindStringSubmatch(line)
	if m == nil {
		return "", "", false
	}
	field, rhs := m[1], m[2]
	switch field {
	case "_current", "current":
		return "yield", rhs, true
	case "_yieldEachIterable":
		return "yield*", rhs, true
	}
	if compressed {
		switch field {
		case "f23":
			return "yield", rhs, true
		case "f27":
			return "yield*", rhs, true
		}
	} else {
		switch field {
		case "f39":
			return "yield", rhs, true
		case "f47":
			return "yield*", rhs, true
		}
	}
	return "", "", false
}

func isSyncStateStore(line string) bool {
	m := syncStateStoreRe.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	lhs := m[1]
	if strings.HasPrefix(lhs, "arg1.") || strings.HasPrefix(lhs, "global.") {
		return false
	}
	return true
}

// isAsyncStarYieldCancelIf recognizes the compiler-generated suspend/cancel
// branch emitted immediately after `_AsyncStarStreamController.add/addStream`
// (`continuation.dart:1322-1326`): an `if`/`else` whose header references
// resVar and whose arms contain only continuation bookkeeping (state stores,
// controller close, null-check gotos, and terminal `return`/`goto`) with no
// user function calls.
func isAsyncStarYieldCancelIf(s Stmt, resVar string) bool {
	c := asConstruct(s)
	if c == nil || len(c.Clauses) != 2 {
		return false
	}
	if !strings.HasPrefix(c.Clauses[0].Header, "if (") || !ReferencesIdent(c.Clauses[0].Header, resVar) {
		return false
	}
	if c.Clauses[1].Header != "} else {" {
		return false
	}
	for _, cl := range c.Clauses {
		if !isContinuationBookkeepingBody(cl.Body) {
			return false
		}
	}
	return true
}

func isContinuationBookkeepingBody(body []Stmt) bool {
	if len(body) == 0 {
		return false
	}
	hasTerminal := false
	for _, st := range body {
		if c := asConstruct(st); c != nil {
			if len(c.Clauses) != 2 || !strings.HasPrefix(c.Clauses[0].Header, "if (") || !strings.Contains(c.Clauses[0].Header, "== null)") {
				return false
			}
			for _, cl := range c.Clauses {
				if !isContinuationBookkeepingBody(cl.Body) {
					return false
				}
			}
			hasTerminal = true
			continue
		}
		l := asLine(st)
		if l == nil {
			return false
		}
		pt := strings.TrimSpace(l.Text)
		if pt == "" || strings.HasPrefix(pt, "//") {
			continue
		}
		if pt == "return;" || pt == "return null;" || strings.HasPrefix(pt, "goto block_") {
			hasTerminal = true
			continue
		}
		if rest, ok := strings.CutPrefix(pt, "return "); ok {
			if expr, ok2 := strings.CutSuffix(strings.TrimSpace(rest), ";"); ok2 && pureReturnExprRe.MatchString(strings.TrimSpace(expr)) {
				hasTerminal = true
				continue
			}
		}
		if isSyncStateStore(pt) {
			continue
		}
		if _, fnName, _, ok := parsePre218HelperCall(pt); ok && fnName == "_AsyncStarStreamController.close" {
			continue
		}
		return false
	}
	return hasTerminal
}

// parsePre218HelperCall parses a standalone pre-2.18 continuation helper call
// statement with exact parenthesis matching so trailing expressions (e.g.
// `_awaitHelper(a, b) ?? foo(c);`) or comments containing `)` are never misparsed.
func parsePre218HelperCall(line string) (resVar, fnName string, args []string, ok bool) {
	code := strings.TrimSpace(stripLineCommentOutsideStrings(line))
	if code == "" {
		return "", "", nil, false
	}
	rest := code
	if afterFinal, hasFinal := strings.CutPrefix(rest, "final "); hasFinal {
		eqIdx := strings.Index(afterFinal, "=")
		if eqIdx <= 0 {
			return "", "", nil, false
		}
		lhs := strings.TrimSpace(afterFinal[:eqIdx])
		if !isSimpleIdent(lhs) {
			return "", "", nil, false
		}
		resVar = lhs
		rest = strings.TrimSpace(afterFinal[eqIdx+1:])
	}
	for _, candidate := range pre218HelperNames {
		if afterFn, matched := strings.CutPrefix(rest, candidate+"("); matched {
			fnName = candidate
			rest = afterFn
			break
		}
	}
	if fnName == "" {
		return "", "", nil, false
	}
	// Walk from just after the opening '(' to find its exact matching ')'.
	depth := 1
	var quote byte
	escaped := false
	closeIdx := -1
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				if c != ')' {
					return "", "", nil, false
				}
				closeIdx = i
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx < 0 {
		return "", "", nil, false
	}
	if strings.TrimSpace(rest[closeIdx+1:]) != ";" {
		return "", "", nil, false
	}
	return resVar, fnName, splitTopLevelArgs(rest[:closeIdx]), true
}

func stripLineCommentOutsideStrings(s string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			return s[:i]
		}
	}
	return s
}

// splitTopLevelArgs splits a comma-separated argument list at nesting depth 0,
// respecting parentheses, brackets, braces, and quoted string literals.
func splitTopLevelArgs(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	depth := 0
	var quote byte
	escaped := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}

func countLinesReferencingIdent(lines []string, ident string) int {
	total := 0
	for _, l := range lines {
		if ReferencesIdent(l, ident) {
			total++
		}
	}
	return total
}
