package stmt

import (
	"regexp"
	"strings"
)

var (
	stcAssignRe  = regexp.MustCompile(`^final\s+(t\d+)\s*=\s*Subtype\d*TestCache\((.+)\);$`)
	instOfCallRe = regexp.MustCompile(`^InstanceOf\((.+)\)$`)
	intLitOnlyRe = regexp.MustCompile(`^-?(?:0[xX][0-9a-fA-F]+|\d+)$`)
)

// FoldInstanceOfStmt collapses FlowGraphCompiler::GenerateInstanceOf's
// SubtypeTestCache + InstanceOf diamond (and its surrounding null/Smi and
// declaration-type fast-path guards) into a single Dart `x is T` assignment or
// return statement:
//
//	final t1 = Subtype2TestCache(arg0);
//	if (t1 == null) {
//	  res = InstanceOf(arg0, List<int>);
//	} else if (!t1) {
//	  res = false;
//	} else {
//	  res = true;
//	}
//	->
//	res = arg0 is List<int>;
//
// And when wrapped by a non-nullable null/Smi guard (or 3-clause class-hash
// fast path):
//
//	if (arg0 == null || (arg0 >> 0 & 1) == 0) {
//	  res = false;
//	} else {
//	  res = arg0 is List<int>;
//	}
//	->
//	res = arg0 is List<int>;
func FoldInstanceOfStmt(stmts []Stmt) ([]Stmt, bool) {
	if !treeContainsAny(stmts, "Subtype", " is ", "phi_") {
		return stmts, false
	}
	any := false
	for pass := 0; pass < 32; pass++ {
		root := stmts
		var ch1, ch2 bool
		stmts, ch1 = mapBodies(stmts, func(body []Stmt) ([]Stmt, bool) {
			return foldInstanceOfBody(root, body)
		})
		root = stmts
		if treeContainsAny(root, "var phi_") {
			phiCounts := countPrefixedIdents(root, "phi_")
			stmts, ch2 = mapBodies(stmts, func(body []Stmt) ([]Stmt, bool) {
				return dropUnusedPhiDecls(phiCounts, body)
			})
		}
		if !ch1 && !ch2 {
			break
		}
		any = true
	}
	return stmts, any
}

func foldInstanceOfBody(root, body []Stmt) ([]Stmt, bool) {
	for i := 0; i < len(body); i++ {
		// Pattern A: `final tN = Subtype*TestCache(X);` followed by its 3-way if.
		if i+1 < len(body) {
			if rep, ok := matchSTCDiamond(root, body, i); ok {
				out := make([]Stmt, 0, len(body)-1)
				out = append(out, body[:i]...)
				out = append(out, rep)
				out = append(out, body[i+2:]...)
				return out, true
			}
		}
		// Pattern B / C: Outer null/Smi / declaration-type fast-path guard wrapping `R = X is T;`.
		if rep, ok := matchOuterInstanceOfGuard(body[i]); ok {
			out := append([]Stmt{}, body...)
			out[i] = rep
			return out, true
		}
		// Pattern D: `phi_... = X is T;` immediately followed by `if (phi_...)` / `if (!phi_...)`
		// with no other reference to `phi_...` anywhere in the function.
		if i+1 < len(body) && inlinePhiIsIntoNextIf(root, body, i) {
			out := make([]Stmt, 0, len(body)-1)
			out = append(out, body[:i]...)
			out = append(out, body[i+1:]...)
			return out, true
		}
	}
	return body, false
}

func inlinePhiIsIntoNextIf(root, body []Stmt, i int) bool {
	l := asLine(body[i])
	if l == nil {
		return false
	}
	lhs, rhs, ok := splitSimpleAssign(strings.TrimSpace(l.Text))
	if !ok || !strings.HasPrefix(lhs, "phi_") {
		return false
	}
	if ReferencesIdent(rhs, lhs) {
		return false
	}
	subj, typeName, okIs := parseIsTypeExpr(strings.TrimSpace(rhs))
	if !okIs {
		return false
	}
	c := asConstruct(body[i+1])
	if c == nil || !c.isIf() || len(c.Clauses) == 0 {
		return false
	}
	cond := headerCond(c.Clauses[0].Header)
	neg := false
	switch cond {
	case lhs:
	case "!" + lhs:
		neg = true
	default:
		return false
	}
	// Ensure lhs is referenced NOWHERE else in the entire function (including
	// earlier blocks, enclosing siblings, else-if headers, bodies, and Closers),
	// except its own optional `var phi_...;` declaration, this assignment, and
	// this if-condition.
	if countIdentRefs(root, lhs) != countVarDecls(root, lhs)+2 {
		return false
	}
	if neg {
		c.Clauses[0].Header = "if (" + formatIsExpr(subj, true, typeName) + ") {"
	} else {
		c.Clauses[0].Header = "if (" + formatIsExpr(subj, false, typeName) + ") {"
	}
	return true
}

func dropUnusedPhiDecls(phiCounts map[string]int, body []Stmt) ([]Stmt, bool) {
	var out []Stmt
	changed := false
	for i, s := range body {
		l := asLine(s)
		if l != nil {
			t := strings.TrimSpace(l.Text)
			if strings.HasPrefix(t, "var phi_") && strings.HasSuffix(t, ";") {
				name := strings.TrimSuffix(strings.TrimPrefix(t, "var "), ";")
				if isSimpleIdent(name) && phiCounts[name] == 1 {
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
}

// isValidDartTypeName reports whether s is a syntactically valid Dart type
// expression (e.g. `int`, `List<int>`, `Map<Object, Object>?`, `FutureOr<T>`,
// `(int, {String x})`, `void Function(int)`) and NOT a runtime variable such as
// `t2`, `arg0`, `local_m8`, `phi_b1_x0`, or a compound expression.
func isValidDartTypeName(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" || s == "true" || s == "false" || s == "this" {
		return false
	}
	if strings.ContainsAny(s, "@&;=!|+-*/%^") {
		return false
	}
	switch s {
	case "int", "double", "num", "bool", "dynamic", "void", "Never":
		return true
	case "int?", "double?", "num?", "bool?":
		return true
	}
	if idx := topLevelFunctionKeyword(s); idx > 0 {
		retType := strings.TrimSpace(s[:idx])
		return isValidDartTypeName(retType) && balancedTypeDelims(s[idx+1:])
	}
	// Record type: `(int, String)` or `({int x})?`.
	if s[0] == '(' {
		return balancedTypeDelims(s)
	}
	// Named type must begin with `[A-Z]` or `_[A-Z]` (never lowercase `t2`, `arg0`, `local_m8`, `phi_...`).
	first := s[0]
	if first == '_' {
		if len(s) < 2 || s[1] < 'A' || s[1] > 'Z' {
			return false
		}
	} else if first < 'A' || first > 'Z' {
		return false
	}
	return balancedTypeDelims(s)
}

func topLevelFunctionKeyword(s string) int {
	angle, paren, brace := 0, 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			angle++
		case '>':
			if angle > 0 {
				angle--
			}
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case ' ':
			if angle == 0 && paren == 0 && brace == 0 && (strings.HasPrefix(s[i:], " Function(") || strings.HasPrefix(s[i:], " Function<")) {
				return i
			}
		}
	}
	return -1
}

func balancedTypeDelims(s string) bool {
	angle, paren, brace := 0, 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '<':
			angle++
		case c == '>':
			angle--
			if angle < 0 {
				return false
			}
		case c == '(':
			paren++
		case c == ')':
			paren--
			if paren < 0 {
				return false
			}
		case c == '{':
			brace++
		case c == '}':
			brace--
			if brace < 0 {
				return false
			}
		case c == ' ':
			// Spaces are only valid inside `<...>`, `(...)`, `{...}`, or around ` Function(` / ` Function<`.
			if angle == 0 && paren == 0 && brace == 0 {
				if !strings.HasPrefix(s[i:], " Function(") && !strings.HasPrefix(s[i:], " Function<") {
					return false
				}
			}
		case c == ',':
			if angle == 0 && paren == 0 && brace == 0 {
				return false
			}
		case IsIdentChar(c) || c == '?' || c == '.' || c == ':':
		default:
			return false
		}
	}
	return angle == 0 && paren == 0 && brace == 0
}

func hasTopLevelLowerOrEqRelOp(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			i = skipStringLiteral(s, i)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
			if depth != 0 {
				continue
			}
			c := s[i]
			if c == '?' || c == ':' || c == '=' || c == '<' || c == '>' {
				return true
			}
			if (c == '|' && i+1 < len(s) && s[i+1] == '|') ||
				(c == '&' && i+1 < len(s) && s[i+1] == '&') ||
				(c == '!' && i+1 < len(s) && s[i+1] == '=') {
				return true
			}
		}
	}
	return false
}

func parseIsTypeExpr(rhs string) (subj, typeName string, ok bool) {
	idx := strings.LastIndex(rhs, " is ")
	if idx <= 0 {
		return "", "", false
	}
	subj = strings.TrimSpace(rhs[:idx])
	typeName = strings.TrimSpace(rhs[idx+len(" is "):])
	if subj == "" || !isValidDartTypeName(typeName) {
		return "", "", false
	}
	if hasTopLevelLowerOrEqRelOp(subj) || strings.Contains(subj, " is ") || strings.Contains(subj, " is! ") || strings.Contains(subj, " as ") {
		return "", "", false
	}
	if strings.HasPrefix(subj, "(") && strings.HasSuffix(subj, ")") {
		if end, okP := matchParen(subj, 0); okP && end == len(subj)-1 {
			subj = strings.TrimSpace(subj[1:end])
		}
	}
	if subj == "" {
		return "", "", false
	}
	return subj, typeName, true
}

func splitTwoTypeTestArgs(raw string) (subj, typeName string, ok bool) {
	parts := splitArgList(raw)
	if len(parts) != 2 {
		return "", "", false
	}
	subj = strings.TrimSpace(parts[0])
	typeName = strings.TrimSpace(parts[1])
	if subj == "" || !isValidDartTypeName(typeName) {
		return "", "", false
	}
	return subj, typeName, true
}

func firstTypeTestArg(raw string) (string, bool) {
	parts := splitArgList(raw)
	if len(parts) < 1 || len(parts) > 2 {
		return "", false
	}
	subj := strings.TrimSpace(parts[0])
	if subj == "" {
		return "", false
	}
	return subj, true
}

// singleOutcomeLine returns (lhs, rhs, isReturn, ok) if body has exactly one
// statement line: either `lhs = rhs;` or `return rhs;`.
func singleOutcomeLine(body []Stmt) (lhs, rhs string, isReturn, ok bool) {
	var found *Line
	for _, s := range body {
		if !isCode(s) {
			return "", "", false, false
		}
		l := asLine(s)
		if l == nil || found != nil {
			return "", "", false, false
		}
		found = l
	}
	if found == nil {
		return "", "", false, false
	}
	t := strings.TrimSpace(found.Text)
	if strings.HasPrefix(t, "return ") && strings.HasSuffix(t, ";") {
		return "", strings.TrimSpace(t[len("return ") : len(t)-1]), true, true
	}
	if l, r, okA := splitSimpleAssign(t); okA {
		return l, strings.TrimSpace(r), false, true
	}
	return "", "", false, false
}

func sameOutcomeTarget(lhsA string, retA bool, lhsB string, retB bool) bool {
	if retA != retB {
		return false
	}
	return retA || lhsA == lhsB
}

func wrapForCompoundSubject(subj string) string {
	if !strings.ContainsAny(subj, " +-*/%&|^<>?=") {
		return subj
	}
	if strings.HasPrefix(subj, "(") {
		if end, ok := matchParen(subj, 0); ok && end == len(subj)-1 {
			return subj
		}
	}
	return "(" + subj + ")"
}

func formatIsExpr(subj string, isNeg bool, typeName string) string {
	wrapped := wrapForCompoundSubject(subj)
	if isNeg {
		return wrapped + " is! " + typeName
	}
	return wrapped + " is " + typeName
}

func formatIsTypeStmt(ind int, lhs string, isReturn bool, subj, typeName string) *Line {
	expr := formatIsExpr(subj, false, typeName)
	if isReturn {
		return &Line{Ind: ind, Text: "return " + expr + ";"}
	}
	return &Line{Ind: ind, Text: lhs + " = " + expr + ";"}
}

func countIdentInText(text, ident string) int {
	if ident == "" {
		return 0
	}
	code := CodeOutsideStrings(CodePrefix(text))
	count := 0
	for i := 0; i <= len(code)-len(ident); i++ {
		if code[i:i+len(ident)] != ident {
			continue
		}
		beforeOK := i == 0 || !IsIdentChar(code[i-1])
		afterOK := i+len(ident) == len(code) || !IsIdentChar(code[i+len(ident)])
		if beforeOK && afterOK {
			count++
			i += len(ident) - 1
		}
	}
	return count
}

func countIdentRefs(stmts []Stmt, ident string) int {
	total := 0
	for _, s := range stmts {
		switch n := s.(type) {
		case *Line:
			total += countIdentInText(n.Text, ident)
		case *Construct:
			for _, cl := range n.Clauses {
				total += countIdentInText(cl.Header, ident)
				total += countIdentRefs(cl.Body, ident)
			}
			total += countIdentInText(n.Closer, ident)
		case *Verbatim:
			if strings.TrimSpace(n.Raw) != "" {
				total += countIdentInText(n.Raw, ident)
			}
		}
	}
	return total
}

func countVarDecls(stmts []Stmt, ident string) int {
	want := "var " + ident + ";"
	total := 0
	for _, s := range stmts {
		switch n := s.(type) {
		case *Line:
			if strings.TrimSpace(n.Text) == want {
				total++
			}
		case *Construct:
			for _, cl := range n.Clauses {
				total += countVarDecls(cl.Body, ident)
			}
		}
	}
	return total
}

func matchSTCDiamond(root, body []Stmt, i int) (*Line, bool) {
	decl := asLine(body[i])
	if decl == nil {
		return nil, false
	}
	m := stcAssignRe.FindStringSubmatch(strings.TrimSpace(decl.Text))
	if m == nil {
		return nil, false
	}
	tmpVar := m[1]
	subj, ok := firstTypeTestArg(m[2])
	if !ok || HasSideEffect(subj) {
		return nil, false
	}
	if ReferencesIdent(m[2], tmpVar) {
		return nil, false
	}
	c := asConstruct(body[i+1])
	if c == nil || !c.isIf() || len(c.Clauses) != 3 {
		return nil, false
	}
	// Clause 0: `if (tN == null) { R = InstanceOf(X, T); }`
	c0 := headerCond(c.Clauses[0].Header)
	if c0 != tmpVar+" == null" && c0 != "null == "+tmpVar {
		return nil, false
	}
	lhs0, rhs0, ret0, ok0 := singleOutcomeLine(c.Clauses[0].Body)
	if !ok0 {
		return nil, false
	}
	im := instOfCallRe.FindStringSubmatch(rhs0)
	if im == nil {
		return nil, false
	}
	instSubj, typeName, okI := splitTwoTypeTestArgs(im[1])
	if !okI || instSubj != subj {
		return nil, false
	}
	// Clauses 1 & 2:
	//   `else if (!tN) { R = false; } else { R = true; }`
	// OR
	//   `else if (tN) { R = true; } else { R = false; }`
	if c.Clauses[2].Header != "} else {" {
		return nil, false
	}
	c1 := headerCond(c.Clauses[1].Header)
	lhs1, rhs1, ret1, ok1 := singleOutcomeLine(c.Clauses[1].Body)
	lhs2, rhs2, ret2, ok2 := singleOutcomeLine(c.Clauses[2].Body)
	if !ok1 || !ok2 || !sameOutcomeTarget(lhs0, ret0, lhs1, ret1) || !sameOutcomeTarget(lhs0, ret0, lhs2, ret2) {
		return nil, false
	}
	// Ensure tmpVar is used ONLY by the decl and the two if/else-if headers across the whole function.
	if countIdentRefs(root, tmpVar) != 3 {
		return nil, false
	}
	switch {
	case c1 == "!"+tmpVar && rhs1 == "false" && rhs2 == "true":
		return formatIsTypeStmt(decl.Ind, lhs0, ret0, subj, typeName), true
	case c1 == tmpVar && rhs1 == "true" && rhs2 == "false":
		return formatIsTypeStmt(decl.Ind, lhs0, ret0, subj, typeName), true
	}
	return nil, false
}

func splitTopLevelOr(cond string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(cond); i++ {
		switch cond[i] {
		case '"', '\'':
			i = skipStringLiteral(cond, i)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '|':
			if depth == 0 && i+1 < len(cond) && cond[i+1] == '|' {
				parts = append(parts, strings.TrimSpace(cond[start:i]))
				start = i + 2
				i++
			}
		}
	}
	parts = append(parts, strings.TrimSpace(cond[start:]))
	return parts
}

func isSmiDisjunct(t, subj string) bool {
	return t == "("+subj+" >> 0 & 1) == 0" || t == "("+subj+" & 1) == 0"
}

func isNullOrSmiDisjunct(t, subj string) bool {
	return t == subj+" == null" || t == "null == "+subj || isSmiDisjunct(t, subj)
}

func isNullOrSmiGuardOn(cond, subj string) (ok bool, hasSmi bool) {
	parts := splitTopLevelOr(cond)
	if len(parts) == 0 {
		return false, false
	}
	for _, p := range parts {
		if !isNullOrSmiDisjunct(p, subj) {
			return false, false
		}
		if isSmiDisjunct(p, subj) {
			hasSmi = true
		}
	}
	return true, hasSmi
}

// canTypeMatchSmi reports whether a Dart type can be satisfied by a Smi integer
// (`int`, `num`, `Object`, `Comparable`, `dynamic`, or `FutureOr<...>` thereof).
// Dropping a Smi-false guard `(x >> 0 & 1) == 0 -> false` into `x is T` is
// unsound when a Smi satisfies T.
func canTypeMatchSmi(typeName string) bool {
	t := strings.TrimSuffix(strings.TrimSpace(typeName), "?")
	if strings.HasPrefix(t, "FutureOr<") && strings.HasSuffix(t, ">") {
		return canTypeMatchSmi(t[len("FutureOr<") : len(t)-1])
	}
	if i := strings.IndexByte(t, '<'); i >= 0 {
		t = t[:i]
	}
	switch t {
	case "int", "num", "Object", "Comparable", "dynamic":
		return true
	}
	return false
}

// isDeclTypeHashExpr checks a pure IsolateGroup class-table declaration-type
// fast-path comparison emitted by FlowGraphCompiler::GenerateInstanceOf, e.g.:
//
//	(*(THR.isolate_group.f24 + (classId(arg0) << 3))).f43 == null
//	(*(THR.isolate_group.f24 + (classId(arg0) << 3))).f43.f15 >>> 3 == 2187
func isDeclTypeFastPathCond(t, subj string, wantNull bool) bool {
	if !isPureCondition(t) || strings.Contains(t, "&&") || strings.Contains(t, "||") {
		return false
	}
	if !strings.HasPrefix(t, "(*(THR.isolate_group") {
		return false
	}
	if !strings.Contains(t, "classId("+subj+")") {
		return false
	}
	lhs, rhs, ok := strings.Cut(t, " == ")
	if !ok || strings.Contains(rhs, "==") {
		return false
	}
	lhs, rhs = strings.TrimSpace(lhs), strings.TrimSpace(rhs)
	if lhs == "" {
		return false
	}
	if wantNull {
		return rhs == "null"
	}
	return intLitOnlyRe.MatchString(rhs)
}

func isTypeNullable(typeName string) bool {
	t := strings.TrimSpace(typeName)
	if strings.HasSuffix(t, "?") || t == "Null" || t == "dynamic" || t == "void" || t == "FutureOr" {
		return true
	}
	if strings.HasPrefix(t, "FutureOr<") && strings.HasSuffix(t, ">") {
		return isTypeNullable(t[len("FutureOr<") : len(t)-1])
	}
	return false
}

func matchOuterInstanceOfGuard(s Stmt) (*Line, bool) {
	c := asConstruct(s)
	if c == nil || !c.isIf() {
		return nil, false
	}
	lastIdx := len(c.Clauses) - 1
	if lastIdx < 1 || c.Clauses[lastIdx].Header != "} else {" {
		return nil, false
	}
	lhsElse, rhsElse, retElse, okElse := singleOutcomeLine(c.Clauses[lastIdx].Body)
	if !okElse {
		return nil, false
	}
	subj, typeName, okIs := parseIsTypeExpr(rhsElse)
	if !okIs || HasSideEffect(subj) {
		return nil, false
	}

	// Pattern B (2-clause):
	//   if (X == null || (X >> 0 & 1) == 0) { R = false; } else { R = X is T; }
	//   if (X == null) { R = true; } else { R = X is T?; }
	if len(c.Clauses) == 2 {
		c0 := headerCond(c.Clauses[0].Header)
		lhs0, rhs0, ret0, ok0 := singleOutcomeLine(c.Clauses[0].Body)
		if !ok0 || !sameOutcomeTarget(lhs0, ret0, lhsElse, retElse) {
			return nil, false
		}
		if !isTypeNullable(typeName) && rhs0 == "false" {
			if okGuard, hasSmi := isNullOrSmiGuardOn(c0, subj); okGuard && (!hasSmi || !canTypeMatchSmi(typeName)) {
				return formatIsTypeStmt(c.Ind, lhsElse, retElse, subj, typeName), true
			}
		}
		if isTypeNullable(typeName) && rhs0 == "true" && (c0 == subj+" == null" || c0 == "null == "+subj) {
			return formatIsTypeStmt(c.Ind, lhsElse, retElse, subj, typeName), true
		}
		return nil, false
	}

	// Pattern C (3-clause InterfaceType declaration-type fast path):
	//   if (X == null || (X >> 0 & 1) == 0 || (*(THR.isolate_group...classId(X)...)) == null) {
	//     R = false;
	//   } else if ((*(THR.isolate_group...classId(X)...)) == HASH) {
	//     R = true;
	//   } else {
	//     R = X is T;
	//   }
	if len(c.Clauses) == 3 && !isTypeNullable(typeName) {
		c0 := headerCond(c.Clauses[0].Header)
		c1 := headerCond(c.Clauses[1].Header)
		lhs0, rhs0, ret0, ok0 := singleOutcomeLine(c.Clauses[0].Body)
		lhs1, rhs1, ret1, ok1 := singleOutcomeLine(c.Clauses[1].Body)
		if !ok0 || !ok1 || rhs0 != "false" || rhs1 != "true" {
			return nil, false
		}
		if !sameOutcomeTarget(lhs0, ret0, lhsElse, retElse) || !sameOutcomeTarget(lhs1, ret1, lhsElse, retElse) {
			return nil, false
		}
		parts := splitTopLevelOr(c0)
		hasNull, hasSmi, hasDeclNull := false, false, false
		allValid := len(parts) >= 2
		for _, p := range parts {
			switch {
			case p == subj+" == null" || p == "null == "+subj:
				hasNull = true
			case isSmiDisjunct(p, subj):
				hasSmi = true
			case isDeclTypeFastPathCond(p, subj, true):
				hasDeclNull = true
			default:
				allValid = false
			}
		}
		if allValid && hasNull && hasDeclNull && (!hasSmi || !canTypeMatchSmi(typeName)) && isDeclTypeFastPathCond(c1, subj, false) {
			return formatIsTypeStmt(c.Ind, lhsElse, retElse, subj, typeName), true
		}
	}
	return nil, false
}
