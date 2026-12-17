package stmt

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	// untypedFinalDeclRe matches `final varName = rhs;` (never mutable `var`,
	// because promoting a reassigned `var` to `final` emits invalid Dart).
	untypedFinalDeclRe = regexp.MustCompile(`^final\s+([A-Za-z_]\w*)\s*=\s*(.+);$`)

	// newClassInstanceRe matches `new ClassName(...)` or `ClassName(...)`
	newClassInstanceRe = regexp.MustCompile(`^(?:new\s+)?([A-Z]\w*)(?:\(.*\))?$`)

	// intLiteralRe matches decimal integer literals
	intLiteralRe = regexp.MustCompile(`^-?\d+$`)

	// doubleLiteralRe matches floating point literals
	doubleLiteralRe = regexp.MustCompile(`^-?\d+\.\d+(?:[eE][+-]?\d+)?$`)
)

// typedDeclarationsStmt infers and injects explicit Dart type annotations into variable declarations:
//
//	final t0 = "hello";
//	->
//	final String t0 = "hello";
//
// And:
//
//	final t0 = 42;
//	->
//	final int t0 = 42;
//
// And:
//
//	final t0 = new UserModel();
//	->
//	final UserModel t0 = UserModel();
func TypedDeclarationsStmt(stmts []Stmt) ([]Stmt, bool) {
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
			if !(strings.HasPrefix(t, "final ") || strings.HasPrefix(t, "final\t")) {
				continue
			}
			m := untypedFinalDeclRe.FindStringSubmatch(t)
			if m == nil {
				continue
			}

			varName := m[1]
			rhs := strings.TrimSpace(m[2])

			// Join variables (phi_bJ_<reg>) are assigned on every edge into
			// their block; promoting one to `final` would produce invalid Dart
			// (assignment to a final). Leave them as `var`.
			if strings.HasPrefix(varName, "phi_b") {
				continue
			}

			inferredType := inferTypeFromRHS(rhs)
			if inferredType == "" {
				continue
			}

			// Clean `new ClassName(...)` to `ClassName(...)` if type is injected
			rhs = strings.TrimPrefix(rhs, "new ")

			newLineText := fmt.Sprintf("final %s %s = %s;", inferredType, varName, rhs)
			if newLineText != line.Text {
				line.Text = newLineText
				bodyChanged = true
				anyChanged = true
			}
		}
		return body, bodyChanged
	}

	res, changed := walk(stmts)
	return res, changed || anyChanged
}

func inferTypeFromRHS(rhs string) string {
	rhs = strings.TrimSpace(rhs)
	if rhs == "" {
		return ""
	}

	// String literals or string templates: opening quote must close at the final byte.
	if (rhs[0] == '"' || rhs[0] == '\'') && isSingleQuotedLiteral(rhs) {
		return "String"
	}

	// Boolean literals
	if rhs == "true" || rhs == "false" {
		return "bool"
	}

	// Numeric literals
	if intLiteralRe.MatchString(rhs) {
		return "int"
	}
	if doubleLiteralRe.MatchString(rhs) {
		return "double"
	}

	// List literals: opening '[' must match the final ']'.
	if rhs[0] == '[' && closesAtEnd(rhs, '[', ']') {
		return "List"
	}

	// Set or Map literals: opening '{' must match the final '}'.
	if rhs[0] == '{' && closesAtEnd(rhs, '{', '}') {
		// `{}` is the empty Map literal in Dart; an empty Set requires a type
		// argument such as `<int>{}`. For non-empty collections, only a colon at
		// this collection's top level proves a map entry. A colon inside a string,
		// nested collection, or ternary expression must not turn a Set into a Map.
		if rhs == "{}" || hasTopLevelMapColon(rhs[1:len(rhs)-1]) {
			return "Map"
		}
		return "Set"
	}

	// Instantiations: `new Foo(...)` where the constructor call closes at the final byte
	// (rejecting chained calls like `new Foo().bar()`).
	if strings.HasPrefix(rhs, "new ") {
		inst := strings.TrimSpace(strings.TrimPrefix(rhs, "new "))
		if m := newClassInstanceRe.FindStringSubmatchIndex(inst); m != nil {
			cls := inst[m[2]:m[3]]
			rest := inst[m[3]:]
			if !strings.HasPrefix(cls, "_") && (rest == "" || (rest[0] == '(' && closesAtEnd(rest, '(', ')'))) {
				return cls
			}
		}
	}

	return ""
}

func isSingleQuotedLiteral(s string) bool {
	if len(s) < 2 {
		return false
	}
	return skipQuotedLiteral(s, 0) == len(s) && s[len(s)-1] == s[0]
}

func closesAtEnd(s string, open, closeCh byte) bool {
	if len(s) < 2 || s[0] != open || s[len(s)-1] != closeCh {
		return false
	}
	depth := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c == '"' || c == '\'' {
			i = skipQuotedLiteral(s, i)
			continue
		}
		switch c {
		case open:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i == len(s)-1
			}
		}
		i++
	}
	return false
}

func hasTopLevelMapColon(body string) bool {
	depth := 0
	ternaryDepth := 0
	var quote byte
	escaped := false
	for i := 0; i < len(body); i++ {
		c := body[i]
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
		case '\'', '"':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '?':
			if depth != 0 {
				continue
			}
			// `??`, `?.` and `?[` are not ternary operators.
			if (i+1 < len(body) && (body[i+1] == '?' || body[i+1] == '.' || body[i+1] == '[')) ||
				(i > 0 && body[i-1] == '?') {
				continue
			}
			ternaryDepth++
		case ':':
			if depth != 0 {
				continue
			}
			if ternaryDepth > 0 {
				ternaryDepth--
				continue
			}
			return true
		}
	}
	return false
}
