package decompiler

import (
	"fmt"
	"regexp"
	"strings"

	"aotopsy/internal/decompiler/stmt"
)

// funcSignatureRe recognizes a top-level function signature line (indent 0,
// opens a brace). The emitter's artifact is one such function plus any appended
// `_block_N()` helper functions, all at column 0.
var funcSignatureRe = regexp.MustCompile(`^[A-Za-z_][\w<>, ?]*\s+[\w$]+\([^)]*\)[^{]*\{\s*$`)

// hoistStringLiteralThreshold is the minimum literal length (including quotes)
// worth hoisting. Short strings gain nothing from a named const; the payoff is
// the big compiler-generated tables (e.g. the 256-entry JSON character-class
// string) that the control-flow walk re-emits dozens of times per function.
const hoistStringLiteralThreshold = 40

// hoistStringLiterals replaces long string literals that occur more than once
// within a function with a single function-local `const`. A 256-char character
// table inlined 40 times becomes one `const _str0 = "...";` plus 40 short
// references -- a large, safe size reduction: string literals are compile-time
// constants, so there is never an operand-invariance or dominance concern (the
// CSE pass's usual hazards). Scope is function-local, so concatenating many
// decompiled functions into one file cannot collide on the generated names.
func hoistStringLiterals(source string) string {
	lines := strings.Split(source, "\n")
	var out []string
	i := 0
	for i < len(lines) {
		line := lines[i]
		if !funcSignatureRe.MatchString(line) {
			out = append(out, line)
			i++
			continue
		}
		// Find the function body span [i+1, end) by brace matching, ignoring
		// braces inside string literals.
		depth := 1
		j := i + 1
		for j < len(lines) && depth > 0 {
			depth += stmt.BraceDelta(lines[j])
			if depth == 0 {
				break
			}
			j++
		}
		// Body is lines (i, j): signature at i, closing brace at j.
		body := lines[i+1 : j]
		hoisted, decls := hoistInBody(body)
		out = append(out, line)
		if len(decls) > 0 {
			out = append(out, decls...)
			out = append(out, hoisted...)
		} else {
			out = append(out, body...)
		}
		if j < len(lines) {
			out = append(out, lines[j]) // closing brace
		}
		i = j + 1
	}
	return strings.Join(out, "\n")
}

// hoistInBody finds repeated long literals in one function body, returns the
// body with them replaced by generated names and the const declarations to
// insert (indented one level under the signature).
func hoistInBody(body []string) (rewritten []string, decls []string) {
	counts := map[string]int{}
	for _, l := range body {
		code, _ := splitLineComment(l)
		for _, span := range topLevelDoubleQuotedSpans(code) {
			lit := code[span[0]:span[1]]
			if len(lit) >= hoistStringLiteralThreshold && !hasUnescapedDollar(lit) {
				counts[lit]++
			}
		}
	}
	// Deterministic assignment order: first appearance in the body.
	name := map[string]string{}
	var order []string
	n := 0
	for _, l := range body {
		code, _ := splitLineComment(l)
		for _, span := range topLevelDoubleQuotedSpans(code) {
			lit := code[span[0]:span[1]]
			if counts[lit] < 2 || len(lit) < hoistStringLiteralThreshold || hasUnescapedDollar(lit) {
				continue
			}
			if _, ok := name[lit]; !ok {
				name[lit] = fmt.Sprintf("_str%d", n)
				n++
				order = append(order, lit)
			}
		}
	}
	if len(order) == 0 {
		return body, nil
	}
	rewritten = make([]string, len(body))
	for idx, l := range body {
		code, comment := splitLineComment(l)
		spans := topLevelDoubleQuotedSpans(code)
		if len(spans) == 0 {
			rewritten[idx] = l
			continue
		}
		var b strings.Builder
		b.Grow(len(code))
		pos := 0
		for _, sp := range spans {
			lit := code[sp[0]:sp[1]]
			if sym, ok := name[lit]; ok {
				b.WriteString(code[pos:sp[0]])
				b.WriteString(sym)
				pos = sp[1]
			}
		}
		b.WriteString(code[pos:])
		rewritten[idx] = b.String() + comment
	}
	for _, lit := range order {
		decls = append(decls, fmt.Sprintf("  const %s = %s;", name[lit], lit))
	}
	return rewritten, decls
}

// skipDartQuoted advances past one single- or double-quoted Dart string literal
// starting at s[start], honoring backslash escapes and nested `${...}`
// interpolations (which may themselves contain strings and comments).
func skipDartQuoted(s string, start int) int {
	quote := s[start]
	i := start + 1
	for i < len(s) {
		c := s[i]
		if c == '\\' {
			i += 2
			continue
		}
		if c == '$' && i+1 < len(s) && s[i+1] == '{' {
			i += 2
			depth := 1
			for i < len(s) && depth > 0 {
				ch := s[i]
				if ch == '"' || ch == '\'' {
					i = skipDartQuoted(s, i)
					continue
				}
				if ch == '{' {
					depth++
				} else if ch == '}' {
					depth--
				}
				i++
			}
			continue
		}
		if c == quote {
			return i + 1
		}
		i++
	}
	return len(s)
}

// topLevelDoubleQuotedSpans returns [start, end) byte offsets of top-level
// double-quoted string literals in code (ignoring single-quoted literals and
// never matching substrings inside another literal).
func topLevelDoubleQuotedSpans(code string) [][2]int {
	var spans [][2]int
	for i := 0; i < len(code); {
		c := code[i]
		if c == '\'' {
			i = skipDartQuoted(code, i)
			continue
		}
		if c == '"' {
			end := skipDartQuoted(code, i)
			if end > i+1 && code[end-1] == '"' {
				spans = append(spans, [2]int{i, end})
			}
			i = end
			continue
		}
		i++
	}
	return spans
}

// hasUnescapedDollar reports whether a quoted Dart string literal contains an
// unescaped `$` interpolation marker. Interpolated strings reference runtime
// expressions and cannot be hoisted into `const` declarations.
func hasUnescapedDollar(lit string) bool {
	if len(lit) < 2 {
		return false
	}
	inner := lit[1 : len(lit)-1]
	backslashes := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '$' && backslashes%2 == 0 {
			return true
		}
		if c == '\\' {
			backslashes++
		} else {
			backslashes = 0
		}
	}
	return false
}

// splitLineComment splits a single Dart source line into the code portion and
// any trailing `// ...` comment outside string literals (including strings with
// nested `${...}` interpolations).
func splitLineComment(line string) (code, comment string) {
	for i := 0; i < len(line); {
		c := line[i]
		if c == '"' || c == '\'' {
			i = skipDartQuoted(line, i)
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i], line[i:]
		}
		i++
	}
	return line, ""
}
