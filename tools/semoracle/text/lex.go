package text

import (
	"strings"
	"unicode/utf8"
)

type kind int

const (
	tEOF kind = iota
	tIdent
	tNumber
	tString
	tPunct
	tComment // `//` to the end of the line, or `/* */`
	tIllegal
)

type token struct {
	kind      kind
	text      string
	pos, line int
}

func (t token) end() int { return t.pos + len(t.text) }

// is reports whether t is the punctuation or the word s.
func (t token) is(s string) bool {
	return (t.kind == tPunct || t.kind == tIdent) && t.text == s
}

// lexer cuts the text into tokens. The printer puts a space on both sides of
// every binary operator, so a character that touches a name belongs to the name
// (`A&B.m`, `x.+(`, `List<int>`), where a name of that shape exists, and is
// refused by the parser where none does.
type lexer struct {
	src  string
	pos  int
	line int
}

const ellipsis = "…" // marks the mixins cut from a compacted name

// puncts is ordered so that the longest match comes first.
var puncts = []string{
	">>>=", "??=", ">>>", "<<=", ">>=", "~/=", "..", "?.", "??", "==", "!=", "<=", ">=",
	"&&", "||", "<<", ">>", "~/", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "=>",
	"(", ")", "[", "]", "{", "}", "<", ">", ";", ":", ",", ".", "=", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "?",
}

func (l *lexer) next() token {
	for l.pos < len(l.src) && isSpace(l.src[l.pos]) {
		if l.src[l.pos] == '\n' {
			l.line++
		}
		l.pos++
	}
	t := token{pos: l.pos, line: l.line}
	rest := l.src[l.pos:]
	if rest == "" {
		return t
	}
	end := 0
	switch c := rest[0]; {
	case strings.HasPrefix(rest, "//"):
		t.kind, end = tComment, len(rest)
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			end = i
		}
	case strings.HasPrefix(rest, "/*"):
		t.kind, end = tIllegal, len(rest)
		// A block comment is printed on one line.
		if i := strings.Index(rest, "*/"); i >= 0 && !strings.Contains(rest[:i], "\n") {
			t.kind, end = tComment, i+2
		}
	case isIdentStart(c):
		// A `.` and the name after it are read by member, not here.
		t.kind, end = tIdent, l.nameEnd(l.pos, true)-l.pos
	case isDigit(c):
		t.kind, end = tNumber, numberLen(rest)
		// A number that runs into a word is neither: `1e - 10`.
		if isIdentByte(l.at(l.pos + end)) {
			t.kind, end = tIllegal, l.wordEnd(l.pos+end)-l.pos
		}
	case c == '"' || c == '\'':
		t.kind, end = tString, stringLen(rest)
		if end == 0 {
			t.kind, end = tIllegal, len(rest)
			if i := strings.IndexByte(rest, '\n'); i >= 0 {
				end = i
			}
		}
	case strings.HasPrefix(rest, "..<"):
		// No cascade section begins with `<`: this is `A.` followed by
		// `.<anonymous closure>`, a closure of an unnamed constructor.
		t.kind, end = tPunct, 1
	default:
		t.kind, end = tIllegal, 0
		for _, p := range puncts {
			if strings.HasPrefix(rest, p) {
				t.kind, end = tPunct, len(p)
				break
			}
		}
		if t.kind == tIllegal {
			// A run of one unknown character is one token.
			_, n := utf8.DecodeRuneInString(rest)
			for end = n; strings.HasPrefix(rest[end:], rest[:n]); end += n {
			}
		}
	}
	t.text = rest[:end]
	l.pos += end
	return t
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentByte(c byte) bool { return isIdentStart(c) || isDigit(c) }

// at returns src[i], or 0 outside it.
func (l *lexer) at(i int) byte {
	if i >= 0 && i < len(l.src) {
		return l.src[i]
	}
	return 0
}

// wordEnd is the end of the run of identifier bytes and `@123` library keys that
// starts at i.
func (l *lexer) wordEnd(i int) int {
	for {
		switch {
		case isIdentByte(l.at(i)):
			i++
		case l.at(i) == '@' && isDigit(l.at(i+1)):
			i += 2
		default:
			return i
		}
	}
}

// prefixedNames are the VM's name prefixes written with a colon: `get:length`,
// `dyn:+`, `init:field`.
var prefixedNames = map[string]bool{"get": true, "set": true, "init": true, "dyn": true}

// nameEnd is the end of the name that starts at i: a word, and whatever touches
// it that only a name can hold. Only a leading name, one that follows no `.`, can
// be a mixin application or an extension member.
func (l *lexer) nameEnd(i int, leading bool) int {
	start := i // of the name, or of what follows its prefix
	part := i  // of the last piece of it
	i = l.wordEnd(i)
	for {
		c, d := l.at(i), l.at(i+1)
		class := leading && startsUpper(l.src[part:i])
		switch {
		case c == '#' && hashFollows(l.src[part:i]):
			i = l.wordEnd(i + 1)
		case c == '|' && leading && (class || strings.HasPrefix(l.src[part:i], "_extension#")) && isIdentStart(d):
			part = i + 1
			i = l.wordEnd(part)
		case c == '|' && leading && class && d != '|' && operatorName(l.src[i+1:]) != "": // `Ext|+`
			return l.operatorEnd(i + 1 + len(operatorName(l.src[i+1:])))
		case c == '&' && class && startsUpper(l.src[i+1:]): // mixin application `A&B`
			part = i + 1
			i = l.wordEnd(part)
		case c == '&' && class && strings.HasPrefix(l.src[i+1:], ellipsis): // `A&…`
			i += 1 + len(ellipsis)
		case class && strings.HasPrefix(l.src[i:], " & "+ellipsis): // the same, reprinted as an operator
			i += 3 + len(ellipsis)
		case c == ':' && prefixedNames[l.src[start:i]] && d != ' ' && d != '\n' && d != ':' && d != 0:
			i++
			if op := operatorName(l.src[i:]); op != "" {
				return l.operatorEnd(i + len(op))
			}
			start, part = i, i
			i = l.wordEnd(i)
		case strings.HasPrefix(l.src[start:i], "TypeTestingStub_") && (c == '?' || c == '*'):
			i++
		case strings.HasPrefix(l.src[start:i], "TypeTestingStub_") && c == '_': // `_List<int>?_fcc`
			i = l.wordEnd(i)
		case strings.HasPrefix(l.src[start:i], "TypeTestingStub_") && c == '<':
			n := balanced(l.src[i:])
			if n == 0 {
				return i
			}
			i += n
		case l.src[start:i] == "TypeTestingStub_" && (c == '(' || c == '{'):
			// The stub of a record type: `TypeTestingStub_(int, String)`.
			n := balanced(l.src[i:])
			if n == 0 {
				return i
			}
			i = l.wordEnd(i + n)
		case c == ' ' && leading:
			return l.reprintedEnd(start, i)
		default:
			return i
		}
	}
}

// hashFollows reports whether a `#` can follow the piece s of a name: `get#x`,
// `constructor#`, `_extension#0` and `get:#sizeOf`.
func hashFollows(s string) bool {
	switch s {
	case "", "get", "set", "constructor", "_extension":
		return true
	}
	return false
}

// startsUpper reports whether s begins, underscores aside, with a capital.
func startsUpper(s string) bool {
	s = strings.TrimLeft(s, "_")
	return s != "" && s[0] >= 'A' && s[0] <= 'Z'
}

// operatorEnd is the end of the operator name that ends at i: an address suffix
// too short to be stripped stays on it, as in `+_32c`.
func (l *lexer) operatorEnd(i int) int {
	if l.at(i) == '_' {
		return l.wordEnd(i)
	}
	return i
}

// reprintedEnd recognises the names the decompiler's expression printer spaces
// as if they held operators: a mixin application `A & B & C@12.member`, an
// extension member `Ext | member(` and the stub of a legacy type
// `TypeTestingStub_T * (`. A class is never printed as a bare operand, so a
// class name before the operator tells them from arithmetic. It returns the end
// of the name, or i.
func (l *lexer) reprintedEnd(start, i int) int {
	if !isClassName(l.src[start:i]) {
		return i
	}
	if rest := l.src[i:]; strings.HasPrefix(l.src[start:i], "TypeTestingStub_") && (strings.HasPrefix(rest, " * (") || strings.HasPrefix(rest, " *(")) {
		return i + 2
	}
	if strings.HasPrefix(l.src[i:], " | ") && isIdentStart(l.at(i+3)) {
		if end := l.nameEnd(i+3, false); l.at(end) == '(' {
			return end
		}
		return i
	}
	end := i
	for strings.HasPrefix(l.src[end:], " & ") {
		next := l.wordEnd(end + 3)
		if !isClassName(l.src[end+3 : next]) {
			break
		}
		end = next
	}
	if end > i && l.at(end) == '.' {
		return end
	}
	return i
}

// isClassName reports whether s looks like a class: `State`, `_App98`. A local,
// a register or `THR` does not.
func isClassName(s string) bool {
	return startsUpper(s) && strings.ContainsFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' })
}

// operators are the operator method names, longest first.
var operators = []string{
	"unary-", "[]=", "[]", ">>>", "~/", "==", "<=", ">=", "<<", ">>",
	"+", "-", "*", "/", "%", "<", ">", "&", "|", "^", "~",
}

func operatorName(s string) string {
	for _, op := range operators {
		if strings.HasPrefix(s, op) {
			return op
		}
	}
	return ""
}

// member reads the name after a `.` that has just been read.
func (l *lexer) member() (string, bool) {
	i, start := l.pos, l.pos
	switch c := l.at(i); {
	case strings.HasPrefix(l.src[i:], "unary-"):
		i = l.operatorEnd(i + len("unary-"))
	case c == '<' && isIdentStart(l.at(i+1)): // `<anonymous closure>`
		n := balanced(l.src[i:])
		if n == 0 {
			return "", false
		}
		i += n
	case (c == ':' || c == '#') && isIdentStart(l.at(i+1)): // `:async_op`, `#fromPointer`
		i = l.nameEnd(i+1, false)
	case isIdentByte(c):
		i = l.nameEnd(i, false)
	case c == '(', c == '.' && l.at(i+1) == '<': // the unnamed constructor, `StringBuffer.(`
	default:
		op := operatorName(l.src[i:])
		if op == "" {
			return "", false
		}
		i = l.operatorEnd(i + len(op))
	}
	l.pos = i
	return l.src[start:i], true
}

// typeArgs reads the `<...>` at l.pos.
func (l *lexer) typeArgs() (string, bool) {
	n := balanced(l.src[l.pos:])
	if n == 0 || l.at(l.pos) != '<' {
		return "", false
	}
	s := l.src[l.pos : l.pos+n]
	l.pos += n
	return s, true
}

// typeName reads a type as printed after `is`, `as` or `Type:`: a name with its
// type arguments, or a record type, then `?`.
func (l *lexer) typeName() (string, bool) {
	for l.at(l.pos) == ' ' {
		l.pos++
	}
	start, i := l.pos, l.pos
	switch c := l.at(i); {
	case isIdentStart(c):
		i = l.nameEnd(i, true)
		for l.at(i) == '.' && isIdentStart(l.at(i+1)) {
			i = l.nameEnd(i+1, false)
		}
	case c != '(' && c != '<':
		return "", false
	}
	for l.at(i) == '<' || (l.at(i) == '(' && i == start) {
		n := balanced(l.src[i:])
		if n == 0 {
			return "", false
		}
		i += n
	}
	for l.at(i) == '?' && l.at(i+1) != '.' || l.at(i) == '*' {
		i++
	}
	l.pos = i
	return l.src[start:i], true
}

// balanced is the length of the bracketed group that opens s, on one line, or 0.
func balanced(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{', '<':
			depth++
		case ')', ']', '}', '>':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '"', '\'':
			n := stringLen(s[i:])
			if n == 0 {
				return 0
			}
			i += n - 1
		case '\n':
			return 0
		}
	}
	return 0
}

func numberLen(s string) int {
	digits := func(i int, hex bool) int {
		for i < len(s) && (isDigit(s[i]) || hex && strings.IndexByte("abcdefABCDEF", s[i]) >= 0) {
			i++
		}
		return i
	}
	if strings.HasPrefix(s, "0x") {
		return digits(2, true)
	}
	i := digits(0, false)
	if i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
		i = digits(i+1, false)
	}
	if i+1 < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if s[j] == '+' || s[j] == '-' {
			j++
		}
		if j < len(s) && isDigit(s[j]) {
			i = digits(j, false)
		}
	}
	return i
}

// stringLen is the length of the string literal that opens s, with its quotes,
// or 0 when it does not close on its line. An interpolated `${...}` may hold
// strings and braces of its own.
func stringLen(s string) int {
	quote := s[0]
	var open []byte // the quotes and braces around s[i], innermost last
	for i := 1; i < len(s); i++ {
		c := s[i]
		inCode := len(open) > 0 && open[len(open)-1] == '{'
		switch {
		case c == '\n':
			return 0
		case inCode && (c == '"' || c == '\'' || c == '{'):
			open = append(open, c)
		case inCode && c == '}':
			open = open[:len(open)-1]
		case inCode:
		case c == '\\':
			i++
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			open = append(open, '{')
			i++
		case len(open) == 0 && c == quote:
			return i + 1
		case len(open) > 0 && c == open[len(open)-1]:
			open = open[:len(open)-1]
		}
	}
	return 0
}
