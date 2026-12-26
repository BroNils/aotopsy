package text

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SyntaxError is where the text stops being readable: the line, from 1, and the
// token that fits nowhere, or "end of input".
type SyntaxError struct {
	Line  int
	Token string
}

func (e *SyntaxError) Error() string {
	return fmt.Sprintf("text: line %d: cannot read %q", e.Line, e.Token)
}

// Parse reads the pseudocode of one function: its signature and body, and the
// helpers printed after it. The error is a *SyntaxError.
func Parse(src string) (fn *Func, err error) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case *SyntaxError:
			fn, err = nil, e
		default:
			panic(e)
		}
	}()
	p := &parser{lex: lexer{src: src, line: 1}}
	p.advance()
	fn = p.function()
	for helpers := fn; p.tok.kind != tEOF; {
		helpers.Helpers = append(helpers.Helpers, p.function())
	}
	p.unclaimed()
	return fn, nil
}

// maxDepth bounds the nesting of statements and expressions, so that no input
// exhausts the stack. The printer stops at 64 nested blocks.
const maxDepth = 2000

// parser is a recursive descent parser with one token of look-ahead. Its methods
// fail by panicking with a *SyntaxError, which Parse returns.
type parser struct {
	lex   lexer
	tok   token
	last  token   // the token before tok
	notes []token // `//` comments and `/* goto ... */` not yet placed
	gap   []token // other block comments between last and tok
	depth int
	// loose are the missing conditions not yet found where a condition stands.
	loose []missingCondition

	fn     *Func
	params map[string]bool // of fn; a parameter is never a register
}

type missingCondition struct {
	marker  *Marker
	comment token
}

func (p *parser) advance() {
	p.last = p.tok
	p.gap = p.gap[:0]
	for {
		p.tok = p.lex.next()
		switch {
		case p.tok.kind == tIllegal:
			p.fail(p.tok)
		case p.tok.kind != tComment:
			return
		case strings.HasPrefix(p.tok.text, "//") || gotoNotEmitted.MatchString(p.tok.text):
			p.notes = append(p.notes, p.tok)
		default:
			p.gap = append(p.gap, p.tok)
		}
	}
}

func (p *parser) fail(t token) {
	if t.kind == tEOF {
		t.text = "end of input"
	}
	panic(&SyntaxError{Line: t.line, Token: t.text})
}

// failAfter fails at the token that follows tok.
func (p *parser) failAfter() {
	p.advance()
	p.fail(p.tok)
}

func (p *parser) expect(s string) {
	if !p.tok.is(s) {
		p.fail(p.tok)
	}
	p.advance()
}

// reserved are Dart's reserved words, and the two that are reserved in an async
// body: none names a value, a variable or a parameter.
var reserved = words("assert break case catch class const continue default do else enum extends false final " +
	"finally for if in is new null rethrow return super switch this throw true try var void while with await yield")

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// name reads an identifier.
func (p *parser) name() string {
	if p.tok.kind != tIdent || reserved[p.tok.text] {
		p.fail(p.tok)
	}
	s := p.tok.text
	p.advance()
	return s
}

func (p *parser) enter() {
	if p.depth++; p.depth > maxDepth {
		p.fail(p.tok)
	}
}

func (p *parser) leave() { p.depth-- }

// consume takes the text from tok up to pos, on the same line, as one token and
// reads the next. It follows what was read from the text rather than from tokens.
func (p *parser) consume(pos int) {
	p.tok.text = p.lex.src[p.tok.pos:pos]
	p.lex.pos, p.lex.line = pos, p.tok.line
	p.advance()
}

// lineAt is the rest of the line from pos.
func (p *parser) lineAt(pos int) string {
	s := p.lex.src[pos:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// The signature is read as text: a return or parameter type may be spelled any
// way the binary spells it, and only the names matter.
func (p *parser) function() *Func {
	if p.tok.kind == tEOF {
		p.fail(p.tok)
	}
	line := p.lineAt(p.tok.pos)
	if i := strings.Index(line, " //"); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimRight(line, " \r")
	bad := token{kind: tIllegal, text: line, line: p.tok.line}

	f := &Func{}
	head, ok := strings.CutSuffix(line, " {")
	for _, m := range []string{"async*", "sync*", "async"} {
		if h, cut := strings.CutSuffix(head, " "+m); cut {
			head, f.Async = h, m
			break
		}
	}
	open := matchingOpen(head, '(', ')')
	if !ok || open < 0 {
		p.fail(bad)
	}
	before := head[:open]
	if i := matchingOpen(before, '<', '>'); i >= 0 {
		before = before[:i]
	}
	space := strings.LastIndexByte(before, ' ')
	f.Name = before[space+1:]
	if space < 0 || !isIdentifier(f.Name) {
		p.fail(bad)
	}
	p.params = map[string]bool{}
	for _, s := range splitList(head[open+1 : len(head)-1]) {
		i := strings.LastIndexByte(s, ' ')
		param := Param{Name: s[i+1:], Type: s[:max(i, 0)]}
		if !isIdentifier(param.Name) {
			p.fail(bad)
		}
		f.Params = append(f.Params, param)
		p.params[param.Name] = true
	}
	p.fn = f
	p.consume(p.tok.pos + len(line) - 1)
	f.Body = p.braced()
	return f
}

// matchingOpen is the index of the bracket that opens the one s ends with, or -1
// when s does not end with one.
func matchingOpen(s string, open, end byte) int {
	if s == "" || s[len(s)-1] != end {
		return -1
	}
	depth := 0
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case end:
			depth++
		case open:
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitList cuts a parameter list at its commas, those inside brackets aside.
func splitList(s string) []string {
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{', '<':
			depth++
		case ')', ']', '}', '>':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[from:i]))
				from = i + 1
			}
		}
	}
	if last := strings.TrimSpace(s[from:]); last != "" {
		out = append(out, last)
	}
	return out
}

// isIdentifier reports whether s can name a function, variable or parameter.
func isIdentifier(s string) bool {
	if s == "" || !isIdentStart(s[0]) || reserved[s] {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentByte(s[i]) {
			return false
		}
	}
	return true
}

// isTypeName reports whether s is a type as the printer names one.
func isTypeName(s string) bool {
	if s == "" || !isIdentStart(s[0]) && s[0] != '(' || reserved[s] && s != "void" {
		return false
	}
	l := lexer{src: s}
	name, ok := l.typeName()
	return ok && name == s
}

var cidRange = regexp.MustCompile(`^cid_\d+\.\.\d+$`)

// isCatchType reports whether s can follow `on`: a type, or the range of classes
// the printer writes as `cid_5..9` or `First..Last`.
func isCatchType(s string) bool {
	if isTypeName(s) || cidRange.MatchString(s) {
		return true
	}
	first, last, ok := strings.Cut(s, "..")
	return ok && isTypeName(first) && isTypeName(last)
}

func (p *parser) braced() []Stmt {
	p.expect("{")
	body := p.statements(false)
	p.expect("}")
	return body
}

// statements reads up to the closing brace, or in a case body to the next label.
func (p *parser) statements(inCase bool) []Stmt {
	var out []Stmt
	for {
		out = p.placeNotes(out)
		if p.tok.is("}") || p.tok.kind == tEOF || inCase && p.atCaseLabel() {
			return out
		}
		if p.tok.is(";") {
			p.advance()
			continue
		}
		line := p.tok.line
		s := p.statement()
		s.Base().Line = line
		p.claimNote(s)
		out = append(out, s)
	}
}

var (
	gotoNotEmitted = regexp.MustCompile(`^/\* goto block_\d+: block not emitted \*/$`)
	inlinedFrom    = regexp.MustCompile(`^pre-2\.18 \S+ body inlined from .*\(0x([0-9a-f]+)\)$`)
)

// omissions are the comments that say control flow is not printed.
var omissions = []struct{ form, prefix string }{
	{OrphanSection, "--- code omitted by the structured walk"},
	{IndirectJump, "indirect jump via "},
	{UnresolvedJump, "unresolved jump target"},
	{UnresolvedBranch, "unresolved branch target"},
	{HelperBudget, "unresolved block_"},
	{StepBudget, "analysis budget exceeded"},
	{NonLastBranch, "non-last branch"},
	{NonLastJump, "non-last jump to "},
	{CaseTargetMissing, "case target block "},
	{HandlerMissing, "handler at 0x"},
	{UnreachableDefault, "unreachable"},
}

func commentText(c string) string { return strings.TrimSpace(strings.TrimPrefix(c, "//")) }

// placeNotes turns the comments read since the last statement that carry a fact
// into what they say, and drops the others.
func (p *parser) placeNotes(out []Stmt) []Stmt {
	for _, n := range p.notes {
		if gotoNotEmitted.MatchString(n.text) {
			out = append(out, &Marker{StmtBase: StmtBase{Line: n.line}, Form: GotoNotEmitted, Text: n.text})
			continue
		}
		text := commentText(n.text)
		if m := inlinedFrom.FindStringSubmatch(text); m != nil {
			va, err := strconv.ParseUint(m[1], 16, 64)
			if err != nil {
				p.fail(n)
			}
			p.fn.InlinedFrom = va
		}
		for _, o := range omissions {
			if strings.HasPrefix(text, o.prefix) {
				out = append(out, &Marker{StmtBase: StmtBase{Line: n.line}, Form: o.form, Text: n.text})
				break
			}
		}
	}
	p.notes = p.notes[:0]
	return out
}

// claimNote gives s the comment that trails it, if it says what a call is.
func (p *parser) claimNote(s Stmt) {
	if len(p.notes) == 0 || p.notes[0].line != p.last.line {
		return
	}
	text := commentText(p.notes[0].text)
	if strings.HasPrefix(text, "runtime entry") || strings.Contains(text, "indirect via: ") {
		s.Base().Comment = text
		p.notes = p.notes[1:]
	}
}

func (p *parser) atCaseLabel() bool {
	return p.tok.is("case") || p.tok.is("default") && p.lex.at(p.tok.end()) == ':'
}

func (p *parser) statement() Stmt {
	p.enter()
	defer p.leave()
	if p.tok.kind != tIdent {
		return p.ended(p.simple())
	}
	if p.lex.at(p.tok.end()) == ':' {
		return p.labelled()
	}
	switch p.tok.text {
	case "if":
		return p.ifStatement()
	case "while", "do", "for":
		return p.loop("")
	case "await":
		if strings.HasPrefix(p.lex.src[p.tok.end():], " for ") {
			return p.loop("")
		}
	case "switch":
		return p.switchStatement()
	case "try":
		return p.tryStatement()
	case "return":
		p.advance()
		s := &Return{}
		if !p.tok.is(";") || p.missing() != nil {
			s.Value = p.expression()
		}
		return p.ended(s)
	case "break", "continue", "goto":
		word, label := p.tok.text, ""
		p.advance()
		if word == "goto" || p.tok.kind == tIdent {
			label = p.name()
		}
		switch word {
		case "break":
			return p.ended(&Break{Label: label})
		case "continue":
			return p.ended(&Continue{Label: label})
		}
		return p.ended(&Goto{Label: label})
	case "throw":
		p.advance()
		return p.ended(&Throw{Value: p.expression()})
	case "yield":
		p.advance()
		s := &Yield{}
		if p.tok.is("*") && p.tok.pos == p.last.end() {
			s.Star = true
			p.advance()
		}
		s.Value = p.expression()
		return p.ended(s)
	case "var", "final", "const":
		return p.declaration()
	}
	return p.ended(p.simple())
}

// ended reads the `;` of s.
func (p *parser) ended(s Stmt) Stmt {
	p.expect(";")
	return s
}

// simple is an assignment or an expression, without its `;`.
func (p *parser) simple() Stmt {
	at := StmtBase{Line: p.tok.line}
	x := p.expression()
	if a, ok := x.(*Assign); ok {
		a.StmtBase = at
		return a
	}
	return &ExprStmt{StmtBase: at, X: x}
}

// labelled reads `name:;` or a labelled loop.
func (p *parser) labelled() Stmt {
	name := p.name()
	p.expect(":")
	switch {
	case p.tok.is(";"):
		p.advance()
		return &Label{Name: name}
	case p.tok.is("while"), p.tok.is("do"), p.tok.is("for"), p.tok.is("await"):
		return p.loop(name)
	}
	p.fail(p.tok)
	return nil
}

// grouped reads `(x)` after a keyword.
func (p *parser) grouped() Expr {
	p.expect("(")
	x := p.expression()
	p.expect(")")
	return x
}

func (p *parser) condition() Expr {
	x := p.grouped()
	p.claim(x)
	return x
}

// claim accepts the missing conditions that stand where x, a condition, does.
func (p *parser) claim(x Expr) {
	switch n := x.(type) {
	case *Marker:
		p.loose = slices.DeleteFunc(p.loose, func(m missingCondition) bool { return m.marker == n })
	case *Unary:
		if n.Op == "!" {
			p.claim(n.X)
		}
	case *Binary:
		if n.Op == "&&" || n.Op == "||" {
			p.claim(n.L)
			p.claim(n.R)
		}
	}
}

// unclaimed fails at a missing condition that stands where no condition does.
func (p *parser) unclaimed() {
	if len(p.loose) > 0 {
		p.fail(p.loose[0].comment)
	}
}

// declaration reads `var x;`, `final T x = e;` and their like.
func (p *parser) declaration() Stmt {
	d := &Decl{Kind: p.tok.text}
	head := p.lineAt(p.lex.pos)
	end := strings.IndexAny(head, "=;")
	if end < 0 {
		p.failAfter()
	}
	head = strings.TrimSpace(head[:end])
	space := strings.LastIndexByte(head, ' ')
	d.Name, d.Type = head[space+1:], strings.TrimSpace(head[:max(space, 0)])
	if !isIdentifier(d.Name) {
		p.failAfter()
	}
	if d.Type != "" && (d.Kind == "var" || !isTypeName(d.Type)) {
		p.fail(token{kind: tIllegal, text: d.Type, line: p.tok.line})
	}
	p.consume(p.lex.pos + end)
	switch {
	case p.tok.is("="):
		p.spaced()
		p.advance()
		d.Value = p.expression()
	case d.Kind != "var":
		p.fail(p.tok)
	}
	return p.ended(d)
}

func (p *parser) ifStatement() Stmt {
	p.enter()
	defer p.leave()
	at := StmtBase{Line: p.tok.line}
	p.expect("if")
	s := &If{StmtBase: at, Cond: p.condition()}
	s.Then = p.braced()
	if !p.tok.is("else") {
		return s
	}
	p.advance()
	if p.tok.is("if") {
		s.Else = []Stmt{p.ifStatement()}
		return s
	}
	if s.Else = p.braced(); s.Else == nil {
		s.Else = []Stmt{}
	}
	return s
}

func (p *parser) loop(label string) Stmt {
	switch p.tok.text {
	case "while":
		p.advance()
		s := &While{Label: label, Cond: p.condition()}
		s.Body = p.braced()
		return s
	case "do":
		p.advance()
		s := &DoWhile{Label: label, Body: p.braced()}
		p.expect("while")
		s.Cond = p.condition()
		p.expect(";")
		return s
	}
	await := p.tok.is("await")
	if await {
		p.advance()
	}
	p.expect("for")
	p.expect("(")
	declared := p.tok.is("final") || p.tok.is("var")
	if declared {
		p.advance()
	}
	if declared || await || p.tok.kind == tIdent && strings.HasPrefix(p.lex.src[p.tok.end():], " in ") {
		s := &ForIn{Label: label, Await: await, Var: p.name()}
		p.expect("in")
		s.Iterable = p.expression()
		p.expect(")")
		s.Body = p.braced()
		return s
	}
	s := &For{Label: label}
	if !p.tok.is(";") {
		s.Init = p.simple()
	}
	p.expect(";")
	if !p.tok.is(";") || p.missing() != nil {
		s.Cond = p.expression()
		p.claim(s.Cond)
	}
	p.expect(";")
	if !p.tok.is(")") {
		s.Step = p.simple()
	}
	p.expect(")")
	s.Body = p.braced()
	return s
}

func (p *parser) switchStatement() Stmt {
	p.advance()
	s := &Switch{X: p.grouped()}
	p.expect("{")
	for !p.tok.is("}") {
		var c Case
		if !p.atCaseLabel() {
			p.fail(p.tok)
		}
		for p.atCaseLabel() {
			if p.tok.is("default") {
				c.Default = true
				p.advance()
			} else {
				p.advance()
				c.Values = append(c.Values, p.expression())
			}
			p.expect(":")
		}
		c.Body = p.statements(true)
		s.Cases = append(s.Cases, c)
	}
	p.advance()
	return s
}

func (p *parser) tryStatement() Stmt {
	p.advance()
	s := &Try{Body: p.braced()}
	for p.tok.is("on") || p.tok.is("catch") || len(s.Catches) == 0 {
		var c Catch
		if p.tok.is("on") {
			// The type is whatever the printer could name, up to `catch`:
			// `cid_5..9` and `First..Last` stand for a range of classes.
			rest := p.lineAt(p.lex.pos)
			i := strings.Index(rest, " catch (")
			if i < 0 {
				p.failAfter()
			}
			if c.On = strings.TrimSpace(rest[:i]); !isCatchType(c.On) {
				p.fail(token{kind: tIllegal, text: c.On, line: p.tok.line})
			}
			p.consume(p.lex.pos + i)
		}
		p.expect("catch")
		p.expect("(")
		c.Exc = p.name()
		if p.tok.is(",") {
			p.advance()
			c.Stack = p.name()
		}
		p.expect(")")
		c.Body = p.braced()
		s.Catches = append(s.Catches, c)
	}
	return s
}

var assignOps = map[string]bool{
	"=": true, "??=": true, "+=": true, "-=": true, "*=": true, "/=": true, "~/=": true,
	"%=": true, "&=": true, "|=": true, "^=": true, "<<=": true, ">>=": true, ">>>=": true,
}

// expression is Dart's: an assignment, or a conditional with its cascade.
func (p *parser) expression() Expr {
	p.enter()
	defer p.leave()
	x := p.conditional()
	if p.tok.is("..") {
		x = p.cascade(x)
	}
	return p.assignment(x, p.expression)
}

// plain is an expression without a cascade, as in the branches of `?:` and the
// right side of an assignment in a cascade section.
func (p *parser) plain() Expr {
	p.enter()
	defer p.leave()
	return p.assignment(p.conditional(), p.plain)
}

// assignment reads `= value` after target, if it is there.
func (p *parser) assignment(target Expr, value func() Expr) Expr {
	if p.tok.kind != tPunct || !assignOps[p.tok.text] {
		return target
	}
	switch target.(type) {
	case *Ident, *Field, *Index, *Deref:
	default:
		p.fail(p.tok)
	}
	p.spaced()
	a := &Assign{Target: target, Op: p.tok.text}
	p.advance()
	a.Value = value()
	return a
}

// cascade reads the sections of `x..a..b`.
func (p *parser) cascade(x Expr) Expr {
	c := &Cascade{X: x}
	for p.tok.is("..") {
		var section Expr
		if p.lex.at(p.tok.end()) == '[' {
			p.advance()
			p.advance()
			i := p.expression()
			p.expect("]")
			section = &Index{Index: i}
		} else {
			name, ok := p.lex.member()
			if !ok {
				p.failAfter()
			}
			p.consume(p.lex.pos)
			section = &Field{Name: name}
		}
		c.Sections = append(c.Sections, p.assignment(p.postfix(section), p.plain))
	}
	return c
}

func (p *parser) conditional() Expr {
	x := p.binary(1)
	if !p.tok.is("?") {
		return x
	}
	p.spaced()
	p.advance()
	p.claim(x)
	c := &Cond{If: x, Then: p.plain()}
	if p.tok.is(":") {
		p.spaced()
	}
	p.expect(":")
	c.Else = p.plain()
	return c
}

// spaced refuses an operator that touches an operand: the printer puts a space on
// both sides of every binary operator and assignment, so one that touches is a
// piece of a name that was not recognised.
func (p *parser) spaced() {
	if !isSpace(p.lex.at(p.tok.pos-1)) || !isSpace(p.lex.at(p.tok.end())) {
		p.fail(p.tok)
	}
}

// vmNames are the capitalised names the printer writes as values.
var vmNames = words("THR PP HEAP_BITS HEAP_BASE BARRIER_MASK")

// isClass reports whether x is a bare class, or `new C` without arguments, which
// the printer never writes as an operand of `&` or `|`: it is a piece of a name
// such as `A & B.m` or `Ext | member` that could not be read as one.
func (p *parser) isClass(x Expr) bool {
	n, ok := x.(*Ident)
	return ok && (strings.HasPrefix(n.Name, "new ") ||
		startsUpper(n.Name) && !vmNames[n.Name] && !p.params[n.Name])
}

// Dart's precedence; equality and relational operators do not chain.
const (
	precEquality   = 4
	precRelational = 5
)

var precedence = map[string]int{
	"??": 1, "||": 2, "&&": 3,
	"==": precEquality, "!=": precEquality,
	"<": precRelational, ">": precRelational, "<=": precRelational, ">=": precRelational, "is": precRelational, "as": precRelational,
	"|": 6, "^": 7, "&": 8,
	"<<": 9, ">>": 9, ">>>": 9,
	"+": 10, "-": 10,
	"*": 11, "/": 11, "%": 11, "~/": 11,
}

func (p *parser) binary(min int) Expr {
	x := p.unary()
	chained := 0
	for {
		op := p.tok.text
		prec := precedence[op]
		if p.tok.kind != tPunct && p.tok.kind != tIdent || prec < min {
			return x
		}
		if prec == chained && (prec == precEquality || prec == precRelational) {
			p.fail(p.tok)
		}
		chained = prec
		if op == "is" || op == "as" {
			x = p.typeTest(x, op)
			continue
		}
		p.spaced()
		at := p.tok
		p.advance()
		b := &Binary{Op: op, L: x, R: p.binary(prec + 1)}
		switch op {
		case "&", "|":
			if p.isClass(b.L) || p.isClass(b.R) {
				p.fail(at)
			}
		case "&&", "||":
			p.claim(b)
		}
		x = b
	}
}

func (p *parser) typeTest(x Expr, op string) Expr {
	not := op == "is" && p.lex.at(p.lex.pos) == '!'
	if not {
		p.lex.pos++
	}
	name, ok := p.lex.typeName()
	if !ok {
		p.failAfter()
	}
	p.consume(p.lex.pos)
	if op == "as" {
		return &As{X: x, Type: name}
	}
	return &Is{X: x, Type: name, Not: not}
}

func (p *parser) unary() Expr {
	p.enter()
	defer p.leave()
	switch {
	case p.tok.is("-"), p.tok.is("!"), p.tok.is("~"):
		op := p.tok.text
		p.advance()
		// -9223372036854775808 is the one literal above MaxInt64 that Dart takes,
		// and only right under the minus, with nothing selected from it.
		if op == "-" && p.tok.text == "9223372036854775808" && strings.IndexByte(".[(?", p.lex.at(p.tok.end())) < 0 {
			p.advance()
			return &Unary{Op: op, X: &Int{Value: math.MinInt64}}
		}
		x := p.unary()
		if op == "!" {
			p.claim(x)
		}
		return &Unary{Op: op, X: x}
	case p.tok.is("*"):
		p.advance()
		return &Deref{X: p.unary()}
	case p.tok.is("await"):
		p.advance()
		return &Await{X: p.unary()}
	}
	return p.postfix(p.primary())
}

// postfix reads the selectors, calls and subscripts that follow x.
func (p *parser) postfix(x Expr) Expr {
	for {
		touching := p.tok.pos == p.last.end()
		switch {
		case p.tok.is("."), p.tok.is("?."):
			nullAware := p.tok.is("?.")
			name, ok := p.lex.member()
			if !ok {
				p.failAfter()
			}
			p.consume(p.lex.pos)
			x = field(x, name, nullAware)
		case p.tok.is("("):
			x = &Call{Fn: x, Args: p.arguments()}
		case p.tok.is("["):
			p.advance()
			i := p.expression()
			p.expect("]")
			x = &Index{X: x, Index: i}
		case p.tok.is("<") && touching:
			p.lex.pos = p.tok.pos
			args, ok := p.lex.typeArgs()
			if !ok {
				p.fail(p.tok)
			}
			p.consume(p.lex.pos)
			if p.tok.is("(") {
				x = &Call{Fn: x, TypeArgs: args, Args: p.arguments()}
			} else {
				x = p.suffixed(x, args)
			}
		case p.tok.is("?") && touching && strings.IndexByte("),]", p.lex.at(p.tok.end())) >= 0 && isTypeValue(x):
			p.advance()
			x = p.suffixed(x, "?")
		default:
			return x
		}
	}
}

var coreTypes = words("bool double dynamic int num")

// isTypeValue reports whether x names a type, which can then end in `?`.
func isTypeValue(x Expr) bool {
	switch n := x.(type) {
	case *Ident:
		return startsUpper(n.Name) || coreTypes[n.Name]
	case *Field:
		return startsUpper(n.Name)
	}
	return false
}

// field is x.name; `double.nan` and its like are literals.
func field(x Expr, name string, nullAware bool) Expr {
	if id, ok := x.(*Ident); ok && id.Name == "double" && !nullAware {
		if v, ok := namedDoubles[name]; ok {
			return &Double{Value: v}
		}
	}
	return &Field{X: x, Name: name, NullAware: nullAware}
}

// suffixed adds to the name of a type written as a value: `List<int>`, `String?`.
func (p *parser) suffixed(x Expr, suffix string) Expr {
	switch n := x.(type) {
	case *Ident:
		n.Name += suffix
	case *Field:
		n.Name += suffix
	default:
		p.fail(p.last)
	}
	return x
}

func (p *parser) primary() Expr {
	t := p.tok
	switch t.kind {
	case tNumber:
		p.advance()
		return p.number(t)
	case tString:
		p.advance()
		return p.str(t)
	case tIdent:
		return p.word()
	}
	switch {
	case t.is("("):
		return p.parenthesised()
	case t.is("["):
		return &List{Elems: p.elements("]")}
	case t.is("{"):
		return &List{Elems: p.elements("}"), Set: true}
	case t.is("<"):
		// `<dynamic>{}`, or a placeholder such as `<SubtypeTestCache>`.
		p.lex.pos = t.pos
		name, ok := p.lex.typeArgs()
		if !ok {
			p.fail(t)
		}
		p.consume(p.lex.pos)
		switch {
		case p.tok.is("{"):
			return &List{TypeArgs: name, Elems: p.elements("}"), Set: true}
		case p.tok.is("["):
			return &List{TypeArgs: name, Elems: p.elements("]")}
		}
		return &Marker{Form: PoolPlaceholder, Text: name}
	case t.is(".") && strings.HasPrefix(p.lex.src[t.end():], "+0x"):
		end := t.end() + 1 + numberLen(p.lex.src[t.end()+1:])
		p.consume(end)
		return &Marker{Form: PCRelative, Text: p.lex.src[t.pos:end]}
	case t.is(":") && isIdentStart(p.lex.at(t.end())):
		// A closure of the pre-2.18 async machinery, `:async_op`.
		end := p.lex.nameEnd(t.end(), true)
		p.consume(end)
		return &Ident{Name: p.lex.src[t.pos:end]}
	}
	if m := p.missing(); m != nil {
		p.loose = append(p.loose, missingCondition{marker: m, comment: p.gap[len(p.gap)-1]})
		return m
	}
	p.fail(t)
	return nil
}

// conditionCodes are what the printer can name a condition on flags whose
// comparison it does not know: ARM64's condition operand, or the suffix of an x86
// SETcc or CMOVcc.
var conditionCodes = words("eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le al nv " +
	"a ae b be c e g l na nae nb nbe nc ng nge nl nle no np ns nz o p pe po s z")

// missing is the Marker of a comment that stands where a condition belongs:
// `/* cond */`, or the flags it was to be read from, `/* eq */`.
func (p *parser) missing() *Marker {
	if len(p.gap) == 0 {
		return nil
	}
	c := p.gap[len(p.gap)-1].text
	code, ok := strings.CutPrefix(c, "/* ")
	code, closed := strings.CutSuffix(code, " */")
	switch {
	case c == "/* cond */":
		return &Marker{Form: UnknownCondition, Text: c}
	case ok && closed && conditionCodes[code]:
		return &Marker{Form: FlagCondition, Text: c}
	}
	return nil
}

var namedDoubles = map[string]float64{"nan": math.NaN(), "infinity": math.Inf(1), "negativeInfinity": math.Inf(-1)}

var register = regexp.MustCompile(`^([xwvdsq]([12]?[0-9]|3[01])|[re](ax|bx|cx|dx|si|di|bp|sp)|r(8|9|1[0-5])[dwb]?|xmm([0-9]|1[0-5])|framePointer|returnAddress|fp|lr|sp|csp)$`)

// unknownName is the Marker form of a name that never holds a value the text
// gives, or "".
func unknownName(s string) string {
	switch {
	case s == "SP":
		return StackPointer
	case s == "dispatchTarget" || s == "cachedTarget":
		return DispatchTarget
	case strings.HasPrefix(s, "indirectTarget_"):
		return IndirectTarget
	case register.MatchString(s):
		return RawRegister
	}
	return ""
}

// word reads an expression that begins with a name.
func (p *parser) word() Expr {
	t := p.tok
	called := p.lex.at(t.end()) == '('
	switch t.text {
	case "true", "false":
		p.advance()
		return &Bool{Value: t.text == "true"}
	case "null":
		p.advance()
		return &Null{}
	case "new":
		return p.construction()
	case "const":
		return p.constant()
	case "constInstance", "closure":
		if !called {
			break
		}
		n := balanced(p.lex.src[t.end():])
		if n == 0 {
			p.failAfter()
		}
		p.consume(t.end() + n)
		form := ConstInstance
		if t.text == "closure" {
			form = ClosureConstant
		}
		return &Marker{Form: form, Text: p.lex.src[t.pos : t.end()+n]}
	case "Type", "TypeArgs":
		if strings.HasPrefix(p.lex.src[t.end():], ": ") {
			return p.typeValue()
		}
	}
	if reserved[t.text] {
		p.fail(t)
	}
	p.advance()
	if form := unknownName(t.text); form != "" && !p.params[t.text] && !called {
		return &Marker{Form: form, Text: t.text}
	}
	return &Ident{Name: t.text}
}

// typeValue reads `Type: T` or `TypeArgs: <...>`, a pool object printed by what
// it describes.
func (p *parser) typeValue() Expr {
	t := p.tok
	p.lex.pos = t.end() + 2
	read, form := p.lex.typeName, TypeConstant
	if t.text == "TypeArgs" {
		read, form = p.lex.typeArgs, TypeArguments
	}
	if _, ok := read(); !ok {
		p.fail(t)
	}
	end := p.lex.pos
	p.consume(end)
	return &Marker{Form: form, Text: p.lex.src[t.pos:end]}
}

// className is the end of the name after `new` or `const`: everything up to the
// argument list.
func (p *parser) className(from int) int {
	end := p.lex.nameEnd(from, true)
	for {
		switch c, d := p.lex.at(end), p.lex.at(end+1); {
		case c == '<':
			n := balanced(p.lex.src[end:])
			if n == 0 {
				return end
			}
			end += n
		case c == '.' && (isIdentStart(d) || d == '#'):
			end = p.lex.nameEnd(end+2, false)
		case c == '.' && d == '(':
			return end + 1
		default:
			return end
		}
	}
}

// construction reads `new C(...)`; without an argument list it is the
// constructor taken as a value.
func (p *parser) construction() Expr {
	p.advance()
	if p.tok.kind != tIdent {
		p.fail(p.tok)
	}
	from := p.tok.pos
	end := p.className(from)
	p.consume(end)
	name := p.lex.src[from:end]
	if !p.tok.is("(") || p.tok.pos != end {
		return &Ident{Name: "new " + name}
	}
	return &New{Class: name, Args: p.arguments()}
}

// constant reads `const [...]`, or `const C()`, an object of the pool.
func (p *parser) constant() Expr {
	t := p.tok
	p.advance()
	if p.tok.is("[") {
		return &List{Elems: p.elements("]"), Const: true}
	}
	if p.tok.kind != tIdent {
		p.fail(p.tok)
	}
	end := p.className(p.tok.pos)
	n := balanced(p.lex.src[end:])
	if n == 0 || p.lex.at(end) != '(' {
		p.fail(p.tok)
	}
	p.consume(end + n)
	return &Marker{Form: ConstInstance, Text: p.lex.src[t.pos : end+n]}
}

// list reads `a, b: c,` up to end, after the opening bracket. trailing reports a
// comma before end.
func (p *parser) list(end string) (items []Arg, trailing bool) {
	for !p.tok.is(end) || p.missing() != nil {
		var a Arg
		if p.tok.kind == tIdent && strings.HasPrefix(p.lex.src[p.tok.end():], ": ") && p.tok.text != "Type" && p.tok.text != "TypeArgs" {
			a.Name = p.name()
			p.expect(":")
		}
		a.Value = p.expression()
		items = append(items, a)
		trailing = p.tok.is(",")
		if !trailing {
			break
		}
		p.advance()
	}
	p.expect(end)
	return items, trailing
}

// values reads the arguments of a call, or the elements of a list. A comment in
// their place says they are not known, not that there are none.
func (p *parser) values(end string) []Arg {
	p.advance()
	if p.tok.is(end) && len(p.gap) > 0 {
		from, to := p.gap[0].pos, p.gap[len(p.gap)-1].end()
		p.advance()
		return []Arg{{Value: &Marker{Form: UnknownArguments, Text: p.lex.src[from:to]}}}
	}
	items, _ := p.list(end)
	return items
}

func (p *parser) arguments() []Arg { return p.values(")") }

func (p *parser) elements(end string) []Expr {
	at := p.tok
	items := p.values(end)
	var out []Expr
	for _, a := range items {
		if a.Name != "" {
			p.fail(at)
		}
		out = append(out, a.Value)
	}
	return out
}

// parenthesised reads `(x)`, or the record `(a, b)`, `(a,)`, `(n: a)`.
func (p *parser) parenthesised() Expr {
	p.advance()
	fields, trailing := p.list(")")
	if len(fields) == 0 {
		p.fail(p.last)
	}
	if len(fields) == 1 && !trailing && fields[0].Name == "" {
		return fields[0].Value
	}
	return &Record{Fields: fields}
}

func (p *parser) number(t token) Expr {
	var v int64
	var err error
	// As in Dart, a hexadecimal literal holds any 64 bits and a decimal one
	// stops at MaxInt64.
	if hex, ok := strings.CutPrefix(t.text, "0x"); ok {
		var u uint64
		u, err = strconv.ParseUint(hex, 16, 64)
		v = int64(u)
	} else if strings.ContainsAny(t.text, ".eE") {
		f, err := strconv.ParseFloat(t.text, 64)
		if err != nil {
			p.fail(t)
		}
		return &Double{Value: f}
	} else {
		v, err = strconv.ParseInt(t.text, 10, 64)
	}
	if err != nil {
		p.fail(t)
	}
	return &Int{Value: v}
}

// str splits a string literal into its characters and interpolations.
func (p *parser) str(t token) Expr {
	s := &Str{}
	body := t.text[1 : len(t.text)-1]
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			s.Parts = append(s.Parts, Part{Text: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(body); {
		switch c := body[i]; c {
		case '\\':
			n := unescape(&lit, body[i:])
			if n == 0 {
				p.fail(t)
			}
			i += n
		case '$':
			var inner string
			if i+1 < len(body) && body[i+1] == '{' {
				n := braced(body[i+1:])
				if n == 0 {
					p.fail(t)
				}
				inner = body[i+2 : i+1+n]
				i += n + 2
			} else {
				end := i + 1
				for end < len(body) && isIdentByte(body[end]) && body[end] != '$' {
					end++
				}
				if end == i+1 || isDigit(body[i+1]) {
					p.fail(t)
				}
				inner = body[i+1 : end]
				i = end
			}
			flush()
			s.Parts = append(s.Parts, Part{X: p.interpolated(inner, t.line)})
		default:
			lit.WriteByte(c)
			i++
		}
	}
	flush()
	return s
}

func (p *parser) interpolated(src string, line int) Expr {
	p.enter()
	defer p.leave()
	sub := &parser{lex: lexer{src: src, line: line}, depth: p.depth, fn: p.fn, params: p.params}
	sub.advance()
	x := sub.expression()
	if sub.tok.kind != tEOF {
		sub.fail(sub.tok)
	}
	sub.unclaimed()
	return x
}

// braced is the length of the `{...}` that opens s, or 0.
func braced(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		case '"', '\'':
			n := stringLen(s[i:])
			if n == 0 {
				return 0
			}
			i += n - 1
		}
	}
	return 0
}

var escapes = map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f', 'v': '\v', 'a': '\a'}

// unescape writes the character of the escape that opens s and returns the
// escape's length, or 0. The printer quotes pool strings as Go does, so `\x80` is
// a byte.
func unescape(out *strings.Builder, s string) int {
	if len(s) < 2 {
		return 0
	}
	code := func(from, to int) (uint64, bool) {
		if to > len(s) || from >= to {
			return 0, false
		}
		v, err := strconv.ParseUint(s[from:to], 16, 32)
		return v, err == nil && v <= utf8.MaxRune
	}
	switch c := s[1]; c {
	case 'x':
		v, ok := code(2, 4)
		if !ok {
			return 0
		}
		out.WriteByte(byte(v))
		return 4
	case 'u', 'U':
		from, to, n := 2, 6, 6
		if c == 'U' {
			to, n = 10, 10
		} else if len(s) > 2 && s[2] == '{' {
			to = strings.IndexByte(s, '}')
			from, n = 3, to+1
		}
		v, ok := code(from, to)
		if !ok {
			return 0
		}
		out.WriteRune(rune(v))
		return n
	default:
		if e, ok := escapes[c]; ok {
			c = e
		}
		out.WriteByte(c)
		return 2
	}
}
