package text

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type section struct{ file, va, src string }

var sectionRe = regexp.MustCompile(`(?m)^=== (0x[0-9a-f]+)\n`)

// sections reads testdata/bw-*.txt: the output of text/source for every function
// whose name holds "bw", one per section.
func sections(t testing.TB) []section {
	t.Helper()
	files, err := filepath.Glob("testdata/bw-*.txt")
	if err != nil || len(files) != 5 {
		t.Fatalf("testdata: %d bw files, %v", len(files), err)
	}
	var out []section
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(data)
		marks := sectionRe.FindAllStringSubmatchIndex(src, -1)
		for i, m := range marks {
			end := len(src)
			if i+1 < len(marks) {
				end = marks[i+1][0]
			}
			out = append(out, section{filepath.Base(f), src[m[2]:m[3]], src[m[1]:end]})
		}
	}
	return out
}

// unreadable reads testdata/unreadable.txt: "file va token" per line.
func unreadable(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("testdata/unreadable.txt")
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}
	}
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.SplitN(line, " ", 3)
		if len(f) != 3 {
			t.Fatalf("unreadable.txt: bad line %q", line)
		}
		out[f[0]+" "+f[1]] = f[2]
	}
	return out
}

func TestParseEverythingBwPrints(t *testing.T) {
	listed := unreadable(t)
	if len(listed) > 5 {
		t.Errorf("unreadable.txt lists %d functions, at most 5 are allowed", len(listed))
	}
	all := sections(t)
	if len(all) < 400 {
		t.Fatalf("testdata holds %d functions", len(all))
	}
	for _, s := range all {
		key := s.file + " " + s.va
		token, known := listed[key]
		delete(listed, key)
		f, err := Parse(s.src)
		var se *SyntaxError
		switch {
		case err == nil && known:
			t.Errorf("%s is listed as unreadable and parses", key)
		case err == nil:
			if inlined := strings.Contains(s.src, "body inlined from"); inlined != (f.InlinedFrom != 0) {
				t.Errorf("%s: InlinedFrom 0x%x", key, f.InlinedFrom)
			}
		case !errors.As(err, &se):
			t.Errorf("%s: %v", key, err)
		case !known || se.Token != token:
			t.Errorf("%s: %v\n%s", key, err, s.src)
		}
	}
	for key := range listed {
		t.Errorf("unreadable.txt lists %s, which is not in testdata", key)
	}
}

// Nothing printed is skipped: written out again from the AST, every function has
// the characters it was read from, white space, parentheses, braces and
// comments aside.
func TestNothingIsLost(t *testing.T) {
	for _, s := range sections(t) {
		f, err := Parse(s.src)
		if err != nil {
			continue // TestParseEverythingBwPrints reports it
		}
		read := signatureRe.ReplaceAllString(s.src, "${1}(")
		// The AST does not say whether a loop variable is declared.
		read = strings.ReplaceAll(read, "for (final ", "for (")
		want, got := characters(read), characters(showFunc(f))
		if want != got {
			i := 0
			for i < min(len(want), len(got)) && want[i] == got[i] {
				i++
			}
			t.Errorf("%s %s: character %d\nread:    %q\nwritten: %q", s.file, s.va, i,
				want[max(0, i-40):min(len(want), i+40)], got[max(0, i-40):min(len(got), i+40)])
		}
	}
}

// signatureRe matches a signature line up to its parameters. The AST holds
// neither the return type nor the type parameters.
var signatureRe = regexp.MustCompile(`(?m)^[^ /}\n].*?\b([A-Za-z_$][A-Za-z0-9_$]*)(?:<[^()\n]*>)?\(`)

var hexRe = regexp.MustCompile(`\b0x[0-9a-f]+\b`)

// characters is src without white space, parentheses, braces and comments, and
// with hexadecimal numbers in decimal. It does not use the lexer under test.
func characters(src string) string {
	src = hexRe.ReplaceAllStringFunc(src, func(h string) string {
		v, err := strconv.ParseUint(h[2:], 16, 64)
		if err != nil {
			return h
		}
		return strconv.FormatUint(v, 10)
	})
	var b strings.Builder
	var open []byte // the quotes and `${` braces around src[i], innermost last
	for i := 0; i < len(src); i++ {
		c := src[i]
		top := byte(0)
		if len(open) > 0 {
			top = open[len(open)-1]
		}
		switch {
		case top == '"' || top == '\'':
			switch {
			case c == '\\':
				b.WriteString(src[i:min(i+2, len(src))])
				i++
				continue
			case strings.HasPrefix(src[i:], "${"):
				open = append(open, '{')
			case c == top:
				open = open[:len(open)-1]
			}
		case c == '"' || c == '\'':
			open = append(open, c)
		case c == '{' && top != 0:
			// The brace of `${` is already open.
			if src[i-1] != '$' {
				open = append(open, c)
			}
		case c == '}' && top == '{':
			open = open[:len(open)-1]
		case strings.HasPrefix(src[i:], "//"):
			if n := strings.IndexByte(src[i:], '\n'); n >= 0 {
				i += n
				continue
			}
			return b.String()
		case strings.HasPrefix(src[i:], "/*"):
			if n := strings.Index(src[i:], "*/"); n >= 0 {
				i += n + 1
				continue
			}
		}
		if strings.IndexByte(" \t\r\n(){}", c) < 0 {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func showDouble(v float64) string {
	switch {
	case math.IsNaN(v):
		return "double.nan"
	case math.IsInf(v, 1):
		return "double.infinity"
	case math.IsInf(v, -1):
		return "double.negativeInfinity"
	}
	s := strconv.FormatFloat(v, 'g', -1, 64)
	if !strings.ContainsAny(s, ".e") {
		s += ".0"
	}
	return s
}

// show writes an expression with every operation parenthesised.
func show(e Expr) string {
	switch n := e.(type) {
	case nil:
		return ""
	case *Int:
		return strconv.FormatUint(uint64(n.Value), 10)
	case *Double:
		return showDouble(n.Value)
	case *Str:
		var b strings.Builder
		b.WriteByte('"')
		for _, p := range n.Parts {
			if p.X != nil {
				b.WriteString("${" + show(p.X) + "}")
				continue
			}
			q := strconv.Quote(p.Text)
			b.WriteString(strings.ReplaceAll(q[1:len(q)-1], "$", `\$`))
		}
		b.WriteByte('"')
		return b.String()
	case *Bool:
		return strconv.FormatBool(n.Value)
	case *Null:
		return "null"
	case *Ident:
		return n.Name
	case *Field:
		if n.NullAware {
			return show(n.X) + "?." + n.Name
		}
		return show(n.X) + "." + n.Name
	case *Index:
		return show(n.X) + "[" + show(n.Index) + "]"
	case *Call:
		return show(n.Fn) + n.TypeArgs + "(" + showArgs(n.Args) + ")"
	case *New:
		return "new " + n.Class + "(" + showArgs(n.Args) + ")"
	case *Unary:
		return "(" + n.Op + show(n.X) + ")"
	case *Binary:
		return "(" + show(n.L) + " " + n.Op + " " + show(n.R) + ")"
	case *Cond:
		return "(" + show(n.If) + " ? " + show(n.Then) + " : " + show(n.Else) + ")"
	case *Is:
		op := " is "
		if n.Not {
			op = " is! "
		}
		return "(" + show(n.X) + op + n.Type + ")"
	case *As:
		return "(" + show(n.X) + " as " + n.Type + ")"
	case *List:
		open, end := "[", "]"
		if n.Set {
			open, end = "{", "}"
		}
		s := n.TypeArgs + open + showExprs(n.Elems) + end
		if n.Const {
			return "const " + s
		}
		return s
	case *Record:
		if len(n.Fields) == 1 && n.Fields[0].Name == "" {
			return "(" + showArgs(n.Fields) + ",)"
		}
		return "(" + showArgs(n.Fields) + ")"
	case *Cascade:
		// A section begins `.name` or `[i]`, and is written after `..`.
		s := "(" + show(n.X)
		for _, c := range n.Sections {
			section, value := c, ""
			if a, ok := c.(*Assign); ok {
				section, value = a.Target, " "+a.Op+" "+show(a.Value)
			}
			s += ".." + strings.TrimPrefix(show(section), ".") + value
		}
		return s + ")"
	case *Await:
		return "(await " + show(n.X) + ")"
	case *Deref:
		return "(*" + show(n.X) + ")"
	case *Assign:
		return "(" + show(n.Target) + " " + n.Op + " " + show(n.Value) + ")"
	case *Marker:
		return n.Text
	}
	return "?expr"
}

func showExprs(es []Expr) string {
	s := make([]string, len(es))
	for i, e := range es {
		s[i] = show(e)
	}
	return strings.Join(s, ", ")
}

func showArgs(args []Arg) string {
	s := make([]string, len(args))
	for i, a := range args {
		s[i] = show(a.Value)
		if a.Name != "" {
			s[i] = a.Name + ": " + s[i]
		}
	}
	return strings.Join(s, ", ")
}

func showFunc(f *Func) string {
	params := make([]string, len(f.Params))
	for i, p := range f.Params {
		params[i] = strings.TrimSpace(p.Type + " " + p.Name)
	}
	// The return type is the only thing of the signature the AST does not hold.
	s := f.Name + "(" + strings.Join(params, ", ") + ") " + f.Async + " {\n" + showBody(f.Body) + "}\n"
	for _, h := range f.Helpers {
		s += showFunc(h)
	}
	return s
}

func showBody(body []Stmt) string {
	var b strings.Builder
	for _, s := range body {
		b.WriteString(showStmt(s) + "\n")
	}
	return b.String()
}

func showSimple(s Stmt) string {
	if s == nil {
		return ""
	}
	return strings.TrimSuffix(showStmt(s), ";")
}

func showStmt(s Stmt) string {
	label := func(l string) string {
		if l == "" {
			return ""
		}
		return l + ": "
	}
	named := func(word, name string) string {
		return strings.TrimSpace(word+" "+name) + ";"
	}
	switch n := s.(type) {
	case *Decl:
		s := strings.Join(strings.Fields(n.Kind+" "+n.Type+" "+n.Name), " ")
		if n.Value != nil {
			s += " = " + show(n.Value)
		}
		return s + ";"
	case *Assign:
		return show(n.Target) + " " + n.Op + " " + show(n.Value) + ";"
	case *ExprStmt:
		return show(n.X) + ";"
	case *If:
		s := "if (" + show(n.Cond) + ") {\n" + showBody(n.Then) + "}"
		if len(n.Else) == 1 {
			if next, ok := n.Else[0].(*If); ok {
				return s + " else " + showStmt(next)
			}
		}
		if n.Else != nil {
			s += " else {\n" + showBody(n.Else) + "}"
		}
		return s
	case *While:
		return label(n.Label) + "while (" + show(n.Cond) + ") {\n" + showBody(n.Body) + "}"
	case *DoWhile:
		return label(n.Label) + "do {\n" + showBody(n.Body) + "} while (" + show(n.Cond) + ");"
	case *For:
		return label(n.Label) + "for (" + showSimple(n.Init) + "; " + show(n.Cond) + "; " + showSimple(n.Step) + ") {\n" + showBody(n.Body) + "}"
	case *ForIn:
		word := "for"
		if n.Await {
			word = "await for"
		}
		return label(n.Label) + word + " (" + n.Var + " in " + show(n.Iterable) + ") {\n" + showBody(n.Body) + "}"
	case *Switch:
		s := "switch (" + show(n.X) + ") {\n"
		for _, c := range n.Cases {
			for _, v := range c.Values {
				s += "case " + show(v) + ":\n"
			}
			if c.Default {
				s += "default:\n"
			}
			s += showBody(c.Body)
		}
		return s + "}"
	case *Try:
		s := "try {\n" + showBody(n.Body) + "}"
		for _, c := range n.Catches {
			if c.On != "" {
				s += " on " + c.On
			}
			names := c.Exc
			if c.Stack != "" {
				names += ", " + c.Stack
			}
			s += " catch (" + names + ") {\n" + showBody(c.Body) + "}"
		}
		return s
	case *Return:
		return strings.TrimSpace("return "+show(n.Value)) + ";"
	case *Break:
		return named("break", n.Label)
	case *Continue:
		return named("continue", n.Label)
	case *Label:
		return n.Name + ":;"
	case *Goto:
		return named("goto", n.Label)
	case *Throw:
		return "throw " + show(n.Value) + ";"
	case *Yield:
		if n.Star {
			return "yield* " + show(n.Value) + ";"
		}
		return "yield " + show(n.Value) + ";"
	case *Marker:
		return n.Text
	}
	return "?stmt"
}

// body parses statements as the body of a function.
func body(t *testing.T, stmts string) []Stmt {
	t.Helper()
	f, err := Parse("dynamic f(dynamic arg0, dynamic arg1) {\n" + stmts + "\n}\n")
	if err != nil {
		t.Fatalf("%q: %v", stmts, err)
	}
	return f.Body
}

// expr parses one expression, as the value of an assignment.
func expr(t *testing.T, src string) (Expr, error) {
	t.Helper()
	f, err := Parse("dynamic f() {\nv = " + src + ";\n}\n")
	if err != nil {
		return nil, err
	}
	if len(f.Body) != 1 {
		t.Fatalf("%q: %d statements", src, len(f.Body))
	}
	return f.Body[0].(*Assign).Value, nil
}

// reads checks what each source text is read as.
func reads(t *testing.T, cases [][2]string) {
	t.Helper()
	for _, c := range cases {
		var got []string
		for _, s := range body(t, c[0]) {
			got = append(got, showStmt(s))
		}
		if g := strings.Join(got, "\n"); g != c[1] {
			t.Errorf("%q\n got %q\nwant %q", c[0], g, c[1])
		}
	}
}

func TestPrecedence(t *testing.T) {
	for _, c := range [][2]string{
		{"32 - arg1 & 0xffffffff", "((32 - arg1) & 4294967295)"},
		{"a ~/ b * c", "((a ~/ b) * c)"},
		{"!x == y", "((!x) == y)"},
		{"a ?? b", "(a ?? b)"},
		{"x..f7 = 1..f15 = 2", "(x..f7 = 1..f15 = 2)"},
		{"a - b - c", "((a - b) - c)"},
		{"a + b * c - d", "((a + (b * c)) - d)"},
		{"a << b + c", "(a << (b + c))"},
		{"a >>> b >> c", "((a >>> b) >> c)"},
		{"a & b ^ c | d", "(((a & b) ^ c) | d)"},
		{"a & 1 == 0", "((a & 1) == 0)"},
		{"a < b == c > d", "((a < b) == (c > d))"},
		{"a || b && c ?? d", "((a || (b && c)) ?? d)"},
		{"a == b ? c + 1 : d ? e : f", "((a == b) ? (c + 1) : (d ? e : f))"},
		{"-x.abs() * ~y", "((-x.abs()) * (~y))"},
		{"!(a is int) && b as int == 0", "((!(a is int)) && ((b as int) == 0))"},
		{"await a.b + 1", "((await a.b) + 1)"},
		{"x = y = z ?? 1", "(x = (y = (z ?? 1)))"},
		{"a[b + 1].c(d)(e)?.f", "a[(b + 1)].c(d)(e)?.f"},
		{"(a - (b - c)) % -1", "((a - (b - c)) % (-1))"},
		{"*(x21 + (classId(a) - 2 << 3)).f7", "(*(x21 + ((classId(a) - 2) << 3)).f7)"},
	} {
		e, err := expr(t, c[0])
		if err != nil {
			t.Errorf("%q: %v", c[0], err)
			continue
		}
		if got := show(e); got != c[1] {
			t.Errorf("%q\n got %s\nwant %s", c[0], got, c[1])
		}
	}
}

func TestUnknownTokenIsReported(t *testing.T) {
	for _, c := range []struct {
		src   string
		line  int
		token string
	}{
		{"dynamic f() {\n  return 1 @@ 2;\n}\n", 2, "@@"},
		{"dynamic f() {\n  return 1;\n", 3, "end of input"},
		{"dynamic f() {\n  x = `;\n}\n", 2, "`"},
		{"dynamic f() {\n  a < b < c;\n}\n", 2, "<"},
		{"dynamic f() {\n  return \"a;\n}\n", 2, `"a;`},
		{"dynamic f() {\n  return \"${a b}\";\n}\n", 2, "b"},
		{"dynamic f() {\n  return 99999999999999999999;\n}\n", 2, "99999999999999999999"},
		{"dynamic f() {\n  if (1e - 10 > a) {\n  }\n}\n", 2, "1e"},
		{"dynamic f() {\n  0 = t1;\n}\n", 2, "="},
		// The empty record is valid Dart, but the printer writes none: `a * ()` is a
		// name it has broken apart.
		{"dynamic f() {\n  x = a * ();\n}\n", 2, ")"},
		{"return 1;\n", 1, "return 1;"},
		{"", 1, "end of input"},
	} {
		_, err := Parse(c.src)
		var se *SyntaxError
		if !errors.As(err, &se) {
			t.Errorf("%q: %v, want a syntax error", c.src, err)
		} else if se.Line != c.line || se.Token != c.token {
			t.Errorf("%q: line %d token %q, want line %d token %q", c.src, se.Line, se.Token, c.line, c.token)
		}
	}
	deep := "dynamic f() {\n  return " + strings.Repeat("(", 100000) + ";\n}\n"
	if _, err := Parse(deep); err == nil {
		t.Error("100000 open parentheses parse")
	}
}

func TestCommentsThatCarryFacts(t *testing.T) {
	got := body(t, `  // [inlined: a -> b]
  ArgumentError(); // runtime entry, does not return
  final t1 = TypeError(); // runtime entry
  final t2 = call(t1); // indirect via: indirectTarget_x2
  return AllocateObject(); // Thread-cached stub tail-jump
  if (/* cond */) {
    x = /* eq */ ? true : false;
  }
  if (!(/* cond */) && classId(x) != 81 /* cid 81 = _OneByteString@0150898 */) {
    /* goto block_3: block not emitted */
  }
  // orphan block 4 @ 0x1234
  // indirect jump via x3 (target computed at runtime)`)
	comments := []string{"runtime entry, does not return", "runtime entry", "indirect via: indirectTarget_x2", ""}
	for i, want := range comments {
		if c := got[i].Base().Comment; c != want {
			t.Errorf("statement %d: comment %q, want %q", i, c, want)
		}
	}
	form := func(e any) string {
		m, ok := e.(*Marker)
		if !ok {
			t.Fatalf("%T is not a Marker", e)
		}
		return m.Form
	}
	first := got[4].(*If)
	second := got[5].(*If)
	cond := second.Cond.(*Binary).L.(*Unary)
	for _, c := range []struct{ got, want string }{
		{form(first.Cond), UnknownCondition},
		{form(first.Then[0].(*Assign).Value.(*Cond).If), FlagCondition},
		{form(cond.X), UnknownCondition},
		{form(second.Then[0]), GotoNotEmitted},
		{form(got[6]), IndirectJump},
	} {
		if c.got != c.want {
			t.Errorf("marker %s, want %s", c.got, c.want)
		}
	}
	if len(got) != 7 || len(second.Then) != 1 {
		t.Errorf("%d statements, %d in the second if: other comments are not statements", len(got), len(second.Then))
	}

	f, err := Parse(`dynamic bwAwaitTry(dynamic arg0) async {
  // pre-2.18 async body inlined from bwAwaitTry.:async_op (0x1a286c)
  // captured params: captured_0 = arg0
  return 1;
}
// CFG verification: blocks=1 coverage=100.0%
`)
	if err != nil {
		t.Fatal(err)
	}
	if f.InlinedFrom != 0x1a286c || f.Async != "async" || len(f.Body) != 1 {
		t.Errorf("InlinedFrom 0x%x, async %q, %d statements", f.InlinedFrom, f.Async, len(f.Body))
	}
}

func TestOmittedControlFlowIsMarked(t *testing.T) {
	for _, m := range Markers {
		var src string
		switch {
		case strings.HasPrefix(m.Example, "//"), m.Form == GotoNotEmitted:
			src = "  " + m.Example
		case m.Form == UnknownCondition, m.Form == FlagCondition:
			src = "  if (" + m.Example + ") {\n  }"
		default:
			src = "  x = " + m.Example + ";"
		}
		got := body(t, src)
		if len(got) != 1 {
			t.Errorf("%s: %d statements from %q", m.Form, len(got), src)
			continue
		}
		var marker any = got[0]
		switch s := got[0].(type) {
		case *Assign:
			marker = s.Value
			if c, ok := s.Value.(*Call); ok && len(c.Args) == 1 {
				marker = c.Args[0].Value
			}
		case *If:
			marker = s.Cond
		}
		if x, ok := marker.(*Marker); !ok || x.Form != m.Form {
			t.Errorf("%q is read as %s", src, showStmt(got[0]))
		}
	}
}

// The blocks the walk left out are printed after the function's own code, and are
// reached only by a goto.
func TestOrphanSectionIsMarked(t *testing.T) {
	got := body(t, `  return 1;
  // --- code omitted by the structured walk, shown verbatim ---
  // orphan block 3 @ 0x10
  block_3:;
  return 2;
  // orphan block 4 @ 0x20
  block_4:;`)
	var read []string
	for _, s := range got {
		if m, ok := s.(*Marker); ok {
			read = append(read, m.Form)
			continue
		}
		read = append(read, showStmt(s))
	}
	want := []string{"return 1;", OrphanSection, "block_3:;", "return 2;", "block_4:;"}
	if !slices.Equal(read, want) {
		t.Errorf("read %q, want %q", read, want)
	}
}

// What the printer never writes is refused, not read as something else: the token
// is where the reading stops.
func TestRefused(t *testing.T) {
	for _, c := range []struct{ stmt, token string }{
		// A decimal above MaxInt64 is not Dart, and unsigned constants are
		// printed in hexadecimal.
		{"x = 9223372036854775808;", "9223372036854775808"},
		{"x = -9223372036854775809;", "9223372036854775809"},
		{"x = 18446744073709551615;", "18446744073709551615"},
		{"x = a - 9223372036854775808;", "9223372036854775808"},
		{"x = -(9223372036854775808);", "9223372036854775808"},
		{"x = -9223372036854775808.abs();", "9223372036854775808"},
		// A class is not an operand of `&` or `|`: these are names broken apart.
		{"x = Foo & Bar(a);", "&"},
		{"x = new Foo & Bar(a);", "&"},
		{"x = T1 & T2.f7;", "&"},
		{"x = Ext | get#last;", "|"},
		{"x = Flags & Mask;", "&"},
		{"x = Flags | Mask;", "|"},
		{"x = a & Mask;", "&"},
		// A missing condition stands only where a condition does.
		{"x = /* eq */;", "/* eq */"},
		{"return /* ne */;", "/* ne */"},
		{"x = (/* cond */);", "/* cond */"},
		{"x = f(a, /* eq */);", "/* eq */"},
		{"x = /* cond */ + 1;", "/* cond */"},
		{"x = /* foo */ ? 1 : 2;", "?"},
		{"if (/* dynamic */) {\n}", ")"},
		{`x = "${/* eq */}";`, "/* eq */"},
		// Keywords are not values or names.
		{"x = default;", "default"},
		{"x = this;", "this"},
		{"var new;", "new"},
		{"final class = 1;", "class"},
		{"f(default: 1);", "default"},
		{"break default;", "default"},
		{"for (final in in a) {\n}", "in"},
		{"try {\n} catch (if) {\n}", "if"},
		// Types that are not types.
		{"final 1 x = y;", "1"},
		{"final a + b x = y;", "a + b"},
		{"var int x = 1;", "int"},
		{"try {\n} on 1 catch (e) {\n}", "1"},
		{"try {\n} on a b catch (e) {\n}", "a b"},
		// Only `var` declares without a value.
		{"const x;", ";"},
		{"final x;", ";"},
		// Operators have a space on both sides.
		{"x = a&b;", "&"},
		{"x = a|b(c);", "|"},
		{"x = a#b;", "#"},
		{"x = a +b;", "+"},
		{"x = a? b : c;", "?"},
		{"x = a ? b: c;", ":"},
		{"x=1;", "="},
		{"x = Foo.a&b;", "&"},
		{"x = Foo.Ext|m(a);", "|"},
		{"x = A&b;", "&"},
		{"x = a?;", "?"},
		{"f(a?);", "?"},
	} {
		_, err := Parse("dynamic f() {\n" + c.stmt + "\n}\n")
		var se *SyntaxError
		if !errors.As(err, &se) {
			t.Errorf("%q: %v, want a syntax error", c.stmt, err)
		} else if se.Token != c.token {
			t.Errorf("%q: token %q, want %q", c.stmt, se.Token, c.token)
		}
	}
	for _, signature := range []string{"dynamic f(dynamic class) {", "dynamic while() {"} {
		if _, err := Parse(signature + "\n}\n"); err == nil {
			t.Errorf("%q parses", signature)
		}
	}
}

func TestSignature(t *testing.T) {
	f, err := Parse(`// closure declared in: main.<anonymous closure>
// also: init:x, B.==
List<Map<int, String>> bwF_1a<T, U>(<cid:5> arg0, int count, double farg0) async* {
  var phi_b1_x0;
  return _block_3(phi_b1_x0);
}
dynamic _block_3(phi_b3_x0) {
  return phi_b3_x0;
}
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Param{{"arg0", "<cid:5>"}, {"count", "int"}, {"farg0", "double"}}
	if f.Name != "bwF_1a" || f.Async != "async*" || !slices.Equal(f.Params, want) {
		t.Errorf("name %q, async %q, params %+v", f.Name, f.Async, f.Params)
	}
	if len(f.Helpers) != 1 || f.Helpers[0].Name != "_block_3" || !slices.Equal(f.Helpers[0].Params, []Param{{Name: "phi_b3_x0"}}) {
		t.Errorf("helpers %+v", f.Helpers)
	}
}

func TestStrings(t *testing.T) {
	str := func(src string) *Str {
		t.Helper()
		e, err := expr(t, src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		return e.(*Str)
	}
	s := str(`"a \"q\" \$x {b} // c /* d */ \n\x41\u00e9\U0001F600"`)
	if len(s.Parts) != 1 || s.Parts[0].Text != "a \"q\" $x {b} // c /* d */ \nAé\U0001F600" {
		t.Errorf("literal %+v", s.Parts)
	}
	s = str(`"$name-$a$b ${m["}"] + 1}}"`)
	want := `"${name}-${a}${b} ${(m["}"] + 1)}}"`
	if got := show(s); got != want {
		t.Errorf("interpolation\n got %s\nwant %s", got, want)
	}
	if s := str(`""`); len(s.Parts) != 0 {
		t.Errorf("empty string %+v", s.Parts)
	}
}

func TestNumbers(t *testing.T) {
	for _, c := range [][2]string{
		{"0xffffffffffffffff", "18446744073709551615"},
		{"9223372036854775807", "9223372036854775807"},
		{"a - 9223372036854775807", "(a - 9223372036854775807)"},
		{"-9223372036854775808", "(-9223372036854775808)"},
		{"-1.5", "(-1.5)"},
		{"3.0", "3.0"},
		{"1e+21", "1e+21"},
		{"1.5e-07", "1.5e-07"},
		{"-0.0", "(-0.0)"},
		{"double.nan", "double.nan"},
		{"double.negativeInfinity", "double.negativeInfinity"},
		{"double.parse(x)", "double.parse(x)"},
		{"3.14.toInt()", "3.14.toInt()"},
		{"r.$1.f7", "r.$1.f7"},
	} {
		e, err := expr(t, c[0])
		if err != nil {
			t.Errorf("%q: %v", c[0], err)
		} else if got := show(e); got != c[1] {
			t.Errorf("%q read as %s, want %s", c[0], got, c[1])
		}
	}
	e, err := expr(t, "0xffffffffffffffff")
	if err != nil || e.(*Int).Value != -1 {
		t.Errorf("0xffffffffffffffff: %v %v", e, err)
	}
}

func TestNames(t *testing.T) {
	reads(t, [][2]string{
		{"return _IntegerImplementation.+(a, b);", "return _IntegerImplementation.+(a, b);"},
		{"return _StringBase.[](a, 1) + _Double.~/(b) + A.unary-(c);", "return ((_StringBase.[](a, 1) + _Double.~/(b)) + A.unary-(c));"},
		{"x = B.==; y = C.dyn:[]=(a, b, c); z = D.<<(a);", "x = B.==;\ny = C.dyn:[]=(a, b, c);\nz = D.<<(a);"},
		{"x = get:_partialResult(a) + _J.get:x(b) + init:hook.<anonymous closure>();", "x = ((get:_partialResult(a) + _J.get:x(b)) + init:hook.<anonymous closure>());"},
		{"x = NavigatorState.:async_op.<anonymous closure>;", "x = NavigatorState.:async_op.<anonymous closure>;"},
		{"x = new StringBuffer.(a).length;", "x = new StringBuffer.(a).length;"},
		{"x = new Dart_CObject.#fromPointer(a);", "x = new Dart_CObject.#fromPointer(a);"},
		// A closure of an unnamed constructor: `A.` and `.<...>`, not a cascade.
		{"x = new A..<anonymous closure>; B..<anonymous closure>(c);", "x = new A..<anonymous closure>;\nB..<anonymous closure>(c);"},
		{"__Map & ….[]=(a, b); __Set&….add(c);", "__Map & ….[]=(a, b);\n__Set&….add(c);"},
		{"x = _App98 & State & TickerMixin@18353248.register.listener;", "x = _App98 & State & TickerMixin@18353248.register.listener;"},
		{"x = A&B&C@12.m(d);", "x = A&B&C@12.m(d);"},
		{"x = arg0 & THR.mask; y = t1 & PP;", "x = (arg0 & THR.mask);\ny = (t1 & PP);"},
		// A construction with its argument list is a value like any call.
		{"x = new _GrowableList.(null, 0) & 0xffffffff;", "x = (new _GrowableList.(null, 0) & 4294967295);"},
		// After a `.` no mixin or extension name begins.
		{"x = Foo.Bold & Bar.Italic;", "x = (Foo.Bold & Bar.Italic);"},
		{"x = Perm.Read | mask(a);", "x = (Perm.Read | mask(a));"},
		{"x = arg0.Flags & Mask.all;", "x = (arg0.Flags & Mask.all);"},
		// The forms of `#` the VM's names have.
		{"x = Ext|get#isSet(a); y = A.#ffiClosure32; z = D.get:#sizeOf(a);", "x = Ext|get#isSet(a);\ny = A.#ffiClosure32;\nz = D.get:#sizeOf(a);"},
		{"x = _extension#0|apply(a); y = B|constructor#(a);", "x = _extension#0|apply(a);\ny = B|constructor#(a);"},
		{"x = arg0._widget@398042623.f39;", "x = arg0._widget@398042623.f39;"},
		{"x = Ext|getName(a) | b;", "x = (Ext|getName(a) | b);"},
		{"x = Size|+(a, b) || c;", "x = (Size|+(a, b) || c);"},
		// The decompiler's expression printer spaces the `|` of an extension member
		// as if it were an operator.
		{"x = IterableExtensions | get#lastOrNull(a);", "x = IterableExtensions | get#lastOrNull(a);"},
		{"x = _AxisSize | apply(_AxisSize | constructor#(a));", "x = _AxisSize | apply(_AxisSize | constructor#(a));"},
		{"x = arg0 | mask(a);", "x = (arg0 | mask(a));"},
		// So it does the `*` of a legacy type in a stub's name.
		{"x = TypeTestingStub_Route * (); y = TypeTestingStub_int*(a);", "x = TypeTestingStub_Route *();\ny = TypeTestingStub_int*(a);"},
		{"x = TypeTestingStub_(Size, Matrix4?)(a);", "x = TypeTestingStub_(Size, Matrix4?)(a);"},
		{"return int._throwFormatException(a, null);", "return int._throwFormatException(a, null);"},
		// A short address suffix is not stripped from a name.
		{"return Duration.*_32c(a, b) + Offset.-_288(c) + D.unary-_4f8(d);", "return ((Duration.*_32c(a, b) + Offset.-_288(c)) + D.unary-_4f8(d));"},
		{"x = TypeTestingStub_ByteData?(); y = TypeTestingStub_List<int>?_fcc(a);", "x = TypeTestingStub_ByteData?();\ny = TypeTestingStub_List<int>?_fcc(a);"},
	})
}

// A `<` that touches the name opens type arguments; a comparison is printed with
// spaces.
func TestGenericsAndComparisons(t *testing.T) {
	reads(t, [][2]string{
		{"x = InstanceOf(t, List<Map<int, String>>);", "x = InstanceOf(t, List<Map<int, String>>);"},
		{"x = a < b; y = a > (b);", "x = (a < b);\ny = (a > b);"},
		{"x = f(a < b, c > (d));", "x = f((a < b), (c > d));"},
		{"x = max<int>(a, b) >> 2;", "x = (max<int>(a, b) >> 2);"},
		{"x = y as List<int>; z = y is! Map<K, V?>;", "x = (y as List<int>);\nz = (y is! Map<K, V?>);"},
		{"x = InstanceOf(t, String?);", "x = InstanceOf(t, String?);"},
		{"x = InstanceOf(t, List<int>?); y = f(Foo.Bar?);", "x = InstanceOf(t, List<int>?);\ny = f(Foo.Bar?);"},
		{"x = InstanceOf(t, int?);", "x = InstanceOf(t, int?);"},
		{"x = y is int ? a : b;", "x = ((y is int) ? a : b);"},
	})
	got := body(t, "x = max<int>(a, b);")[0].(*Assign).Value.(*Call)
	if got.TypeArgs != "<int>" || got.Fn.(*Ident).Name != "max" {
		t.Errorf("Fn %s, TypeArgs %q", show(got.Fn), got.TypeArgs)
	}
}

func TestClosureOfUnnamedConstructorIsAName(t *testing.T) {
	v := body(t, "x = A..<anonymous closure>;")[0].(*Assign).Value
	f, ok := v.(*Field)
	if !ok || f.Name != "<anonymous closure>" || f.X.(*Field).Name != "" {
		t.Errorf("read as %T %s", v, show(v))
	}
}

func TestReprintedExtensionMemberIsOneName(t *testing.T) {
	v := body(t, "x = Ext | get#last(a);")[0].(*Assign).Value
	if c, ok := v.(*Call); !ok || c.Fn.(*Ident).Name != "Ext | get#last" {
		t.Errorf("read as %T %s", v, show(v))
	}
}

func TestCascadesAndRecords(t *testing.T) {
	reads(t, [][2]string{
		{"final t = X()..f7 = 1;", "final t = (X()..f7 = 1);"},
		{"a..f7 = x..f15 = y;", "(a..f7 = x..f15 = y);"},
		{"x = new A()..f7 = 1 << 2..[0] = 3..add(4);", "x = (new A()..f7 = (1 << 2)..[0] = 3..add(4));"},
		{"A()..f7.f15 = 2;", "(A()..f7.f15 = 2);"},
		{"X().f7 = 1;", "X().f7 = 1;"},
		{"return (a, b);", "return (a, b);"},
		{"x = (a,); y = (x: a, y: (b)); z = (c);", "x = (a,);\ny = (x: a, y: b);\nz = c;"},
		{"x = (a, b, c).$2;", "x = (a, b, c).$2;"},
	})
	c := body(t, "final t = X()..f7 = 1;")[0].(*Decl).Value.(*Cascade)
	if a := c.Sections[0].(*Assign); a.Target.(*Field).X != nil {
		t.Errorf("a section's receiver is the cascade target, got %s", show(a.Target))
	}
}

func TestStatements(t *testing.T) {
	reads(t, [][2]string{
		{"block_8:;\nif (a) { goto block_8; }", "block_8:;\nif (a) {\ngoto block_8;\n}"},
		{"loop_2: while (true) {\n  break loop_2;\n  continue loop_2;\n}", "loop_2: while (true) {\nbreak loop_2;\ncontinue loop_2;\n}"},
		{"do {\n  i = i + 1;\n} while (i < 3);", "do {\ni = (i + 1);\n} while ((i < 3));"},
		{"for (i = 0; i < 3; i = i + 1) {\n}", "for (i = 0; (i < 3); i = (i + 1)) {\n}"},
		{"for (;;) {\n}", "for (; ; ) {\n}"},
		{"for (final x in a.b) {\n  continue;\n}", "for (x in a.b) {\ncontinue;\n}"},
		{"await for (final x in s) {\n  break;\n}", "await for (x in s) {\nbreak;\n}"},
		{"switch (x) {\n  case 1:\n  case -2:\n    y = 1;\n    break;\n  case 3:\n    return;\n  case 4:\n  default:\n    // unreachable\n}",
			"switch (x) {\ncase 1:\ncase (-2):\ny = 1;\nbreak;\ncase 3:\nreturn;\ncase 4:\ndefault:\n// unreachable\n}"},
		{"try {\n  a();\n} on cid_5..9 catch (e) {\n} on A..B catch (e, st) {\n} on List<int> catch (e) {\n} catch (e, st) { // compiler-generated unwind\n  // handler at 0x10 (block not recovered)\n}",
			"try {\na();\n} on cid_5..9 catch (e) {\n} on A..B catch (e, st) {\n} on List<int> catch (e) {\n} catch (e, st) {\n// handler at 0x10 (block not recovered)\n}"},
		{"if (a) {\n} else if (b) {\n} else {\n  throw c;\n}", "if (a) {\n} else if (b) {\n} else {\nthrow c;\n}"},
		{"yield a;\nyield* b;\nawait c;\nfinal d = await e;\nf ??= g;", "yield a;\nyield* b;\n(await c);\nfinal d = (await e);\nf ??= g;"},
		{"var x;\nvar _t1 = a;\nfinal String t = \"s\";\nfinal List<int> u = [1];\nconst _str0 = \"s\";\npush(TypeArgs: <int>);",
			"var x;\nvar _t1 = a;\nfinal String t = \"s\";\nfinal List<int> u = [1];\nconst _str0 = \"s\";\npush(TypeArgs: <int>);"},
		{"x = {1, 2}; y = <dynamic>{}; z = const [3]; w = [];", "x = {1, 2};\ny = <dynamic>{};\nz = const [3];\nw = [];"},
		{"x = dispatchCall(selector: 9 /* current */, [a, b]) /* dynamic */;", "x = dispatchCall(selector: 9, [a, b]);"},
		{"x = a.foo/* typeArgs: <int> */(b);", "x = a.foo(b);"},
	})
}

// Every statement has the line of the source it begins on, whatever is around it.
func TestLines(t *testing.T) {
	f, err := Parse(`// closure declared in: main
dynamic f(dynamic arg0) {
  // pre-2.18 async body inlined from g (0x10)
  var a;

  a = 1; b = 2;
  c = d(1,
      2);
  if (a ==
      b) {
    return a;
  } else if (c) {
    // unresolved jump target
    goto block_3;
  } else {
    /* goto block_4: block not emitted */
  }
  block_3:;
  loop_1: while (true) {
    break loop_1;
  }
  do {
    e();
  } while (a);
  for (i = 0;
      i < 3;
      i = i + 1) {
    continue;
  }
  for (final x in y) {
    yield x;
  }
  switch (a) {
    case 1:
    case 2:
      z = "${g(1)}";
      break;
    default:
      // unreachable
  }
  try {
    throw a;
  } on A catch (e) {
    h(); // runtime entry
  } catch (e, st) {
    // handler at 0x10 (block not recovered)
  }
  // --- code omitted by the structured walk, shown verbatim ---
  return;
}
dynamic _block_7(x) {
  return x;
}
`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var list func(body []Stmt)
	list = func(body []Stmt) {
		for _, s := range body {
			got = append(got, strconv.Itoa(s.Base().Line)+" "+strings.TrimPrefix(reflect.TypeOf(s).String(), "*text."))
			switch s := s.(type) {
			case *If:
				list(s.Then)
				list(s.Else)
			case *While:
				list(s.Body)
			case *DoWhile:
				list(s.Body)
			case *For:
				list([]Stmt{s.Init, s.Step})
				list(s.Body)
			case *ForIn:
				list(s.Body)
			case *Switch:
				for _, c := range s.Cases {
					list(c.Body)
				}
			case *Try:
				list(s.Body)
				for _, c := range s.Catches {
					list(c.Body)
				}
			}
		}
	}
	list(f.Body)
	list(f.Helpers[0].Body)
	want := []string{
		"4 Decl", "6 Assign", "6 Assign", "7 Assign",
		"9 If", "11 Return", "12 If", "13 Marker", "14 Goto", "16 Marker",
		"18 Label", "19 While", "20 Break", "22 DoWhile", "23 ExprStmt",
		"25 For", "25 Assign", "27 Assign", "28 Continue", "30 ForIn", "31 Yield",
		"33 Switch", "36 Assign", "37 Break", "39 Marker",
		"41 Try", "42 Throw", "44 ExprStmt", "46 Marker", "48 Marker", "49 Return",
		"52 Return",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// No statement of the real output is without a line, and the lines do not go back.
func TestLinesOfEverythingBwPrints(t *testing.T) {
	for _, s := range sections(t) {
		f, err := Parse(s.src)
		if err != nil {
			continue // TestParseEverythingBwPrints reports it
		}
		last := 1
		for _, fn := range append([]*Func{f}, f.Helpers...) {
			for _, stmt := range fn.Body {
				line := stmt.Base().Line
				if line < last || line > strings.Count(s.src, "\n")+1 {
					t.Errorf("%s %s: %q at line %d behind line %d", s.file, s.va, showStmt(stmt), line, last)
				}
				last = line
			}
		}
	}
}

// FuzzParse: the parser reports what it cannot read; it never panics.
func FuzzParse(f *testing.F) {
	for _, s := range sections(f) {
		f.Add(s.src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		fn, err := Parse(src)
		if (fn == nil) == (err == nil) {
			t.Errorf("Parse(%q) = %v, %v", src, fn, err)
		}
	})
}
