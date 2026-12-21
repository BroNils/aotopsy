package semoracle

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"aotopsy/internal/decompiler/stmt"
)

// EvalConfig supplies concrete inputs and heap memory for evaluating rendered
// Dart pseudocode.
type EvalConfig struct {
	// Args binds positional function parameters (0-based) in signature order.
	Args []int64
	// Named binds explicit initial variable names (e.g. "this", "x1", "rdi").
	Named map[string]int64
	// Heap maps absolute aligned/byte addresses to byte slices for `.fNN` or
	// named-field loads.
	Heap map[uint64][]byte
	// CompressedPointers selects 4-byte slot loads (32-bit unsigned) vs 8-byte
	// slot loads (64-bit) when reading tagged heap fields.
	CompressedPointers bool
	// DefaultFieldWidth overrides the heap read width (4 or 8 bytes) when non-zero
	// (e.g. 8 for unboxed 64-bit double/int64 fields even under compressed pointers).
	DefaultFieldWidth uint64
	// FieldOffsets maps recovered Dart field names (e.g. "_hash", "length")
	// to their untagged byte offset for real-corpus ImplicitGetter evaluation.
	FieldOffsets map[string]uint64
	// NullVal is the concrete runtime value of Dart `null` (0 by default;
	// set to int64(NullSentinelVA) when matching ARM64 NULL_REG X22).
	NullVal int64
	// MaxSteps caps executed statements (default 2000).
	MaxSteps int
}

type evalFlow int

const (
	flowNormal evalFlow = iota
	flowReturn
	flowBreak
	flowContinue
	flowGoto
)

type evaluator struct {
	cfg      EvalConfig
	env      map[string]int64
	steps    int
	maxSteps int
	retVal   int64
	gotoLbl  string
}

// EvalDartSource parses rendered Dart pseudocode via stmt.ParseStmts and
// evaluates it concretely on cfg, returning the function's concrete return value.
func EvalDartSource(src string, cfg EvalConfig) (int64, error) {
	lines := strings.Split(src, "\n")
	tree := stmt.ParseStmts(lines)
	var fn *stmt.Construct
	for _, s := range tree {
		if c, ok := s.(*stmt.Construct); ok {
			fn = c
			break
		}
	}
	if fn == nil || len(fn.Clauses) == 0 {
		return 0, fmt.Errorf("eval: no top-level function construct found in source:\n%s", src)
	}
	params := parseSignatureParams(fn.Clauses[0].Header)

	ev := &evaluator{
		cfg:      cfg,
		env:      make(map[string]int64, len(params)+len(cfg.Named)+8),
		maxSteps: cfg.MaxSteps,
	}
	if ev.maxSteps <= 0 {
		ev.maxSteps = 2000
	}
	for k, v := range cfg.Named {
		ev.env[k] = v
	}
	for i, p := range params {
		if i < len(cfg.Args) {
			ev.env[p] = cfg.Args[i]
		}
	}
	if _, hasThis := ev.env["this"]; !hasThis && len(cfg.Args) > 0 {
		ev.env["this"] = cfg.Args[0]
	}

	flow, err := ev.execBody(fn.Clauses[0].Body)
	if err != nil {
		return 0, err
	}
	if flow == flowGoto {
		return 0, fmt.Errorf("eval: unresolved goto %s", ev.gotoLbl)
	}
	return ev.retVal, nil
}

// splitParamsRespectingGenerics splits a Dart parameter list on commas at
// angle-bracket/paren depth 0 so generic types like `Map<String, int> arg0`
// are never split mid-type.
func splitParamsRespectingGenerics(inner string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '<', '(', '[', '{':
			depth++
		case '>', ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, inner[start:i])
				start = i + 1
			}
		}
	}
	if start < len(inner) {
		parts = append(parts, inner[start:])
	}
	return parts
}

func parseSignatureParams(header string) []string {
	open := strings.IndexByte(header, '(')
	closeIdx := strings.LastIndexByte(header, ')')
	if open < 0 || closeIdx <= open {
		return nil
	}
	inner := strings.TrimSpace(header[open+1 : closeIdx])
	if inner == "" {
		return nil
	}
	parts := splitParamsRespectingGenerics(inner)
	var params []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.Trim(p, "[]{}")
		p = strings.TrimSpace(p)
		if eq := strings.IndexByte(p, '='); eq >= 0 {
			p = strings.TrimSpace(p[:eq])
		}
		fields := strings.Fields(p)
		if len(fields) == 0 {
			continue
		}
		name := fields[len(fields)-1]
		name = strings.TrimPrefix(name, "this.")
		params = append(params, name)
	}
	return params
}

func (e *evaluator) tick() error {
	e.steps++
	if e.steps > e.maxSteps {
		return fmt.Errorf("eval: step cap (%d) exceeded", e.maxSteps)
	}
	return nil
}

func (e *evaluator) execBody(body []stmt.Stmt) (evalFlow, error) {
	labels := make(map[string]int)
	for i, s := range body {
		if l, ok := s.(*stmt.Line); ok {
			code := strings.TrimSpace(stmt.CodePrefix(l.Text))
			if m := stmt.LabelDeclRe.FindStringSubmatch(code); m != nil {
				labels["block_"+m[1]] = i
			}
		}
	}

	for i := 0; i < len(body); i++ {
		if err := e.tick(); err != nil {
			return flowNormal, err
		}
		flow, err := e.execStmt(body[i])
		if err != nil {
			return flowNormal, err
		}
		switch flow {
		case flowNormal:
			continue
		case flowGoto:
			if idx, ok := labels[e.gotoLbl]; ok {
				e.gotoLbl = ""
				i = idx
				continue
			}
			return flowGoto, nil
		default:
			return flow, nil
		}
	}
	return flowNormal, nil
}

func (e *evaluator) execStmt(s stmt.Stmt) (evalFlow, error) {
	switch n := s.(type) {
	case *stmt.Verbatim:
		// Evaluate non-blank/non-comment verbatim lines rather than silently
		// skipping odd-indented or tab-indented statements.
		return e.execLine(n.Raw)
	case *stmt.Line:
		return e.execLine(n.Text)
	case *stmt.Construct:
		return e.execConstruct(n)
	}
	return flowNormal, nil
}

func (e *evaluator) execConstruct(c *stmt.Construct) (evalFlow, error) {
	if len(c.Clauses) == 0 {
		return flowNormal, nil
	}
	hdr := strings.TrimSpace(stmt.CodePrefix(c.Clauses[0].Header))
	switch {
	case strings.HasPrefix(hdr, "if ("):
		for _, cl := range c.Clauses {
			ch := strings.TrimSpace(stmt.CodePrefix(cl.Header))
			if ch == "} else {" {
				return e.execBody(cl.Body)
			}
			condSrc := extractHeaderParen(ch)
			condVal, err := e.evalExpr(condSrc)
			if err != nil {
				return flowNormal, fmt.Errorf("if condition %q: %w", condSrc, err)
			}
			if condVal != 0 {
				return e.execBody(cl.Body)
			}
		}
		return flowNormal, nil

	case strings.HasPrefix(hdr, "while ("):
		condSrc := extractHeaderParen(hdr)
		for {
			if err := e.tick(); err != nil {
				return flowNormal, err
			}
			condVal, err := e.evalExpr(condSrc)
			if err != nil {
				return flowNormal, fmt.Errorf("while condition %q: %w", condSrc, err)
			}
			if condVal == 0 {
				break
			}
			flow, err := e.execBody(c.Clauses[0].Body)
			if err != nil {
				return flowNormal, err
			}
			switch flow {
			case flowBreak:
				return flowNormal, nil
			case flowContinue, flowNormal:
				continue
			default:
				return flow, nil
			}
		}
		return flowNormal, nil

	case strings.HasPrefix(hdr, "for ("):
		inner := extractHeaderParen(hdr)
		parts := strings.Split(inner, ";")
		if len(parts) != 3 {
			return flowNormal, fmt.Errorf("unsupported for-loop header %q", hdr)
		}
		if initStmt := strings.TrimSpace(parts[0]); initStmt != "" {
			if _, err := e.execLine(initStmt + ";"); err != nil {
				return flowNormal, err
			}
		}
		condSrc := strings.TrimSpace(parts[1])
		postSrc := strings.TrimSpace(parts[2])
		for {
			if err := e.tick(); err != nil {
				return flowNormal, err
			}
			if condSrc != "" {
				condVal, err := e.evalExpr(condSrc)
				if err != nil {
					return flowNormal, err
				}
				if condVal == 0 {
					break
				}
			}
			flow, err := e.execBody(c.Clauses[0].Body)
			if err != nil {
				return flowNormal, err
			}
			switch flow {
			case flowBreak:
				return flowNormal, nil
			case flowReturn, flowGoto:
				return flow, nil
			}
			if postSrc != "" {
				if _, err := e.execLine(postSrc + ";"); err != nil {
					return flowNormal, err
				}
			}
		}
		return flowNormal, nil

	case hdr == "do {":
		condSrc := extractHeaderParen(strings.TrimSpace(stmt.CodePrefix(c.Closer)))
		for {
			if err := e.tick(); err != nil {
				return flowNormal, err
			}
			flow, err := e.execBody(c.Clauses[0].Body)
			if err != nil {
				return flowNormal, err
			}
			switch flow {
			case flowBreak:
				return flowNormal, nil
			case flowReturn, flowGoto:
				return flow, nil
			}
			condVal, err := e.evalExpr(condSrc)
			if err != nil {
				return flowNormal, err
			}
			if condVal == 0 {
				break
			}
		}
		return flowNormal, nil
	}
	return flowNormal, fmt.Errorf("eval: unsupported construct %q", hdr)
}

func extractHeaderParen(hdr string) string {
	open := strings.IndexByte(hdr, '(')
	closeIdx := strings.LastIndexByte(hdr, ')')
	if open < 0 || closeIdx <= open {
		return ""
	}
	return strings.TrimSpace(hdr[open+1 : closeIdx])
}

func isValidIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '$' ||
			(i > 0 && ((ch >= '0' && ch <= '9') || ch == '@'))
		if !ok {
			return false
		}
	}
	return true
}

func dartEuclideanMod(v, r int64) (int64, error) {
	if r == 0 {
		return 0, fmt.Errorf("modulo by zero")
	}
	rem := v % r
	if rem < 0 {
		if r > 0 {
			rem += r
		} else {
			rem -= r
		}
	}
	return rem, nil
}

// errIntSlash rejects Dart `/` on ints: it yields a double
// (sdk/lib/_internal/vm/lib/integers.dart@3.12.2:32-34), which this int64
// evaluator cannot represent. Truncating it like `~/` would let the oracle
// bless a decompiler that prints `/` for an integer division instruction.
var errIntSlash = errors.New("int `/` yields a double in Dart (use `~/` for integer division)")

// dartShift applies a Dart int shift. Unlike LSLV/ASRV/SHL, Dart does not
// reduce the count modulo 64 (SDK @3.12.2 runtime/vm/object.cc:24131-24149
// Integer::ShiftOp, runtime/platform/utils.h:367-374) and throws ArgumentError
// on a negative count (runtime/lib/integers.cc:206-213).
func dartShift(op string, v, count int64) (int64, error) {
	if count < 0 {
		return 0, fmt.Errorf("negative shift count %d throws ArgumentError in Dart", count)
	}
	switch op {
	case "<<":
		if count >= 64 {
			return 0, nil
		}
		return int64(uint64(v) << uint(count)), nil
	case ">>":
		return v >> uint(min(count, 63)), nil
	case ">>>":
		if count >= 64 {
			return 0, nil
		}
		return int64(uint64(v) >> uint(count)), nil
	}
	return 0, fmt.Errorf("unknown shift operator %q", op)
}

func (e *evaluator) execLine(raw string) (evalFlow, error) {
	code := strings.TrimSpace(stmt.CodePrefix(raw))
	if code == "" {
		return flowNormal, nil
	}
	if stmt.LabelDeclRe.MatchString(code) {
		return flowNormal, nil
	}
	if strings.HasPrefix(code, "goto ") && strings.HasSuffix(code, ";") {
		e.gotoLbl = strings.TrimSpace(code[5 : len(code)-1])
		return flowGoto, nil
	}
	switch code {
	case "break;":
		return flowBreak, nil
	case "continue;":
		return flowContinue, nil
	case "return;":
		e.retVal = 0
		return flowReturn, nil
	}
	if strings.HasPrefix(code, "return ") && strings.HasSuffix(code, ";") {
		v, err := e.evalExpr(strings.TrimSpace(code[7 : len(code)-1]))
		if err != nil {
			return flowNormal, fmt.Errorf("return %q: %w", code, err)
		}
		e.retVal = v
		return flowReturn, nil
	}

	line := strings.TrimSuffix(code, ";")
	line = strings.TrimSpace(line)
	if line == "" {
		return flowNormal, nil
	}

	// Standalone postfix ++ / -- statements (reject compound forms like `a = b++`).
	if strings.HasSuffix(line, "++") {
		name := strings.TrimSpace(line[:len(line)-2])
		if isValidIdent(name) {
			e.env[name] = e.env[name] + 1
			return flowNormal, nil
		}
	}
	if strings.HasSuffix(line, "--") {
		name := strings.TrimSpace(line[:len(line)-2])
		if isValidIdent(name) {
			e.env[name] = e.env[name] - 1
			return flowNormal, nil
		}
	}

	// Strip optional leading Dart declaration/type qualifiers.
	declared := false
	for _, kw := range []string{"final ", "var ", "const ", "int ", "dynamic ", "bool ", "Object? ", "Object ", "num "} {
		if strings.HasPrefix(line, kw) {
			line = strings.TrimSpace(line[len(kw):])
			declared = true
			break
		}
	}
	for _, kw := range []string{"int ", "dynamic ", "bool ", "Object? ", "Object ", "num "} {
		if strings.HasPrefix(line, kw) {
			line = strings.TrimSpace(line[len(kw):])
			declared = true
			break
		}
	}

	// Bare declaration without initializer, e.g. `var phi_b1_x0;`.
	if declared && isValidIdent(line) {
		if _, exists := e.env[line]; !exists {
			e.env[line] = 0
		}
		return flowNormal, nil
	}

	// Compound assignments — check longer operators (`>>>=`, `~/=`, `??=`) before shorter suffixes (`>>=`, `/=`).
	for _, op := range []string{">>>=", "<<=", ">>=", "~/=", "??=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="} {
		if lhs, rhs, ok := splitTopLevelOp(line, op); ok {
			if !isValidIdent(lhs) {
				return flowNormal, fmt.Errorf("eval: unsupported compound assignment target %q in %q", lhs, code)
			}
			rv, err := e.evalExpr(rhs)
			if err != nil {
				return flowNormal, err
			}
			lv := e.env[lhs]
			switch op {
			case "+=":
				e.env[lhs] = lv + rv
			case "-=":
				e.env[lhs] = lv - rv
			case "*=":
				e.env[lhs] = lv * rv
			case "/=":
				return flowNormal, errIntSlash
			case "~/=":
				if rv == 0 {
					return flowNormal, fmt.Errorf("division by zero")
				}
				e.env[lhs] = lv / rv
			case "%=":
				m, err := dartEuclideanMod(lv, rv)
				if err != nil {
					return flowNormal, err
				}
				e.env[lhs] = m
			case "&=":
				e.env[lhs] = lv & rv
			case "|=":
				e.env[lhs] = lv | rv
			case "^=":
				e.env[lhs] = lv ^ rv
			case "<<=", ">>=", ">>>=":
				sv, err := dartShift(strings.TrimSuffix(op, "="), lv, rv)
				if err != nil {
					return flowNormal, err
				}
				e.env[lhs] = sv
			case "??=":
				if lv == e.cfg.NullVal {
					e.env[lhs] = rv
				}
			}
			return flowNormal, nil
		}
	}

	// Simple assignment `lhs = rhs` (LHS must be a simple identifier; field stores fail honestly).
	if lhs, rhs, ok := splitTopLevelAssign(line); ok {
		if !isValidIdent(lhs) {
			return flowNormal, fmt.Errorf("eval: unsupported assignment target %q in %q", lhs, code)
		}
		rv, err := e.evalExpr(rhs)
		if err != nil {
			return flowNormal, fmt.Errorf("assign %q: %w", code, err)
		}
		e.env[lhs] = rv
		return flowNormal, nil
	}

	return flowNormal, fmt.Errorf("eval: unsupported statement %q", code)
}

func splitTopLevelOp(s, op string) (string, string, bool) {
	depth := 0
	for i := 0; i+len(op) <= len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 && s[i:i+len(op)] == op {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+len(op):]), true
		}
	}
	return "", "", false
}

func splitTopLevelAssign(s string) (string, string, bool) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		case '=':
			if depth != 0 {
				continue
			}
			prev := byte(0)
			if i > 0 {
				prev = s[i-1]
			}
			next := byte(0)
			if i+1 < len(s) {
				next = s[i+1]
			}
			if prev == '=' || prev == '!' || prev == '<' || prev == '>' ||
				prev == '+' || prev == '-' || prev == '*' || prev == '/' ||
				prev == '%' || prev == '&' || prev == '|' || prev == '^' ||
				prev == '?' || next == '=' {
				continue
			}
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
		}
	}
	return "", "", false
}

// --- Recursive-descent Dart expression parser & evaluator ---
//
// Precedence matches the Dart language specification (and AOTopsy's own
// expression printer in internal/decompiler/stmt/expr.go:27-31):
//   ternary `?:` < `||` < `&&` < `==`/`!=` < `<`/`<=`/`>`/`>=`
//   < `|` < `^` < `&` < `<<`/`>>`/`>>>` < `+`/`-` < `*`/`~/`/`/`/`%`
//   < unary (`-`/`~`/`!`) < postfix (`.field`) < primary.
//
// Short-circuit operators (`?:`, `||`, `&&`) parse their untaken branch with
// `eval == false` so guarded divisions and null-guarded heap loads never fault.

type exprParser struct {
	ev  *evaluator
	src string
	pos int
}

func (e *evaluator) evalExpr(src string) (int64, error) {
	p := &exprParser{ev: e, src: strings.TrimSpace(src)}
	v, err := p.parseTernary(true)
	if err != nil {
		return 0, err
	}
	p.skipWS()
	if p.pos < len(p.src) {
		return 0, fmt.Errorf("unexpected trailing token %q in %q", p.src[p.pos:], src)
	}
	return v, nil
}

func (p *exprParser) skipWS() {
	for p.pos < len(p.src) && unicode.IsSpace(rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *exprParser) matchStr(tok string) bool {
	p.skipWS()
	if strings.HasPrefix(p.src[p.pos:], tok) {
		p.pos += len(tok)
		return true
	}
	return false
}

func (p *exprParser) peekStr(tok string) bool {
	p.skipWS()
	return strings.HasPrefix(p.src[p.pos:], tok)
}

func (p *exprParser) parseTernary(eval bool) (int64, error) {
	c, err := p.parseOr(eval)
	if err != nil {
		return 0, err
	}
	if p.matchStr("?") {
		tVal, err := p.parseTernary(eval && c != 0)
		if err != nil {
			return 0, err
		}
		if !p.matchStr(":") {
			return 0, fmt.Errorf("expected ':' in ternary")
		}
		fVal, err := p.parseTernary(eval && c == 0)
		if err != nil {
			return 0, err
		}
		if !eval {
			return 0, nil
		}
		if c != 0 {
			return tVal, nil
		}
		return fVal, nil
	}
	return c, nil
}

func (p *exprParser) parseOr(eval bool) (int64, error) {
	v, err := p.parseAnd(eval)
	if err != nil {
		return 0, err
	}
	for p.matchStr("||") {
		r, err := p.parseAnd(eval && v == 0)
		if err != nil {
			return 0, err
		}
		if eval {
			if v != 0 || r != 0 {
				v = 1
			} else {
				v = 0
			}
		}
	}
	return v, nil
}

func (p *exprParser) parseAnd(eval bool) (int64, error) {
	v, err := p.parseEq(eval)
	if err != nil {
		return 0, err
	}
	for p.matchStr("&&") {
		r, err := p.parseEq(eval && v != 0)
		if err != nil {
			return 0, err
		}
		if eval {
			if v != 0 && r != 0 {
				v = 1
			} else {
				v = 0
			}
		}
	}
	return v, nil
}

func (p *exprParser) parseEq(eval bool) (int64, error) {
	v, err := p.parseRel(eval)
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.matchStr("=="):
			r, err := p.parseRel(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				if v == r {
					v = 1
				} else {
					v = 0
				}
			}
		case p.matchStr("!="):
			r, err := p.parseRel(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				if v != r {
					v = 1
				} else {
					v = 0
				}
			}
		default:
			return v, nil
		}
	}
}

func (p *exprParser) parseRel(eval bool) (int64, error) {
	v, err := p.parseBitOr(eval)
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.matchStr("<="):
			r, err := p.parseBitOr(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				if v <= r {
					v = 1
				} else {
					v = 0
				}
			}
		case p.matchStr(">="):
			r, err := p.parseBitOr(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				if v >= r {
					v = 1
				} else {
					v = 0
				}
			}
		case p.peekStr("<") && !p.peekStr("<<"):
			p.pos++
			r, err := p.parseBitOr(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				if v < r {
					v = 1
				} else {
					v = 0
				}
			}
		case p.peekStr(">") && !p.peekStr(">>"):
			p.pos++
			r, err := p.parseBitOr(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				if v > r {
					v = 1
				} else {
					v = 0
				}
			}
		default:
			return v, nil
		}
	}
}

func (p *exprParser) parseBitOr(eval bool) (int64, error) {
	v, err := p.parseBitXor(eval)
	if err != nil {
		return 0, err
	}
	for {
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == '|' && (p.pos+1 >= len(p.src) || p.src[p.pos+1] != '|') {
			p.pos++
			r, err := p.parseBitXor(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				v |= r
			}
		} else {
			break
		}
	}
	return v, nil
}

func (p *exprParser) parseBitXor(eval bool) (int64, error) {
	v, err := p.parseBitAnd(eval)
	if err != nil {
		return 0, err
	}
	for p.matchStr("^") {
		r, err := p.parseBitAnd(eval)
		if err != nil {
			return 0, err
		}
		if eval {
			v ^= r
		}
	}
	return v, nil
}

func (p *exprParser) parseBitAnd(eval bool) (int64, error) {
	v, err := p.parseShift(eval)
	if err != nil {
		return 0, err
	}
	for {
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == '&' && (p.pos+1 >= len(p.src) || p.src[p.pos+1] != '&') {
			p.pos++
			r, err := p.parseShift(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				v &= r
			}
		} else {
			break
		}
	}
	return v, nil
}

func (p *exprParser) parseShift(eval bool) (int64, error) {
	v, err := p.parseAdd(eval)
	if err != nil {
		return 0, err
	}
	for {
		var op string
		switch {
		case p.matchStr("<<<"):
			return 0, fmt.Errorf("unexpected <<<")
		case p.matchStr("<<"):
			op = "<<"
		case p.matchStr(">>>"):
			op = ">>>"
		case p.matchStr(">>"):
			op = ">>"
		default:
			return v, nil
		}
		r, err := p.parseAdd(eval)
		if err != nil {
			return 0, err
		}
		if eval {
			if v, err = dartShift(op, v, r); err != nil {
				return 0, err
			}
		}
	}
}

func (p *exprParser) parseAdd(eval bool) (int64, error) {
	v, err := p.parseMul(eval)
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.matchStr("+"):
			r, err := p.parseMul(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				v += r
			}
		case p.matchStr("-"):
			r, err := p.parseMul(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				v -= r
			}
		default:
			return v, nil
		}
	}
}

func (p *exprParser) parseMul(eval bool) (int64, error) {
	v, err := p.parseUnary(eval)
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.matchStr("*"):
			r, err := p.parseUnary(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				v *= r
			}
		case p.matchStr("~/"):
			r, err := p.parseUnary(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				if r == 0 {
					return 0, fmt.Errorf("division by zero")
				}
				v /= r
			}
		case p.matchStr("/"):
			if _, err := p.parseUnary(eval); err != nil {
				return 0, err
			}
			if eval {
				return 0, errIntSlash
			}
		case p.matchStr("%"):
			r, err := p.parseUnary(eval)
			if err != nil {
				return 0, err
			}
			if eval {
				m, err := dartEuclideanMod(v, r)
				if err != nil {
					return 0, err
				}
				v = m
			}
		default:
			return v, nil
		}
	}
}

func (p *exprParser) parseUnary(eval bool) (int64, error) {
	switch {
	case p.matchStr("-"):
		v, err := p.parseUnary(eval)
		if err != nil {
			return 0, err
		}
		if !eval {
			return 0, nil
		}
		return -v, nil
	case p.matchStr("~"):
		v, err := p.parseUnary(eval)
		if err != nil {
			return 0, err
		}
		if !eval {
			return 0, nil
		}
		return ^v, nil
	case p.matchStr("!"):
		v, err := p.parseUnary(eval)
		if err != nil {
			return 0, err
		}
		if !eval {
			return 0, nil
		}
		if v == 0 {
			return 1, nil
		}
		return 0, nil
	default:
		return p.parsePostfix(eval)
	}
}

func (p *exprParser) parsePostfix(eval bool) (int64, error) {
	v, err := p.parsePrimary(eval)
	if err != nil {
		return 0, err
	}
	for p.matchStr(".") {
		field := p.readIdent()
		if field == "" {
			return 0, fmt.Errorf("expected field name after '.'")
		}
		if !eval {
			continue
		}
		off, isTaggedDisp, ok := p.resolveFieldOffset(field)
		if !ok {
			return 0, fmt.Errorf("unknown field offset for .%s", field)
		}
		loaded, err := p.ev.readHeapField(uint64(v), off, isTaggedDisp)
		if err != nil {
			return 0, err
		}
		v = loaded
	}
	return v, nil
}

func (p *exprParser) resolveFieldOffset(field string) (off uint64, isTaggedDisp bool, ok bool) {
	if off, ok := p.ev.cfg.FieldOffsets[field]; ok {
		return off, false, true
	}
	if strings.HasPrefix(field, "f_0x") {
		if n, err := strconv.ParseUint(field[4:], 16, 64); err == nil {
			return n, (n & 1) == 1, true
		}
	}
	if len(field) >= 2 && field[0] == 'f' && field[1] >= '0' && field[1] <= '9' {
		if n, err := strconv.ParseUint(field[1:], 10, 64); err == nil {
			return n, (n & 1) == 1, true
		}
	}
	return 0, false, false
}

func (e *evaluator) readHeapField(taggedPtr, byteOff uint64, isTaggedDisp bool) (int64, error) {
	var addr uint64
	if isTaggedDisp {
		addr = taggedPtr + byteOff
	} else {
		addr = (taggedPtr &^ uint64(1)) + byteOff
	}
	width := uint64(8)
	if e.cfg.DefaultFieldWidth > 0 {
		width = e.cfg.DefaultFieldWidth
	} else if e.cfg.CompressedPointers {
		width = 4
	}
	for regionBase, data := range e.cfg.Heap {
		if addr >= regionBase && addr+width <= regionBase+uint64(len(data)) {
			rel := addr - regionBase
			if width == 4 {
				return int64(binary.LittleEndian.Uint32(data[rel : rel+4])), nil
			}
			return int64(binary.LittleEndian.Uint64(data[rel : rel+8])), nil
		}
	}
	return 0, fmt.Errorf("heap read out of bounds at 0x%x (ptr=0x%x + off=0x%x)", addr, taggedPtr, byteOff)
}

func (p *exprParser) parsePrimary(eval bool) (int64, error) {
	p.skipWS()
	if p.matchStr("(") {
		v, err := p.parseTernary(eval)
		if err != nil {
			return 0, err
		}
		if !p.matchStr(")") {
			return 0, fmt.Errorf("expected ')'")
		}
		return v, nil
	}
	if p.pos >= len(p.src) {
		return 0, fmt.Errorf("unexpected end of expression")
	}
	c := p.src[p.pos]
	if c >= '0' && c <= '9' {
		return p.readNumber()
	}
	ident := p.readIdent()
	if ident == "" {
		return 0, fmt.Errorf("unexpected char %q", c)
	}
	if !eval {
		return 0, nil
	}
	switch ident {
	case "true":
		return 1, nil
	case "false":
		return 0, nil
	case "null":
		return p.ev.cfg.NullVal, nil
	}
	if v, ok := p.ev.env[ident]; ok {
		return v, nil
	}
	return 0, fmt.Errorf("undefined identifier %q", ident)
}

func (p *exprParser) readNumber() (int64, error) {
	p.skipWS()
	start := p.pos
	if strings.HasPrefix(p.src[p.pos:], "0x") || strings.HasPrefix(p.src[p.pos:], "0X") {
		p.pos += 2
		for p.pos < len(p.src) && isHexDigit(p.src[p.pos]) {
			p.pos++
		}
		u, err := strconv.ParseUint(p.src[start+2:p.pos], 16, 64)
		return int64(u), err
	}
	for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
		p.pos++
	}
	u, err := strconv.ParseUint(p.src[start:p.pos], 10, 64)
	return int64(u), err
}

func (p *exprParser) readIdent() string {
	p.skipWS()
	start := p.pos
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '$' || ch == '@' {
			p.pos++
		} else {
			break
		}
	}
	return p.src[start:p.pos]
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
