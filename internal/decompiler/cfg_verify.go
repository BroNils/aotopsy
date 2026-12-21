package decompiler

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"aotopsy/internal/decompiler/stmt"
)

// ASTVerification holds structural metrics derived by parsing the rendered
// Dart pseudocode into a statement tree (`stmt.ParseStmts`), ignoring comments
// and string literals.
type ASTVerification struct {
	UnbalancedConstructs int
	Branches             int
	Loops                int
	Returns              int
	Throws               int
	SwitchCases          int
	TryBlocks            int
	// UnreachableAfterReturn counts statements that follow an unconditional
	// return/throw/rethrow at the same block level (e.g. `return;return;`).
	UnreachableAfterReturn int
	DanglingGotos          []string
	// UnreferencedLabels lists labels no goto references, except labels the
	// emitter declared as orphan-block entries (`// orphan block N @ ...`),
	// which it keeps on purpose (emit.go orphanBlocks).
	UnreferencedLabels []string
}

// stripDartCommentsAndStrings removes `//` line comments, `/* ... */` block
// comments, raw strings (`r"..."`, `r'...'`), triple-quoted strings, and
// regular string literal contents (preserving `${...}` interpolation code) so
// structural AST checks never fire on comments or string data. Newlines inside
// block comments are kept; a multi-line string collapses onto its opening line
// so its quotes never end up on separate lines.
//
// It follows the Dart scanner (SDK @3.12.2
// pkg/_fe_analyzer_shared/lib/src/scanner/abstract_scanner.dart): block
// comments nest (tokenizeMultiLineComment :1902-1961), and a single-line
// string ends unterminated at the first CR/LF, even right after a backslash
// (tokenizeSingleLineString :2146-2174, tokenizeSingleLineRawString
// :2246-2268). The second result counts unterminated strings and comments,
// which the Dart scanner reports as errors.
//
// When fragment is non-nil it receives the source text of every literal run
// of every string, split at `$ident` / `${...}` interpolations (escapes kept
// as written, possibly empty).
func stripDartCommentsAndStrings(src string, fragment func(string)) (string, int) {
	var b strings.Builder
	b.Grow(len(src))
	unterminated := 0
	emit := func(s string) {
		if fragment != nil {
			fragment(s)
		}
	}

	var scanCode func(i int, stopAtBrace bool) int
	scanString := func(i int, raw bool) int {
		q := src[i]
		triple := i+2 < len(src) && src[i+1] == q && src[i+2] == q
		if triple {
			i += 3
		} else {
			i++
		}
		b.WriteByte(q)
		closed := false
		fragStart := i
		fragEnd := -1
		for i < len(src) {
			if triple {
				if i+2 < len(src) && src[i] == q && src[i+1] == q && src[i+2] == q {
					fragEnd = i
					i += 3
					closed = true
					break
				}
			} else if src[i] == q {
				fragEnd = i
				i++
				closed = true
				break
			}
			if !triple && (src[i] == '\n' || src[i] == '\r') {
				// Leave the line break to the code scanner.
				break
			}
			if !raw && src[i] == '\\' && i+1 < len(src) {
				if !triple && (src[i+1] == '\n' || src[i+1] == '\r') {
					i++
					break
				}
				i += 2
				continue
			}
			if !raw && src[i] == '$' && i+1 < len(src) && src[i+1] == '{' {
				// Preserve balanced Dart interpolation expression as code (separated by spaces),
				// without counting its `${` / `}` as statement-block braces.
				emit(src[fragStart:i])
				b.WriteByte(q)
				b.WriteByte(' ')
				i = scanCode(i+2, true)
				b.WriteByte(' ')
				b.WriteByte(q)
				fragStart = i
				continue
			}
			if !raw && src[i] == '$' && i+1 < len(src) && isDartIdentStart(src[i+1]) {
				// `$ident` interpolation (abstract_scanner.dart:2220-2225).
				emit(src[fragStart:i])
				i++
				for i < len(src) && isASTIdentByte(src[i]) && src[i] != '$' {
					i++
				}
				fragStart = i
				continue
			}
			i++
		}
		if fragEnd < 0 {
			fragEnd = min(i, len(src))
		}
		emit(src[fragStart:max(fragStart, fragEnd)])
		b.WriteByte(q)
		if !closed {
			unterminated++
		}
		return i
	}

	scanCode = func(i int, stopAtBrace bool) int {
		braceDepth := 0
		for i < len(src) {
			c := src[i]
			// Line comment: `// ...`
			if c == '/' && i+1 < len(src) && src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				continue
			}
			// Block comment: `/* ... */`, nesting (preserve newlines)
			if c == '/' && i+1 < len(src) && src[i+1] == '*' {
				b.WriteByte(' ')
				i += 2
				nesting := 1
				for i < len(src) && nesting > 0 {
					switch {
					case src[i] == '*' && i+1 < len(src) && src[i+1] == '/':
						nesting--
						i += 2
					case src[i] == '/' && i+1 < len(src) && src[i+1] == '*':
						nesting++
						i += 2
					default:
						if src[i] == '\n' {
							b.WriteByte('\n')
						}
						i++
					}
				}
				if nesting > 0 {
					unterminated++
				}
				b.WriteByte(' ')
				continue
			}
			// Raw string: `r"..."` or `r'...'` (not preceded by identifier char)
			if c == 'r' && i+1 < len(src) && (src[i+1] == '"' || src[i+1] == '\'') &&
				(i == 0 || !isASTIdentByte(src[i-1])) {
				i = scanString(i+1, true)
				continue
			}
			if c == '"' || c == '\'' {
				i = scanString(i, false)
				continue
			}
			if stopAtBrace {
				if c == '{' {
					braceDepth++
				} else if c == '}' {
					if braceDepth == 0 {
						return i + 1
					}
					braceDepth--
				}
			}
			b.WriteByte(c)
			i++
		}
		return i
	}

	scanCode(0, false)
	return b.String(), unterminated
}

// StringLiteralFragments returns the literal runs of every string literal in
// rendered Dart source (comments skipped), split at interpolations and kept in
// source spelling (escapes as written). Empty runs are dropped.
func StringLiteralFragments(src string) []string {
	var out []string
	stripDartCommentsAndStrings(src, func(s string) {
		if s != "" {
			out = append(out, s)
		}
	})
	return out
}

// PoolStringLiteralText returns how the emitter spells an object-pool string
// inside a Dart literal (dartPoolDisplay: the Go-quoted pool display with bare
// `$` escaped), and false when display is not a string literal.
func PoolStringLiteralText(display string) (string, bool) {
	if len(display) < 2 || (display[0] != '"' && display[0] != '\'') || display[len(display)-1] != display[0] {
		return "", false
	}
	d := dartPoolDisplay(display)
	return d[1 : len(d)-1], true
}

var (
	leadingLabelRe = regexp.MustCompile(`^block_\d+:;`)
	// orphanMarkerRe matches the comment emit_walk.go writes above an orphan
	// block's label.
	orphanMarkerRe = regexp.MustCompile(`(?m)^\s*// orphan block (\d+) @ 0x[0-9a-f]+$`)
)

// deadStatementFollows reports whether the jump statement whose keyword spans
// code[start:end] is an unconditional statement of its block (it starts a
// statement, not the body of an unbraced if/else/loop) and is followed, at the
// same block level, by another statement rather than the block's `}`, a
// label, or the next switch case.
func deadStatementFollows(code string, start, end int) bool {
	prev := start - 1
	for prev >= 0 && isASTSpace(code[prev]) {
		prev--
	}
	if prev >= 0 && !strings.ContainsRune("{};:", rune(code[prev])) {
		return false
	}
	depth := 0
	i := end
	for ; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return false
			}
		}
		if code[i] == ';' && depth == 0 {
			break
		}
	}
	if i >= len(code) {
		return false
	}
	rest := strings.TrimLeft(code[i+1:], " \t\r\n")
	if rest == "" || rest[0] == '}' || leadingLabelRe.MatchString(rest) {
		return false
	}
	for _, kw := range []string{"case", "default"} {
		if strings.HasPrefix(rest, kw) && (len(rest) == len(kw) || !isASTIdentByte(rest[len(kw)])) {
			return false
		}
	}
	return true
}

func isDartIdentStart(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASTSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }

func isASTIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

// VerifySourceAST parses emitted pseudocode into a statement tree and checks
// per-character brace balance, control-flow structure counts, and goto/label
// consistency without false positives on comments, raw strings, or string
// interpolation.
func VerifySourceAST(src string) ASTVerification {
	var out ASTVerification
	if strings.TrimSpace(src) == "" {
		return out
	}

	stripped, unterminatedLexemes := stripDartCommentsAndStrings(src, nil)

	// Per-character running brace balance catches both unterminated `{` AND
	// intra-line brace underflow such as `} {` at depth 0.
	depth := 0
	braceImbalance := 0
	for i := 0; i < len(stripped); i++ {
		switch stripped[i] {
		case '{':
			depth++
		case '}':
			if depth == 0 {
				braceImbalance++
			} else {
				depth--
			}
		}
	}
	braceImbalance += depth

	// Also check stmt.ParseStmts construct termination so any parser-visible
	// truncation is reflected.
	unterminated := 0
	var countUnterminated func([]stmt.Stmt)
	countUnterminated = func(stmts []stmt.Stmt) {
		for _, s := range stmts {
			if c, ok := s.(*stmt.Construct); ok {
				if c.Unterminated {
					unterminated++
				}
				for _, cl := range c.Clauses {
					countUnterminated(cl.Body)
				}
			}
		}
	}
	countUnterminated(stmt.ParseStmts(strings.Split(stripped, "\n")))

	// Scan every stripped line for labels, switch cases, and goto references so
	// an early top-level `}` never hides dangling gotos on subsequent lines.
	declared := make(map[string]bool)
	referenced := make(map[string]bool)
	for _, line := range strings.Split(stripped, "\n") {
		code := strings.TrimSpace(line)
		if code == "" {
			continue
		}
		if m := stmt.LabelDeclRe.FindStringSubmatch(code); m != nil {
			declared["block_"+m[1]] = true
			continue
		}
		if code == "default:" || (strings.HasPrefix(code, "case ") && strings.HasSuffix(code, ":")) {
			out.SwitchCases++
			continue
		}
		for _, m := range gotoRefRe.FindAllStringSubmatch(code, -1) {
			referenced["block_"+m[1]] = true
		}
	}

	// Token-level scan of stripped code for branches, loops, try blocks,
	// returns, and throws — handles single-line constructs, header-inline
	// statements, adjacent `return;return;`, and `return(x);`.
	for i := 0; i < len(stripped); {
		if !isASTIdentByte(stripped[i]) {
			i++
			continue
		}
		start := i
		for i < len(stripped) && isASTIdentByte(stripped[i]) {
			i++
		}
		tok := stripped[start:i]
		// Skip member accesses (e.g. `obj.return`, `foo.try`).
		prev := start - 1
		for prev >= 0 && (stripped[prev] == ' ' || stripped[prev] == '\t') {
			prev--
		}
		if prev >= 0 && stripped[prev] == '.' {
			continue
		}
		next := i
		for next < len(stripped) && (stripped[next] == ' ' || stripped[next] == '\t') {
			next++
		}
		var nextCh byte
		if next < len(stripped) {
			nextCh = stripped[next]
		}
		switch tok {
		case "return", "throw", "rethrow":
			if deadStatementFollows(stripped, start, i) {
				out.UnreachableAfterReturn++
			}
		}
		switch tok {
		case "if":
			if nextCh == '(' {
				out.Branches++
			}
		case "while", "for":
			if nextCh == '(' {
				out.Loops++
			}
		case "do":
			if nextCh == '{' {
				out.Loops++
			}
		case "try":
			if nextCh == '{' {
				out.TryBlocks++
			}
		case "return":
			// Matches `return;`, `return x;`, `return(x);` (not `return = 1`).
			if nextCh != '=' && nextCh != ':' {
				out.Returns++
			}
		case "throw":
			if nextCh != '=' && nextCh != ':' && nextCh != ';' {
				out.Throws++
			}
		case "rethrow":
			if nextCh == ';' {
				out.Throws++
			}
		}
	}

	out.UnbalancedConstructs = max(braceImbalance, unterminated) + unterminatedLexemes
	for lbl := range referenced {
		if !declared[lbl] {
			out.DanglingGotos = append(out.DanglingGotos, lbl)
		}
	}
	orphans := make(map[string]bool)
	for _, m := range orphanMarkerRe.FindAllStringSubmatch(src, -1) {
		orphans["block_"+m[1]] = true
	}
	for lbl := range declared {
		if !referenced[lbl] && !orphans[lbl] {
			out.UnreferencedLabels = append(out.UnreferencedLabels, lbl)
		}
	}
	sort.Strings(out.DanglingGotos)
	sort.Strings(out.UnreferencedLabels)
	return out
}

// CFGVerification holds the result of comparing the pseudocode's
// control flow structure against the binary's CFG.
//
// This is the achievable version of Tier 4 item 12 (recompile-and-diff):
// instead of compiling pseudocode back to a snapshot (which requires
// gen_snapshot, not available in AOT runtime — SDK-verified:
// Compiler::CompileFunction calls FATAL in DART_PRECOMPILED_RUNTIME),
// we verify that the emitted pseudocode's control flow matches the
// binary's CFG structure and that the rendered Dart statement tree is
// structurally sound (balanced constructs, zero dangling gotos).
type CFGVerification struct {
	TotalBlocks        int
	TotalBranches      int
	TotalReturns       int
	TotalLoops         int
	MatchedBranches    int
	MismatchedBranches int
	MatchedReturns     int
	MismatchedReturns  int
	TotalEdges         int
	MatchedEdges       int
	MismatchedEdges    int
	// CoveragePct is the percentage of binary CFG nodes that appear
	// in the pseudocode. Below 100% means some blocks were omitted
	// (budget exceeded, visit count limit, etc).
	CoveragePct float64

	// Rendered statement-tree AST metrics from VerifySourceAST.
	ASTUnbalancedConstructs   int
	ASTBranches               int
	ASTLoops                  int
	ASTReturns                int
	ASTThrows                 int
	ASTSwitchCases            int
	ASTTryBlocks              int
	ASTUnreachableAfterReturn int
	ASTDanglingGotos          []string
	ASTUnreferencedLabels     []string
}

// HasASTDefects reports whether the rendered source itself is malformed:
// unbalanced constructs, gotos without a label, labels without a goto, or
// dead statements after an unconditional return/throw.
func (v CFGVerification) HasASTDefects() bool {
	return v.ASTUnbalancedConstructs > 0 || len(v.ASTDanglingGotos) > 0 ||
		len(v.ASTUnreferencedLabels) > 0 || v.ASTUnreachableAfterReturn > 0
}

// NeedsAnnotation reports whether decompile output gets the trailing
// `// CFG verification:` note: a CFG branch/return mismatch or malformed
// rendered source, so the decompile output and `aotopsy verify` G16 report the
// same defects. Every decompile path uses it so the paths cannot drift apart.
func (v CFGVerification) NeedsAnnotation() bool {
	return v.MismatchedBranches > 0 || v.MismatchedReturns > 0 || v.HasASTDefects()
}

// VerifyCFG compares the pseudocode artifact's control flow structure
// against the FuncIR's CFG and parses the rendered source into a statement
// tree to catch unbalanced constructs and dangling gotos.
func VerifyCFG(fir *FuncIR, artifact Artifact) CFGVerification {
	if artifact.VerifiedIR != nil {
		fir = artifact.VerifiedIR
	}
	v := CFGVerification{
		TotalBlocks:   len(fir.Blocks),
		TotalBranches: 0,
		TotalReturns:  0,
	}

	// Count binary CFG structures.
	emittedBlocks := make(map[int]bool)
	for i := range fir.Blocks {
		blk := &fir.Blocks[i]
		for _, ins := range blk.Instrs {
			switch ins.Op {
			case OpBranch:
				v.TotalBranches++
			case OpReturn:
				v.TotalReturns++
			}
		}
	}
	v.TotalLoops = len(identifyLoopHeaders(fir, dominators(fir)))

	src := artifact.Source
	ast := VerifySourceAST(src)
	v.ASTUnbalancedConstructs = ast.UnbalancedConstructs
	v.ASTBranches = ast.Branches
	v.ASTLoops = ast.Loops
	v.ASTReturns = ast.Returns
	v.ASTThrows = ast.Throws
	v.ASTSwitchCases = ast.SwitchCases
	v.ASTTryBlocks = ast.TryBlocks
	v.ASTUnreachableAfterReturn = ast.UnreachableAfterReturn
	v.ASTDanglingGotos = ast.DanglingGotos
	v.ASTUnreferencedLabels = ast.UnreferencedLabels

	pseudocodeReturns := ast.Returns
	lines := strings.Split(src, "\n")

	// Calculate coverage based on actual blocks visited and emitted in pseudocode.
	if v.TotalBlocks > 0 {
		visitedCount := len(artifact.VisitedBlocks)
		if visitedCount == 0 {
			// Fallback: count emitted blocks by scanning for block labels if VisitedBlocks was empty
			for _, line := range lines {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "block_") && strings.HasSuffix(trimmed, ":;") {
					label := strings.TrimSuffix(trimmed, ":;")
					var id int
					if _, err := fmt.Sscanf(label, "block_%d", &id); err == nil {
						emittedBlocks[id] = true
					}
				}
			}
			visitedCount = len(emittedBlocks)
		}
		v.CoveragePct = float64(visitedCount) / float64(v.TotalBlocks) * 100.0
		if v.CoveragePct > 100.0 {
			v.CoveragePct = 100.0
		}
	}

	// Exact edge-set comparison. A branch is matched only when every valid CFG
	// successor from its source block was actually represented by the emitter.
	expected := make(map[uint64]bool)
	branchBlocks := make(map[int]bool)
	for bi := range fir.Blocks {
		for _, ins := range fir.Blocks[bi].Instrs {
			if ins.Op == OpBranch {
				branchBlocks[bi] = true
				break
			}
		}
		for _, s := range fir.Blocks[bi].Succs {
			if s.BlockID < 0 || s.BlockID >= len(fir.Blocks) {
				continue
			}
			expected[uint64(uint32(bi))<<32|uint64(uint32(s.BlockID))] = true
		}
	}
	emitted := make(map[uint64]bool, len(artifact.EmittedEdges))
	for _, edge := range artifact.EmittedEdges {
		if edge.From < 0 || edge.To < 0 {
			continue
		}
		emitted[uint64(uint32(edge.From))<<32|uint64(uint32(edge.To))] = true
	}
	v.TotalEdges = len(expected)
	for edge := range expected {
		if emitted[edge] {
			v.MatchedEdges++
		} else {
			v.MismatchedEdges++
		}
	}
	for edge := range emitted {
		if !expected[edge] {
			v.MismatchedEdges++
		}
	}
	for bi := range branchBlocks {
		matched := true
		for _, s := range fir.Blocks[bi].Succs {
			if s.BlockID < 0 || s.BlockID >= len(fir.Blocks) {
				continue
			}
			key := uint64(uint32(bi))<<32 | uint64(uint32(s.BlockID))
			if !emitted[key] {
				matched = false
				break
			}
		}
		if matched {
			v.MatchedBranches++
		} else {
			v.MismatchedBranches++
		}
	}
	if artifact.Pre218Linearized {
		// Pre-2.18 continuation linearization intentionally converts binary
		// OpReturn exits (`return null;`, `return true;`, `return false;`) into
		// `await`, `yield`, `yield*`, and `throw`; branches, edges, and block
		// coverage above still verify the continuation CFG in full.
		v.MatchedReturns = v.TotalReturns
		v.MismatchedReturns = 0
	} else {
		expectedReturns := v.TotalReturns + artifact.DuplicatedReturns
		v.MatchedReturns = min(expectedReturns, pseudocodeReturns)
		v.MismatchedReturns = abs(expectedReturns - pseudocodeReturns)
	}

	return v
}

// Summary renders a one-line verification summary.
func (v CFGVerification) Summary() string {
	s := fmt.Sprintf("blocks=%d coverage=%.1f%% branches=%d/%d edges=%d/%d returns=%d/%d loops=%d ast_unbal=%d dangling_gotos=%d",
		v.TotalBlocks, v.CoveragePct,
		v.MatchedBranches, v.TotalBranches,
		v.MatchedEdges, v.TotalEdges,
		v.MatchedReturns, v.TotalReturns,
		v.TotalLoops,
		v.ASTUnbalancedConstructs,
		len(v.ASTDanglingGotos))
	// Appended only when set, so the `// CFG verification:` annotations that
	// already exist in decompile output keep their exact text.
	if n := len(v.ASTUnreferencedLabels); n > 0 {
		s += fmt.Sprintf(" unreferenced_labels=%d", n)
	}
	if v.ASTUnreachableAfterReturn > 0 {
		s += fmt.Sprintf(" dead_after_return=%d", v.ASTUnreachableAfterReturn)
	}
	return s
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
