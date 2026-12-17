package decompiler

import (
	"math"
	"sort"
	"strconv"
	"strings"
)

// Switch recovery (F-017).
//
// Dart AOT compiles Dart `switch` statements in three forms
// (kernel_binary_flowgraph.cc @2.19.0..3.13.0, kernel_to_il.cc SwitchHelper):
//
//  1. Jump table (IndirectGotoInstr, >= 16 dense integer/enum cases from 2.19.0+,
//     plus pre-2.18 async :await_jump_var state machines):
//       - optional lower/upper range checks branching to default/join
//       - optional subtraction of expression_min
//       - Smi tag of index (lsl/sbfiz/lea) + optional BoxInt64 Mint triangle
//       - LoadObject(offset_reg, Int32Array) + indexed 32-bit offset load
//       - adr/leaq code entry + add target, entry, offset + br/jmp target
//  2. Binary search (BuildBinarySearchSwitch, < 16 or sparse integer/enum cases
//     from 2.19.0+): a pure decision tree of `<`/`<=`/`>`/`>=`/`==`/`!=`
//     comparisons on one variable, with out-of-range/hole edges all targeting
//     the same default/exit block.
//  3. Linear scan (BuildLinearScanSwitch, <= 2.18.0 or non-optimizable): a pure
//     chain of `==`/`!=` comparisons on one variable.
//
// Jump-table dispatch blocks are wired into the CFG before EmitPseudocode via
// FuncIR.AddSwitchDispatch so dominators, SSA phis, and the reaching-definition
// fixpoint flow cleanly into every case body. The jump-table address calculation
// (from the Int32Array pool load through the add before br/jmp) is skipped in
// state lifting so `adr`/`leaq` code-entry offsets never pollute LiftState.

// switchMachineryStart returns the instruction index in blk where jump-table
// address-calculation scratch instructions begin, or len(blk.Instrs) when blk
// is not a jump-table dispatch block or its machinery cannot be safely isolated.
func switchMachineryStart(fir *FuncIR, blk *Block) int {
	if fir == nil || blk == nil || len(blk.Instrs) < 2 {
		return len(blk.Instrs)
	}
	sw := fir.SwitchDispatches[blk.ID]
	if sw == nil || sw.TableLoadIdx < 0 || sw.TableLoadIdx >= len(blk.Instrs)-1 {
		return len(blk.Instrs)
	}
	// Verify every instruction from TableLoadIdx up to (not including) the final
	// indirect jump is pure jump-table address-calculation machinery, so an
	// unrelated interleaved instruction is never skipped.
	for i := sw.TableLoadIdx; i < len(blk.Instrs)-1; i++ {
		if !isSwitchMachineryInstr(blk.Instrs[i]) {
			return len(blk.Instrs)
		}
	}
	return sw.TableLoadIdx
}

func isSwitchMachineryInstr(ins Instr) bool {
	if ins.Op == OpLoadPool {
		return true
	}
	if ins.Op != OpOther {
		return false
	}
	mn, _ := instrText(ins)
	switch mn {
	case "add", "addq", "sub", "subq", "adr", "adrp", "lea", "leaq",
		"ldr", "ldrsw", "ldur", "ldursw", "mov", "movz", "movk", "movn",
		"movsxd", "movsx", "movslq",
		"or", "orl", "sxtw", "uxtw", "asr", "sar", "sarq":
		return true
	}
	return false
}

func matchingParen(expr string) int {
	depth := 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func stripOuterParens(expr string) string {
	for len(expr) >= 2 && expr[0] == '(' && matchingParen(expr) == len(expr)-1 {
		expr = expr[1 : len(expr)-1]
	}
	return expr
}

// stripMask32 removes a trailing top-level `& 0xffffffff` or `& 4294967295`.
func stripMask32(s string) (string, bool) {
	s = stripOuterParens(s)
	for _, suf := range []string{" & 0xffffffff", " & 4294967295"} {
		if strings.HasSuffix(s, suf) {
			head := strings.TrimSpace(s[:len(s)-len(suf)])
			if parenDepthZero(head) {
				return stripOuterParens(head), true
			}
		}
	}
	return s, false
}

func parenDepthZero(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// untagSmiExpr strips a single layer of Smi tagging (`<< 1`, `* 2`, `x + x`,
// with optional 32-bit zero-extend mask and `.toSigned(31)` from ARM64 sbfiz).
// Returns (untagged, true) if a Smi tag layer was removed, else (expr, false).
func untagSmiExpr(expr string) (string, bool) {
	s, _ := stripMask32(expr)
	s = stripOuterParens(s)

	// `X << 1`
	if strings.HasSuffix(s, " << 1") {
		base := strings.TrimSpace(s[:len(s)-len(" << 1")])
		if parenDepthZero(base) && base != "" {
			base = stripOuterParens(base)
			// ARM64 `sbfiz dst, src, #1, #31` lifts to `(src.toSigned(31) << 1)`.
			if stripped, ok := strings.CutSuffix(base, ".toSigned(31)"); ok {
				base = stripOuterParens(stripped)
			}
			base, _ = stripMask32(base)
			return base, true
		}
	}
	// `X * 2`
	if strings.HasSuffix(s, " * 2") {
		base := strings.TrimSpace(s[:len(s)-len(" * 2")])
		if parenDepthZero(base) && base != "" {
			base, _ = stripMask32(base)
			return base, true
		}
	}
	// `X + X` (x64 `lea r, [x+x]` or `add r, r`)
	if lhs, rhs, ok := splitTopLevelBinary(s, " + "); ok && lhs == rhs && lhs != "" {
		base, _ := stripMask32(lhs)
		return base, true
	}
	return expr, false
}

// untagSwitchIndex returns the human-readable Dart expression for a switch's
// Smi-tagged index expression.
func untagSwitchIndex(expr string) string {
	if untagged, ok := untagSmiExpr(expr); ok {
		return untagged
	}
	s, _ := stripMask32(expr)
	return stripOuterParens(s)
}

// extractSwitchBias checks whether expr is `base - K` or `base + K` for an
// integer constant K (matching Dart's `expression_min` adjustment in
// BuildJumpTableSwitch, kernel_binary_flowgraph.cc:5314-5320).
// If `expr` is `base - K`, case index i corresponds to `base == i + K` (bias = +K).
// If `expr` is `base + K`, case index i corresponds to `base == i - K` (bias = -K).
func extractSwitchBias(expr string) (base string, bias int64, ok bool) {
	s := stripOuterParens(expr)
	if lhs, rhs, found := splitTopLevelBinary(s, " - "); found {
		if k, okK := parseSwitchInt(rhs); okK && k != math.MinInt64 {
			return stripOuterParens(lhs), k, true
		}
	}
	if lhs, rhs, found := splitTopLevelBinary(s, " + "); found {
		if k, okK := parseSwitchInt(rhs); okK && k != math.MinInt64 {
			return stripOuterParens(lhs), -k, true
		}
	}
	return "", 0, false
}

// splitTopLevelBinary splits s at the last top-level occurrence of sep (outside
// parentheses/brackets/quotes).
func splitTopLevelBinary(s, sep string) (string, string, bool) {
	depth := 0
	var quote byte
	last := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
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
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		default:
			if depth == 0 && i+len(sep) <= len(s) && s[i:i+len(sep)] == sep {
				last = i
			}
		}
	}
	if last < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:last]), strings.TrimSpace(s[last+len(sep):]), true
}

func parseSwitchInt(s string) (int64, bool) {
	s = stripOuterParens(s)
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseInt(s, 0, 64); err == nil {
		return v, true
	}
	if u, err := strconv.ParseUint(s, 0, 64); err == nil {
		return int64(u), true
	}
	return 0, false
}

type switchCaseGroup struct {
	values  []int64
	blockID int
}

// emitJumpTableSwitch emits a recovered IndirectGotoInstr jump-table switch.
// Each case arm receives a fresh clone of e.state so case bodies never inherit
// stale temporaries or register values from earlier cases; defaultBlock receives
// defaultState when provided (the state before jump-table setup/BoxInt64).
func (e *emitter) emitJumpTableSwitch(rootBlockID int, blk *Block, sw *SwitchDispatch, ins Instr, indent, depth int, defaultBlock int, defaultState *LiftState, scrutineeOverride string, biasOverride *int64) {
	scrutinee := scrutineeOverride
	var bias int64
	if scrutinee == "" {
		if sw.IndexReg != "" {
			scrutinee = untagSwitchIndex(e.state.lookupReg(sw.IndexReg))
		} else {
			scrutinee = ins.Target
		}
	}
	if biasOverride != nil {
		bias = *biasOverride
	} else if base, b, ok := extractSwitchBias(scrutinee); ok {
		scrutinee = base
		bias = b
	}

	// Group case indices sharing the same target BlockID in order of first
	// appearance. When a range check already identified defaultBlock, any
	// jump-table hole pointing at defaultBlock is handled by `default:` instead
	// of emitting a redundant `case k: goto block_default;`.
	groups := make([]switchCaseGroup, 0, len(sw.Cases))
	groupIdx := make(map[int]int, len(sw.Cases))
	sawHoleToDefault := false
	for _, sc := range sw.Cases {
		if defaultBlock >= 0 && sc.BlockID == defaultBlock {
			sawHoleToDefault = true
			continue
		}
		val := int64(sc.Index) + bias
		if gi, ok := groupIdx[sc.BlockID]; ok {
			groups[gi].values = append(groups[gi].values, val)
		} else {
			groupIdx[sc.BlockID] = len(groups)
			groups = append(groups, switchCaseGroup{values: []int64{val}, blockID: sc.BlockID})
		}
	}

	targets := make([]int, 0, len(groups)+1)
	for _, g := range groups {
		if g.blockID >= 0 {
			targets = append(targets, g.blockID)
		}
	}
	if defaultBlock >= 0 {
		targets = append(targets, defaultBlock)
	}
	topStop := e.topStopTarget()
	merge := -1
	if e.lcfg != nil {
		merge = e.lcfg.findSwitchMerge(rootBlockID, targets, topStop, func(m int) bool {
			return e.allowedMergeBlock(rootBlockID, m)
		})
	}
	ownMerge := merge >= 0 && merge != topStop
	frame := e.pushStop(merge) // barrier (-1) if no merge
	e.switchDepth++

	baseState := e.state.Clone()
	e.emit(indent, "switch (%s) {", scrutinee)
	for _, g := range groups {
		for _, val := range g.values {
			e.emit(indent+1, "case %d:", val)
		}
		armStart := len(e.lines)
		if g.blockID >= 0 && g.blockID < len(e.fir.Blocks) {
			e.state = baseState.Clone()
			e.state.AttachSpillSink(e.spillSeq)
			e.recordEmittedEdge(blk.ID, g.blockID)
			e.emitSuccessorOpt(g.blockID, indent+2, depth, false)
		} else {
			e.emit(indent+2, "// case target block %d not recovered", g.blockID)
		}
		if !lastLineTerminatesCase(e.lines[armStart:]) {
			e.emit(indent+2, "break;")
		}
	}
	if sawHoleToDefault {
		e.recordEmittedEdge(blk.ID, defaultBlock)
	}
	e.emit(indent+1, "default:")
	if defaultBlock >= 0 && defaultBlock < len(e.fir.Blocks) {
		if defaultState != nil {
			e.state = defaultState.Clone()
		} else {
			e.state = baseState.Clone()
		}
		e.state.AttachSpillSink(e.spillSeq)
		e.emitSuccessorOpt(defaultBlock, indent+2, depth, false)
	} else {
		e.emit(indent+2, "// unreachable")
	}
	e.emit(indent, "}")
	e.switchDepth--
	e.popStop()
	if ownMerge {
		e.emitOwnedMerge(merge, frame, indent, depth)
		return
	}
	if merge >= 0 && merge == topStop && frame.reached {
		if outer := e.topStop(); outer != nil {
			mergeLiftStateInto(&outer.state, frame.state)
			outer.reached = true
		}
	}
	e.state = baseState
}

func lastLineTerminatesCase(armLines []string) bool {
	for i := len(armLines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(armLines[i])
		if t == "" || strings.HasPrefix(t, "//") {
			continue
		}
		return strings.HasPrefix(t, "return ") || t == "return;" ||
			strings.HasPrefix(t, "throw ") ||
			strings.HasPrefix(t, "goto ") ||
			strings.HasPrefix(t, "break") ||
			strings.HasPrefix(t, "continue")
	}
	return false
}

// intDomain represents the set of integer values reaching a decision-tree node:
// all ints in [lo, hi] (if hasLo/hasHi) except those in excluded.
type intDomain struct {
	isEmpty  bool
	hasLo    bool
	lo       int64
	hasHi    bool
	hi       int64
	excluded map[int64]bool
}

func (d intDomain) clone() intDomain {
	out := intDomain{isEmpty: d.isEmpty, hasLo: d.hasLo, lo: d.lo, hasHi: d.hasHi, hi: d.hi}
	if len(d.excluded) > 0 {
		out.excluded = make(map[int64]bool, len(d.excluded))
		for k := range d.excluded {
			out.excluded[k] = true
		}
	}
	return out
}

// normalize tightens lo/hi past any excluded boundary elements so empty() and
// singleton() remain exact even when a small interval has excluded endpoints.
func (d intDomain) normalize() intDomain {
	if d.isEmpty {
		return d
	}
	for d.hasLo && d.excluded[d.lo] {
		if d.lo == math.MaxInt64 {
			d.isEmpty = true
			return d
		}
		d.lo++
	}
	for d.hasHi && d.excluded[d.hi] {
		if d.hi == math.MinInt64 {
			d.isEmpty = true
			return d
		}
		d.hi--
	}
	if d.hasLo && d.hasHi && d.lo > d.hi {
		d.isEmpty = true
	}
	return d
}

func (d intDomain) empty() bool {
	return d.isEmpty || (d.hasLo && d.hasHi && d.lo > d.hi)
}

func (d intDomain) singleton() (int64, bool) {
	if !d.isEmpty && d.hasLo && d.hasHi && d.lo == d.hi && !d.excluded[d.lo] {
		return d.lo, true
	}
	return 0, false
}

func (d intDomain) tightenLo(v int64) intDomain {
	out := d.clone()
	if !out.hasLo || v > out.lo {
		out.hasLo = true
		out.lo = v
	}
	return out.normalize()
}

func (d intDomain) tightenHi(v int64) intDomain {
	out := d.clone()
	if !out.hasHi || v < out.hi {
		out.hasHi = true
		out.hi = v
	}
	return out.normalize()
}

func (d intDomain) exclude(v int64) intDomain {
	out := d.clone()
	if out.excluded == nil {
		out.excluded = make(map[int64]bool)
	}
	out.excluded[v] = true
	return out.normalize()
}

// splitDomain splits d by `expr <op> k` into (trueDomain, falseDomain).
func splitDomain(d intDomain, op string, k int64) (tDom, fDom intDomain, ok bool) {
	switch op {
	case "==":
		tDom = d.tightenLo(k).tightenHi(k)
		fDom = d.exclude(k)
		return tDom, fDom, true
	case "!=":
		tDom = d.exclude(k)
		fDom = d.tightenLo(k).tightenHi(k)
		return tDom, fDom, true
	case "<":
		if k == math.MinInt64 {
			return intDomain{}, intDomain{}, false
		}
		return d.tightenHi(k - 1), d.tightenLo(k), true
	case "<=":
		if k == math.MaxInt64 {
			return intDomain{}, intDomain{}, false
		}
		return d.tightenHi(k), d.tightenLo(k + 1), true
	case ">":
		if k == math.MaxInt64 {
			return intDomain{}, intDomain{}, false
		}
		return d.tightenLo(k + 1), d.tightenHi(k), true
	case ">=":
		if k == math.MinInt64 {
			return intDomain{}, intDomain{}, false
		}
		return d.tightenLo(k), d.tightenHi(k - 1), true
	}
	return intDomain{}, intDomain{}, false
}

// parseSwitchCmp parses a simple integer comparison `expr <op> K` (or reversed
// `K <op> expr`) and untags Smi equality checks like `(arg0 << 1 & 0xffffffff) != 20000`.
func parseSwitchCmp(cond string) (expr, op string, k int64, ok bool) {
	s := stripOuterParens(cond)
	if strings.Contains(s, "&&") || strings.Contains(s, "||") || strings.Contains(s, "isNaN") {
		return "", "", 0, false
	}
	var opFound string
	var lhs, rhs string
	for _, candidate := range []string{" == ", " != ", " <= ", " >= ", " < ", " > "} {
		if l, r, found := splitTopLevelBinary(s, candidate); found {
			opFound = strings.TrimSpace(candidate)
			lhs, rhs = l, r
			break
		}
	}
	if opFound == "" {
		return "", "", 0, false
	}
	if kv, isInt := parseSwitchInt(rhs); isInt {
		expr, op, k = lhs, opFound, kv
	} else if kv, isInt := parseSwitchInt(lhs); isInt {
		expr, k = rhs, kv
		switch opFound {
		case "<":
			op = ">"
		case "<=":
			op = ">="
		case ">":
			op = "<"
		case ">=":
			op = "<="
		default:
			op = opFound
		}
	} else {
		return "", "", 0, false
	}

	expr = stripOuterParens(expr)
	if expr == "" {
		return "", "", 0, false
	}
	// Do not turn classId(x) or boolean bit tests into integer switches here;
	// classId ladders carry `/* ClassName */` annotations in if/else form.
	if strings.HasPrefix(expr, "classId(") || strings.Contains(expr, ">> 4") {
		return "", "", 0, false
	}

	// Untag Smi-tagged equality/inequality checks (e.g. BinarySearchSwitch's
	// StrictCompare leaf emits `lsl x2, x1, #1; cmp w2, #2*k; b.ne default`).
	if op == "==" || op == "!=" {
		_, hadMask32 := stripMask32(expr)
		if untagged, wasSmi := untagSmiExpr(expr); wasSmi {
			kv := k
			if hadMask32 && kv >= 0x80000000 && kv <= 0xffffffff {
				kv = int64(int32(kv))
			}
			if kv%2 == 0 {
				return untagged, op, kv / 2, true
			}
			return "", "", 0, false
		}
	}
	return expr, op, k, true
}

// isPureSwitchDecisionBlock reports whether block id can be absorbed as an
// internal decision node of a switch tree: unvisited, single predecessor,
// same try region, not a loop header, ends in a 2-way branch, and has no
// side-effecting instructions (no calls, stores, or stack pushes/pops).
func (e *emitter) isPureSwitchDecisionBlock(id, rootTry int) bool {
	if id < 0 || id >= len(e.fir.Blocks) {
		return false
	}
	if e.visits[id] != 0 || e.active[id] || e.loopHeaders[id] {
		return false
	}
	if e.handlerBlocks != nil && e.handlerBlocks[id] {
		return false
	}
	if e.elidedSlowPaths != nil && e.elidedSlowPaths[id] {
		return false
	}
	if e.blockTryRegion != nil {
		tr, has := e.blockTryRegion[id]
		if !has {
			tr = -1
		}
		if tr != rootTry {
			return false
		}
	}
	blk := &e.fir.Blocks[id]
	if len(blk.Preds) != 1 || !endsInTwoWayBranch(blk) {
		return false
	}
	if _, isIdiom := e.idioms[id]; isIdiom {
		return false
	}
	for i := 0; i < len(blk.Instrs)-1; i++ {
		if !isPureDecisionInstr(e.fir, blk.Instrs[i]) {
			return false
		}
	}
	return true
}

func isPureDecisionInstr(fir *FuncIR, ins Instr) bool {
	switch ins.Op {
	case OpCall, OpJump, OpReturn, OpBranch:
		return false
	case OpLoadPool:
		return true
	case OpOther:
		if op := classifyStackOp(fir, ins.Src); op.kind != stackNone {
			return false
		}
		mn, ops := instrText(ins)
		// Reject memory stores, stack mutations, and atomic RMW instructions.
		if strings.HasPrefix(mn, "st") || strings.HasPrefix(mn, "cas") ||
			strings.HasPrefix(mn, "swp") || strings.HasPrefix(mn, "ldadd") ||
			strings.HasPrefix(mn, "ldclr") || strings.HasPrefix(mn, "ldeor") ||
			strings.HasPrefix(mn, "ldset") || strings.HasPrefix(mn, "ldsmax") ||
			strings.HasPrefix(mn, "ldsmin") || strings.HasPrefix(mn, "ldumax") ||
			strings.HasPrefix(mn, "ldumin") {
			return false
		}
		switch mn {
		case "push", "pushq", "pop", "popq", "cmpxchg", "lock":
			return false
		case "xchg":
			for _, op := range ops {
				if strings.Contains(op, "[") {
					return false
				}
			}
		}
		// Reject x86_64 memory destination operands, including size-prefixed
		// forms like `mov dword ptr [rax+0x7], 0x1` or `add qword ptr [...], 1`.
		if len(ops) > 0 && strings.Contains(ops[0], "[") {
			return false
		}
		return true
	}
	return false
}

// isPureBeforeSwitchTable reports whether instructions before TableLoadIdx in a
// jump-table dispatch block are pure (e.g. `lsl x1, x0, #1`, `or eax, eax`).
func isPureBeforeSwitchTable(fir *FuncIR, blk *Block) bool {
	end := switchMachineryStart(fir, blk)
	if end >= len(blk.Instrs) {
		end = len(blk.Instrs) - 1
	}
	for i := 0; i < end; i++ {
		if !isPureDecisionInstr(fir, blk.Instrs[i]) {
			return false
		}
	}
	return true
}

type switchCaseLeaf struct {
	val     int64
	blockID int
	state   *LiftState
}

type openSwitchLeaf struct {
	dom     intDomain
	blockID int
	state   *LiftState
}

type switchEdgeRec struct {
	from, to int
}

func (e *emitter) blockTryIndex(id int) int {
	if e.blockTryRegion == nil {
		return -1
	}
	if tr, has := e.blockTryRegion[id]; has {
		return tr
	}
	return -1
}

// resolveSwitchOpenLeaves reconciles non-singleton open domains collected during
// tryEmitComparisonSwitch:
//   - For jump-table switches, every open leaf must target one shared defaultBlock.
//   - For Dart enum binary-search switches (`scrutinee` from `_Enum.index`,
//     where SDK SwitchHelper::RequiresLowerBoundCheck/UpperBoundCheck omit the
//     lower bound at 0 and upper bound when exhaustive), promote `(-inf, 0]` to
//     `case 0` (and `[max, +inf)` to `case max` when exhaustive).
//   - For ordinary switches, every open leaf must target one shared defaultBlock.
func resolveSwitchOpenLeaves(scrutinee string, cases map[int64]switchCaseLeaf, openLeaves []openSwitchLeaf, isJumpTable bool) (defaultBlock int, defaultState *LiftState, ok bool) {
	if len(openLeaves) == 0 {
		return -1, nil, true
	}
	if !isJumpTable && strings.Contains(scrutinee, ".index") {
		// Check exhaustive enum binary-search shape:
		//   (-inf, 0] -> B0, [max, +inf) -> Bmax, and dense singletons 1..max-1.
		if len(openLeaves) == 2 && len(cases) > 0 {
			var loLeaf, hiLeaf *openSwitchLeaf
			for i := range openLeaves {
				ol := &openLeaves[i]
				if !ol.dom.hasLo && ol.dom.hasHi && ol.dom.hi == 0 && len(ol.dom.excluded) == 0 {
					loLeaf = ol
				} else if ol.dom.hasLo && !ol.dom.hasHi && ol.dom.lo > 0 && len(ol.dom.excluded) == 0 {
					hiLeaf = ol
				}
			}
			if loLeaf != nil && hiLeaf != nil {
				dense := true
				for v := int64(1); v < hiLeaf.dom.lo; v++ {
					if _, exists := cases[v]; !exists {
						dense = false
						break
					}
				}
				if dense && int64(len(cases)) == hiLeaf.dom.lo-1 {
					cases[0] = switchCaseLeaf{val: 0, blockID: loLeaf.blockID, state: loLeaf.state}
					cases[hiLeaf.dom.lo] = switchCaseLeaf{val: hiLeaf.dom.lo, blockID: hiLeaf.blockID, state: hiLeaf.state}
					return -1, nil, true
				}
			}
		}
		// Check non-exhaustive enum binary-search shape with `case 0:`:
		//   one (-inf, 0] -> B0, all other open leaves -> Bdef (B0 != Bdef).
		loIdx := -1
		for i, ol := range openLeaves {
			if !ol.dom.hasLo && ol.dom.hasHi && ol.dom.hi == 0 && len(ol.dom.excluded) == 0 {
				if loIdx >= 0 {
					loIdx = -2
					break
				}
				loIdx = i
			}
		}
		if loIdx >= 0 && len(openLeaves) >= 2 {
			defBlock := -1
			var defState *LiftState
			sameDef := true
			for i, ol := range openLeaves {
				if i == loIdx {
					continue
				}
				if defBlock < 0 {
					defBlock = ol.blockID
					defState = ol.state
				} else if defBlock != ol.blockID {
					sameDef = false
					break
				}
			}
			if sameDef && defBlock >= 0 && openLeaves[loIdx].blockID != defBlock {
				if _, exists := cases[0]; !exists {
					cases[0] = switchCaseLeaf{val: 0, blockID: openLeaves[loIdx].blockID, state: openLeaves[loIdx].state}
					return defBlock, defState, true
				}
			}
		}
	}

	defBlock := -1
	var defState *LiftState
	for _, ol := range openLeaves {
		if defBlock < 0 {
			defBlock = ol.blockID
			defState = ol.state
		} else if defBlock != ol.blockID {
			return -1, nil, false
		}
	}
	return defBlock, defState, true
}

// tryEmitComparisonSwitch detects and emits:
//   - range-checked jump-table switches (`if (x < lo) def; else if (x > hi) def; else IndirectGoto`)
//   - binary-search switches (Dart 2.19+ BuildBinarySearchSwitch)
//   - linear-scan switches (Dart <= 2.18 BuildLinearScanSwitch)
//
// Returns true if the entire switch was emitted; false leaves emitBranch to
// emit ordinary `if`/`else`.
func (e *emitter) tryEmitComparisonSwitch(blk *Block, ins Instr, indent, depth int) bool {
	c, ok := e.buildCondition(ins)
	if !ok {
		return false
	}
	scrutinee, rootOp, rootK, ok := parseSwitchCmp(c.Pos)
	if !ok {
		return false
	}

	rootTry := e.blockTryIndex(blk.ID)

	consumed := map[int]bool{blk.ID: true}
	var consumedOrder []int // non-root internal blocks to mark visited
	var idiomSkips []int
	var edges []switchEdgeRec
	var pendingSpills []string

	cases := make(map[int64]switchCaseLeaf)
	var openLeaves []openSwitchLeaf
	var jtBlock *Block
	var jtSwitch *SwitchDispatch
	var jtState *LiftState
	var jtBias int64

	// Isolate spill numbering during speculative walk so rejected switches
	// never mutate e.spillSeq or drop temp declarations.
	walkSpill := 0
	if e.spillSeq != nil {
		walkSpill = *e.spillSeq
	}
	rootState := e.state.Clone()
	rootState.AttachSpillSink(&walkSpill)

	const maxDecisionNodes = 128

	// simulatePure runs a pure decision block's pre-branch instructions onto st.
	simulatePure := func(b *Block, st *LiftState) {
		limit := len(b.Instrs) - 1
		for i := 0; i < limit; i++ {
			ii := b.Instrs[i]
			st.clearWrittenRegClasses(e.fir, ii)
			if ii.Op == OpLoadPool {
				applyLoadPoolState(e.fir, st, ii, e.pool)
			} else if ii.Op == OpOther {
				ApplyOther(e.fir, st, ii)
			}
		}
	}

	var walk func(nodeID int, dom intDomain, st *LiftState, isRoot bool) bool
	walk = func(nodeID int, dom intDomain, st *LiftState, isRoot bool) bool {
		if dom.empty() {
			return true
		}
		if len(consumed) > maxDecisionNodes {
			return false
		}

		// Step transparently through a compiler BoxInt64/Smi idiom block right
		// before a jump-table dispatch (bwSwitchDense 3.9.2 arm64/x64).
		if !isRoot && nodeID >= 0 && nodeID < len(e.fir.Blocks) && e.visits[nodeID] == 0 && !consumed[nodeID] {
			if p, isIdiom := e.idioms[nodeID]; isIdiom && len(e.fir.Blocks[nodeID].Preds) == 1 && e.fir.SwitchDispatches[p.fast] != nil {
				ib := &e.fir.Blocks[nodeID]
				if e.blockTryIndex(nodeID) != rootTry {
					return false
				}
				for i := 0; i < len(ib.Instrs)-1; i++ {
					if !isPureDecisionInstr(e.fir, ib.Instrs[i]) {
						return false
					}
				}
				nextState := st.Clone()
				simulatePure(ib, nextState)
				if p.reg != "" {
					nextState.setRegFull(p.reg, idiomValue(e.fir, nextState, p))
				}
				pendingSpills = append(pendingSpills, nextState.TakeSpills()...)
				consumed[nodeID] = true
				consumedOrder = append(consumedOrder, nodeID)
				tID, fID := branchTargets(ib)
				edges = append(edges, switchEdgeRec{nodeID, tID}, switchEdgeRec{nodeID, fID})
				for _, sk := range p.skip {
					idiomSkips = append(idiomSkips, sk)
					for _, s := range e.fir.Blocks[sk].Succs {
						edges = append(edges, switchEdgeRec{sk, s.BlockID})
					}
				}
				nodeID = p.fast
				st = nextState
			}
		}

		// Check if this leaf is a jump-table dispatch block matching the active domain.
		// Accept both bounded `[bias, wantHi]` (int switch) and upper-bounded
		// `(-inf, wantHi]` with `bias == 0` (enum switch where SDK omits the
		// lower bound check because `_Enum.index >= 0`).
		if !isRoot && nodeID >= 0 && nodeID < len(e.fir.Blocks) && e.visits[nodeID] == 0 && !consumed[nodeID] {
			if sw := e.fir.SwitchDispatches[nodeID]; sw != nil && jtSwitch == nil && dom.hasHi && len(dom.excluded) == 0 && e.blockTryIndex(nodeID) == rootTry {
				db := &e.fir.Blocks[nodeID]
				// Every predecessor of db must be consumed or an elided idiom slow path.
				skipSet := map[int]bool{}
				for _, sk := range idiomSkips {
					skipSet[sk] = true
				}
				predsOK := len(db.Preds) > 0
				for _, pr := range db.Preds {
					if !consumed[pr] && !skipSet[pr] {
						predsOK = false
						break
					}
				}
				if predsOK && isPureBeforeSwitchTable(e.fir, db) {
					dispState := st.Clone()
					end := switchMachineryStart(e.fir, db)
					if end >= len(db.Instrs) {
						end = len(db.Instrs) - 1
					}
					for i := 0; i < end; i++ {
						ii := db.Instrs[i]
						dispState.clearWrittenRegClasses(e.fir, ii)
						if ii.Op == OpLoadPool {
							applyLoadPoolState(e.fir, dispState, ii, e.pool)
						} else if ii.Op == OpOther {
							ApplyOther(e.fir, dispState, ii)
						}
					}
					idxExpr := ""
					if sw.IndexReg != "" {
						idxExpr = untagSwitchIndex(dispState.lookupReg(sw.IndexReg))
					}
					bias := int64(0)
					base := idxExpr
					if b, k, hasBias := extractSwitchBias(idxExpr); hasBias {
						base, bias = b, k
					}
					wantHi := bias + int64(len(sw.Cases)) - 1
					boundsMatch := (dom.hasLo && dom.lo == bias && dom.hi == wantHi) ||
						(!dom.hasLo && bias == 0 && dom.hi == wantHi)
					if base == scrutinee && boundsMatch {
						pendingSpills = append(pendingSpills, dispState.TakeSpills()...)
						consumed[nodeID] = true
						consumedOrder = append(consumedOrder, nodeID)
						jtBlock = db
						jtSwitch = sw
						jtState = dispState
						jtBias = bias
						return true
					}
				}
			}
		}

		// Check if this node is a decision node for the same scrutinee.
		var op string
		var k int64
		var b *Block
		var nodeState *LiftState
		if isRoot {
			b = blk
			op = rootOp
			k = rootK
			nodeState = st
		} else if !consumed[nodeID] && e.isPureSwitchDecisionBlock(nodeID, rootTry) {
			cand := &e.fir.Blocks[nodeID]
			candState := st.Clone()
			simulatePure(cand, candState)
			saved := e.state
			e.state = candState
			cc, cok := e.buildCondition(cand.Instrs[len(cand.Instrs)-1])
			e.state = saved
			if cok {
				if cExpr, cOp, cK, pok := parseSwitchCmp(cc.Pos); pok && cExpr == scrutinee {
					pendingSpills = append(pendingSpills, candState.TakeSpills()...)
					b = cand
					op = cOp
					k = cK
					nodeState = candState
					consumed[nodeID] = true
					consumedOrder = append(consumedOrder, nodeID)
				}
			}
		}

		if b != nil {
			tID, fID := branchTargets(b)
			if tID < 0 || fID < 0 {
				return false
			}
			tDom, fDom, splitOK := splitDomain(dom, op, k)
			if !splitOK {
				return false
			}
			edges = append(edges, switchEdgeRec{b.ID, tID}, switchEdgeRec{b.ID, fID})
			if !walk(tID, tDom, nodeState, false) {
				return false
			}
			if !walk(fID, fDom, nodeState, false) {
				return false
			}
			return true
		}

		// Otherwise this is a leaf target block.
		if val, isSingle := dom.singleton(); isSingle {
			if prev, exists := cases[val]; exists {
				return prev.blockID == nodeID
			}
			cases[val] = switchCaseLeaf{val: val, blockID: nodeID, state: st.Clone()}
			return true
		}
		openLeaves = append(openLeaves, openSwitchLeaf{dom: dom, blockID: nodeID, state: st.Clone()})
		return true
	}

	if !walk(blk.ID, intDomain{}, rootState, true) {
		return false
	}

	defaultBlock, defaultState, openOK := resolveSwitchOpenLeaves(scrutinee, cases, openLeaves, jtSwitch != nil)
	if !openOK {
		return false
	}

	// Range-checked jump-table switch: emit using emitJumpTableSwitch!
	if jtSwitch != nil {
		if len(cases) > 0 {
			return false // mixed jump-table + stray cases; let ordinary walk handle
		}
		if e.spillSeq != nil {
			*e.spillSeq = walkSpill
		}
		for _, sp := range pendingSpills {
			e.emit(indent, "%s", sp)
		}
		for _, id := range consumedOrder {
			e.visits[id]++
			if e.emittedAnywhere != nil {
				e.emittedAnywhere[id] = true
			}
		}
		for _, sk := range idiomSkips {
			if e.elidedSlowPaths != nil {
				e.elidedSlowPaths[sk] = true
			}
		}
		for _, ed := range edges {
			e.recordEmittedEdge(ed.from, ed.to)
		}
		jtState.AttachSpillSink(e.spillSeq)
		if defaultState != nil {
			defaultState.AttachSpillSink(e.spillSeq)
		}
		saved := e.state
		e.state = jtState
		bias := jtBias
		e.emitJumpTableSwitch(blk.ID, jtBlock, jtSwitch, jtBlock.Instrs[len(jtBlock.Instrs)-1], indent, depth, defaultBlock, defaultState, scrutinee, &bias)
		e.state = saved
		return true
	}

	// Comparison-only switch (binary search or linear scan): require >= 3 cases
	// so ordinary 1-or-2-branch `if/else` stays concise.
	if len(cases) < 3 {
		return false
	}

	if e.spillSeq != nil {
		*e.spillSeq = walkSpill
	}
	for _, sp := range pendingSpills {
		e.emit(indent, "%s", sp)
	}

	// Commit consumed internal decision blocks and all their CFG edges.
	for _, id := range consumedOrder {
		e.visits[id]++
		if e.emittedAnywhere != nil {
			e.emittedAnywhere[id] = true
		}
	}
	for _, ed := range edges {
		e.recordEmittedEdge(ed.from, ed.to)
	}

	// Sort case values ascending and group cases targeting the same BlockID.
	vals := make([]int64, 0, len(cases))
	for v := range cases {
		vals = append(vals, v)
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })

	groups := make([]switchCaseGroup, 0, len(vals))
	groupState := make([]*LiftState, 0, len(vals))
	groupIdx := make(map[int]int, len(vals))
	for _, v := range vals {
		leaf := cases[v]
		if defaultBlock >= 0 && leaf.blockID == defaultBlock {
			continue
		}
		if gi, ok := groupIdx[leaf.blockID]; ok {
			groups[gi].values = append(groups[gi].values, v)
		} else {
			groupIdx[leaf.blockID] = len(groups)
			groups = append(groups, switchCaseGroup{values: []int64{v}, blockID: leaf.blockID})
			groupState = append(groupState, leaf.state)
		}
	}

	targets := make([]int, 0, len(groups)+1)
	for _, g := range groups {
		if g.blockID >= 0 {
			targets = append(targets, g.blockID)
		}
	}
	if defaultBlock >= 0 {
		targets = append(targets, defaultBlock)
	}
	topStop := e.topStopTarget()
	merge := -1
	if e.lcfg != nil {
		merge = e.lcfg.findSwitchMerge(blk.ID, targets, topStop, func(m int) bool {
			return e.allowedMergeBlock(blk.ID, m)
		})
	}
	ownMerge := merge >= 0 && merge != topStop
	frame := e.pushStop(merge)
	e.switchDepth++

	baseState := e.state.Clone()
	e.emit(indent, "switch (%s) {", scrutinee)
	for i, g := range groups {
		for _, v := range g.values {
			e.emit(indent+1, "case %d:", v)
		}
		armStart := len(e.lines)
		armState := groupState[i].Clone()
		armState.AttachSpillSink(e.spillSeq)
		e.state = armState
		e.emitSuccessorOpt(g.blockID, indent+2, depth, false)
		if !lastLineTerminatesCase(e.lines[armStart:]) {
			e.emit(indent+2, "break;")
		}
	}
	if defaultBlock >= 0 && defaultBlock < len(e.fir.Blocks) {
		e.emit(indent+1, "default:")
		if defaultState != nil {
			defState := defaultState.Clone()
			defState.AttachSpillSink(e.spillSeq)
			e.state = defState
		} else {
			e.state = baseState.Clone()
		}
		e.emitSuccessorOpt(defaultBlock, indent+2, depth, false)
	}
	e.emit(indent, "}")
	e.switchDepth--
	e.popStop()
	if ownMerge {
		e.emitOwnedMerge(merge, frame, indent, depth)
		return true
	}
	if merge >= 0 && merge == topStop && frame.reached {
		if outer := e.topStop(); outer != nil {
			mergeLiftStateInto(&outer.state, frame.state)
			outer.reached = true
		}
	}
	e.state = baseState
	return true
}
