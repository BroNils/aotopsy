package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// stopFrame bounds a structured region (if/else hammock or switch) so arms
// reaching target emit their phi edge moves, merge their outgoing LiftState
// into the frame, and return without emitting target or a goto. The construct
// owner then emits target once after closing its braces.
//
// Golden invariant: an arm may fall through (return without goto) ONLY when
// its target equals the TOP frame of e.stopStack. A barrier frame (target=-1)
// is pushed inside loops and switches with no merge so inner arms never
// fall through into an enclosing construct's continuation.
type stopFrame struct {
	target  int
	reached bool
	state   *LiftState
}

// activeLoop tracks a currently-open natural loop during structured emission.
type activeLoop struct {
	loop         *NaturalLoop
	header       int
	breakTarget  int
	label        string
	labelLineIdx int
	labelUsed    bool
	exitReached  bool
	exitState    *LiftState
	isDoWhile    bool
	doLatch      int
	doCond       string
}

func (e *emitter) topStop() *stopFrame {
	if len(e.stopStack) == 0 {
		return nil
	}
	return e.stopStack[len(e.stopStack)-1]
}

func (e *emitter) topStopTarget() int {
	if f := e.topStop(); f != nil {
		return f.target
	}
	return -1
}

func (e *emitter) pushStop(target int) *stopFrame {
	f := &stopFrame{target: target}
	e.stopStack = append(e.stopStack, f)
	return f
}

func (e *emitter) popStop() *stopFrame {
	n := len(e.stopStack)
	if n == 0 {
		return nil
	}
	f := e.stopStack[n-1]
	e.stopStack = e.stopStack[:n-1]
	return f
}

// findStopFrame searches e.stopStack from top to bottom for a non-barrier
// frame owning target id. Returns its stack index and frame, or (-1, nil).
func (e *emitter) findStopFrame(id int) (int, *stopFrame) {
	if id < 0 {
		return -1, nil
	}
	for i := len(e.stopStack) - 1; i >= 0; i-- {
		if e.stopStack[i].target == id {
			return i, e.stopStack[i]
		}
	}
	return -1, nil
}

func mergeLiftStateInto(dst **LiftState, src *LiftState) {
	if src == nil {
		return
	}
	if *dst == nil {
		*dst = src.Clone()
		return
	}
	*dst = (*dst).MergeJoin(*dst, src)
}

func (e *emitter) topLoop() *activeLoop {
	if len(e.loopStack) == 0 {
		return nil
	}
	return e.loopStack[len(e.loopStack)-1]
}

func (e *emitter) isLoopActive(header int) bool {
	for i := len(e.loopStack) - 1; i >= 0; i-- {
		if e.loopStack[i].header == header {
			return true
		}
	}
	return false
}

// allowedMergeBlock reports whether candidate block m may be owned as a merge
// continuation by a structured construct at rootBlock.
func (e *emitter) allowedMergeBlock(rootBlock, m int) bool {
	if m < 0 || m >= len(e.fir.Blocks) {
		return false
	}
	if e.emittedAnywhere[m] || e.active[m] || e.visits[m] > 0 {
		return false
	}
	if e.handlerBlocks != nil && e.handlerBlocks[m] {
		return false
	}
	if !e.inCurrentTryCatchScope(m) {
		return false
	}
	if e.blockTryIndex(m) != e.blockTryIndex(rootBlock) {
		return false
	}
	for i := len(e.loopStack) - 1; i >= 0; i-- {
		al := e.loopStack[i]
		if al.loop.Body[rootBlock] {
			if !al.loop.Body[m] {
				return false
			}
			break
		}
	}
	return true
}

// hasEdgeMoves reports whether transitioning from st into join block targetID
// requires emitting at least one non-identity phi assignment.
func (e *emitter) hasEdgeMoves(targetID int, st *LiftState) bool {
	regs := e.joinPhis[targetID]
	if len(regs) == 0 || st == nil {
		return false
	}
	for _, r := range regs {
		name := joinPhiName(targetID, r)
		val := st.lookupRegExpr(r)
		if v, ok := val.(*ir.Var); ok && v.Name == name {
			continue
		}
		return true
	}
	return false
}

// isTerminatingTarget reports whether target is a single-step exit (return,
// trap, tail-call, break, or continue) suitable for guard-clause flattening
// (`if (c) { return ...; } <rest>` without an `else` wrapper).
func (e *emitter) isTerminatingTarget(id int) bool {
	if id < 0 || id >= len(e.fir.Blocks) {
		return false
	}
	for i := len(e.loopStack) - 1; i >= 0; i-- {
		al := e.loopStack[i]
		if id == al.header || (al.breakTarget >= 0 && id == al.breakTarget) {
			return true
		}
	}
	blk := &e.fir.Blocks[id]
	if len(blk.Succs) != 0 {
		return false
	}
	if len(blk.Instrs) == 0 {
		return false
	}
	last := blk.Instrs[len(blk.Instrs)-1]
	return last.Op == OpReturn || last.Op == OpJump || isTrapInstr(last)
}

// isTinyTerminatorTail reports whether block id is a small terminating tail
// (return epilogue, unconditional tail-jump, or no-return throw/trap stub) that
// can be cleanly duplicated in place instead of emitting `goto block_N;`.
func (e *emitter) isTinyTerminatorTail(id int) bool {
	if id < 0 || id >= len(e.fir.Blocks) {
		return false
	}
	blk := &e.fir.Blocks[id]
	if len(blk.Instrs) == 0 {
		return false
	}
	if e.loopTree != nil && e.loopTree.LoopAtHeader(id) != nil {
		return false
	}
	if e.fir.SwitchDispatches[id] != nil {
		return false
	}
	last := blk.Instrs[len(blk.Instrs)-1]
	isNoRet := isTrapInstr(last) || (last.Op == OpCall && e.isNoReturnErrorStubCall(last))
	if len(blk.Succs) != 0 {
		// Packed cold error-stub blocks have a synthetic CFG fallthrough edge
		// to the next cold block even though the stub never returns.
		if !(isNoRet && len(blk.Succs) == 1 && blk.Succs[0].Cond == "") {
			return false
		}
	}
	// Pure return epilogues (no calls, cannot throw) are safe to duplicate
	// inside a try or catch block (`return null;` instead of `goto block_N;`).
	// Tail-jumps and throw stubs must remain in the same try/catch scope so
	// exceptions thrown by them are not moved into or out of a try body.
	if last.Op != OpReturn && !e.inCurrentTryCatchScope(id) {
		return false
	}
	switch {
	case last.Op == OpReturn && len(blk.Instrs) <= 6:
		for i := 0; i < len(blk.Instrs)-1; i++ {
			ins := blk.Instrs[i]
			if ins.Op == OpCall || ins.Op == OpBranch || ins.Op == OpJump {
				return false
			}
			if ins.Op == OpLoadPool || isPureDecisionInstr(e.fir, ins) || isEpilogueInstr(e.fir, ins) {
				continue
			}
			return false
		}
		return true
	case last.Op == OpJump && len(blk.Instrs) <= 4:
		resolvedTarget := strings.HasPrefix(last.Target, "0x")
		if !resolvedTarget {
			_, resolvedTarget = e.thrStubTarget(last.Target)
		}
		targetReg := canonReg(last.Target)
		for i := 0; i < len(blk.Instrs)-1; i++ {
			ins := blk.Instrs[i]
			if ins.Op == OpCall || ins.Op == OpBranch || ins.Op == OpJump {
				return false
			}
			if !resolvedTarget && ins.Op == OpOther {
				mn, ops := instrText(ins)
				if (mn == "ldr" || mn == "mov" || mn == "movq") && len(ops) >= 2 && canonReg(ops[0]) == targetReg {
					if e.thrStubAt(ops[1]) != "" {
						resolvedTarget = true
					}
				}
			}
			if ins.Op == OpLoadPool || isPureDecisionInstr(e.fir, ins) || isEpilogueInstr(e.fir, ins) {
				continue
			}
			return false
		}
		return resolvedTarget
	case len(blk.Instrs) <= 4 && isNoRet:
		calls := 0
		for i := 0; i < len(blk.Instrs); i++ {
			ins := blk.Instrs[i]
			if ins.Op == OpBranch || ins.Op == OpJump || ins.Op == OpReturn {
				return false
			}
			if ins.Op == OpCall {
				calls++
				if calls > 1 || (!e.isNoReturnErrorStubCall(ins) && !(i+1 < len(blk.Instrs) && isTrapInstr(blk.Instrs[i+1]))) {
					return false
				}
				continue
			}
			if isTrapInstr(ins) || ins.Op == OpLoadPool || isPureDecisionInstr(e.fir, ins) || isEpilogueInstr(e.fir, ins) {
				continue
			}
			return false
		}
		return calls == 1 || isTrapInstr(last)
	}
	return false
}

// isTinyReturnTail reports whether block id is a tiny pure return epilogue
// (no calls, cannot throw) that is safe to emit directly inside a try or catch
// block instead of `goto block_id;`.
func (e *emitter) isTinyReturnTail(id int) bool {
	if !e.isTinyTerminatorTail(id) {
		return false
	}
	blk := &e.fir.Blocks[id]
	return len(blk.Instrs) > 0 && blk.Instrs[len(blk.Instrs)-1].Op == OpReturn
}

// isNoReturnBlock reports whether block id terminates unconditionally in a trap
// or an SDK no-return error/throw stub (so any CFG fallthrough edge to the next
// contiguous cold block is synthetic and never executed).
func (e *emitter) isNoReturnBlock(id int) bool {
	if id < 0 || id >= len(e.fir.Blocks) {
		return false
	}
	blk := &e.fir.Blocks[id]
	if len(blk.Instrs) == 0 {
		return false
	}
	last := blk.Instrs[len(blk.Instrs)-1]
	return isTrapInstr(last) || (last.Op == OpCall && e.isNoReturnErrorStubCall(last))
}

func (e *emitter) isNoReturnErrorStubCall(ins Instr) bool {
	if ins.Op != OpCall || e.symbols == nil {
		return false
	}
	va, ok := parseHexVA(ins.Target)
	if !ok {
		return false
	}
	name, ok := e.symbols(va)
	if !ok || name == "" {
		return false
	}
	name = cleanCalleeName(name)
	for _, prefix := range []string{"stub ", "_iso_stub_", "Stub_"} {
		name = strings.TrimPrefix(name, prefix)
	}
	// Qualified names (e.g. `RangeError.checkNotNegative`, `Class::Throw`) are
	// ordinary Dart methods that can return normally, never VM error stubs.
	if strings.ContainsAny(name, ".:") {
		return false
	}
	trimmed := strings.TrimSuffix(name, "Stub")
	// Verified against SDK runtime/vm/stub_code_list.h (and internal/sdk/stubclass.go):
	// every stub below unconditionally throws via runtime entry and never returns.
	switch trimmed {
	case "Throw", "ReThrow", "DispatchTableNullError",
		"throw_stub", "re_throw_stub", "dispatch_table_null_error_stub",
		"LateInitializationErrorSharedWithFPURegs", "LateInitializationErrorSharedWithoutFPURegs",
		"late_initialization_error_shared_with_fpu_regs_stub", "late_initialization_error_shared_without_fpu_regs_stub",
		"NullErrorSharedWithFPURegs", "NullErrorSharedWithoutFPURegs",
		"NullArgErrorSharedWithFPURegs", "NullArgErrorSharedWithoutFPURegs",
		"NullCastErrorSharedWithFPURegs", "NullCastErrorSharedWithoutFPURegs",
		"null_error_shared_with_fpu_regs_stub", "null_error_shared_without_fpu_regs_stub",
		"null_arg_error_shared_with_fpu_regs_stub", "null_arg_error_shared_without_fpu_regs_stub",
		"null_cast_error_shared_with_fpu_regs_stub", "null_cast_error_shared_without_fpu_regs_stub",
		"null_error_stub_with_fpu_regs_stub", "null_error_stub_without_fpu_regs_stub",
		"null_arg_error_stub_with_fpu_regs_stub", "null_arg_error_stub_without_fpu_regs_stub",
		"null_cast_error_stub_with_fpu_regs_stub", "null_cast_error_stub_without_fpu_regs_stub",
		"RangeErrorSharedWithFPURegs", "RangeErrorSharedWithoutFPURegs",
		"range_error_shared_with_fpu_regs_stub", "range_error_shared_without_fpu_regs_stub",
		"range_error_stub_with_fpu_regs_stub", "range_error_stub_without_fpu_regs_stub",
		"WriteErrorSharedWithFPURegs", "WriteErrorSharedWithoutFPURegs",
		"write_error_shared_with_fpu_regs_stub", "write_error_shared_without_fpu_regs_stub",
		"FieldAccessErrorSharedWithFPURegs", "FieldAccessErrorSharedWithoutFPURegs",
		"field_access_error_shared_with_fpu_regs_stub", "field_access_error_shared_without_fpu_regs_stub":
		return true
	}
	return false
}

func isEpilogueInstr(fir *FuncIR, ins Instr) bool {
	if ins.Op != OpOther {
		return false
	}
	mn, ops := instrText(ins)
	switch mn {
	case "pop", "popq", "leave", "leaveq", "ldp":
		return true
	case "mov", "movq", "movl", "xor", "xorl", "add", "addq", "sub", "subq", "lea", "leaq", "ldr", "ldur":
		if len(ops) >= 1 {
			dst := canonReg(ops[0])
			if dst == canonReg(fir.StackReg) || dst == canonReg(fir.FrameReg) || dst == canonReg(fir.LinkReg) {
				return true
			}
		}
	}
	return false
}

// emitTinyTerminatorTail executes a tiny shared return, tail-jump, or throw
// epilogue directly on a cloned LiftState so early exits print `return val;`
// or `Throw()` instead of `goto block_E;`.
func (e *emitter) emitTinyTerminatorTail(id, indent, depth int) {
	blk := &e.fir.Blocks[id]
	st := e.state.Clone()
	st.OutSlots = nil
	st.Pushed = nil
	st.ICSite = nil
	st.FreshAllocs = nil
	st.AttachSpillSink(e.spillSeq)
	saved := e.state
	savedLineStart := e.blockLineStart
	e.state = st
	e.blockLineStart = len(e.lines)
	defer func() {
		e.state = saved
		e.blockLineStart = savedLineStart
	}()

	for i, ins := range blk.Instrs {
		e.state.clearWrittenRegClasses(e.fir, ins)
		switch ins.Op {
		case OpLoadPool:
			e.emitLoadPool(ins)
		case OpCall:
			e.dropAfterCall = callDrop(e.fir, blk.Instrs, i, e.state.Pushed, e.isStubCall(ins))
			e.callReturnsPair = callReturnsPair(e.fir, blk.Instrs, i)
			e.callNoReturn = (i+1 < len(blk.Instrs) && isTrapInstr(blk.Instrs[i+1])) || e.isNoReturnErrorStubCall(ins)
			e.emitCall(ins, indent)
			e.state.ICSite = nil
		case OpJump:
			e.emitJump(blk, ins, indent, depth)
		case OpReturn:
			retVal := ""
			rrKey := canonReg(e.fir.ReturnReg)
			if full, ok := e.state.Regs[rrKey]; ok && isTrackedValue(rrKey, full) && !isInternalSentinel(full) {
				retVal = ir.Render(readRegViewExpr(e.fir.ReturnReg, full))
			}
			if e.fir.ReturnsPair {
				e.emit(indent, "return (%s, %s);", e.state.lookupReg(e.fir.ReturnReg), e.state.lookupReg(e.fir.SecondReturnReg))
			} else if retVal = e.returnValue(retVal); retVal == "" {
				e.emit(indent, "return;")
			} else {
				e.emit(indent, "return %s;", retVal)
			}
			e.duplicatedReturns++
		default:
			line, ok := ApplyOther(e.fir, e.state, ins)
			e.drainSpills(indent)
			if ok && !sdk.IsWriteBarrierStmt(line) {
				e.emit(indent, "%s", line)
			}
		}
		e.drainSpills(indent)
	}
}

// isTinyPureBridge reports whether an already-emitted block id is a tiny
// side-effect-free value-setup bridge (e.g. `mov x0, true; b merge`) whose
// single successor is the active topStop or an active loop header/breakTarget.
// Duplicating its 1-2 pure register assignments replaces `goto block_N;` with
// the direct phi assignment (e.g. `phi_b5_x6 = true;`).
func (e *emitter) isTinyPureBridge(id int) (int, bool) {
	if id < 0 || id >= len(e.fir.Blocks) {
		return -1, false
	}
	blk := &e.fir.Blocks[id]
	if len(blk.Succs) != 1 || len(blk.Instrs) == 0 || len(blk.Instrs) > 3 {
		return -1, false
	}
	if e.loopTree != nil && e.loopTree.LoopAtHeader(id) != nil {
		return -1, false
	}
	if e.fir.SwitchDispatches[id] != nil || !e.inCurrentTryCatchScope(id) {
		return -1, false
	}
	succ := blk.Succs[0].BlockID
	if succ < 0 || succ >= len(e.fir.Blocks) || succ == id {
		return -1, false
	}
	isDirectStructuredTarget := false
	if top := e.topStop(); top != nil && top.target >= 0 && succ == top.target {
		isDirectStructuredTarget = true
	}
	if !isDirectStructuredTarget {
		for i := len(e.loopStack) - 1; i >= 0; i-- {
			al := e.loopStack[i]
			if succ == al.header || (al.breakTarget >= 0 && succ == al.breakTarget) {
				isDirectStructuredTarget = true
				break
			}
		}
	}
	if !isDirectStructuredTarget {
		return -1, false
	}
	for i, ins := range blk.Instrs {
		isLast := i == len(blk.Instrs)-1
		if isLast && ins.Op == OpJump {
			continue
		}
		if ins.Op == OpLoadPool || isPureDecisionInstr(e.fir, ins) {
			continue
		}
		return -1, false
	}
	return succ, true
}

func (e *emitter) emitTinyPureBridge(id, succ, indent, depth int) bool {
	blk := &e.fir.Blocks[id]
	st := e.state.Clone()
	walkSpill := 0
	if e.spillSeq != nil {
		walkSpill = *e.spillSeq
	}
	st.AttachSpillSink(&walkSpill)
	for i, ins := range blk.Instrs {
		if i == len(blk.Instrs)-1 && ins.Op == OpJump {
			continue
		}
		st.clearWrittenRegClasses(e.fir, ins)
		if ins.Op == OpLoadPool {
			applyLoadPoolState(e.fir, st, ins, e.pool)
		} else if ins.Op == OpOther {
			ApplyOther(e.fir, st, ins)
		}
		if len(st.TakeSpills()) > 0 {
			return false
		}
	}
	saved := e.state
	st.AttachSpillSink(e.spillSeq)
	e.state = st
	e.recordEmittedEdge(id, succ)
	e.emitSuccessorOpt(succ, indent, depth, false)
	e.state = saved
	return true
}

// shortCircuitResult holds the folded compound condition and per-arm entry
// states after collapsing pure single-predecessor `&&` / `||` branch chains.
type shortCircuitResult struct {
	cond      Condition
	takenID   int
	fallID    int
	takenSt   *LiftState
	fallSt    *LiftState
	lastBlock int // block owning the outgoing edges to takenID/fallID
}

// tryFoldShortCircuit collapses pure single-predecessor condition blocks into
// compound `&&` / `||` conditions while preserving exact per-arm LiftStates
// and recording all consumed blocks and CFG edges for VerifyCFG.
func (e *emitter) tryFoldShortCircuit(blk *Block, c Condition, takenID, fallID int, baseState *LiftState) shortCircuitResult {
	res := shortCircuitResult{
		cond:      c,
		takenID:   takenID,
		fallID:    fallID,
		takenSt:   baseState.Clone(),
		fallSt:    baseState.Clone(),
		lastBlock: blk.ID,
	}
	if c.PosExpr == nil || c.NegExpr == nil || strings.Contains(c.Pos, "/*") || strings.Contains(c.Neg, "/*") {
		return res
	}
	boolVT := ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true}
	rootTry := e.blockTryIndex(blk.ID)

	canAbsorb := func(id int) bool {
		if id < 0 || id >= len(e.fir.Blocks) || id == blk.ID {
			return false
		}
		if e.emittedAnywhere[id] || e.active[id] || e.visits[id] > 0 {
			return false
		}
		if _, sf := e.findStopFrame(id); sf != nil {
			return false
		}
		if al := e.topLoop(); al != nil && (!al.loop.Body[id] || id == al.breakTarget) {
			return false
		}
		nb := &e.fir.Blocks[id]
		if len(nb.Preds) != 1 || !endsInTwoWayBranch(nb) {
			return false
		}
		if e.loopTree != nil && e.loopTree.LoopAtHeader(id) != nil {
			return false
		}
		if e.blockTryIndex(id) != rootTry || !e.inCurrentTryCatchScope(id) {
			return false
		}
		if _, isIdiom := e.idioms[id]; isIdiom {
			return false
		}
		if e.fir.SwitchDispatches[id] != nil {
			return false
		}
		if e.handlerBlocks != nil && e.handlerBlocks[id] {
			return false
		}
		for i := 0; i < len(nb.Instrs)-1; i++ {
			if !isPureDecisionInstr(e.fir, nb.Instrs[i]) {
				return false
			}
		}
		return true
	}

	phiStatesAgree := func(sharedTarget int, stA, stB *LiftState) bool {
		regs := e.joinPhis[sharedTarget]
		if len(regs) == 0 || stA == nil || stB == nil {
			return true
		}
		for _, r := range regs {
			if ir.Render(stA.lookupRegExpr(r)) != ir.Render(stB.lookupRegExpr(r)) {
				return false
			}
		}
		return true
	}

	evalNext := func(id int, inSt *LiftState) (Condition, int, int, *LiftState, bool) {
		nb := &e.fir.Blocks[id]
		st := inSt.Clone()
		walkSpill := 0
		if e.spillSeq != nil {
			walkSpill = *e.spillSeq
		}
		st.AttachSpillSink(&walkSpill)
		for i := 0; i < len(nb.Instrs)-1; i++ {
			ii := nb.Instrs[i]
			st.clearWrittenRegClasses(e.fir, ii)
			if ii.Op == OpLoadPool {
				applyLoadPoolState(e.fir, st, ii, e.pool)
			} else if ii.Op == OpOther {
				ApplyOther(e.fir, st, ii)
			}
			if len(st.TakeSpills()) > 0 {
				return Condition{}, -1, -1, nil, false
			}
		}
		saved := e.state
		e.state = st
		cc, ok := e.buildCondition(nb.Instrs[len(nb.Instrs)-1])
		e.state = saved
		if !ok || cc.PosExpr == nil || cc.NegExpr == nil {
			return Condition{}, -1, -1, nil, false
		}
		if strings.Contains(cc.Pos, "/*") || strings.Contains(cc.Neg, "/*") {
			return Condition{}, -1, -1, nil, false
		}
		if sdk.IsStackOverflowCond(cc.Pos) || sdk.IsWriteBarrierCond(cc.Pos) {
			return Condition{}, -1, -1, nil, false
		}
		nt, nf := branchTargets(nb)
		if nt < 0 || nf < 0 {
			return Condition{}, -1, -1, nil, false
		}
		return cc, nt, nf, st, true
	}

	const maxTerms = 8
	for step := 0; step < maxTerms; step++ {
		// Try `&&` folding on res.takenID:
		//   if (A) { if (B) goto T2 else goto F } else goto F  ==>  if (A && B) goto T2 else goto F
		//   if (A) { if (B) goto F else goto F2 } else goto F  ==>  if (A && !B) goto F2 else goto F
		if canAbsorb(res.takenID) && res.takenID != res.fallID {
			cand := res.takenID
			cc, nt, nf, nextSt, ok := evalNext(cand, res.takenSt)
			if ok && (nf == res.fallID || nt == res.fallID) && phiStatesAgree(res.fallID, res.fallSt, nextSt) {
				var rhsPos, rhsNeg ir.Expr
				var newTaken int
				if nf == res.fallID {
					rhsPos, rhsNeg, newTaken = cc.PosExpr, cc.NegExpr, nt
				} else {
					rhsPos, rhsNeg, newTaken = cc.NegExpr, cc.PosExpr, nf
				}
				e.visits[cand]++
				e.emittedAnywhere[cand] = true
				e.recordEmittedEdge(res.lastBlock, cand)
				e.recordEmittedEdge(res.lastBlock, res.fallID)
				e.recordEmittedEdge(cand, nt)
				e.recordEmittedEdge(cand, nf)
				posExpr := &ir.Binary{Op: ir.BinLogAnd, L: res.cond.PosExpr, R: rhsPos, ValType: boolVT}
				negExpr := &ir.Binary{Op: ir.BinLogOr, L: res.cond.NegExpr, R: rhsNeg, ValType: boolVT}
				res.cond = condFromIR(ir.PlainCond(posExpr, negExpr))
				res.takenID = newTaken
				res.takenSt = nextSt
				res.fallSt = res.fallSt.MergeJoin(res.fallSt, nextSt)
				res.lastBlock = cand
				continue
			}
		}

		// Try `||` folding on res.fallID:
		//   if (A) goto T else { if (B) goto T else goto F2 }  ==>  if (A || B) goto T else goto F2
		//   if (A) goto T else { if (B) goto F2 else goto T }  ==>  if (A || !B) goto T else goto F2
		if canAbsorb(res.fallID) && res.fallID != res.takenID {
			cand := res.fallID
			cc, nt, nf, nextSt, ok := evalNext(cand, res.fallSt)
			if ok && (nt == res.takenID || nf == res.takenID) && phiStatesAgree(res.takenID, res.takenSt, nextSt) {
				var rhsPos, rhsNeg ir.Expr
				var newFall int
				if nt == res.takenID {
					rhsPos, rhsNeg, newFall = cc.PosExpr, cc.NegExpr, nf
				} else {
					rhsPos, rhsNeg, newFall = cc.NegExpr, cc.PosExpr, nt
				}
				e.visits[cand]++
				e.emittedAnywhere[cand] = true
				e.recordEmittedEdge(res.lastBlock, cand)
				e.recordEmittedEdge(res.lastBlock, res.takenID)
				e.recordEmittedEdge(cand, nt)
				e.recordEmittedEdge(cand, nf)
				posExpr := &ir.Binary{Op: ir.BinLogOr, L: res.cond.PosExpr, R: rhsPos, ValType: boolVT}
				negExpr := &ir.Binary{Op: ir.BinLogAnd, L: res.cond.NegExpr, R: rhsNeg, ValType: boolVT}
				res.cond = condFromIR(ir.PlainCond(posExpr, negExpr))
				res.fallID = newFall
				res.takenSt = res.takenSt.MergeJoin(res.takenSt, nextSt)
				res.fallSt = nextSt
				res.lastBlock = cand
				continue
			}
		}
		break
	}
	return res
}

// emitStructuredBranch structures a two-way conditional branch using post-
// dominator stop boundaries, short-circuit `&&`/`||` folding, one-sided `if`,
// and guard-clause flattening so join blocks emit once after the `if/else`.
func (e *emitter) emitStructuredBranch(blk *Block, ins Instr, indent, depth int) {
	c, ok := e.buildCondition(ins)
	var takenID, fallID = -1, -1
	for _, s := range blk.Succs {
		switch s.Cond {
		case "T":
			takenID = s.BlockID
		case "F":
			fallID = s.BlockID
		}
	}
	if p, isIdiom := e.idioms[blk.ID]; isIdiom {
		if p.reg != "" {
			e.state.setRegFull(p.reg, idiomValue(e.fir, e.state, p))
		}
		e.markElidedSlowPath(takenID, fallID, p.fast)
		for _, s := range p.skip {
			if e.elidedSlowPaths != nil {
				e.elidedSlowPaths[s] = true
			}
			for _, succ := range e.fir.Blocks[s].Succs {
				e.recordEmittedEdge(s, succ.BlockID)
			}
		}
		e.emitContinuation(p.fast, indent, depth)
		return
	}

	cond := c.Pos
	if !ok {
		e.stats.PlaceholderIfs++
		cond = "/* cond */"
	}

	if sdk.IsStackOverflowCond(cond) {
		normalID := fallID
		if strings.Contains(cond, ">") || strings.Contains(cond, "!=") {
			normalID = takenID
		}
		if normalID < 0 {
			normalID = fallID
			if normalID < 0 {
				normalID = takenID
			}
		}
		if normalID >= 0 {
			e.markElidedSlowPath(takenID, fallID, normalID)
			e.emitContinuation(normalID, indent, depth)
			return
		}
	}

	if sdk.IsWriteBarrierCond(cond) {
		normalID := -1
		takenSlow := takenID >= 0 && e.isRuntimeSlowPathBlock(takenID)
		fallSlow := fallID >= 0 && e.isRuntimeSlowPathBlock(fallID)
		switch {
		case takenSlow && !fallSlow && fallID >= 0:
			normalID = fallID
		case fallSlow && !takenSlow && takenID >= 0:
			normalID = takenID
		case strings.Contains(cond, "!= 0") && fallID >= 0:
			normalID = fallID
		case takenID >= 0:
			normalID = takenID
		default:
			normalID = fallID
		}
		if normalID >= 0 {
			e.markElidedSlowPath(takenID, fallID, normalID)
			e.emitContinuation(normalID, indent, depth)
			return
		}
	}

	// Reconstruct jump-table / binary-search / linear-scan switches first.
	if ok && e.tryEmitComparisonSwitch(blk, ins, indent, depth) {
		return
	}

	// Latch of an active do-while loop: when no conflicting back-edge phi moves
	// prevent it, record the loop continuation condition and close the latch.
	if al := e.topLoop(); al != nil && al.isDoWhile && blk.ID == al.doLatch && ok {
		var stayCond string
		var stayExpr ir.Expr
		var exitTarget int
		if takenID == al.header && fallID == al.breakTarget {
			stayCond = c.Pos
			stayExpr = c.PosExpr
			exitTarget = fallID
		} else if fallID == al.header && takenID == al.breakTarget {
			stayCond = c.Neg
			stayExpr = c.NegExpr
			exitTarget = takenID
		}
		if stayCond != "" && !e.hasEdgeMoves(exitTarget, e.state) && e.canEmitDoWhileHeaderMoves(al.header, stayExpr, e.state) {
			e.emitEdgeMoves(al.header, indent)
			e.recordEmittedEdge(blk.ID, takenID)
			e.recordEmittedEdge(blk.ID, fallID)
			al.doCond = stayCond
			al.exitReached = true
			mergeLiftStateInto(&al.exitState, e.state)
			return
		}
	}

	// Fold pure single-predecessor short-circuit `&&` / `||` chains.
	savedState := e.state
	arm1State := savedState.Clone()
	arm2State := savedState.Clone()
	edgeFrom := blk.ID
	if ok {
		sc := e.tryFoldShortCircuit(blk, c, takenID, fallID, savedState)
		c = sc.cond
		cond = c.Pos
		takenID, fallID = sc.takenID, sc.fallID
		arm1State, arm2State = sc.takenSt, sc.fallSt
		edgeFrom = sc.lastBlock
	}

	firstID, secondID := takenID, fallID
	posCond := cond
	negCond := c.Neg
	if !ok {
		negCond = "!(/* cond */)"
	}
	if ok && c.PreferNeg {
		posCond, negCond = c.Neg, c.Pos
		firstID, secondID = fallID, takenID
		arm1State, arm2State = arm2State, arm1State
	}

	// Find post-dominator merge stop boundary for this branch.
	topStop := e.topStopTarget()
	merge := -1
	if e.lcfg != nil {
		merge = e.lcfg.findBranchMerge(blk.ID, firstID, secondID, topStop, func(m int) bool {
			return e.allowedMergeBlock(blk.ID, m)
		})
	}
	ownMerge := merge >= 0 && merge != topStop

	// Record outgoing branch edges from the owning decision block.
	if edgeFrom != blk.ID {
		// tryFoldShortCircuit already recorded all edges up through edgeFrom.
		e.recordEmittedEdge(edgeFrom, firstID)
		e.recordEmittedEdge(edgeFrom, secondID)
	} else {
		e.recordEmittedEdge(blk.ID, firstID)
		e.recordEmittedEdge(blk.ID, secondID)
	}

	// Case 1: One-sided `if` (one arm goes directly to merge with no phi edge moves).
	if merge >= 0 && secondID == merge && !e.hasEdgeMoves(merge, arm2State) {
		var frame *stopFrame
		if ownMerge {
			frame = e.pushStop(merge)
		} else {
			frame = e.topStop()
		}
		mergeLiftStateInto(&frame.state, arm2State)
		frame.reached = true

		e.emit(indent, "if (%s) {", posCond)
		e.state = arm1State
		e.state.AttachSpillSink(e.spillSeq)
		e.emitSuccessorOpt(firstID, indent+1, depth, false)
		e.emit(indent, "}")

		if ownMerge {
			e.popStop()
			e.emitOwnedMerge(merge, frame, indent, depth)
		} else {
			e.state = savedState.MergeJoin(e.state, arm2State)
		}
		return
	}
	if merge >= 0 && firstID == merge && !e.hasEdgeMoves(merge, arm1State) && ok && negCond != "" && !c.PreferNeg {
		var frame *stopFrame
		if ownMerge {
			frame = e.pushStop(merge)
		} else {
			frame = e.topStop()
		}
		mergeLiftStateInto(&frame.state, arm1State)
		frame.reached = true

		e.emit(indent, "if (%s) {", negCond)
		e.state = arm2State
		e.state.AttachSpillSink(e.spillSeq)
		e.emitSuccessorOpt(secondID, indent+1, depth, false)
		e.emit(indent, "}")

		if ownMerge {
			e.popStop()
			e.emitOwnedMerge(merge, frame, indent, depth)
		} else {
			e.state = savedState.MergeJoin(arm1State, e.state)
		}
		return
	}

	// Case 2: Guard clause / early-exit flattening when there is no common merge
	// (`if (cond) { return/break/continue; } <continuation>` without `else`).
	if merge < 0 {
		t1 := e.isTerminatingTarget(firstID)
		t2 := e.isTerminatingTarget(secondID)
		if t1 && !t2 {
			e.emit(indent, "if (%s) {", posCond)
			e.state = arm1State
			e.state.AttachSpillSink(e.spillSeq)
			e.emitSuccessorOpt(firstID, indent+1, depth, false)
			e.emit(indent, "}")
			e.state = arm2State
			e.state.AttachSpillSink(e.spillSeq)
			e.emitSuccessorOpt(secondID, indent, depth-1, false)
			return
		}
		if t2 && !t1 && ok && negCond != "" && !c.PreferNeg {
			e.emit(indent, "if (%s) {", negCond)
			e.state = arm2State
			e.state.AttachSpillSink(e.spillSeq)
			e.emitSuccessorOpt(secondID, indent+1, depth, false)
			e.emit(indent, "}")
			e.state = arm1State
			e.state.AttachSpillSink(e.spillSeq)
			e.emitSuccessorOpt(firstID, indent, depth-1, false)
			return
		}
	}

	// Case 3: Structured `if/else`, bounded by merge stop frame if present.
	var frame *stopFrame
	if ownMerge {
		frame = e.pushStop(merge)
	}

	e.emit(indent, "if (%s) {", posCond)
	e.state = arm1State
	e.state.AttachSpillSink(e.spillSeq)
	e.emitSuccessorOpt(firstID, indent+1, depth, false)
	takenOut := e.state

	e.emit(indent, "} else {")
	e.state = arm2State
	e.state.AttachSpillSink(e.spillSeq)
	e.emitSuccessorOpt(secondID, indent+1, depth, false)
	fallOut := e.state
	e.emit(indent, "}")

	if ownMerge {
		e.popStop()
		e.emitOwnedMerge(merge, frame, indent, depth)
		return
	}
	e.state = savedState.MergeJoin(takenOut, fallOut)
}

func (e *emitter) emitOwnedMerge(merge int, frame *stopFrame, indent, depth int) {
	if merge < 0 || merge >= len(e.fir.Blocks) {
		return
	}
	if e.emittedAnywhere[merge] || e.active[merge] || e.visits[merge] > 0 {
		return
	}
	if frame != nil && frame.state != nil {
		st := frame.state.Clone()
		st.AttachSpillSink(e.spillSeq)
		e.state = st
	}
	// Continuation at the same indent level does not increase nesting depth.
	e.emitBlock(merge, indent, depth)
}

// allInTry reports whether every block in body belongs to targetTry (or a try
// nested inside targetTry).
func (e *emitter) allInTry(body map[int]bool, targetTry int) bool {
	for b := range body {
		if !e.isBlockInsideTry(b, targetTry) {
			return false
		}
	}
	return true
}

// emitStructuredLoop emits a natural loop as `while (cond)`, `do { ... } while (cond);`,
// or `while (true)`, managing break/continue targets and emitting PrimaryExit
// linearly after closing the loop.
func (e *emitter) emitStructuredLoop(lp *NaturalLoop, indent, depth int) {
	header := lp.Header
	breakTarget := lp.PrimaryExit
	outerLoop := e.topLoop()

	// Validate breakTarget stays inside current try/catch scope.
	if breakTarget >= 0 && !e.inCurrentTryCatchScope(breakTarget) {
		breakTarget = -1
	}

	_, breakStop := e.findStopFrame(breakTarget)
	ownExit := breakTarget >= 0 &&
		!e.emittedAnywhere[breakTarget] &&
		!e.active[breakTarget] &&
		e.visits[breakTarget] == 0 &&
		(e.handlerBlocks == nil || !e.handlerBlocks[breakTarget]) &&
		breakStop == nil &&
		(outerLoop == nil || outerLoop.loop.Body[breakTarget])

	al := &activeLoop{
		loop:        lp,
		header:      header,
		breakTarget: breakTarget,
		label:       fmt.Sprintf("loop_%d", header),
	}

	// Check if this loop qualifies as a clean header-tested `while (cond)` loop:
	// header has only pure condition-building instructions before a two-way branch
	// where one arm exits to breakTarget (with no phi edge moves on exit) and the
	// other enters the loop body.
	if stayCond, bodyArm, exitArm, headerState, ok := e.tryHeaderWhile(lp, breakTarget); ok {
		e.visits[header]++
		e.emittedAnywhere[header] = true
		e.active[header] = true
		e.recordEmittedEdge(header, bodyArm)
		e.recordEmittedEdge(header, exitArm)

		e.emit(indent, "block_%d:;", header)
		al.labelLineIdx = len(e.lines)
		e.emit(indent, "while (%s) {", stayCond)
		e.loopStack = append(e.loopStack, al)
		e.pushStop(-1)

		al.exitReached = true
		mergeLiftStateInto(&al.exitState, headerState)

		e.state = headerState.Clone()
		e.state.AttachSpillSink(e.spillSeq)
		prevBlock := e.currentBlock
		e.currentBlock = header
		if bodyArm != header {
			e.emitSuccessorOpt(bodyArm, indent+1, depth+1, false)
		} else {
			e.emitEdgeMoves(header, indent+1)
		}
		e.currentBlock = prevBlock

		e.stripTrailingContinue(indent + 1)
		e.popStop()
		e.loopStack = e.loopStack[:len(e.loopStack)-1]
		delete(e.active, header)

		if al.labelUsed {
			e.lines[al.labelLineIdx] = indentStr(indent) + al.label + ": " + strings.TrimSpace(e.lines[al.labelLineIdx])
		}
		e.emit(indent, "}")
		e.emitAfterLoop(al, ownExit, indent, depth)
		return
	}

	// Check if this loop qualifies as a clean latch-tested `do { ... } while (cond);`
	// loop: single latch != header ending in a two-way branch to (header, breakTarget),
	// and header itself does not exit the loop.
	if len(lp.Latches) == 1 && breakTarget >= 0 {
		latch := lp.Latches[0]
		if latch != header && e.isDoWhileCandidate(lp, latch, breakTarget) {
			al.isDoWhile = true
			al.doLatch = latch
			al.labelLineIdx = len(e.lines)
			e.emit(indent, "do {")
			e.loopStack = append(e.loopStack, al)
			e.pushStop(-1)

			e.emitBlock(header, indent+1, depth+1)

			e.stripTrailingContinue(indent + 1)
			e.popStop()
			e.loopStack = e.loopStack[:len(e.loopStack)-1]

			if al.labelUsed {
				e.lines[al.labelLineIdx] = indentStr(indent) + al.label + ": " + strings.TrimSpace(e.lines[al.labelLineIdx])
			}
			if al.doCond != "" {
				e.emit(indent, "} while (%s);", al.doCond)
			} else {
				// Fallback if latch could not elide phi moves cleanly.
				e.lines[al.labelLineIdx] = strings.Replace(e.lines[al.labelLineIdx], "do {", "while (true) {", 1)
				e.emit(indent, "}")
			}
			e.emitAfterLoop(al, ownExit, indent, depth)
			return
		}
	}

	// General structured loop: `while (true) { <header body> }`.
	al.labelLineIdx = len(e.lines)
	e.emit(indent, "while (true) {")
	e.loopStack = append(e.loopStack, al)
	e.pushStop(-1)

	e.emitBlock(header, indent+1, depth+1)

	e.stripTrailingContinue(indent + 1)
	e.popStop()
	e.loopStack = e.loopStack[:len(e.loopStack)-1]

	if al.labelUsed {
		e.lines[al.labelLineIdx] = indentStr(indent) + al.label + ": " + strings.TrimSpace(e.lines[al.labelLineIdx])
	}
	e.emit(indent, "}")
	e.emitAfterLoop(al, ownExit, indent, depth)
}

func (e *emitter) emitAfterLoop(al *activeLoop, ownExit bool, indent, depth int) {
	exitID := al.breakTarget
	if exitID < 0 || !al.exitReached {
		return
	}
	if al.exitState != nil {
		st := al.exitState.Clone()
		st.AttachSpillSink(e.spillSeq)
		e.state = st
	}
	if e.curTryRegion != 0 && !e.isBlockInsideTry(exitID, e.curTryRegion-1) {
		e.recordTryExit(exitID, e.state)
		e.emit(indent, "goto block_%d;", exitID)
		return
	}
	if e.catchStopBlocks != nil {
		if owner := e.catchStopBlocks[exitID]; owner != nil {
			owner.mergeState(exitID, e.state)
			e.emit(indent, "goto block_%d;", exitID)
			return
		}
	}
	for i := len(e.loopStack) - 1; i >= 0; i-- {
		outer := e.loopStack[i]
		if exitID == outer.header {
			if i == len(e.loopStack)-1 {
				e.emit(indent, "continue;")
			} else {
				outer.labelUsed = true
				e.emit(indent, "continue %s;", outer.label)
			}
			return
		}
		if outer.breakTarget >= 0 && exitID == outer.breakTarget {
			mergeLiftStateInto(&outer.exitState, al.exitState)
			outer.exitReached = true
			if i == len(e.loopStack)-1 && e.switchDepth == 0 {
				e.emit(indent, "break;")
			} else {
				outer.labelUsed = true
				e.emit(indent, "break %s;", outer.label)
			}
			return
		}
	}
	if idx, frame := e.findStopFrame(exitID); frame != nil {
		mergeLiftStateInto(&frame.state, al.exitState)
		frame.reached = true
		if idx < len(e.stopStack)-1 {
			e.emit(indent, "goto block_%d;", exitID)
		}
		return
	}
	if ownExit && !e.emittedAnywhere[exitID] && !e.active[exitID] && e.visits[exitID] == 0 {
		e.emitBlock(exitID, indent, depth)
		return
	}
	if e.emittedAnywhere[exitID] && e.isTinyTerminatorTail(exitID) {
		e.emitTinyTerminatorTail(exitID, indent, depth)
		return
	}
	e.emit(indent, "goto block_%d;", exitID)
}

func (e *emitter) stripTrailingContinue(indent int) {
	if len(e.lines) == 0 {
		return
	}
	want := indentStr(indent) + "continue;"
	if e.lines[len(e.lines)-1] == want {
		e.lines = e.lines[:len(e.lines)-1]
	}
}

func (e *emitter) isDoWhileCandidate(lp *NaturalLoop, latch, breakTarget int) bool {
	if latch < 0 || latch >= len(e.fir.Blocks) {
		return false
	}
	// Header must not directly exit the loop.
	for _, s := range e.lcfg.succs[lp.Header] {
		if !lp.Body[s] {
			return false
		}
	}
	lb := &e.fir.Blocks[latch]
	if !endsInTwoWayBranch(lb) {
		return false
	}
	if _, isIdiom := e.idioms[latch]; isIdiom {
		return false
	}
	tID, fID := branchTargets(lb)
	return (tID == lp.Header && fID == breakTarget) || (fID == lp.Header && tID == breakTarget)
}

// canEmitDoWhileHeaderMoves reports whether emitting header's back-edge phi
// updates unconditionally at the bottom of a `do { ... } while (stayExpr);`
// loop is sound: no overwritten header phi variable may appear in stayExpr or
// in any live expression of st.Regs (which flows to the loop exit).
func (e *emitter) canEmitDoWhileHeaderMoves(header int, stayExpr ir.Expr, st *LiftState) bool {
	regs := e.joinPhis[header]
	if len(regs) == 0 || st == nil {
		return true
	}
	for _, r := range regs {
		name := joinPhiName(header, r)
		val := st.lookupRegExpr(r)
		if v, ok := val.(*ir.Var); ok && v.Name == name {
			continue
		}
		if stayExpr != nil && ir.ReferencesVar(stayExpr, name) {
			return false
		}
		for _, expr := range st.Regs {
			if expr != nil && ir.ReferencesVar(expr, name) {
				return false
			}
		}
	}
	return true
}

// tryHeaderWhile checks whether loop header is a pure condition-testing block
// that branches between the loop body and breakTarget (with no side effects,
// no emitted lines, and no exit-edge phi moves).
func (e *emitter) tryHeaderWhile(lp *NaturalLoop, breakTarget int) (stayCond string, bodyArm, exitArm int, outState *LiftState, ok bool) {
	if breakTarget < 0 {
		return "", -1, -1, nil, false
	}
	header := lp.Header
	blk := &e.fir.Blocks[header]
	if !endsInTwoWayBranch(blk) {
		return "", -1, -1, nil, false
	}
	if _, isIdiom := e.idioms[header]; isIdiom {
		return "", -1, -1, nil, false
	}
	if e.fir.SwitchDispatches[header] != nil {
		return "", -1, -1, nil, false
	}
	// Do not swallow inline-frame annotations or non-pure instructions.
	if len(e.fir.InlineFrames) > 0 {
		if frames := e.fir.InlineFrames[blk.StartVA]; len(frames) > 0 {
			return "", -1, -1, nil, false
		}
	}
	for i := 0; i < len(blk.Instrs)-1; i++ {
		if !isPureDecisionInstr(e.fir, blk.Instrs[i]) {
			return "", -1, -1, nil, false
		}
	}
	tID, fID := branchTargets(blk)
	if tID < 0 || fID < 0 {
		return "", -1, -1, nil, false
	}
	stayOnTrue := false
	if lp.Body[tID] && fID == breakTarget {
		bodyArm, exitArm, stayOnTrue = tID, fID, true
	} else if lp.Body[fID] && tID == breakTarget {
		bodyArm, exitArm, stayOnTrue = fID, tID, false
	} else {
		return "", -1, -1, nil, false
	}

	// Simulate header's join phis + fixpoint seeding + pure instructions on a clone.
	st := e.state.Clone()
	walkSpill := 0
	if e.spillSeq != nil {
		walkSpill = *e.spillSeq
	}
	st.AttachSpillSink(&walkSpill)
	saved := e.state
	e.state = st
	e.enterJoinBlock(header)
	e.seedFromFixpoint(header)
	for i := 0; i < len(blk.Instrs)-1; i++ {
		ii := blk.Instrs[i]
		e.state.clearWrittenRegClasses(e.fir, ii)
		if ii.Op == OpLoadPool {
			applyLoadPoolState(e.fir, e.state, ii, e.pool)
		} else if ii.Op == OpOther {
			ApplyOther(e.fir, e.state, ii)
		}
		if len(e.state.TakeSpills()) > 0 {
			e.state = saved
			return "", -1, -1, nil, false
		}
	}
	c, cok := e.buildCondition(blk.Instrs[len(blk.Instrs)-1])
	hasExitMoves := e.hasEdgeMoves(exitArm, e.state)
	e.state = saved
	if !cok || hasExitMoves {
		return "", -1, -1, nil, false
	}
	cond := c.Pos
	if !stayOnTrue {
		cond = c.Neg
	}
	if cond == "" || sdk.IsStackOverflowCond(cond) || sdk.IsWriteBarrierCond(cond) {
		return "", -1, -1, nil, false
	}
	return cond, bodyArm, exitArm, st, true
}

// isFallthroughBlockHeader reports whether a line opening `{` introduces a
// non-loop, non-switch clause (`if`, `else`, `try`, `catch`, `on`) whose
// closing `}` falls through to the statement after the full construct.
func isFallthroughBlockHeader(trimmed string) bool {
	return strings.HasPrefix(trimmed, "if ") ||
		strings.HasPrefix(trimmed, "if(") ||
		strings.HasPrefix(trimmed, "} else") ||
		strings.HasPrefix(trimmed, "try ") ||
		strings.HasPrefix(trimmed, "try{") ||
		strings.HasPrefix(trimmed, "} catch") ||
		strings.HasPrefix(trimmed, "} on ")
}

// stripTrailingLineComment removes a trailing `// ...` comment outside quotes
// and trims surrounding whitespace so lines like `} catch (e) { // unwind`
// still expose their trailing `{` to brace-structure matching.
func stripTrailingLineComment(s string) string {
	s = strings.TrimSpace(s)
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if (inSingle || inDouble) && ch == '\\' {
			escaped = true
			continue
		}
		if !inDouble && ch == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inSingle && ch == '"' {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && ch == '/' && i+1 < len(s) && s[i+1] == '/' {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

// stripRedundantFallthroughGotos removes `goto block_N;` when it is the final
// statement of a non-loop braced clause (`try`/`catch`/`on`/`if`/`else`) whose
// control flow falls straight through to `block_N:;`.
func stripRedundantFallthroughGotos(lines []string) []string {
	if len(lines) < 3 {
		return lines
	}
	// Classify each closing brace line via a brace stack so we NEVER strip a
	// `goto` at the end of a `while`/`for`/`do` loop (where falling through
	// repeats the loop instead of exiting to the statement after `}`).
	closeIsFallthrough := make([]bool, len(lines))
	var stack []bool
	for i, ln := range lines {
		t := stripTrailingLineComment(ln)
		if t == "" {
			continue
		}
		closes := strings.HasPrefix(t, "}")
		opens := strings.HasSuffix(t, "{")
		if closes && len(stack) > 0 {
			closeIsFallthrough[i] = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		}
		if opens {
			stack = append(stack, isFallthroughBlockHeader(t))
		}
	}

	nextExecAfter := func(idx int) int {
		for k := idx + 1; k < len(lines); k++ {
			tk := stripTrailingLineComment(lines[k])
			if tk == "" {
				continue
			}
			return k
		}
		return -1
	}

	// Given a closing brace at i with closeIsFallthrough[i] == true, find the
	// first non-closing executable statement reached by falling out of i.
	fallthroughTarget := func(i int) int {
		cur := i
		for cur >= 0 && cur < len(lines) {
			if !closeIsFallthrough[cur] {
				return -1
			}
			ind := leadingIndent(lines[cur])
			// Skip sibling `} else ... {` / `} catch ... {` / `} on ... {` chains
			// at the same indentation until the construct closes with bare `}`.
			j := cur
			for {
				tj := stripTrailingLineComment(lines[j])
				if tj == "}" {
					break
				}
				if !strings.HasSuffix(tj, "{") {
					return -1
				}
				k := j + 1
				for k < len(lines) {
					if leadingIndent(lines[k]) == ind && strings.HasPrefix(stripTrailingLineComment(lines[k]), "}") {
						break
					}
					k++
				}
				if k >= len(lines) {
					return -1
				}
				j = k
			}
			nxt := nextExecAfter(j)
			if nxt < 0 {
				return -1
			}
			nt := stripTrailingLineComment(lines[nxt])
			if strings.HasPrefix(nt, "}") {
				// Falling out of an outer `if`/`else`/`try`/`catch` clause continues.
				cur = nxt
				continue
			}
			return nxt
		}
		return -1
	}

	drop := make([]bool, len(lines))
	for i := 1; i < len(lines); i++ {
		if !closeIsFallthrough[i] {
			continue
		}
		nextIdx := fallthroughTarget(i)
		if nextIdx < 0 {
			continue
		}
		nextTrim := strings.TrimSpace(lines[nextIdx])
		if !strings.HasPrefix(nextTrim, "block_") || !strings.HasSuffix(nextTrim, ":;") {
			continue
		}
		targetLabel := strings.TrimSuffix(nextTrim, ":;")
		// Walk backward over blank/comment lines immediately preceding `}`.
		p := i - 1
		for p >= 0 {
			pt := strings.TrimSpace(lines[p])
			if pt == "" || strings.HasPrefix(pt, "//") {
				p--
				continue
			}
			break
		}
		if p >= 0 && strings.TrimSpace(lines[p]) == "goto "+targetLabel+";" &&
			leadingIndent(lines[p]) > leadingIndent(lines[i]) {
			drop[p] = true
		}
	}
	out := make([]string, 0, len(lines))
	for i, l := range lines {
		if !drop[i] {
			out = append(out, l)
		}
	}
	return out
}
