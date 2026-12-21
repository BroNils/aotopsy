package decompiler

import (
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
	"aotopsy/internal/strutil"
)

func identifyLoopHeaders(fir *FuncIR, idom []int) map[int]bool {
	headers := make(map[int]bool)
	for i := range fir.Blocks {
		blk := &fir.Blocks[i]
		for _, s := range blk.Succs {
			if s.BlockID < 0 || s.BlockID >= len(fir.Blocks) {
				continue
			}
			// A back edge is an edge into a block that DOMINATES its own
			// source: every path from the entry to i already passed through
			// s.BlockID, so following this edge re-enters it. See dom.go for
			// why the previous address-order test (target.StartVA <=
			// blk.StartVA) was not this, and what it swept in.
			if dominates(idom, s.BlockID, i) {
				headers[s.BlockID] = true
			}
		}
	}
	return headers
}

// emitOrphanBlocks emits every block the structured walk left out, in
// address order, after the main body.
//
// Two different things end up here, and they are not the same size:
//
//   - Blocks genuinely unreachable from the entry in the lifted CFG.
//     Measured over 1200 functions per sample: 2.0% of ARM64 blocks (5%
//     of functions) against 7.4% of x86_64 blocks (68% of functions),
//     most of them following an unconditional jump nothing else targets.
//   - Blocks that ARE reachable but that the walk declined to emit
//     because a path hit maxDepth or maxVisitCount. These are the larger
//     group. The walk left a `goto block_N;` behind, and dropUnusedLabels
//     then rewrote it to a comment because block_N was never emitted.
//
// Either way the instructions were in the binary and absent from the
// decompilation, with no output saying so -- the only trace was a CFG
// coverage number nothing printed. For a tool whose job is to show what a
// stripped binary contains, silently dropping code is the worst failure
// mode available, and unreachable code is frequently the exact thing an
// analyst is hunting for.
//
// Each orphan is walked with the ordinary emitBlock, so its own reachable
// successors come with it and the shared step budget still applies.
func (e *emitter) emitOrphanBlocks(indent int) {
	orphans := make([]int, 0)
	for i := range e.fir.Blocks {
		if e.visits[i] != 0 || len(e.fir.Blocks[i].Instrs) == 0 {
			continue
		}
		// Handler blocks never increment visits -- emitBlock returns
		// early for them because they were already emitted inside their
		// catch clause. They are in the output; re-emitting them here
		// would duplicate every catch body.
		if e.handlerBlocks != nil && e.handlerBlocks[i] {
			continue
		}
		// Blocks extracted to a `_block_N()` helper also never increment
		// visits in this emitter, but appendHelperFunctions emits their
		// body. Emitting them here too would print each one twice.
		if e.omittedSet != nil && e.omittedSet[i] {
			continue
		}
		// Runtime stack-overflow / write-barrier stub paths were elided on
		// purpose (see markElidedSlowPath); they are not lost code.
		if e.elidedSlowPaths[i] {
			continue
		}
		// The check that guards a runtime slow path may be in a block that is
		// emitted as a helper AFTER this scan, so its stub path is not marked
		// yet. A block that is nothing but a call to a write-barrier or
		// stack-overflow stub is never source code, whichever way it is reached.
		if e.isRuntimeSlowPathBlock(i) || e.isPaddingBlock(i) || e.idiomSkip[i] {
			if e.elidedSlowPaths != nil {
				e.elidedSlowPaths[i] = true
			}
			continue
		}
		orphans = append(orphans, i)
	}
	if len(orphans) == 0 {
		return
	}
	sort.Slice(orphans, func(a, b int) bool {
		return e.fir.Blocks[orphans[a]].StartVA < e.fir.Blocks[orphans[b]].StartVA
	})
	emitted := 0
	for _, id := range orphans {
		// An earlier orphan's walk may already have covered this one.
		if e.visits[id] != 0 {
			continue
		}
		if emitted == 0 {
			e.emit(indent, "// --- code omitted by the structured walk, shown verbatim ---")
		}
		emitted++
		if e.orphanBlocks == nil {
			e.orphanBlocks = make(map[int]bool)
		}
		e.orphanBlocks[id] = true
		e.emit(indent, "// orphan block %d @ 0x%x", id, e.fir.Blocks[id].StartVA)
		// A genuinely unreached block has no path state from the main walk. Do
		// not let it inherit a temporary, comparison, receiver class, or entry
		// argument merely because it is emitted afterwards. Keep only VM-pinned
		// register meanings and let the block/fixpoint establish everything else.
		savedState := e.state
		e.state = seedPinnedState(e.fir)
		e.state.Pool = e.pool
		e.state.AttachSpillSink(e.spillSeq)
		e.emitBlock(id, indent, 0)
		e.state = savedState
	}
	if emitted > 0 {
		e.stats.OrphanBlocks += emitted
	}
}

// emitBlock is the recursive CFG walker: flutterdec's emit_block, ported
// with the same depth-limit/visit-count/cycle-detection anti-explosion
// guards (simplified to a single flat visit budget rather than the Rust
// version's 3-tier 14/24/48 budget-by-block-shape scheme).
func (e *emitter) emitBlock(id, indent, depth int) {
	e.steps++
	if e.steps > e.maxSteps() {
		if !e.budgetHit {
			e.budgetHit = true
			e.emit(indent, "// analysis budget exceeded, remaining control flow omitted")
			e.stats.UnresolvedCF++
		}
		return
	}
	// Skip handler blocks at their natural CFG position — they were already
	// emitted inside the catch clause. This avoids showing the same code twice.
	if e.handlerBlocks != nil && e.handlerBlocks[id] {
		return
	}
	if depth >= maxDepth || e.active[id] || e.visits[id] >= maxVisitCount || id < 0 || id >= len(e.fir.Blocks) {
		e.emitOmittedPath(id, indent)
		return
	}

	// Real try/catch structuring (trycatch.go): when a loop header is also the
	// first block of an unopened try, wrap the try outside the loop if the entire
	// loop body is inside that try, or wrap the loop outside the try otherwise.
	if tidx, ok := e.blockTryRegion[id]; ok && e.curTryRegion != tidx+1 {
		if lp := e.loopTree.LoopAtHeader(id); lp != nil && !e.isLoopActive(id) && !e.allInTry(lp.Body, tidx) {
			e.emitStructuredLoop(lp, indent, depth)
			return
		}
		e.emitTryStructured(id, tidx, indent, depth)
		return
	}

	// Natural loop header: structure as `while (cond)`, `do { ... } while (cond);`,
	// or `while (true)` and emit PrimaryExit linearly after the loop closes.
	if lp := e.loopTree.LoopAtHeader(id); lp != nil && !e.isLoopActive(id) {
		e.emitStructuredLoop(lp, indent, depth)
		return
	}

	e.enterAndEmitBlockBody(id, indent, depth)
}

func (e *emitter) enterAndEmitBlockBody(id, indent, depth int) {
	e.active[id] = true
	e.visits[id]++
	prevBlock := e.currentBlock
	e.currentBlock = id
	defer delete(e.active, id)
	defer func() { e.currentBlock = prevBlock }()

	e.emitBlockBody(id, indent, depth)
}

// emitBlockBody emits one block's instructions and follows its fallthrough
// successor.
func (e *emitter) emitBlockBody(id, indent, depth int) {
	blk := &e.fir.Blocks[id]
	e.blockLineStart = len(e.lines)
	e.state.OutSlots = nil
	e.state.Pushed = nil
	e.state.ICSite = nil
	e.state.FreshAllocs = nil
	e.emit(indent, "block_%d:;", id)
	if e.emittedAnywhere != nil {
		e.emittedAnywhere[id] = true
	}
	e.annotateInlineFrames(blk.StartVA, indent)
	// A join reads its variables, whichever edge it was entered by (phi.go).
	e.enterJoinBlock(id)
	// Reaching-definition fixpoint: fill live-in registers the walk left
	// unknown but value-flow fixpoint proves consistent (see ssa.go).
	e.seedFromFixpoint(id)
	swStart := switchMachineryStart(e.fir, blk)
	for i, ins := range blk.Instrs {
		isLast := i == len(blk.Instrs)-1
		if !isLast && i >= swStart {
			continue
		}
		e.state.clearWrittenRegClasses(e.fir, ins)
		if e.state.ICSite != nil && instrWritesReg(ins, e.fir.ICDataReg) {
			e.state.ICSite = nil
		}
		switch ins.Op {
		case OpCall:
			e.dropAfterCall = callDrop(e.fir, blk.Instrs, i, e.state.Pushed, e.isStubCall(ins))
			e.callReturnsPair = callReturnsPair(e.fir, blk.Instrs, i)
			e.callNoReturn = (i+1 < len(blk.Instrs) && isTrapInstr(blk.Instrs[i+1])) || e.isNoReturnErrorStubCall(ins)
			e.emitCall(ins, indent)
			e.state.ICSite = nil
		case OpLoadPool:
			e.emitLoadPool(ins)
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
		case OpBranch:
			if isLast {
				e.emitStructuredBranch(blk, ins, indent, depth)
			} else {
				c, ok := e.buildCondition(ins)
				cond := c.Pos
				if !ok {
					cond = "/* cond */"
				}
				if sdk.IsStackOverflowCond(cond) || sdk.IsWriteBarrierCond(cond) {
					continue
				}
				var takenID = -1
				var fallID = -1
				for _, s := range blk.Succs {
					if s.Cond == "T" {
						takenID = s.BlockID
					} else if s.Cond == "F" || s.Cond == "" {
						fallID = s.BlockID
					}
				}
				canInlineTaken := takenID >= 0 && takenID < len(e.fir.Blocks) &&
					len(e.fir.Blocks[takenID].Preds) == 1 && e.visits[takenID] == 0 && e.inCurrentTryCatchScope(takenID)
				canInlineFall := fallID >= 0 && fallID < len(e.fir.Blocks) &&
					len(e.fir.Blocks[fallID].Preds) == 1 && e.visits[fallID] == 0 && e.inCurrentTryCatchScope(fallID)
				e.recordEmittedEdge(blk.ID, takenID)
				e.recordEmittedEdge(blk.ID, fallID)

				if canInlineTaken && canInlineFall {
					e.emit(indent, "if (%s) {", cond)
					e.emitBlock(takenID, indent+1, depth+1)
					e.emit(indent, "} else {")
					e.emitBlock(fallID, indent+1, depth+1)
					e.emit(indent, "}")
				} else if canInlineTaken {
					e.emit(indent, "if (%s) {", cond)
					e.emitBlock(takenID, indent+1, depth+1)
					e.emit(indent, "}")
					if fallID >= 0 {
						e.noteScopeExit(fallID, e.state)
						e.emitEdgeMoves(fallID, indent)
						e.emit(indent, "goto block_%d;", fallID)
					}
				} else if takenID >= 0 {
					e.emit(indent, "if (%s) {", cond)
					e.noteScopeExit(takenID, e.state)
					e.emitEdgeMoves(takenID, indent+1)
					e.emit(indent+1, "goto block_%d;", takenID)
					e.emit(indent, "}")
				} else {
					e.emit(indent, "// non-last branch (cond=%s %s)", ins.CondKind, ins.CondCode)
				}
				e.stats.NonLastBranch++
			}
		case OpJump:
			if isLast {
				e.emitJump(blk, ins, indent, depth)
			} else {
				if va, okVA := parseHexVA(ins.Target); okVA {
					if bid, okB := e.fir.BlockByVA(va); okB {
						e.emitEdgeMoves(bid, indent)
						e.emit(indent, "goto block_%d;", bid)
					} else {
						e.emit(indent, "// non-last jump to %s (no block at that VA)", ins.Target)
					}
				} else if len(blk.Succs) > 0 {
					e.emitEdgeMoves(blk.Succs[0].BlockID, indent)
					e.emit(indent, "goto block_%d;", blk.Succs[0].BlockID)
				} else {
					e.emit(indent, "// non-last jump to %s", ins.Target)
				}
				e.stats.NonLastBranch++
			}
		default:
			line, ok := ApplyOther(e.fir, e.state, ins)
			e.dropRestoredPushes()
			e.applyPairedPoolLoad(ins)
			e.drainSpills(indent)
			if ok && !sdk.IsWriteBarrierStmt(line) {
				e.emit(indent, "%s", line)
			}
		}
		e.drainSpills(indent)
	}

	if (len(blk.Instrs) == 0 || !isControlFlowOp(blk.Instrs[len(blk.Instrs)-1].Op)) && !e.isNoReturnBlock(blk.ID) {
		for _, s := range blk.Succs {
			if s.Cond == "" {
				e.emitContinuation(s.BlockID, indent, depth)
				return
			}
		}
	}
}

func (e *emitter) recordEmittedEdge(from, to int) {
	if from < 0 || from >= len(e.fir.Blocks) || to < 0 || to >= len(e.fir.Blocks) {
		return
	}
	if e.emittedEdges == nil {
		e.emittedEdges = make(map[uint64]bool)
	}
	key := uint64(uint32(from))<<32 | uint64(uint32(to))
	e.emittedEdges[key] = true
}

func (e *emitter) emitContinuation(id, indent, depth int) {
	e.emitSuccessor(id, indent, depth-1)
}

func (e *emitter) emitSuccessor(id, indent, depth int) {
	e.emitSuccessorOpt(id, indent, depth, true)
}

func (e *emitter) emitSuccessorOpt(id, indent, depth int, recordEdge bool) {
	if id < 0 || id >= len(e.fir.Blocks) {
		e.emit(indent, "// unresolved branch target")
		e.stats.UnresolvedCF++
		return
	}
	if recordEdge {
		e.recordEmittedEdge(e.currentBlock, id)
	}
	// 1. Active loop back-edge (`continue;` or labeled `continue loop_N;`).
	// Checked before try/catch boundaries because Dart allows structured
	// `continue`/`break` directly out of `try`/`catch` (finally is inlined by AOT).
	for i := len(e.loopStack) - 1; i >= 0; i-- {
		al := e.loopStack[i]
		if id == al.header {
			e.emitEdgeMoves(id, indent)
			if i == len(e.loopStack)-1 {
				e.emit(indent, "continue;")
			} else {
				al.labelUsed = true
				e.emit(indent, "continue %s;", al.label)
			}
			return
		}
	}

	// 2. Active loop exit (`break;` or labeled `break loop_N;`).
	for i := len(e.loopStack) - 1; i >= 0; i-- {
		al := e.loopStack[i]
		if al.breakTarget >= 0 && id == al.breakTarget {
			e.emitEdgeMoves(id, indent)
			mergeLiftStateInto(&al.exitState, e.state)
			al.exitReached = true
			if i == len(e.loopStack)-1 && e.switchDepth == 0 {
				e.emit(indent, "break;")
			} else {
				al.labelUsed = true
				e.emit(indent, "break %s;", al.label)
			}
			return
		}
	}

	// 3. Respect open try/catch boundaries before stop-frames or normal inlining.
	// A tiny pure `return` epilogue (no calls, cannot throw) is valid Dart
	// directly inside `try` or `catch` and avoids `goto block_N;` to a shared
	// post-try return block.
	if e.curTryRegion != 0 {
		want := e.curTryRegion - 1
		if !e.isBlockInsideTry(id, want) {
			if e.emittedAnywhere[id] && e.isTinyReturnTail(id) {
				e.emitTinyTerminatorTail(id, indent, depth)
				return
			}
			e.recordTryExit(id, e.state)
			e.emitEdgeMoves(id, indent)
			e.emit(indent, "goto block_%d;", id)
			return
		}
	}
	if e.catchStopBlocks != nil {
		if owner := e.catchStopBlocks[id]; owner != nil {
			if e.isTinyReturnTail(id) {
				e.emitTinyTerminatorTail(id, indent, depth)
				return
			}
			owner.mergeState(id, e.state)
			e.emitEdgeMoves(id, indent)
			e.emit(indent, "goto block_%d;", id)
			return
		}
	}

	// 4. Active stop-boundary (post-dominator merge of enclosing if/switch):
	// if id matches the TOP frame, fall through cleanly; if it matches a DEEPER
	// frame, merge state and emit `goto block_N;` so the outer owner still emits
	// id once after closing its braces (never stolen by an inner construct).
	if idx, f := e.findStopFrame(id); f != nil {
		if idx < len(e.stopStack)-1 && e.isTinyTerminatorTail(id) {
			e.emitTinyTerminatorTail(id, indent, depth)
			return
		}
		e.emitEdgeMoves(id, indent)
		mergeLiftStateInto(&f.state, e.state)
		f.reached = true
		if idx < len(e.stopStack)-1 {
			e.emit(indent, "goto block_%d;", id)
		}
		return
	}

	// 5. Already-active block (irreducible multi-entry cycle): emit honest goto.
	if e.active[id] {
		e.emitEdgeMoves(id, indent)
		e.emit(indent, "goto block_%d;", id)
		return
	}

	// 6. Already-emitted block: duplicate tiny terminating tails (return,
	// tail-jump, throw) or tiny pure bridges into topStop/loop targets in place
	// to avoid `goto block_N;`; otherwise emit an honest `goto block_N;`.
	if e.emittedAnywhere[id] {
		if e.isTinyTerminatorTail(id) {
			e.emitTinyTerminatorTail(id, indent, depth)
			return
		}
		if succ, ok := e.isTinyPureBridge(id); ok {
			if e.emitTinyPureBridge(id, succ, indent, depth) {
				return
			}
		}
		e.emitEdgeMoves(id, indent)
		e.emit(indent, "goto block_%d;", id)
		return
	}

	// 7. Unemitted block: check depth/visit budget, emit edge moves, and enter.
	if !e.canInline(id, depth) {
		e.emitOmittedPath(id, indent)
		return
	}
	e.emitEdgeMoves(id, indent)
	e.emitBlock(id, indent, depth+1)
}

func isControlFlowOp(op Op) bool {
	return op == OpBranch || op == OpJump || op == OpReturn
}

func (e *emitter) canInline(id, depth int) bool {
	return depth < maxDepth && !e.active[id] && e.visits[id] < maxVisitCount && id >= 0 && id < len(e.fir.Blocks)
}

func (e *emitter) emitOmittedPath(id, indent int) {
	if id < 0 || id >= len(e.fir.Blocks) {
		e.emit(indent, "// unresolved branch target")
		e.stats.UnresolvedCF++
		return
	}
	if !e.omittedSet[id] && len(e.omitted) >= maxHelpers {
		e.emit(indent, "// unresolved block_%d: helper budget exhausted", id)
		e.stats.UnresolvedCF++
		return
	}
	if !e.omittedSet[id] {
		e.omittedSet[id] = true
		e.omitted = append(e.omitted, id)
		if e.omittedStates == nil {
			e.omittedStates = map[int]*LiftState{}
		}
		e.omittedStates[id] = e.state.Clone()
	}
	args := make([]string, len(e.joinPhis[id]))
	for i, r := range e.joinPhis[id] {
		args[i] = e.state.lookupReg(r)
	}
	e.emit(indent, "return _block_%d(%s);", id, strings.Join(args, ", "))
}

// isPaddingBlock reports whether block i is unreachable alignment padding: no
// predecessor, and nothing but `int3` (0xCC, the x86-64 code-range fill) and
// `nop`s. A function's code range on x86-64 is padded to its alignment with 0xCC,
// so the tail after the final jump/ret decodes as a block of its own; it carries
// no code, so listing it as an orphan was noise (91% of the x64 orphans of the
// first 3000 functions of the 3.9.2 sample).
func (e *emitter) isPaddingBlock(i int) bool {
	if i < 0 || i >= len(e.fir.Blocks) {
		return false
	}
	blk := &e.fir.Blocks[i]
	if len(blk.Instrs) == 0 || len(blk.Preds) != 0 {
		return false
	}
	for _, ins := range blk.Instrs {
		s := strings.ToLower(strings.TrimSpace(ins.Src))
		if s != "int3" && s != "int 0x3" && !strings.HasPrefix(s, "nop") {
			return false
		}
	}
	return true
}

// isRuntimeSlowPathBlock reports whether block i only calls a GC write-barrier
// or stack-overflow stub (plus register moves and the jump back): the body of the
// slow path that BranchIf*/StoreBarrier skip in the common case. The callee is
// identified by its resolved symbol name, so a block that calls anything else, or
// has more than that one call, is not matched.
func (e *emitter) isRuntimeSlowPathBlock(i int) bool {
	if e.symbols == nil || i < 0 || i >= len(e.fir.Blocks) {
		return false
	}
	blk := &e.fir.Blocks[i]
	if len(blk.Instrs) == 0 || len(blk.Instrs) > 8 || len(blk.Succs) > 1 {
		return false
	}
	calls := 0
	thrLoaded := map[string]string{} // register -> Thread-cached stub it was just loaded with (ARM64 ldr+blr)
	for _, ins := range blk.Instrs {
		switch ins.Op {
		case OpCall:
			if !isSlowPathStubName(e.slowPathCalleeName(ins, thrLoaded)) {
				return false
			}
			calls++
		case OpOther:
			// `ldr x30, [THR, #off]` / `mov` of a Thread-cached stub entry point.
			s := strings.ToLower(strings.TrimSpace(ins.Src))
			if strings.HasPrefix(s, "ldr ") || strings.HasPrefix(s, "mov ") {
				if dst, src, ok := strings.Cut(s[4:], ","); ok {
					if name := e.thrStubAt(strings.TrimSpace(src)); name != "" {
						thrLoaded[strings.TrimSpace(dst)] = name
					}
				}
			}
		case OpJump:
		default:
			return false
		}
	}
	return calls == 1
}

// slowPathCalleeName names the callee of a call instruction from IR facts only:
// a direct target's symbol, a register loaded from a known Thread-cached stub
// slot, or an x86-64 `call [THR+disp]` memory operand.
func (e *emitter) slowPathCalleeName(ins Instr, thrLoaded map[string]string) string {
	if va, ok := parseHexVA(ins.Target); ok {
		if e.symbols == nil {
			return ""
		}
		if name, ok := e.symbols(va); ok {
			return name
		}
		return ""
	}
	if name, ok := thrLoaded[strings.ToLower(ins.Target)]; ok {
		return name
	}
	s := strings.ToLower(strings.TrimSpace(ins.Src))
	if strings.HasPrefix(s, "call ") {
		return e.thrStubAt(strings.TrimSpace(s[5:]))
	}
	return ""
}

// thrStubAt resolves a memory operand `[THR + disp]` to its Thread-cached stub
// name, or "".
func (e *emitter) thrStubAt(operand string) string {
	op := parseOperand(operand)
	if !op.isMem || !op.hasDisp || strings.ToLower(op.memBase) != e.fir.ThreadReg {
		return ""
	}
	name, _ := thrStubAtOffset(e.fir, op.memDisp)
	return name
}

// isSlowPathStubName reports whether a stub name is a GC write-barrier or
// stack-overflow slow path (symbol spellings and the snake_case Thread-table
// spellings).
func isSlowPathStubName(name string) bool {
	l := strings.ToLower(strings.ReplaceAll(name, "_", ""))
	return strings.Contains(l, "writebarrier") || strings.Contains(l, "stackoverflow")
}

// markElidedSlowPath records the successor of an elided stack-overflow or
// write-barrier check that is NOT the normal continuation, so the orphan scan
// does not list the runtime stub block as lost code.
func (e *emitter) markElidedSlowPath(takenID, fallID, normalID int) {
	if e.elidedSlowPaths == nil {
		return
	}
	for _, id := range []int{takenID, fallID} {
		if id >= 0 && id != normalID {
			e.elidedSlowPaths[id] = true
			// The edge exists in the CFG and was consciously dropped: record it
			// so CFG verification does not report it as a lost branch.
			e.recordEmittedEdge(e.currentBlock, id)
		}
	}
}

// isStackOverflowCond and isWriteBarrierCond/Stmt are now in internal/sdk —
// shared with disasm, typetrack, and signal. The SDK ground-truth comments
// moved with them.

// buildCondition renders a branch's condition against the live state, both as
// the exact taken condition and its exact negation.
func (e *emitter) buildCondition(ins Instr) (Condition, bool) {
	boolVT := ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true}
	intVT := ir.ValType{Repr: ir.ReprInt64, NonNull: true}
	switch ins.CondKind {
	case "cmp":
		c, ok := flagCondition(e.fir.CompressedPointers, e.state, ins.CondCode)
		if ok {
			c.Pos = annotateClassIDCondition(e.fir, e.state.Cmp.IsClassID, c.PosExpr, c.Pos)
			c.Neg = annotateClassIDCondition(e.fir, e.state.Cmp.IsClassID, c.NegExpr, c.Neg)
		}
		return c, ok
	case "eqz", "nez":
		v := e.state.lookupRegExpr(ins.CondReg)
		pos := &ir.Binary{Op: ir.BinEq, L: v, R: ir.IntConst(0), ValType: boolVT}
		neg := &ir.Binary{Op: ir.BinNe, L: v, R: ir.IntConst(0), ValType: boolVT}
		c := condFromIR(ir.PlainCond(pos, neg))
		if ins.CondKind == "nez" {
			c.Pos, c.Neg = c.Neg, c.Pos
			c.PosExpr, c.NegExpr = c.NegExpr, c.PosExpr
		}
		return c, true
	case "bittest0", "bittest1":
		if boolBit, ok := sdk.BoolValueBitPosition(e.fir.DartVersion); ok && ins.CondBit == boolBit && e.state.isBoolReg(ins.CondReg) {
			v := e.state.lookupRegExpr(canonReg(ins.CondReg))
			c := condFromIR(ir.PlainCond(v, ir.NegateBool(v)))
			if ins.CondKind == "bittest1" {
				c.Pos, c.Neg = c.Neg, c.Pos
				c.PosExpr, c.NegExpr = c.NegExpr, c.PosExpr
			}
			return c, true
		}
		v := e.state.lookupRegExpr(ins.CondReg)
		if vView, ok := gprView(ins.CondReg); ok && vView.shift == 0 && ins.CondBit >= 0 && ins.CondBit < int(vView.width) {
			v = e.state.lookupRegExpr(canonReg(ins.CondReg))
		}
		var pos, neg ir.Expr
		if ins.CondBit == 63 && cmpBitWidthFromOperand(ins.CondReg) == 64 {
			pos = &ir.Binary{Op: ir.BinGe, L: v, R: ir.IntConst(0), ValType: boolVT}
			neg = &ir.Binary{Op: ir.BinLt, L: v, R: ir.IntConst(0), ValType: boolVT}
		} else {
			shifted := &ir.Binary{Op: ir.BinShr, L: v, R: ir.IntConst(int64(ins.CondBit)), ValType: intVT}
			bit := &ir.Binary{Op: ir.BinBitAnd, L: shifted, R: ir.IntConst(1), ValType: intVT}
			pos = &ir.Binary{Op: ir.BinEq, L: bit, R: ir.IntConst(0), ValType: boolVT}
			neg = &ir.Binary{Op: ir.BinNe, L: bit, R: ir.IntConst(0), ValType: boolVT}
		}
		c := condFromIR(ir.PlainCond(pos, neg))
		if ins.CondKind == "bittest1" {
			c.Pos, c.Neg = c.Neg, c.Pos
			c.PosExpr, c.NegExpr = c.NegExpr, c.PosExpr
		}
		return c, true
	}
	return Condition{}, false
}

// emitJump resolves an unconditional direct jump to a known block
// (recurse/inline, or record a loop back-edge via "continue;" if the
// target is already on the active recursion stack) or, for an indirect
// jump / unresolved external target, emits a tail-call placeholder.
func (e *emitter) emitJump(blk *Block, ins Instr, indent, depth int) {
	// Jump-table switch wired into the CFG via FuncIR.AddSwitchDispatch (F-017).
	// Must run BEFORE the single-successor check below because AddSwitchDispatch
	// populates blk.Succs with the case targets.
	if sw := e.fir.SwitchDispatches[blk.ID]; sw != nil {
		e.emitJumpTableSwitch(blk.ID, blk, sw, ins, indent, depth, -1, nil, "", nil)
		return
	}
	var targetID = -1
	for _, s := range blk.Succs {
		targetID = s.BlockID
	}
	if targetID >= 0 {
		e.emitContinuation(targetID, indent, depth)
		return
	}
	// P6: Indirect branch (br xN / jmp [r14+off]) — not a wired jump-table dispatch.
	if ins.Target != "" && !strings.HasPrefix(ins.Target, "0x") {
		if stubName, ok := e.thrStubTarget(ins.Target); ok {
			role := sdk.ClassifyStubRole(e.fir.DartVersion, stubName)
			markSuspendableStubRole(e.fir, role)
			if e.emitAsyncReturnTailJump(role, indent) {
				return
			}
			e.emit(indent, "return %s(); // Thread-cached stub tail-jump", stubName)
			return
		}
		if codeName, ok := e.resolvePoolCodeCallTarget(ins.Target); ok {
			role := sdk.ClassifyStubRole(e.fir.DartVersion, codeName)
			markSuspendableStubRole(e.fir, role)
			if e.emitAsyncReturnTailJump(role, indent) {
				return
			}
			e.emit(indent, "return %s();", codeName)
			return
		}
		// Calling every unresolved indirect jump a "switch dispatch" was a
		// mislabel, and a load-bearing one: dart-3.7.0-sampleapp2-x64 has 45 jump
		// tables in the entire binary against 270 of these in 400 functions, so
		// the overwhelming majority are something else -- a tail call through a
		// register, most often. Naming the mechanism (an indirect jump) instead
		// of guessing the construct is what the tool can actually support.
		e.emit(indent, "// indirect jump via %s (target computed at runtime)", ins.Target)
		e.stats.UnresolvedCF++
		return
	}
	if ins.Target != "" {
		if va, ok := parseHexVA(ins.Target); ok {
			name := fmt.Sprintf("sub_%x", va)
			if e.symbols != nil {
				if sym, ok := e.symbols(va); ok && sym != "" {
					name = sym
				}
			}
			name = cleanCalleeName(name)
			role := sdk.ClassifyStubRole(e.fir.DartVersion, name)
			markSuspendableStubRole(e.fir, role)
			if e.emitAsyncReturnTailJump(role, indent) {
				return
			}
			// A tail call is a call: bound its arguments by the callee's
			// calling convention too. Its stack arguments are this function's
			// own incoming ones, which are not tracked as outgoing slots.
			args := e.callArgs(va, isStubLikeCallee(name), nil)
			if expr, okOp := formatCoreOperatorCall(name, args); okOp {
				e.emit(indent, "return %s;", expr)
				return
			}
			argsText := strings.Join(args, ", ")
			e.emit(indent, "return %s(%s);", name, argsText)
			return
		}
		e.emit(indent, "return tailCall_%s();", strutil.SanitizeDartIdent(ins.Target))
		return
	}
	e.emit(indent, "// unresolved jump target")
	e.stats.UnresolvedCF++
}
