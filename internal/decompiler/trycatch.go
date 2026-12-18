package decompiler

import (
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/decompiler/stmt"
)

// Try/catch recovery and typed `on T` clause reconstruction (F-018).
//
// SDK ground truth:
//   - StackFrame::FindExceptionHandler (stack_frame.cc:496-505 @3.9.2):
//     PcDescriptors is a point map from each throwing call's return-address PC
//     offset to the basic block's innermost `try_index`.
//   - CatchBlockEntryInstr::EmitNativeCode (il_arm64.cc / il_x64.cc @2.10..3.13):
//     enters with the thrown exception in kExceptionObjectReg (x0 / rax) and
//     stacktrace in kStackTraceObjectReg (x1 / rdx), and restores SP from FP.
//   - ExceptionHandlerList::FinalizeExceptionHandlers (code_descriptors.cc:124-156):
//     records `outer_try_index`, `needs_stacktrace`, `has_catch_all`,
//     `is_generated`, and (on Dart 2.10..2.12; emptied in PRODUCT from 2.13.0+
//     by precompiler.cc) `handled_types_data`.
//   - Typed `on T` clauses compile to a `classId(e)` equality or CID-range
//     decision ladder at the head of the CatchBlockEntry, followed by either a
//     bare `catch` block (`has_catch_all == true`) or a compiler-generated
//     `ReThrow()` (`has_catch_all == false`).

type tryInfo struct {
	TryIndex       int
	Handler        ExceptionHandlerEntry
	HandlerVA      uint64
	HandlerBlockID int
	OuterTryIndex  int
}

func (ti *tryInfo) catchClause() string {
	if ti.Handler.NeedsStacktrace {
		return "catch (e, st)"
	}
	return "catch (e)"
}

// tryExitFrame records blocks targeted by edges leaving an open try body so
// catch arms stop at those post-try joins and the try emits them cleanly once
// its catch clauses close (or forwards them to an enclosing try frame).
type tryExitFrame struct {
	exits  []int
	seen   map[int]bool
	states map[int]*LiftState
}

func (f *tryExitFrame) add(id int, st *LiftState) {
	if f == nil {
		return
	}
	if f.seen == nil {
		f.seen = make(map[int]bool)
	}
	if !f.seen[id] {
		f.seen[id] = true
		f.exits = append(f.exits, id)
	}
	f.mergeState(id, st)
}

func (f *tryExitFrame) mergeState(id int, st *LiftState) {
	if f == nil || st == nil {
		return
	}
	if f.states == nil {
		f.states = make(map[int]*LiftState)
	}
	prev := f.states[id]
	if prev == nil {
		f.states[id] = st.Clone()
		return
	}
	f.states[id] = prev.MergeJoin(prev, st)
}

func (e *emitter) recordTryExit(id int, st *LiftState) {
	if len(e.tryExitStack) == 0 {
		return
	}
	e.tryExitStack[len(e.tryExitStack)-1].add(id, st)
}

func (e *emitter) inCurrentTryCatchScope(id int) bool {
	if e.curTryRegion != 0 && !e.isBlockInsideTry(id, e.curTryRegion-1) {
		return false
	}
	if e.catchStopBlocks != nil && e.catchStopBlocks[id] != nil {
		return false
	}
	return true
}

func (e *emitter) noteScopeExit(id int, st *LiftState) {
	if e.curTryRegion != 0 && !e.isBlockInsideTry(id, e.curTryRegion-1) {
		e.recordTryExit(id, st)
	}
	if e.catchStopBlocks != nil {
		if owner := e.catchStopBlocks[id]; owner != nil {
			owner.mergeState(id, st)
		}
	}
}

func (e *emitter) buildTryInfos() {
	if len(e.fir.ExceptionHandlers) == 0 && len(e.fir.TryRegions) == 0 {
		return
	}
	e.tryInfos = make(map[int]*tryInfo)
	if len(e.fir.ExceptionHandlers) > 0 {
		for idx, h := range e.fir.ExceptionHandlers {
			hva := h.HandlerVA
			if hva == 0 && h.PCOffset >= 0 {
				hva = e.fir.EntryVA + uint64(h.PCOffset)
			}
			hid := -1
			if hva != 0 {
				if id, ok := e.fir.BlockByVA(hva); ok {
					hid = id
				}
			}
			outer := int(h.OuterTryIndex)
			if outer < 0 || outer >= len(e.fir.ExceptionHandlers) || outer == idx {
				outer = -1
			}
			e.tryInfos[idx] = &tryInfo{
				TryIndex:       idx,
				Handler:        h,
				HandlerVA:      hva,
				HandlerBlockID: hid,
				OuterTryIndex:  outer,
			}
		}
		return
	}
	// Synthetic FuncIR tests that populate TryRegions without ExceptionHandlers.
	for _, r := range e.fir.TryRegions {
		if _, exists := e.tryInfos[r.TryIndex]; exists {
			continue
		}
		hid := -1
		if r.HandlerVA != 0 {
			if id, ok := e.fir.BlockByVA(r.HandlerVA); ok {
				hid = id
			}
		}
		e.tryInfos[r.TryIndex] = &tryInfo{
			TryIndex:       r.TryIndex,
			Handler:        r.Handler,
			HandlerVA:      r.HandlerVA,
			HandlerBlockID: hid,
			OuterTryIndex:  -1,
		}
	}
}

func (e *emitter) tryNestingDepth(tryIdx int) int {
	d := 0
	seen := map[int]bool{tryIdx: true}
	cur := tryIdx
	for {
		ti := e.tryInfos[cur]
		if ti == nil || ti.OuterTryIndex < 0 || seen[ti.OuterTryIndex] {
			break
		}
		seen[ti.OuterTryIndex] = true
		d++
		cur = ti.OuterTryIndex
	}
	return d
}

// isInsideTry reports whether tryIdx is equal to or nested inside ancestorTry.
func (e *emitter) isTryEnclosedBy(tryIdx, ancestorTry int) bool {
	if ancestorTry < 0 {
		return true
	}
	if tryIdx < 0 {
		return false
	}
	seen := map[int]bool{}
	cur := tryIdx
	for cur >= 0 && !seen[cur] {
		if cur == ancestorTry {
			return true
		}
		seen[cur] = true
		ti := e.tryInfos[cur]
		if ti == nil {
			break
		}
		cur = ti.OuterTryIndex
	}
	return false
}

// isBlockInsideTry reports whether block id belongs to targetTry or any try
// nested inside targetTry.
func (e *emitter) isBlockInsideTry(id, targetTry int) bool {
	if targetTry < 0 {
		return true
	}
	got, ok := e.blockTryRegion[id]
	if !ok {
		return false
	}
	return e.isTryEnclosedBy(got, targetTry)
}

// commonEnclosingTry returns the deepest try index enclosing both a and b, or -1.
func (e *emitter) commonEnclosingTry(a, b int) int {
	if a < 0 || b < 0 {
		return -1
	}
	ancA := map[int]bool{}
	for cur := a; cur >= 0 && !ancA[cur]; {
		ancA[cur] = true
		ti := e.tryInfos[cur]
		if ti == nil {
			break
		}
		cur = ti.OuterTryIndex
	}
	seen := map[int]bool{}
	for cur := b; cur >= 0 && !seen[cur]; {
		if ancA[cur] {
			return cur
		}
		seen[cur] = true
		ti := e.tryInfos[cur]
		if ti == nil {
			break
		}
		cur = ti.OuterTryIndex
	}
	return -1
}

// buildBlockTryIndex maps each protected basic block to its innermost try index.
//
// When FuncIR.PcTryPoints is populated (real Dart AOT binaries), assignment
// follows StackFrame::FindExceptionHandler directly: each throwing call's
// return-address PcDescriptor proves its block's innermost try index, and
// non-throwing successor blocks whose predecessors all sit in that try (and
// which are not reachable from its catch handler) inherit it. Catch handler
// blocks are never pulled into their own try; they inherit OuterTryIndex.
//
// When PcTryPoints is absent (synthetic unit tests constructing TryRegions
// directly), assignment falls back to exact whole-block TryRegions containment.
func (e *emitter) buildBlockTryIndex() {
	e.buildTryInfos()
	if len(e.tryInfos) == 0 {
		return
	}
	e.blockTryRegion = make(map[int]int, len(e.fir.Blocks))

	type blockExtent struct {
		id         int
		start, end uint64
	}
	extents := make([]blockExtent, 0, len(e.fir.Blocks))
	for bi := range e.fir.Blocks {
		if len(e.fir.Blocks[bi].Instrs) == 0 {
			continue
		}
		extents = append(extents, blockExtent{id: bi, start: e.fir.Blocks[bi].StartVA})
	}
	sort.Slice(extents, func(i, j int) bool { return extents[i].start < extents[j].start })
	endByBlock := make(map[int]uint64, len(extents))
	for i := 0; i+1 < len(extents); i++ {
		extents[i].end = extents[i+1].start
		endByBlock[extents[i].id] = extents[i].end
	}

	if len(e.fir.PcTryPoints) == 0 {
		// Synthetic fallback: whole-block containment in TryRegions.
		for _, b := range extents {
			exact := b.end != 0 && b.end > b.start
			bestTry := -1
			var bestSize uint64
			bestDepth := -1
			for ri := range e.fir.TryRegions {
				r := &e.fir.TryRegions[ri]
				within := exact && b.start >= r.StartVA && b.end <= r.EndVA
				if !within && !e.onlyRuntimeCallSetupOutside(b.id, r) {
					continue
				}
				size := r.EndVA - r.StartVA
				depth := e.tryNestingDepth(r.TryIndex)
				if bestTry < 0 || size < bestSize || (size == bestSize && depth > bestDepth) {
					bestTry, bestSize, bestDepth = r.TryIndex, size, depth
				}
			}
			if bestTry >= 0 {
				e.blockTryRegion[b.id] = bestTry
			}
		}
		return
	}

	// Build exact return-PC -> deepest tryIndex map plus explicit untried PCs
	// (TryIndex == -1 from PcDescriptors) so backward propagation never pulls
	// an untried call block into a try region.
	tryByReturnVA := make(map[uint64]int, len(e.fir.PcTryPoints))
	untriedReturnVA := make(map[uint64]bool)
	for _, pt := range e.fir.PcTryPoints {
		if pt.TryIndex < 0 {
			untriedReturnVA[pt.ReturnVA] = true
			continue
		}
		if _, ok := e.tryInfos[pt.TryIndex]; !ok {
			continue
		}
		if prev, exists := tryByReturnVA[pt.ReturnVA]; !exists || e.tryNestingDepth(pt.TryIndex) > e.tryNestingDepth(prev) {
			tryByReturnVA[pt.ReturnVA] = pt.TryIndex
		}
	}
	for va := range tryByReturnVA {
		delete(untriedReturnVA, va)
	}

	// Identify every handler entry block.
	isHandlerEntry := make(map[int]bool, len(e.tryInfos))
	handlerBlockOf := make(map[int]int, len(e.tryInfos))
	for tidx, ti := range e.tryInfos {
		if ti.HandlerBlockID >= 0 {
			isHandlerEntry[ti.HandlerBlockID] = true
			handlerBlockOf[tidx] = ti.HandlerBlockID
		}
	}

	directTry := make(map[int]int)
	untriedBlock := make(map[int]bool)
	blockHasCall := make(map[int]bool, len(e.fir.Blocks))
	setDirect := func(bi, tidx int) {
		// A catch handler block for try #tidx is never inside try #tidx itself.
		if hid, ok := handlerBlockOf[tidx]; ok && hid == bi {
			return
		}
		if prev, exists := directTry[bi]; !exists || e.tryNestingDepth(tidx) > e.tryNestingDepth(prev) {
			directTry[bi] = tidx
		}
	}

	// Step 1: exact call-return PC lookup per basic block.
	for _, b := range extents {
		blk := &e.fir.Blocks[b.id]
		for i, ins := range blk.Instrs {
			if ins.Op != OpCall {
				continue
			}
			blockHasCall[b.id] = true
			if i+1 < len(blk.Instrs) {
				retVA := blk.Instrs[i+1].Addr
				if tidx, ok := tryByReturnVA[retVA]; ok {
					setDirect(b.id, tidx)
				} else if untriedReturnVA[retVA] {
					untriedBlock[b.id] = true
				}
			} else if b.end > 0 {
				if tidx, ok := tryByReturnVA[b.end]; ok {
					setDirect(b.id, tidx)
				} else if untriedReturnVA[b.end] {
					untriedBlock[b.id] = true
				}
			} else {
				// Final block in function has no following block StartVA: match
				// a descriptor landing immediately after the trailing call.
				for _, pt := range e.fir.PcTryPoints {
					if pt.ReturnVA > ins.Addr && pt.ReturnVA <= ins.Addr+16 {
						if pt.TryIndex < 0 {
							untriedBlock[b.id] = true
						} else if _, ok := e.tryInfos[pt.TryIndex]; ok {
							setDirect(b.id, pt.TryIndex)
						}
					}
				}
			}
		}
		// Also match any descriptor strictly inside (b.start, b.end) in case a
		// throwing instruction was lifted as OpOther.
		if b.end > b.start {
			for _, pt := range e.fir.PcTryPoints {
				if pt.ReturnVA > b.start && pt.ReturnVA < b.end {
					if pt.TryIndex < 0 {
						untriedBlock[b.id] = true
					} else if _, ok := e.tryInfos[pt.TryIndex]; ok {
						setDirect(b.id, pt.TryIndex)
					}
				}
			}
		}
	}

	// Step 2: compute blocks reachable from each try's catch handler so
	// propagation never pulls catch code or post-try joins back into the try.
	handlerReach := make(map[int]map[int]bool, len(handlerBlockOf))
	for tidx, hid := range handlerBlockOf {
		reach := map[int]bool{hid: true}
		queue := []int{hid}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, s := range e.fir.Blocks[cur].Succs {
				sid := s.BlockID
				if sid < 0 || sid >= len(e.fir.Blocks) || reach[sid] {
					continue
				}
				if dt, has := directTry[sid]; has && e.isTryEnclosedBy(dt, tidx) {
					continue
				}
				reach[sid] = true
				queue = append(queue, sid)
			}
		}
		handlerReach[tidx] = reach
	}

	// Step 3: seed directTry into blockTryRegion and assign handler entry
	// blocks to their enclosing OuterTryIndex (if any).
	for bi, tidx := range directTry {
		e.blockTryRegion[bi] = tidx
	}
	for _, ti := range e.tryInfos {
		if ti.HandlerBlockID >= 0 && ti.OuterTryIndex >= 0 {
			if _, has := e.blockTryRegion[ti.HandlerBlockID]; !has {
				e.blockTryRegion[ti.HandlerBlockID] = ti.OuterTryIndex
			}
		}
	}

	// Step 4: fixpoint propagation:
	//   (a) Forward: non-throwing blocks whose predecessors all lie in a common
	//       enclosing try (and not reachable from that try's handler).
	//   (b) Backward: call-free, non-untried, non-loop-header decision/setup
	//       blocks whose non-slowpath successors all lie in a common enclosing
	//       try (and not reachable from that try's handler). Prevents a try
	//       whose head is an `if`/`switch` split from opening on only one arm.
	for changed := true; changed; {
		changed = false
		for bi := range e.fir.Blocks {
			if _, has := e.blockTryRegion[bi]; has || isHandlerEntry[bi] {
				continue
			}
			// Forward propagation from predecessors.
			preds := e.fir.Blocks[bi].Preds
			if len(preds) > 0 && !untriedBlock[bi] {
				common := -1
				allIn := true
				for _, p := range preds {
					pt, ok := e.blockTryRegion[p]
					if !ok {
						allIn = false
						break
					}
					if common < 0 {
						common = pt
					} else {
						common = e.commonEnclosingTry(common, pt)
					}
					if common < 0 {
						allIn = false
						break
					}
				}
				if allIn && common >= 0 {
					for common >= 0 && handlerReach[common][bi] {
						ti := e.tryInfos[common]
						if ti == nil {
							common = -1
							break
						}
						common = ti.OuterTryIndex
					}
					if common >= 0 {
						e.blockTryRegion[bi] = common
						changed = true
						continue
					}
				}
			}

			// Backward propagation from non-slowpath successors for pure
			// decision/setup blocks.
			if untriedBlock[bi] || blockHasCall[bi] || e.loopHeaders[bi] ||
				e.isRuntimeSlowPathBlock(bi) || e.isPaddingBlock(bi) {
				continue
			}
			succs := e.fir.Blocks[bi].Succs
			if len(succs) == 0 {
				continue
			}
			common := -1
			allIn := true
			considered := 0
			for _, s := range succs {
				sid := s.BlockID
				if sid < 0 || sid >= len(e.fir.Blocks) {
					allIn = false
					break
				}
				if e.isRuntimeSlowPathBlock(sid) || e.isPaddingBlock(sid) || e.idiomSkip[sid] {
					continue
				}
				considered++
				st, ok := e.blockTryRegion[sid]
				if !ok {
					allIn = false
					break
				}
				if common < 0 {
					common = st
				} else {
					common = e.commonEnclosingTry(common, st)
				}
				if common < 0 {
					allIn = false
					break
				}
			}
			if !allIn || considered == 0 || common < 0 {
				continue
			}
			for common >= 0 && handlerReach[common][bi] {
				ti := e.tryInfos[common]
				if ti == nil {
					common = -1
					break
				}
				common = ti.OuterTryIndex
			}
			if common >= 0 {
				e.blockTryRegion[bi] = common
				changed = true
			}
		}
	}
}

// onlyRuntimeCallSetupOutside reports a block that ends in a runtime call the
// region protects, whose instructions outside the region are only that call's
// setup and the trap after it: the registers saved for it (pushes), the entry
// and argument-count loads, and BRK/int3.
func (e *emitter) onlyRuntimeCallSetupOutside(id int, r *TryRegionEntry) bool {
	blk := &e.fir.Blocks[id]
	s := newLiftState(e.fir.NullReg)
	called := false
	for i, ins := range blk.Instrs {
		switch {
		case ins.Op == OpCall:
			if i+1 >= len(blk.Instrs) || called {
				return false
			}
			ret := blk.Instrs[i+1].Addr
			if _, _, ok := runtimeEntryCall(e.fir, s, ins); !ok || ret < r.StartVA || ret >= r.EndVA {
				return false
			}
			called = true
		case called:
			if !isTrapInstr(ins) {
				return false
			}
		case ins.Op != OpOther || !e.isRuntimeCallSetup(ins):
			return false
		}
		if ins.Op == OpOther {
			ApplyOther(e.fir, s, ins)
		}
	}
	return called
}

// isRuntimeCallSetup: a push, or a write of the runtime entry, argument-count
// or call-target register from THR or an immediate.
func (e *emitter) isRuntimeCallSetup(ins Instr) bool {
	if op := classifyStackOp(e.fir, ins.Src); op.kind == stackPush {
		return true
	}
	mn, ops := instrText(ins)
	if len(ops) != 2 {
		return false
	}
	switch canonReg(ops[0]) {
	case canonReg(e.fir.RuntimeEntryReg), canonReg(e.fir.RuntimeArgcReg), canonReg(e.fir.LinkReg):
	default:
		return false
	}
	switch mn {
	case "ldr", "mov":
		if m := parseOperand(ops[1]); m.isMem {
			return strings.ToLower(m.memBase) == e.fir.ThreadReg
		}
		_, imm := parseImm(ops[1])
		return imm
	case "xor":
		return canonReg(ops[0]) == canonReg(ops[1])
	}
	return false
}

// emitTryStructured wraps block id in any unopened try blocks enclosing it
// (from outermost unopened ancestor down to blockTryRegion[id]), emits the try
// body, and emits each try's catch clauses on close.
func (e *emitter) emitTryStructured(id, targetTry, indent, depth int) {
	if e.tryOpened == nil {
		e.tryOpened = make(map[int]bool)
	}
	curOpen := e.curTryRegion - 1 // -1 when no try is open

	// Build chain of unopened tries from targetTry outward to curOpen.
	var chain []int
	seen := map[int]bool{}
	for cur := targetTry; cur >= 0 && cur != curOpen && !seen[cur]; {
		seen[cur] = true
		if e.tryOpened[cur] {
			break
		}
		chain = append(chain, cur)
		ti := e.tryInfos[cur]
		if ti == nil {
			break
		}
		cur = ti.OuterTryIndex
	}
	if len(chain) == 0 {
		// Target try was already opened on another path: mark once per block.
		if e.tryMarked == nil {
			e.tryMarked = make(map[int]bool)
		}
		if !e.tryMarked[id] {
			e.tryMarked[id] = true
			if ti := e.tryInfos[targetTry]; ti != nil {
				e.emit(indent, "// [still in try #%d -> %s at 0x%x]", ti.TryIndex, ti.catchClause(), ti.HandlerVA)
			}
		}
		e.enterAndEmitBlockBody(id, indent, depth)
		return
	}

	// Reverse chain so outermost opens first.
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	e.emitTryChain(id, chain, indent, depth)
}

func (e *emitter) emitTryChain(id int, chain []int, indent, depth int) {
	tidx := chain[0]
	ti := e.tryInfos[tidx]
	e.tryOpened[tidx] = true
	e.emit(indent, "try {")
	prevRegion := e.curTryRegion
	e.curTryRegion = tidx + 1

	frame := &tryExitFrame{}
	e.tryExitStack = append(e.tryExitStack, frame)
	e.pushStop(-1)

	if len(chain) > 1 {
		e.emitTryChain(id, chain[1:], indent+1, depth)
	} else if lp := e.loopTree.LoopAtHeader(id); lp != nil && !e.isLoopActive(id) {
		e.emitStructuredLoop(lp, indent+1, depth)
	} else {
		e.emitBlock(id, indent+1, depth)
	}

	e.popStop()
	e.tryExitStack = e.tryExitStack[:len(e.tryExitStack)-1]
	e.curTryRegion = prevRegion
	e.pushStop(-1)
	if ti != nil {
		e.emitCatchClauses(ti, frame, indent, depth)
	} else {
		e.emit(indent, "} catch (e) {")
		e.emit(indent, "}")
	}
	e.popStop()

	// Emit post-try continuations (or forward exits that also leave an outer
	// try/loop/stop) now that both the try body and all catch clauses have closed.
	var toEmit []int
	for _, exitID := range frame.exits {
		if prevRegion != 0 && !e.isBlockInsideTry(exitID, prevRegion-1) {
			e.recordTryExit(exitID, frame.states[exitID])
			continue
		}
		if e.catchStopBlocks != nil {
			if owner := e.catchStopBlocks[exitID]; owner != nil {
				owner.mergeState(exitID, frame.states[exitID])
				continue
			}
		}
		// Never inline an enclosing loop's header or breakTarget inside the loop body.
		handledByLoop := false
		for i := len(e.loopStack) - 1; i >= 0; i-- {
			al := e.loopStack[i]
			if exitID == al.header {
				handledByLoop = true
				break
			}
			if al.breakTarget >= 0 && exitID == al.breakTarget {
				mergeLiftStateInto(&al.exitState, frame.states[exitID])
				al.exitReached = true
				handledByLoop = true
				break
			}
		}
		if handledByLoop {
			continue
		}
		// Never steal a merge owned by any enclosing stopFrame (top or deeper).
		if _, sf := e.findStopFrame(exitID); sf != nil {
			mergeLiftStateInto(&sf.state, frame.states[exitID])
			sf.reached = true
			continue
		}
		if e.emittedAnywhere[exitID] || e.active[exitID] || e.visits[exitID] > 0 {
			continue
		}
		if e.handlerBlocks != nil && e.handlerBlocks[exitID] {
			continue
		}
		toEmit = append(toEmit, exitID)
	}
	for i, exitID := range toEmit {
		if e.emittedAnywhere[exitID] || e.active[exitID] || e.visits[exitID] > 0 {
			continue
		}
		if st := frame.states[exitID]; st != nil {
			nextSt := st.Clone()
			nextSt.AttachSpillSink(e.spillSeq)
			e.state = nextSt
		}
		// If additional post-try exits follow this one, push a barrier stopFrame(-1)
		// so reaching an outer topStop inside this exit emits `goto block_outer;`
		// instead of falling straight through into toEmit[i+1].
		pushedBarrier := i < len(toEmit)-1
		if pushedBarrier {
			e.pushStop(-1)
		}
		e.emitBlock(exitID, indent, depth)
		if pushedBarrier {
			e.popStop()
		}
	}
}

func catchRegs(fir *FuncIR) (excReg, stReg string) {
	if fir != nil {
		excReg = fir.ExceptionReg
		stReg = fir.StackTraceReg
	}
	if excReg == "" {
		if isARM64IR(fir) {
			excReg = "x0"
			if stReg == "" {
				stReg = "x1"
			}
		} else {
			excReg = "rax"
			if stReg == "" {
				stReg = "rdx"
			}
		}
	}
	return excReg, stReg
}

func (e *emitter) seedCatchState(ti *tryInfo) *LiftState {
	st := seedPinnedState(e.fir)
	st.Pool = e.pool
	st.AttachSpillSink(e.spillSeq)
	excReg, stReg := catchRegs(e.fir)
	st.setRegFull(excReg, ir.ParamVar("e", ir.ValType{}))
	if ti != nil && ti.Handler.NeedsStacktrace && stReg != "" {
		st.setRegFull(stReg, ir.ParamVar("st", ir.ValType{}))
	}
	return st
}

func isARM64IR(fir *FuncIR) bool {
	if fir == nil {
		return true
	}
	return strings.HasPrefix(strings.ToLower(fir.ReturnReg), "x") ||
		strings.HasPrefix(strings.ToLower(fir.ThreadReg), "x")
}

// isCatchSPRestore reports CatchBlockEntryInstr's frame-SP restoration:
// ARM64 `sub x15, x29, #imm` / x64 `lea rsp, [rbp-imm]`.
func isCatchSPRestore(fir *FuncIR, ins Instr) bool {
	if ins.Op != OpOther {
		return false
	}
	mn, ops := instrText(ins)
	if len(ops) < 2 {
		return false
	}
	dst := strings.ToLower(strings.TrimSpace(ops[0]))
	if dst != "x15" && dst != "sp" && dst != "rsp" {
		return false
	}
	if mn == "sub" || mn == "add" {
		src := strings.ToLower(strings.TrimSpace(ops[1]))
		return src == "x29" || src == "fp" || src == "rbp"
	}
	if mn == "lea" || mn == "leaq" {
		return strings.Contains(strings.ToLower(ops[1]), "rbp")
	}
	return false
}

// catchSpill records a frame-slot spill of `e` or `st` skipped while walking
// a typed `on T` decision ladder so it can be materialized in any clause body
// that actually reads that local slot.
type catchSpill struct {
	localName string
	val       string
}

// catchOnClause represents one recovered `on Type` arm of a catch handler.
type catchOnClause struct {
	typeName string
	blockID  int
	state    *LiftState
	spills   []catchSpill
}

func isExcExprNode(e ir.Expr, excNames map[string]bool) bool {
	if e == nil {
		return false
	}
	cur, _ := ir.StripUint32Mask(e)
	if v, ok := cur.(*ir.Var); ok {
		return excNames[v.Name]
	}
	return false
}

// matchCatchClassID checks whether e is a classId(exc) expression (including
// Dart 2.10..2.18 Smi-tagged / round-tripped wrappers like
// `(classId(e) << 1) >> 1`, `(classId(e) + classId(e)).toSigned(32) >> 1`, or
// `classId(e) << 1`) where exc is in excNames.
func matchCatchClassID(e ir.Expr, excNames map[string]bool) (matched bool, smiTagged bool) {
	if e == nil {
		return false, false
	}
	cur, _ := ir.StripUint32Mask(e)
	// Strip Smi round-trip `SmiTag(classId(e)) >> 1` (with optional `.toSigned(32)`).
	if shr, ok := cur.(*ir.Binary); ok && shr.Op == ir.BinShr {
		if amt, okA := ir.IntValOf(shr.R); okA && amt == 1 {
			if cid, okC := ir.UntagClassID(shr.L); okC && isExcExprNode(cid.X, excNames) {
				return true, false
			}
		}
	}
	if cid, okC := ir.UntagClassID(cur); okC && isExcExprNode(cid.X, excNames) {
		return true, true
	}
	if cid, okC := cur.(*ir.ClassID); okC && isExcExprNode(cid.X, excNames) {
		return true, false
	}
	return false, false
}

// parseCatchCIDTest checks whether expr is a classId test on one of excNames
// (the exception object `e` or a local slot it was spilled into).
// Returns (kind, cidLo, cidHi, matchOnTrue, ok):
//   - kind "eq": single cid (cidLo == cidHi), matchOnTrue is true for `==`, false for `!=`.
//   - kind "range": cid range [cidLo, cidHi], matchOnTrue is true for `<=`, false for `>`.
//   - kind "lt"/"gt": half of a two-branch range check (`classId(e) < lo` / `classId(e) > hi`).
func parseCatchCIDTest(expr ir.Expr, excNames map[string]bool) (kind string, lo, hi int, matchOnTrue bool, ok bool) {
	b, okB := expr.(*ir.Binary)
	if !okB {
		return "", 0, 0, false, false
	}
	// Case 1: Unsigned 32/64-bit CID range check `((classId(e) - base) [& mask]) (>|<=) (span [& mask])`.
	if b.Op == ir.BinGt || b.Op == ir.BinLe {
		lhs, lMask, lMasked := unwrapUnsignedWordMask(b.L)
		rhs, rMask, rMasked := unwrapUnsignedWordMask(b.R)
		unsignedWordCmp := (b.Unsigned && (b.Width == 32 || b.Width == 64)) || (lMasked && rMasked && lMask == rMask)
		if unsignedWordCmp {
			if sub, okSub := lhs.(*ir.Binary); okSub && sub.Op == ir.BinSub {
				if matched, smiTagged := matchCatchClassID(sub.L, excNames); matched {
					base, ok1 := ir.IntValOf(sub.R)
					span, ok2 := ir.IntValOf(rhs)
					if ok1 && ok2 {
						if smiTagged {
							if base%2 != 0 || span%2 != 0 {
								return "", 0, 0, false, false
							}
							base /= 2
							span /= 2
						}
						if base >= 0 && span >= 0 && base <= 1<<24 && span <= 1<<24 && base+span <= 1<<24 {
							return "range", int(base), int(base + span), b.Op == ir.BinLe, true
						}
					}
				}
			}
		}
	}
	// Case 2: Single CID compare (`==`, `!=`, `<`, `>`).
	switch b.Op {
	case ir.BinEq, ir.BinNe, ir.BinLt, ir.BinGt:
		matched, smiTagged := matchCatchClassID(b.L, excNames)
		if !matched {
			return "", 0, 0, false, false
		}
		val, okVal := ir.IntValOf(b.R)
		if !okVal {
			return "", 0, 0, false, false
		}
		if smiTagged {
			if val%2 != 0 {
				return "", 0, 0, false, false
			}
			val /= 2
		}
		if val < 0 || val > 1<<24 {
			return "", 0, 0, false, false
		}
		cid := int(val)
		switch b.Op {
		case ir.BinEq:
			return "eq", cid, cid, true, true
		case ir.BinNe:
			return "eq", cid, cid, false, true
		case ir.BinLt:
			return "lt", cid, cid, false, true
		case ir.BinGt:
			return "gt", cid, cid, false, true
		}
	}
	return "", 0, 0, false, false
}

// resolveCatchTypeName names a single CID or CID range [lo, hi] for an `on T`
// catch clause, preferring exact HandledTypes metadata (Dart 2.10..2.12), then
// ClassNameForCID / ClassRangeTypeForCID (Dart 2.13..3.13), and falling back
// honestly to `First..Last` when a range has no unique common type.
func (e *emitter) resolveCatchTypeName(ti *tryInfo, clauseIdx, lo, hi int) string {
	// Filter HandledTypes to explicit `on` clauses (exclude catch-all dynamic/Object),
	// preserving empty placeholders so an unresolvable earlier slot cannot shift
	// later clause indices onto the wrong type name.
	if len(ti.Handler.HandledTypes) > 0 {
		var explicit []string
		for _, tn := range ti.Handler.HandledTypes {
			if tn != "dynamic" && tn != "Object" && tn != "Object?" {
				explicit = append(explicit, tn)
			}
		}
		if clauseIdx >= 0 && clauseIdx < len(explicit) && explicit[clauseIdx] != "" {
			return explicit[clauseIdx]
		}
	}
	if lo == hi {
		if e.fir.ClassNameForCID != nil {
			if name := e.fir.ClassNameForCID(lo); name != "" {
				return name
			}
		}
		return fmt.Sprintf("cid_%d", lo)
	}
	if e.fir.ClassRangeTypeForCID != nil {
		if name := e.fir.ClassRangeTypeForCID(lo, hi); name != "" {
			return name
		}
	}
	if e.fir.ClassNameForCID != nil {
		first, last := e.fir.ClassNameForCID(lo), e.fir.ClassNameForCID(hi)
		if first != "" && last != "" {
			return cidSpanLabel(first, last)
		}
	}
	return fmt.Sprintf("cid_%d..%d", lo, hi)
}

// isImplicitRethrowBlock reports whether block id is a compiler-generated
// fallthrough ReThrow() block (emitted at the end of a catch handler when
// !HasCatchAll and no `on T` clause matched).
func (e *emitter) isImplicitRethrowBlock(id int) bool {
	if id < 0 || id >= len(e.fir.Blocks) {
		return false
	}
	blk := &e.fir.Blocks[id]
	if len(blk.Succs) != 0 {
		return false
	}
	sawReThrow := false
	for _, ins := range blk.Instrs {
		switch ins.Op {
		case OpCall:
			if sawReThrow {
				return false
			}
			name := ""
			if va, ok := parseHexVA(ins.Target); ok && e.symbols != nil {
				name, _ = e.symbols(va)
			}
			if !strings.Contains(name, "ReThrow") {
				return false
			}
			sawReThrow = true
		case OpOther:
			if isTrapInstr(ins) || isCatchSPRestore(e.fir, ins) {
				continue
			}
			// Allow register moves/reloads of e/st right before ReThrow, reject stores.
			if !isPureDecisionInstr(e.fir, ins) {
				return false
			}
		default:
			return false
		}
	}
	return sawReThrow
}

// isCatchLocalSpill checks if ins is a frame-slot store of `e`, `st`, or (when
// !needsStacktrace) the dead unseeded stacktrace register
// (`stur x0, [x29,#-80]` / `mov [rbp-0x50], rax`). Records local alias in
// excNames when it stores `e`, and returns a non-empty catchSpill when the
// store defines a live `e` or `st` binding that a clause body might read.
func isCatchLocalSpill(fir *FuncIR, st *LiftState, ins Instr, excNames map[string]bool, needsStacktrace bool) (catchSpill, bool) {
	if ins.Op != OpOther {
		return catchSpill{}, false
	}
	mn, ops := instrText(ins)
	var srcOp, dstMem string
	if isARM64IR(fir) {
		if mn != "str" && mn != "stur" {
			return catchSpill{}, false
		}
		if len(ops) != 2 {
			return catchSpill{}, false
		}
		srcOp, dstMem = ops[0], ops[1]
	} else {
		if mn != "mov" && mn != "movq" {
			return catchSpill{}, false
		}
		if len(ops) != 2 {
			return catchSpill{}, false
		}
		dstMem, srcOp = ops[0], ops[1]
	}
	m := parseOperand(dstMem)
	if !m.isMem {
		return catchSpill{}, false
	}
	base := strings.ToLower(m.memBase)
	if base != "x29" && base != "fp" && base != "rbp" {
		return catchSpill{}, false
	}
	if !isRegisterToken(srcOp) {
		return catchSpill{}, false
	}
	loc := localName(m.memDisp)
	val := st.lookupReg(srcOp)
	if val == "e" {
		excNames[loc] = true
		return catchSpill{localName: loc, val: "e"}, true
	}
	if needsStacktrace && val == "st" {
		return catchSpill{localName: loc, val: "st"}, true
	}
	if !needsStacktrace {
		_, stReg := catchRegs(fir)
		if stReg != "" && isRegisterToken(val) && canonReg(val) == canonReg(stReg) {
			return catchSpill{}, true
		}
	}
	return catchSpill{}, false
}

// localReadInLines reports whether ident is read (not merely overwritten on
// the LHS of a top-level assignment) in any line of lines.
func localReadInLines(lines []string, ident string) bool {
	prefix := ident + " = "
	for _, line := range lines {
		code := strings.TrimSpace(stmt.CodePrefix(line))
		if code == "" {
			continue
		}
		if strings.HasPrefix(code, prefix) {
			if stmt.ReferencesIdent(code[len(prefix):], ident) {
				return true
			}
			continue
		}
		if stmt.ReferencesIdent(code, ident) {
			return true
		}
	}
	return false
}

// prependReferencedCatchSpills materializes any catch-entry `local_mN = e/st;`
// spill that was skipped during the typed `on T` decision walk and is actually
// read in the emitted clause body lines[bodyStart:].
func (e *emitter) prependReferencedCatchSpills(bodyStart, indent int, spills []catchSpill) {
	if len(spills) == 0 || bodyStart > len(e.lines) {
		return
	}
	body := e.lines[bodyStart:]
	// Deduplicate by localName, keeping the latest value in original order.
	lastIdx := make(map[string]int, len(spills))
	for i, sp := range spills {
		if sp.localName != "" {
			lastIdx[sp.localName] = i
		}
	}
	var toInsert []string
	for i, sp := range spills {
		if sp.localName == "" || lastIdx[sp.localName] != i {
			continue
		}
		if localReadInLines(body, sp.localName) {
			toInsert = append(toInsert, stmt.IndentStr(indent)+sp.localName+" = "+sp.val+";")
		}
	}
	if len(toInsert) == 0 {
		return
	}
	insertAt := bodyStart
	if insertAt < len(e.lines) && stmt.LabelDeclRe.MatchString(e.lines[insertAt]) {
		insertAt++
	}
	updated := make([]string, 0, len(e.lines)+len(toInsert))
	updated = append(updated, e.lines[:insertAt]...)
	updated = append(updated, toInsert...)
	updated = append(updated, e.lines[insertAt:]...)
	e.lines = updated
}

// dropDeadUntypedStacktraceSpills removes a dead catch-prologue spill of the
// unseeded stacktrace register (`local_mN = x1;` / `local_mN = rdx;`) emitted
// by older Dart AOT compilers even when needs_stacktrace == false.
func (e *emitter) dropDeadUntypedStacktraceSpills(bodyStart int) {
	_, stReg := catchRegs(e.fir)
	if stReg == "" || bodyStart >= len(e.lines) {
		return
	}
	canonSt := canonReg(stReg)
	out := make([]string, 0, len(e.lines)-bodyStart)
	removed := false
	for i := bodyStart; i < len(e.lines); i++ {
		line := e.lines[i]
		code := strings.TrimSpace(stmt.CodePrefix(line))
		if lhs, rhs, ok := strings.Cut(code, " = "); ok && strings.HasPrefix(lhs, "local_") && strings.HasSuffix(rhs, ";") {
			rhsReg := strings.TrimSpace(strings.TrimSuffix(rhs, ";"))
			if isRegisterToken(rhsReg) && canonReg(rhsReg) == canonSt {
				if !localReadInLines(e.lines[i+1:], lhs) {
					removed = true
					continue
				}
			}
		}
		out = append(out, line)
	}
	if removed {
		e.lines = append(e.lines[:bodyStart], out...)
	}
}

// emitCatchClauses emits the `} on T catch (e) { ... } catch (e) { ... }`
// sequence for tryInfo ti, seeding handler entry state with `e` / `st` from
// sdk.ExceptionObjectReg / sdk.StackTraceObjectReg.
func (e *emitter) emitCatchClauses(ti *tryInfo, frame *tryExitFrame, indent, depth int) {
	hid := ti.HandlerBlockID
	if hid < 0 || hid >= len(e.fir.Blocks) {
		e.emit(indent, "} %s {", ti.catchClause())
		e.emit(indent+1, "// handler at 0x%x (block not recovered)", ti.HandlerVA)
		e.emit(indent, "}")
		return
	}

	// Install this try's exit blocks as catch-arm stop boundaries so catch
	// code does not swallow post-try continuations.
	if frame != nil && len(frame.exits) > 0 {
		if e.catchStopBlocks == nil {
			e.catchStopBlocks = make(map[int]*tryExitFrame, len(frame.exits))
		}
		prevStops := make(map[int]*tryExitFrame, len(frame.exits))
		for _, eid := range frame.exits {
			prevStops[eid] = e.catchStopBlocks[eid]
			e.catchStopBlocks[eid] = frame
		}
		defer func() {
			for eid, prev := range prevStops {
				if prev == nil {
					delete(e.catchStopBlocks, eid)
				} else {
					e.catchStopBlocks[eid] = prev
				}
			}
		}()
	}

	savedState := e.state
	hState := e.seedCatchState(ti)
	defer func() { e.state = savedState }()

	if e.visits[hid] > 0 || e.active[hid] {
		e.emit(indent, "} %s {", ti.catchClause())
		e.emit(indent+1, "goto block_%d;", hid)
		e.emit(indent, "}")
		return
	}

	// Attempt to peel typed `on T` clauses from the head of the handler block.
	if e.tryEmitTypedCatchClauses(ti, hid, hState, indent, depth) {
		if e.handlerBlocks != nil {
			e.handlerBlocks[hid] = true
		}
		return
	}

	// Single untyped catch (or compiler-generated finally unwind).
	if ti.Handler.IsGenerated && ti.Handler.HasCatchAll {
		e.emit(indent, "} %s { // compiler-generated unwind", ti.catchClause())
	} else {
		e.emit(indent, "} %s {", ti.catchClause())
	}
	e.state = hState
	bodyStart := len(e.lines)
	e.emitBlock(hid, indent+1, depth+1)
	if !ti.Handler.NeedsStacktrace {
		e.dropDeadUntypedStacktraceSpills(bodyStart)
	}
	if e.handlerBlocks != nil {
		e.handlerBlocks[hid] = true
	}
	e.emit(indent, "}")
}

// tryEmitTypedCatchClauses walks a classId(e) decision ladder at the head of
// handler block hid and emits Dart `on T` / `on T catch (e)` / `catch (e)`
// clauses. Returns false (without mutating emitter state) if hid does not start
// with a typed `on` check.
func (e *emitter) tryEmitTypedCatchClauses(ti *tryInfo, hid int, hState *LiftState, indent, depth int) bool {
	excNames := map[string]bool{"e": true}
	var clauses []catchOnClause
	var consumed []int
	var idiomSkips []int
	var edges []switchEdgeRec
	consumedSet := map[int]bool{}

	walkSpill := 0
	if e.spillSeq != nil {
		walkSpill = *e.spillSeq
	}
	curState := hState.Clone()
	curState.AttachSpillSink(&walkSpill)
	var curSpills []catchSpill
	curID := hid

	simulateCatchInstrs := func(instrs []Instr, st *LiftState) ([]catchSpill, bool) {
		var spills []catchSpill
		for _, ii := range instrs {
			if isCatchSPRestore(e.fir, ii) {
				continue
			}
			if sp, ok := isCatchLocalSpill(e.fir, st, ii, excNames, ti.Handler.NeedsStacktrace); ok {
				if sp.localName != "" {
					spills = append(spills, sp)
				}
				continue
			}
			if !isPureDecisionInstr(e.fir, ii) {
				return nil, false
			}
			st.clearWrittenRegClasses(e.fir, ii)
			if ii.Op == OpLoadPool {
				applyLoadPoolState(e.fir, st, ii, e.pool)
			} else if ii.Op == OpOther {
				ApplyOther(e.fir, st, ii)
			}
			// Reject speculative walk if lifting produced a temporary spill
			// declaration; falling back to emitBlock drains spills cleanly.
			if len(st.TakeSpills()) > 0 {
				return nil, false
			}
		}
		return spills, true
	}

	simulateCatchBlock := func(b *Block, st *LiftState) ([]catchSpill, bool) {
		if len(b.Instrs) <= 1 {
			return nil, true
		}
		return simulateCatchInstrs(b.Instrs[:len(b.Instrs)-1], st)
	}

	// followPureTrampoline follows up to 4 hops of single-predecessor,
	// single-successor pure-move trampoline blocks emitted by Dart <= 2.18
	// parallel move resolvers before a shared fallthrough/ReThrow target.
	followPureTrampoline := func(startID int) (int, []int, []switchEdgeRec) {
		cur := startID
		var hops []int
		var hEdges []switchEdgeRec
		seen := map[int]bool{}
		for step := 0; step < 4; step++ {
			if cur < 0 || cur >= len(e.fir.Blocks) || seen[cur] || consumedSet[cur] || e.visits[cur] > 0 {
				break
			}
			b := &e.fir.Blocks[cur]
			if len(b.Preds) != 1 || len(b.Succs) != 1 || b.Succs[0].Cond != "" {
				break
			}
			pure := true
			for i, ins := range b.Instrs {
				if i == len(b.Instrs)-1 && ins.Op == OpJump {
					continue
				}
				if isCatchSPRestore(e.fir, ins) {
					continue
				}
				if !isPureDecisionInstr(e.fir, ins) {
					pure = false
					break
				}
			}
			if !pure {
				break
			}
			seen[cur] = true
			hops = append(hops, cur)
			next := b.Succs[0].BlockID
			hEdges = append(hEdges, switchEdgeRec{cur, next})
			cur = next
		}
		return cur, hops, hEdges
	}

	const maxClauses = 32
	for step := 0; step < maxClauses; step++ {
		if curID < 0 || curID >= len(e.fir.Blocks) || consumedSet[curID] || e.visits[curID] > 0 || e.active[curID] {
			break
		}
		// Step transparently through a LoadClassIdMayBeSmi idiom block at curID.
		if p, isIdiom := e.idioms[curID]; isIdiom {
			ib := &e.fir.Blocks[curID]
			nextSt := curState.Clone()
			spills, ok := simulateCatchBlock(ib, nextSt)
			if !ok {
				break
			}
			if p.reg != "" {
				nextSt.setRegFull(p.reg, idiomValue(e.fir, nextSt, p))
				if len(nextSt.TakeSpills()) > 0 {
					break
				}
			}
			consumedSet[curID] = true
			consumed = append(consumed, curID)
			tID, fID := branchTargets(ib)
			edges = append(edges, switchEdgeRec{curID, tID}, switchEdgeRec{curID, fID})
			for _, sk := range p.skip {
				idiomSkips = append(idiomSkips, sk)
				for _, s := range e.fir.Blocks[sk].Succs {
					edges = append(edges, switchEdgeRec{sk, s.BlockID})
				}
			}
			curID = p.fast
			curState = nextSt
			curSpills = append(append([]catchSpill(nil), curSpills...), spills...)
			continue
		}

		blk := &e.fir.Blocks[curID]
		if !endsInTwoWayBranch(blk) {
			break
		}
		candSt := curState.Clone()
		spills1, ok1 := simulateCatchBlock(blk, candSt)
		if !ok1 {
			break
		}
		candSpills := append(append([]catchSpill(nil), curSpills...), spills1...)
		saved := e.state
		e.state = candSt
		cc, cok := e.buildCondition(blk.Instrs[len(blk.Instrs)-1])
		e.state = saved
		if !cok {
			break
		}
		kind, lo, hi, matchOnTrue, pok := parseCatchCIDTest(cc.PosExpr, excNames)
		if !pok {
			break
		}
		tID, fID := branchTargets(blk)
		if tID < 0 || fID < 0 {
			break
		}

		// Two-branch CID range check (Dart <= 2.18 ARM64: `classId(e) < lo -> next`,
		// followed by `classId(e) > hi -> next`, else `match`).
		if kind == "lt" {
			nextBlk := &e.fir.Blocks[fID]
			if consumedSet[fID] || e.visits[fID] > 0 || len(nextBlk.Preds) != 1 || !endsInTwoWayBranch(nextBlk) {
				break
			}
			st2 := candSt.Clone()
			spills2, ok2 := simulateCatchBlock(nextBlk, st2)
			if !ok2 {
				break
			}
			saved2 := e.state
			e.state = st2
			cc2, cok2 := e.buildCondition(nextBlk.Instrs[len(nextBlk.Instrs)-1])
			e.state = saved2
			if !cok2 {
				break
			}
			kind2, hiVal, _, _, pok2 := parseCatchCIDTest(cc2.PosExpr, excNames)
			t2, f2 := branchTargets(nextBlk)
			if !pok2 || kind2 != "gt" || hiVal < lo {
				break
			}
			nextID := tID
			nextState := candSt
			nextSpills := candSpills
			var extraConsumed []int
			var extraEdges []switchEdgeRec
			if t2 != tID {
				dest1, hops1, edges1 := followPureTrampoline(tID)
				dest2, hops2, edges2 := followPureTrampoline(t2)
				if dest1 != dest2 {
					break
				}
				trampSt := candSt.Clone()
				trampSpills := append([]catchSpill(nil), candSpills...)
				trampOK := true
				for _, hid := range hops1 {
					hb := &e.fir.Blocks[hid]
					bodyInstrs := hb.Instrs
					if len(bodyInstrs) > 0 && bodyInstrs[len(bodyInstrs)-1].Op == OpJump {
						bodyInstrs = bodyInstrs[:len(bodyInstrs)-1]
					}
					tsp, okT := simulateCatchInstrs(bodyInstrs, trampSt)
					if !okT {
						trampOK = false
						break
					}
					trampSpills = append(trampSpills, tsp...)
				}
				if !trampOK {
					break
				}
				nextID = dest1
				nextState = trampSt
				nextSpills = trampSpills
				extraConsumed = append(extraConsumed, hops1...)
				extraConsumed = append(extraConsumed, hops2...)
				extraEdges = append(extraEdges, edges1...)
				extraEdges = append(extraEdges, edges2...)
			}
			consumedSet[curID] = true
			consumedSet[fID] = true
			consumed = append(consumed, curID, fID)
			for _, hid := range extraConsumed {
				if !consumedSet[hid] {
					consumedSet[hid] = true
					consumed = append(consumed, hid)
				}
			}
			edges = append(edges,
				switchEdgeRec{curID, tID}, switchEdgeRec{curID, fID},
				switchEdgeRec{fID, t2}, switchEdgeRec{fID, f2})
			edges = append(edges, extraEdges...)
			tname := e.resolveCatchTypeName(ti, len(clauses), lo, hiVal)
			clauseSpills := append(append([]catchSpill(nil), candSpills...), spills2...)
			clauses = append(clauses, catchOnClause{typeName: tname, blockID: f2, state: st2.Clone(), spills: clauseSpills})
			curID = nextID
			curState = nextState
			curSpills = nextSpills
			continue
		}
		if kind != "eq" && kind != "range" {
			break
		}

		matchID, nextID := fID, tID
		if matchOnTrue {
			matchID, nextID = tID, fID
		}
		consumedSet[curID] = true
		consumed = append(consumed, curID)
		edges = append(edges, switchEdgeRec{curID, tID}, switchEdgeRec{curID, fID})
		tname := e.resolveCatchTypeName(ti, len(clauses), lo, hi)
		clauses = append(clauses, catchOnClause{typeName: tname, blockID: matchID, state: candSt.Clone(), spills: candSpills})
		curID = nextID
		curState = candSt
		curSpills = candSpills
	}

	if len(clauses) == 0 {
		return false
	}

	// Commit consumed decision blocks and edges.
	if e.spillSeq != nil {
		*e.spillSeq = walkSpill
	}
	for _, id := range consumed {
		e.visits[id]++
		if e.emittedAnywhere != nil {
			e.emittedAnywhere[id] = true
		}
		if e.handlerBlocks != nil {
			e.handlerBlocks[id] = true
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

	for _, cl := range clauses {
		// Emit `on T catch (e)` (or `on T catch (e, st)` if stacktrace needed).
		if ti.Handler.NeedsStacktrace {
			e.emit(indent, "} on %s catch (e, st) {", cl.typeName)
		} else {
			e.emit(indent, "} on %s catch (e) {", cl.typeName)
		}
		armSt := cl.state.Clone()
		armSt.AttachSpillSink(e.spillSeq)
		e.state = armSt
		bodyStart := len(e.lines)
		e.emitSuccessorOpt(cl.blockID, indent+1, depth, false)
		e.prependReferencedCatchSpills(bodyStart, indent+1, cl.spills)
	}

	// Trailing fallthrough block: either a bare `catch` arm or a compiler-
	// generated ReThrow() when !HasCatchAll.
	if curID >= 0 && curID < len(e.fir.Blocks) {
		if !ti.Handler.HasCatchAll && e.isImplicitRethrowBlock(curID) {
			e.visits[curID]++
			if e.emittedAnywhere != nil {
				e.emittedAnywhere[curID] = true
			}
			if e.handlerBlocks != nil {
				e.handlerBlocks[curID] = true
			}
		} else {
			e.emit(indent, "} %s {", ti.catchClause())
			defSt := curState.Clone()
			defSt.AttachSpillSink(e.spillSeq)
			e.state = defSt
			bodyStart := len(e.lines)
			e.emitSuccessorOpt(curID, indent+1, depth, false)
			e.prependReferencedCatchSpills(bodyStart, indent+1, curSpills)
			if !ti.Handler.NeedsStacktrace {
				e.dropDeadUntypedStacktraceSpills(bodyStart)
			}
		}
	}
	e.emit(indent, "}")
	return true
}
