package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/decompiler/ir"
)

// SingleReceiverFieldOffset extracts the layout byte offset of the single
// instance field read or written on the implicit receiver (`this`) by a
// getter/setter FuncIR, using the typed IR lifter directly without running CFG
// structuring, statement passes, or text regexes.
//
// Returns (byteOffset, true) only when:
//   - the receiver is provably identifiable (register CC arg0 or stack CC receiver slot),
//   - at least one heap-object field access (tagged displacement >= 7) occurs on
//     the receiver,
//   - all such receiver accesses target the exact same displacement, and
//   - no non-receiver heap instance field (e.g. chained `this.delegate.x` or
//     another object's field) is accessed.
func SingleReceiverFieldOffset(fir *FuncIR) (int64, bool) {
	if fir == nil || len(fir.Blocks) == 0 {
		return 0, false
	}
	fir.ComputePreds()
	s := newLiftState(fir.NullReg)

	argRegIdx := fir.ArgRegIndices
	if len(argRegIdx) == 0 {
		argRegIdx = LiveInArgIndices(fir)
	}
	recvName := ""
	if fir.ReceiverClassID > 0 && len(fir.ArgRegs) > 0 {
		s.setRegClass(fir.ArgRegs[0], fir.ReceiverClassID)
	}
	for _, ri := range argRegIdx {
		if ri < 0 || ri >= len(fir.ArgRegs) {
			continue
		}
		paramName := fmt.Sprintf("arg%d", ri)
		var vt ir.ValType
		if cid := s.regClassAt(fir.ArgRegs[ri]); cid > 0 {
			vt.ClassID = cid
			vt.Repr = ir.ReprTaggedPtr
		}
		s.setRegFull(fir.ArgRegs[ri], ir.ParamVar(paramName, vt))
		if ri == 0 {
			recvName = paramName
		}
	}

	prevStackBase, prevStackSlots := fir.stackParamBase, fir.stackParamSlots
	prevBoolStackSlots := fir.boolStackSlots
	prevRecvSlot, prevHasRecvSlot := fir.receiverStackSlot, fir.hasReceiverStackSlot
	prevCloSlot, prevHasCloSlot := fir.closureParamSlot, fir.hasClosureParamSlot
	defer func() {
		fir.stackParamBase, fir.stackParamSlots = prevStackBase, prevStackSlots
		fir.boolStackSlots = prevBoolStackSlots
		fir.receiverStackSlot, fir.hasReceiverStackSlot = prevRecvSlot, prevHasRecvSlot
		fir.closureParamSlot, fir.hasClosureParamSlot = prevCloSlot, prevHasCloSlot
	}()
	if spBase, spSlots, spParams, recvSlot, hasRecv := resolveStackParams(fir, len(argRegIdx)); len(spParams) > 0 {
		fir.stackParamBase = spBase
		fir.stackParamSlots = spSlots
		fir.boolStackSlots = nil
		fir.receiverStackSlot = recvSlot
		fir.hasReceiverStackSlot = hasRecv
		fir.closureParamSlot = 0
		fir.hasClosureParamSlot = false
		if recvName == "" && hasRecv {
			recvName = spSlots[recvSlot]
		}
	}
	if recvName == "" && fir.HasImplicitReceiver && len(fir.ArgRegs) > 0 {
		vt := ir.ValType{Repr: ir.ReprTaggedPtr, ClassID: fir.ReceiverClassID}
		s.setRegFull(fir.ArgRegs[0], ir.ParamVar("arg0", vt))
		recvName = "arg0"
	}
	if recvName == "" {
		return 0, false
	}

	const (
		maxBlocks = 64
		maxInstrs = 512
	)
	visited := make(map[int]bool, len(fir.Blocks))
	queue := []struct {
		id    int
		state *LiftState
	}{{id: 0, state: s}}
	visited[0] = true

	receiverDisps := make(map[int64]bool, 2)
	seenInstrs := 0

	for len(queue) > 0 {
		if len(visited) > maxBlocks {
			return 0, false
		}
		item := queue[0]
		queue = queue[1:]
		if item.id < 0 || item.id >= len(fir.Blocks) {
			continue
		}
		blk := &fir.Blocks[item.id]
		st := item.state
		for _, ins := range blk.Instrs {
			seenInstrs++
			if seenInstrs > maxInstrs {
				return 0, false
			}
			st.CurrentAddr = ins.Addr
			switch ins.Op {
			case OpLoadPool:
				if ins.Target != "" {
					st.setReg(ins.Target, &ir.Const{Kind: ir.ConstPoolObj, StrVal: fmt.Sprintf("pool_%d", ins.PoolIndex)})
				}
			case OpCall:
				if fir.ReturnReg != "" {
					st.setReg(fir.ReturnReg, ir.TempVar("_call", ir.ValType{}))
				}
			case OpOther:
				if !recordAccessorMemOp(fir, st, ins, recvName, receiverDisps) {
					return 0, false
				}
				applyOther(fir, st, ins)
			}
		}
		for _, succ := range blk.Succs {
			if succ.BlockID < 0 || succ.BlockID >= len(fir.Blocks) || visited[succ.BlockID] {
				continue
			}
			visited[succ.BlockID] = true
			if len(visited) > maxBlocks {
				return 0, false
			}
			queue = append(queue, struct {
				id    int
				state *LiftState
			}{id: succ.BlockID, state: st.Clone()})
		}
	}

	if len(receiverDisps) != 1 {
		return 0, false
	}
	for disp := range receiverDisps {
		// disp is the tagged-pointer displacement (offset - kHeapObjectTag);
		// layout byte offset is disp + 1.
		return disp + 1, true
	}
	return 0, false
}

// recordAccessorMemOp inspects a single OpOther instruction for heap-object
// field accesses. Returns false if a non-receiver instance field is accessed
// (for example, chained `this.delegate.x`), disqualifying the function as a
// direct field accessor.
func recordAccessorMemOp(fir *FuncIR, s *LiftState, ins Instr, recvName string, receiverDisps map[int64]bool) bool {
	mnemonic, ops := splitOperands(ins.Src)
	mnemonic = normalizeMnemonic(mnemonic)
	if mnemonic == "lea" || mnemonic == "prfm" {
		return true
	}
	isPair := mnemonic == "ldp" || mnemonic == "stp"
	for _, tok := range ops {
		trimmed := strings.TrimSpace(tok)
		if !strings.HasPrefix(trimmed, "[") {
			continue
		}
		op := parseOperand(trimmed)
		if !op.isMem || !op.hasDisp {
			continue
		}
		if _, indexed := parseMemIndex(trimmed); indexed {
			continue
		}
		base := canonReg(op.memBase)
		if base == "" ||
			base == canonReg(fir.ThreadReg) ||
			base == canonReg(fir.PoolReg) ||
			base == canonReg(fir.FrameReg) ||
			base == canonReg(fir.StackReg) ||
			base == canonReg(fir.NullReg) {
			continue
		}
		// Header/tags live at disp = -1; Dart instance fields start at layout
		// offset >= 8 (tagged displacement >= 7).
		if op.memDisp < 7 {
			continue
		}
		baseExpr := s.lookupRegExpr(base)
		if _, isPP := parsePPOffsetExpr(fir, baseExpr); isPP {
			continue
		}
		if _, isStatic := staticFieldExpr(fir, baseExpr, op.memDisp); isStatic {
			continue
		}
		if _, isConst := baseExpr.(*ir.Const); isConst {
			// Pool-loaded object (e.g. Type object in a TTS check) is not an
			// instance field of `this`.
			continue
		}
		if v, ok := baseExpr.(*ir.Var); ok && v.Kind == ir.VarParam && v.Name == recvName {
			receiverDisps[op.memDisp] = true
			if isPair {
				// A pair load/store off a heap object touches two adjacent
				// 8-byte slots, disqualifying single-field accessor recovery.
				receiverDisps[op.memDisp+8] = true
			}
			continue
		}
		// Accessing a field on a non-receiver object (e.g. `this.delegate.x` or
		// another argument/local) disqualifies this function from being a simple
		// direct field accessor of `this`.
		return false
	}
	return true
}
