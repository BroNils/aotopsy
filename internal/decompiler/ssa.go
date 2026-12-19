package decompiler

import (
	"fmt"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

const ssaMaxFixpointRounds = 24

func applyBlockToState(fir *FuncIR, s *LiftState, blk *Block, symbols SymbolLookup, pool PoolLookup) {
	swStart := switchMachineryStart(fir, blk)
	for i := range blk.Instrs {
		if i >= swStart && i < len(blk.Instrs)-1 {
			continue
		}
		ins := blk.Instrs[i]
		s.clearWrittenRegClasses(fir, ins)
		switch ins.Op {
		case OpCall:
			calleeName := ssaCallTargetName(fir, s, ins, symbols)
			if calleeName == "OptimizedIdenticalWithNumberCheck" || calleeName == "UnoptimizedIdenticalWithNumberCheck" {
				var idArgs []ir.CallArg
				if n := len(s.Pushed); n >= 2 {
					a, b := s.Pushed[n-2].val, s.Pushed[n-1].val
					if a != nil && b != nil {
						idArgs = []ir.CallArg{{Value: a}, {Value: b}}
					}
				}
				s.clobberReg(fir.ReturnReg)
				s.clobberReg(fir.SecondReturnReg)
				s.Cmp = ir.CmpState{
					Valid: true,
					Kind:  ir.CmpInt,
					BoolExpr: &ir.Call{
						Kind:    ir.CallDirect,
						Target:  "identical",
						Args:    idArgs,
						ValType: ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true},
					},
				}
				continue
			}
			isSTC := isSubtypeTestCacheCall(fir, s, ins)
			isNamedSTC := isSubtypeTestCacheStubName(calleeName) && fir.SubtypeTestCacheResultReg != ""
			returnsBool := isBoolReturningCall(fir, ins) || isInstanceOfStubName(calleeName)
			s.clearVolatileBoolRegs()
			s.clearVolatileVMObjs()
			if !isNamedSTC {
				s.clobberReg(fir.ReturnReg)
				if !isStubLikeCallee(calleeName) {
					s.clobberReg(fir.FpuReturnReg)
				}
			}
			if knownDartCall(fir, ins) {
				s.clobberReg(fir.SecondReturnReg)
			}
			if returnsBool && !isNamedSTC {
				s.setBoolReg(fir.ReturnReg)
			}
			if allocKind := callAllocVMObj(ins, symbols); allocKind != ir.VMObjNone && !isNamedSTC {
				s.setVMObj(fir.ReturnReg, allocKind)
			}
			if isSTC || isNamedSTC {
				delete(s.Regs, canonReg(fir.SubtypeTestCacheReg))
				if fir.SubtypeTestCacheResultReg != "" {
					s.clobberReg(fir.SubtypeTestCacheResultReg)
					s.setBoolReg(fir.SubtypeTestCacheResultReg)
				}
			}
			s.clearCmp()
		case OpLoadPool:
			applyLoadPoolState(fir, s, ins, pool)
		case OpBranch, OpJump, OpReturn:
		default:
			ApplyOther(fir, s, ins)
		}
	}
}

func ssaCallTargetName(fir *FuncIR, s *LiftState, ins Instr, symbols SymbolLookup) string {
	if va, isDirect := parseHexVA(ins.Target); isDirect {
		if symbols != nil {
			if sym, ok := symbols(va); ok {
				return cleanCalleeName(sym)
			}
		}
		return ""
	}
	if tv := s.Regs[canonReg(ins.Target)]; tv != nil {
		vt := tv.Type()
		if vt.IsCodeEntry && vt.CodeTarget != "" {
			return cleanCalleeName(vt.CodeTarget)
		}
	}
	if op := parseOperand(ins.Target); op.isMem {
		if _, hasIdx := parseMemIndex(ins.Target); !hasIdx && sdk.IsCodeEntryPointOffset(fir.DartVersion, op.memDisp+1) {
			if base := s.Regs[canonReg(op.memBase)]; base != nil && base.Type().VMKind == ir.VMObjCode && base.Type().CodeTarget != "" {
				return cleanCalleeName(base.Type().CodeTarget)
			}
		}
	}
	return ""
}

func applyLoadPoolState(fir *FuncIR, s *LiftState, ins Instr, pool PoolLookup) {
	if ins.Target == "" {
		return
	}
	dst := ins.Target
	if pool != nil && ins.PoolIndex >= 0 {
		if disp, ok := pool(ins.PoolIndex); ok {
			expr := poolExprWithMeta(fir, disp, ins.PoolIndex)
			if fp, fp32 := isFPReg(dst); fp {
				expr = reinterpretIntConstAsFloat(expr, fp32)
			}
			s.setRegFull(dst, expr)
			return
		}
	}
	if ins.PoolIndex >= 0 {
		s.setRegFull(dst, poolExprWithMeta(fir, fmt.Sprintf("pool[%d]", ins.PoolIndex), ins.PoolIndex))
		return
	}
	s.setRegFull(dst, ir.PoolObjConst("pool[?]", -1, ir.ValType{}))
}

func (s *LiftState) clobberReg(reg string) {
	if reg == "" {
		return
	}
	delete(s.Regs, canonReg(reg))
}

func seedPinnedState(fir *FuncIR) *LiftState {
	s := newLiftState(fir.NullReg)
	if fir.ThreadReg != "" {
		s.Regs[canonReg(fir.ThreadReg)] = ir.PinnedVar(sdk.SymTHR, ir.ValType{VMKind: ir.VMObjThread})
	}
	if fir.PoolReg != "" {
		s.Regs[canonReg(fir.PoolReg)] = ir.PinnedVar(sdk.SymPP, ir.ValType{})
	}
	if fir.StackReg != "" {
		s.Regs[canonReg(fir.StackReg)] = ir.PinnedVar(sdk.SymSP, ir.ValType{})
	}
	if fir.HeapBitsReg != "" {
		s.Regs[canonReg(fir.HeapBitsReg)] = ir.PinnedVar(sdk.SymHeapBits, ir.ValType{})
	}
	if fir.HeapBaseReg != "" {
		s.Regs[canonReg(fir.HeapBaseReg)] = ir.PinnedVar(sdk.SymHeapBase, ir.ValType{})
	}
	if fir.BarrierMaskReg != "" {
		s.Regs[canonReg(fir.BarrierMaskReg)] = ir.PinnedVar(sdk.SymBarrierMask, ir.ValType{})
	}
	return s
}

func seedEntryState(fir *FuncIR, entryRegs map[string]ir.Expr) *LiftState {
	s := seedPinnedState(fir)
	if fir.CodeReg != "" {
		s.Regs[canonReg(fir.CodeReg)] = ir.PinnedVar(sdk.SymCode, ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjCode, NonNull: true})
	}
	if fir.ArgsDescReg != "" {
		// SDK @3.9.2 runtime/vm/dart_entry.h: ArgumentsDescriptor wraps an UntaggedArray.
		s.Regs[canonReg(fir.ArgsDescReg)] = ir.PinnedVar(sdk.SymArgsDesc, ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjArray, NonNull: true})
	}
	for key, expr := range entryRegs {
		if expr != nil {
			s.Regs[key] = expr
		}
	}
	seedTypeTestABI(fir, s)
	return s
}

func seedTypeTestABI(fir *FuncIR, s *LiftState) {
	if !fir.IsTypeTestStub() {
		return
	}
	for reg, role := range fir.TypeTestABIRegs {
		var vt ir.ValType
		switch role {
		case "dstType":
			vt = ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjType, NonNull: true}
		case "instantiatorTypeArgs", "functionTypeArgs":
			vt = ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjTypeArguments}
		case "subtypeTestCache":
			vt = ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjSubtypeTestCache}
		}
		s.Regs[canonReg(reg)] = ir.ParamVar(role, vt)
	}
}

func joinStates(states []*LiftState) *LiftState {
	if len(states) == 0 {
		return &LiftState{Regs: map[string]ir.Expr{}, Locals: map[int64]string{}}
	}
	out := &LiftState{Regs: make(map[string]ir.Expr), Locals: states[0].Locals}
	base := states[0]
	for reg, baseVal := range base.Regs {
		if baseVal == nil {
			continue
		}
		joinedVT := baseVal.Type()
		allPresent := true
		allSameVal := isTrackedValue(reg, baseVal)
		for _, s := range states[1:] {
			v, ok := s.Regs[reg]
			if !ok || v == nil {
				allPresent = false
				break
			}
			joinedVT = joinedVT.Join(v.Type())
			if allSameVal && (!isTrackedValue(reg, v) || !ir.EqualValue(baseVal, v)) {
				allSameVal = false
			}
		}
		if !allPresent {
			continue
		}
		if allSameVal {
			out.Regs[reg] = baseVal.WithType(joinedVT)
		} else if joinedVT != (ir.ValType{}) {
			out.Regs[reg] = ir.RawRegVar(reg, joinedVT)
		}
	}
	if base.Cmp.Valid {
		cmpOK := true
		for _, s := range states[1:] {
			if !s.Cmp.Valid || !s.Cmp.Equal(base.Cmp) {
				cmpOK = false
				break
			}
		}
		if cmpOK {
			out.Cmp = base.Cmp
		}
	}
	if base.InFfiNative {
		ffiOK := true
		for _, s := range states[1:] {
			if !s.InFfiNative {
				ffiOK = false
				break
			}
		}
		out.InFfiNative = ffiOK
	}
	return out
}

func runFixpoint(fir *FuncIR, symbols SymbolLookup, pool PoolLookup, entryRegs map[string]ir.Expr, phis map[int][]string, idioms map[int]idiomPath, noReturn func(int) bool) (entry []*LiftState, converged bool) {
	n := len(fir.Blocks)
	if n == 0 {
		return nil, true
	}
	elided := idiomSkipSet(idioms)
	entry = make([]*LiftState, n)
	exit := make([]*LiftState, n)
	entryID, hasEntry := fir.entryBlockID()
	if !hasEntry {
		return nil, false
	}

	order := fixpointVisitOrder(fir, entryID)
	for round := 0; round < ssaMaxFixpointRounds; round++ {
		changed := false
		for _, bi := range order {
			blk := &fir.Blocks[bi]
			var in *LiftState
			preds := blk.Preds
			if bi == entryID {
				in = seedEntryState(fir, entryRegs)
			} else if len(preds) == 0 {
				in = seedPinnedState(fir)
			} else {
				pe := make([]*LiftState, 0, len(preds))
				for _, p := range preds {
					if p >= 0 && p < n && exit[p] != nil && !elided[p] && (noReturn == nil || !noReturn(p)) {
						pe = append(pe, exit[p])
					}
				}
				in = joinStates(pe)
			}
			for _, r := range phis[bi] {
				var phiVT ir.ValType
				if existing := in.Regs[r]; existing != nil {
					et := existing.Type()
					phiVT.IsBool = et.IsBool
					phiVT.VMKind = et.VMKind
					if et.IsBool {
						phiVT.Repr = ir.ReprBool
					}
				}
				in.Regs[r] = ir.PhiVar(joinPhiName(bi, r), phiVT)
			}
			in.Pool = pool
			if exit[bi] != nil && entry[bi] != nil && liftStatesEqual(entry[bi], in) {
				continue
			}
			out := in.Clone()
			applyBlockToState(fir, out, blk, symbols, pool)
			if p, ok := idioms[bi]; ok && p.reg != "" {
				out.setRegFull(p.reg, idiomValue(fir, out, p))
			}
			if exit[bi] == nil || !liftStatesEqual(exit[bi], out) {
				exit[bi] = out
				entry[bi] = in
				changed = true
			} else {
				entry[bi] = in
			}
		}
		if !changed {
			return entry, true
		}
	}
	return nil, false
}

func fixpointVisitOrder(fir *FuncIR, entryID int) []int {
	n := len(fir.Blocks)
	seen := make([]bool, n)
	post := make([]int, 0, n)
	type frame struct{ id, next int }
	stack := []frame{{id: entryID}}
	seen[entryID] = true
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		succs := fir.Blocks[top.id].Succs
		if top.next < len(succs) {
			s := succs[top.next].BlockID
			top.next++
			if s >= 0 && s < n && !seen[s] {
				seen[s] = true
				stack = append(stack, frame{id: s})
			}
			continue
		}
		post = append(post, top.id)
		stack = stack[:len(stack)-1]
	}
	order := make([]int, 0, n)
	for i := len(post) - 1; i >= 0; i-- {
		order = append(order, post[i])
	}
	for i := 0; i < n; i++ {
		if !seen[i] {
			order = append(order, i)
		}
	}
	return order
}

func liftStatesEqual(a, b *LiftState) bool {
	if a == nil || b == nil {
		return a == b
	}
	if len(a.Regs) != len(b.Regs) {
		return false
	}
	for k, v := range a.Regs {
		bv, ok := b.Regs[k]
		if !ok || !ir.Equal(v, bv) {
			return false
		}
	}
	return a.InFfiNative == b.InFfiNative && a.Cmp.Equal(b.Cmp)
}

func mergeValType(primary, fallback ir.ValType) ir.ValType {
	out := primary
	if out.Repr == ir.ReprUnknown {
		out.Repr = fallback.Repr
	}
	if out.ClassID == 0 {
		out.ClassID = fallback.ClassID
	}
	if out.VMKind == ir.VMObjNone {
		out.VMKind = fallback.VMKind
	}
	if !out.HasPoolIndex && fallback.HasPoolIndex {
		out.PoolIndex = fallback.PoolIndex
		out.HasPoolIndex = true
	}
	if !out.NonNull {
		out.NonNull = fallback.NonNull
	}
	if !out.IsBool {
		out.IsBool = fallback.IsBool
	}
	if !out.IsClassID {
		out.IsClassID = fallback.IsClassID
	}
	if out.THRStub == "" {
		out.THRStub = fallback.THRStub
	}
	if !out.NativeTransition {
		out.NativeTransition = fallback.NativeTransition
	}
	if out.TTSTypeName == "" {
		out.TTSTypeName = fallback.TTSTypeName
	}
	if !out.HasTTSPool && fallback.HasTTSPool {
		out.TTSPoolIndex = fallback.TTSPoolIndex
		out.HasTTSPool = true
	}
	if out.CodeTarget == "" {
		out.CodeTarget = fallback.CodeTarget
	}
	if !out.IsCodeEntry {
		out.IsCodeEntry = fallback.IsCodeEntry
	}
	if !out.IsTTSEntry {
		out.IsTTSEntry = fallback.IsTTSEntry
	}
	if !out.IsClosureEntry {
		out.IsClosureEntry = fallback.IsClosureEntry
	}
	if !out.HasRecordShape && fallback.HasRecordShape {
		out.RecordShape = fallback.RecordShape
		out.HasRecordShape = true
	}
	return out
}

func (e *emitter) seedFromFixpoint(id int) {
	if e.blockEntryState == nil || id < 0 || id >= len(e.blockEntryState) {
		return
	}
	st := e.blockEntryState[id]
	if st == nil {
		return
	}
	for reg, val := range st.Regs {
		if val == nil {
			continue
		}
		cur := e.state.Regs[reg]
		if !isTrackedValue(reg, cur) {
			if isTrackedValue(reg, val) {
				if cur != nil {
					vt := mergeValType(val.Type(), cur.Type())
					if vt != val.Type() {
						e.state.Regs[reg] = val.WithType(vt)
						continue
					}
				}
				e.state.Regs[reg] = val
			} else if cur == nil {
				e.state.Regs[reg] = val
			} else {
				vt := mergeValType(cur.Type(), val.Type())
				if vt != cur.Type() {
					e.state.Regs[reg] = cur.WithType(vt)
				}
			}
		} else {
			vt := mergeValType(cur.Type(), val.Type())
			if vt != cur.Type() {
				e.state.Regs[reg] = cur.WithType(vt)
			}
		}
	}
	if !e.state.Cmp.Valid && st.Cmp.Valid {
		e.state.Cmp = st.Cmp
	}
	if !e.state.InFfiNative && st.InFfiNative {
		e.state.InFfiNative = true
	}
}
