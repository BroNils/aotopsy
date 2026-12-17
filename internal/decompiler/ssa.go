package decompiler

import (
	"fmt"

	"aotopsy/internal/sdk"
)

// This file implements a pre-emission reaching-definition FIXPOINT over the CFG
// — the value-flow analysis the recursive, path-sensitive emitter walk cannot do
// on its own. The emitter threads one LiftState along whichever path the
// recursion took, so a register whose value is consistent at a join (or carried
// around a loop back-edge) but was not on the taken path leaked as a raw token.
//
// runFixpoint runs the transfer function (applyBlockToState) over every
// block to a fixpoint, joining predecessor exit states conservatively at each
// block entry. The emitter then FILLS its live-in registers from the fixpoint
// result (seedFromFixpoint) — additive: it only supplies values the walk left
// unknown, never overwriting the emission's own path values (which carry call
// temps the fixpoint cannot name). This supersedes the earlier
// already-emitted-predecessor forward join with a complete all-predecessor,
// back-edge-including fixpoint.
//
// §2-safety: the join keeps a register only when EVERY predecessor agrees on its
// value; any disagreement drops it to unknown — honestly raw, never fabricated —
// unless the register is a join variable (phi.go), in which case it is that
// variable at the block's entry and every incoming edge assigns it.

const ssaMaxFixpointRounds = 24

// applyBlockToState is the state-only transfer function: it mutates s exactly as
// emitting the block's instructions would mutate the register state, but emits
// nothing. It is the reusable "what does this instruction do to the value state"
// core, separated from the "how do we print it" emission.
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
			isSTC := isSubtypeTestCacheCall(fir, s, ins)
			returnsBool := isBoolReturningCall(fir, ins)
			s.clearVolatileBoolRegs()
			s.clearVolatileVMObjs()
			// A call result is opaque to a pre-emission pass (its rendered value
			// is an emission-time temp), so the return register becomes unknown.
			s.clobberReg(fir.ReturnReg)
			// Likewise the second field of an unboxed record, which only a
			// Dart call writes (pairreturn.go).
			if knownDartCall(fir, ins) {
				s.clobberReg(fir.SecondReturnReg)
			}
			if returnsBool {
				s.setBoolReg(fir.ReturnReg)
			}
			if allocKind := callAllocVMObj(ins, symbols); allocKind != vmObjNone {
				s.setVMObj(fir.ReturnReg, allocKind)
			}
			if isSTC {
				delete(s.Regs, canonReg(fir.SubtypeTestCacheReg))
				if fir.SubtypeTestCacheResultReg != "" {
					s.clobberReg(fir.SubtypeTestCacheResultReg)
					s.setBoolReg(fir.SubtypeTestCacheResultReg)
				}
			}
			s.clearCmp()
		case OpLoadPool:
			applyLoadPoolState(s, ins, pool)
		case OpBranch, OpJump, OpReturn:
			// Control-flow ops carry no value definition of their own; the compare
			// that feeds a branch is a preceding OpOther already applied above.
		default:
			ApplyOther(fir, s, ins)
		}
	}
}

// applyLoadPoolState mirrors emitLoadPool's effect on the register state.
func applyLoadPoolState(s *LiftState, ins Instr, pool PoolLookup) {
	if ins.Target == "" {
		return
	}
	dst := ins.Target
	if pool != nil && ins.PoolIndex >= 0 {
		if disp, ok := pool(ins.PoolIndex); ok {
			s.setReg(dst, dartPoolDisplay(disp))
			return
		}
	}
	if ins.PoolIndex >= 0 {
		s.setReg(dst, fmt.Sprintf("pool[%d]", ins.PoolIndex))
		return
	}
	s.setReg(dst, "pool[?]")
}

// clobberReg drops the tracked value of reg (and its canonical alias).
func (s *LiftState) clobberReg(reg string) {
	if reg == "" {
		return
	}
	cr := canonReg(reg)
	delete(s.Regs, cr)
	delete(s.BoolRegs, cr)
	delete(s.VMObj, cr)
	s.clearRegClass(reg)
}

// seedPinnedState builds only the register facts that remain valid independent
// of how control reached a block. This is the safe seed for predecessorless
// non-entry/orphan blocks: source parameters, CODE_REG and ARGS_DESC_REG are
// entry-ABI facts and must not be invented there.
func seedPinnedState(fir *FuncIR) *LiftState {
	s := newLiftState(fir.NullReg)
	if fir.ThreadReg != "" {
		s.setReg(fir.ThreadReg, sdk.SymTHR)
	}
	if fir.PoolReg != "" {
		s.setReg(fir.PoolReg, sdk.SymPP)
	}
	if fir.StackReg != "" {
		s.setReg(fir.StackReg, sdk.SymSP)
	}
	if fir.HeapBitsReg != "" {
		s.setReg(fir.HeapBitsReg, sdk.SymHeapBits)
	}
	if fir.HeapBaseReg != "" {
		s.setReg(fir.HeapBaseReg, sdk.SymHeapBase)
	}
	if fir.BarrierMaskReg != "" {
		s.setReg(fir.BarrierMaskReg, sdk.SymBarrierMask)
	}
	return s
}

// seedEntryState extends seedPinnedState with facts that are true specifically
// at the function entry ABI: CODE/argsDesc, the declared parameters (params:
// register -> the name the signature gives it, the emitter's own seeding) and
// type-test ABI operands. A parameter register the signature does not declare
// is not seeded: naming it `arg<i>` declared a parameter the signature did
// not have, under a name the signature may give a different register.
func seedEntryState(fir *FuncIR, params map[string]string, entryBoolRegs map[string]bool, entryVMObjs map[string]vmObjKind) *LiftState {
	s := seedPinnedState(fir)
	if fir.CodeReg != "" {
		s.setReg(fir.CodeReg, sdk.SymCode)
	}
	if fir.ArgsDescReg != "" {
		s.setReg(fir.ArgsDescReg, sdk.SymArgsDesc)
	}
	for reg, name := range params {
		s.setReg(reg, name)
	}
	for reg := range entryBoolRegs {
		s.setBoolReg(reg)
	}
	for reg, kind := range entryVMObjs {
		s.setVMObj(reg, kind)
	}
	// Do not seed FPU argument registers with invented `fpargN` identifiers.
	// ComputeCallingConvention allocates GPR and FPU locations from each logical
	// parameter's Representation, and the exact unboxing representation is not
	// always serialized in Full AOT. FPU-bank position therefore does not prove a
	// source parameter position/name. Leaving it raw is an explicit unresolved
	// fact instead of emitting an undeclared pseudo-parameter.
	seedTypeTestABI(fir, s)
	return s
}

// seedTypeTestABI names the operands a type-testing stub is entered with.
//
// These stubs receive their operands in TypeTestABI registers, which are
// NOT the Dart argument registers: kInstanceReg is R0 on ARM64 and RAX on
// x86_64, and neither appears in DartCallingConvention::kCpuRegistersForArgs.
// Nothing seeded them, and since a stub never writes them either, every
// read printed the bare register name. That single omission accounted for
// 511 of 794 leaked tokens on ARM64 -- all x0, all inside
// TypeTestingStub_* -- and 287 of 444 on x86_64, all rax.
//
// Applied only to functions that ARE such stubs. In any other function
// these are ordinary registers, and naming R0 "instance" there would be a
// confident wrong answer rather than a missing one.
func seedTypeTestABI(fir *FuncIR, s *LiftState) {
	if !fir.IsTypeTestStub() {
		return
	}
	for reg, role := range fir.TypeTestABIRegs {
		s.setReg(reg, role)
	}
}

// joinStates conservatively merges predecessor exit states: a register survives
// only when every state carries it with the same value. Disagreement (a
// divergent or loop-carried value) drops it to unknown.
func joinStates(states []*LiftState) *LiftState {
	if len(states) == 0 {
		return &LiftState{Regs: map[string]string{}, Locals: map[int64]string{}, RegClass: map[string]int{}}
	}
	out := &LiftState{Regs: make(map[string]string), Locals: states[0].Locals, RegClass: make(map[string]int)}
	base := states[0]
	for reg, val := range base.Regs {
		agree := true
		for _, s := range states[1:] {
			if v, ok := s.Regs[reg]; !ok || v != val {
				agree = false
				break
			}
		}
		if agree {
			out.Regs[reg] = val
		}
	}
	for reg, cid := range base.RegClass {
		agree := true
		for _, s := range states[1:] {
			if c, ok := s.RegClass[reg]; !ok || c != cid {
				agree = false
				break
			}
		}
		if agree {
			out.RegClass[reg] = cid
		}
	}
	if len(base.ClassIDRegs) > 0 {
		for reg := range base.ClassIDRegs {
			agree := true
			for _, s := range states[1:] {
				if !s.ClassIDRegs[reg] {
					agree = false
					break
				}
			}
			if agree {
				out.setClassIDReg(reg)
			}
		}
	}
	if len(base.BoolRegs) > 0 {
		for reg := range base.BoolRegs {
			agree := true
			for _, s := range states[1:] {
				if !s.BoolRegs[reg] {
					agree = false
					break
				}
			}
			if agree {
				out.setBoolReg(reg)
			}
		}
	}
	if len(base.VMObj) > 0 {
		for reg, kind := range base.VMObj {
			if kind == vmObjNone {
				continue
			}
			agree := true
			for _, s := range states[1:] {
				if s.VMObj[reg] != kind {
					agree = false
					break
				}
			}
			if agree {
				out.setVMObj(reg, kind)
			}
		}
	}
	// The pending comparison, under the same all-predecessors-agree rule.
	//
	// It was simply not carried: joinStates built a fresh state with only
	// Regs, Locals and RegClass, so a branch whose CMP sits in a
	// predecessor block lost its operands and the emitter printed
	// `if (/* cond */)`. LiftState.Clone and MergeJoin both already carry
	// LastCmp/HasCmp, so this was an omission in one of three places that
	// handle the same field, not a decision.
	out.HasCmp = base.HasCmp
	out.LastCmp = base.LastCmp
	out.CmpBits = base.CmpBits
	out.CmpKind = base.CmpKind
	out.CmpIsClassID = base.CmpIsClassID
	out.CmpBoolExpr = base.CmpBoolExpr
	for _, s := range states[1:] {
		if !s.HasCmp || s.LastCmp != out.LastCmp || s.CmpBits != out.CmpBits || s.CmpKind != out.CmpKind || s.CmpIsClassID != out.CmpIsClassID || s.CmpBoolExpr != out.CmpBoolExpr {
			out.clearCmp()
			break
		}
	}
	return out
}

// runFixpoint runs the reaching-definition fixpoint and returns, per block ID,
// the register state that reaches its entry. Bounded iteration converges for
// loops (a back-edge that keeps changing a register drops it to unknown, which
// is a stable fixpoint).
//
// params are the declared parameters' registers and names (seedEntryState).
// phis are the join variables (phi.go): at their block the register IS the
// variable, whatever the predecessors hold, so the values propagated from there
// name it and agree around a loop. idioms are the compiler-generated paths
// (idiompath.go): their skipped blocks take no part in a join, and A binds the
// register the walk binds. The result feeds seedFromFixpoint (fill unknown
// live-ins).
func runFixpoint(fir *FuncIR, symbols SymbolLookup, pool PoolLookup, params map[string]string, entryBoolRegs map[string]bool, entryVMObjs map[string]vmObjKind, phis map[int][]string, idioms map[int]idiomPath) (entry []*LiftState, converged bool) {
	n := len(fir.Blocks)
	if n == 0 {
		return nil, true
	}
	elided := idiomSkipSet(idioms)
	entry = make([]*LiftState, n)
	exit := make([]*LiftState, n)
	entryID, hasEntry := fir.entryBlockID()
	if !hasEntry {
		// Without a real entry block, there is no sound place to inject ABI
		// parameters. Disable SSA enrichment rather than assuming slice index 0.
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
				in = seedEntryState(fir, params, entryBoolRegs, entryVMObjs)
			} else if len(preds) == 0 {
				// A predecessorless non-entry block is not another function entry.
				// Seeding arg0/CODE/argsDesc here fabricates values for unreachable
				// slow paths and data islands that happen to decode as blocks.
				in = seedPinnedState(fir)
			} else {
				pe := make([]*LiftState, 0, len(preds))
				for _, p := range preds {
					if p >= 0 && p < n && exit[p] != nil && !elided[p] {
						pe = append(pe, exit[p])
					}
				}
				in = joinStates(pe)
			}
			for _, r := range phis[bi] {
				in.Regs[r] = joinPhiName(bi, r)
				delete(in.RegClass, r)
				delete(in.ClassIDRegs, r)
			}
			in.Pool = pool
			out := in.Clone()
			applyBlockToState(fir, out, blk, symbols, pool)
			if p, ok := idioms[bi]; ok && p.reg != "" {
				out.setReg(p.reg, idiomValue(fir, out, p))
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
	// A partial fixpoint is unsafe to consume: joinStates intentionally ignores
	// predecessors whose exit state is still nil, so an intermediate round can
	// temporarily claim a value is common to all *known* predecessors even when
	// a not-yet-propagated path disagrees. If the bounded analysis does not
	// converge, disable SSA enrichment rather than leaking that transient claim
	// into emitted pseudocode.
	return nil, false
}

// fixpointVisitOrder returns the block IDs in reverse post-order of a DFS from
// the entry, followed by the blocks the entry cannot reach (in ID order). In
// reverse post-order every predecessor except a back-edge source is visited
// before its successor, so an acyclic CFG converges in two rounds regardless of
// how the blocks happen to be laid out in the slice.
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
	if !regsEqual(a.Regs, b.Regs) || len(a.RegClass) != len(b.RegClass) || len(a.ClassIDRegs) != len(b.ClassIDRegs) || len(a.BoolRegs) != len(b.BoolRegs) || len(a.VMObj) != len(b.VMObj) {
		return false
	}
	for reg, cid := range a.RegClass {
		if b.RegClass[reg] != cid {
			return false
		}
	}
	for reg := range a.ClassIDRegs {
		if !b.ClassIDRegs[reg] {
			return false
		}
	}
	for reg := range a.BoolRegs {
		if !b.BoolRegs[reg] {
			return false
		}
	}
	for reg, kind := range a.VMObj {
		if b.VMObj[reg] != kind {
			return false
		}
	}
	if a.HasCmp != b.HasCmp {
		return false
	}
	return !a.HasCmp || (a.LastCmp == b.LastCmp && a.CmpBits == b.CmpBits && a.CmpKind == b.CmpKind && a.CmpIsClassID == b.CmpIsClassID && a.CmpBoolExpr == b.CmpBoolExpr)
}

func regsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// seedFromFixpoint fills e.state's UNKNOWN live-in registers from the fixpoint's
// computed entry state for block id. Additive only: an emission-time value the
// walk already established (e.g. a call temp) is never overwritten.
func (e *emitter) seedFromFixpoint(id int) {
	if e.blockEntryState == nil || id < 0 || id >= len(e.blockEntryState) {
		return
	}
	st := e.blockEntryState[id]
	if st == nil {
		return
	}
	// Snapshot which registers the walk already knew BEFORE populating st.Regs,
	// so ClassIDRegs, BoolRegs, and VMObj proven alongside st.Regs are not
	// skipped on the subsequent loops.
	walkKnown := make(map[string]bool, len(e.state.Regs))
	for reg := range e.state.Regs {
		walkKnown[reg] = true
	}
	for reg, val := range st.Regs {
		if !walkKnown[reg] {
			e.state.Regs[reg] = val
		}
	}
	for reg, cid := range st.RegClass {
		if _, known := e.state.RegClass[reg]; !known {
			e.state.RegClass[reg] = cid
		}
	}
	for reg := range st.ClassIDRegs {
		if !walkKnown[reg] {
			e.state.setClassIDReg(reg)
		}
	}
	for reg := range st.BoolRegs {
		if !walkKnown[reg] {
			e.state.setBoolReg(reg)
		}
	}
	for reg, kind := range st.VMObj {
		if !walkKnown[reg] && kind != vmObjNone {
			e.state.setVMObj(reg, kind)
		}
	}
	// Additive here too: only supply a comparison the walk does not
	// already have, so the emission's own path value always wins.
	if !e.state.HasCmp && st.HasCmp {
		e.state.setCmp(st.LastCmp[0], st.LastCmp[1], true, st.CmpBits, st.CmpKind)
		e.state.CmpIsClassID = st.CmpIsClassID
		e.state.CmpBoolExpr = st.CmpBoolExpr
	}
}
