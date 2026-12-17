package decompiler

import (
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/decompiler/stmt"
	"aotopsy/internal/sdk"
)

// Join variables (phis).
//
// The emitter walks the CFG recursively and threads ONE register state along
// the path it happens to take. At a block with several predecessors that state
// is the first path's: a value chosen on two arms of a diamond (`c ? 4 : 0`),
// the loop counter at a loop header, the result of a slow path that boxes a
// value -- all printed as whichever definition the walk saw first. That is the
// single most common way the output stated a wrong value (F-008, F-007, F-035).
//
// What the compiler did is exactly what SSA describes: at a join the register
// holds one of several definitions, chosen by the edge taken. The SDK resolves
// phis with parallel moves at the end of each predecessor (Goto/TargetEntry
// emitting the block's ParallelMove, FlowGraphCompiler::EmitMove); here the
// inverse is a join variable `phi_bJ_<reg>`, assigned on every edge into J and
// read inside J.
//
// Placement is pruned SSA (Cytron et al.; Briggs et al.): register r gets a
// join variable at block J when J is in the iterated dominance frontier of r's
// definitions and r is live on entry to J. A variable is itself a definition,
// so the block after a loop header's interrupt check reads the header's
// variable rather than getting a second one. Placement is computed from
// instructions, not from rendered values, so two definitions that happen to
// print alike are still one variable.
//
// A variable one of whose inputs is undefined -- clobbered by a call, never
// written and not an entry argument, or itself such a variable -- is dropped:
// nothing can be said about the register on that path, and the emitter leaves
// it unknown.

// Reaching-definition ids. Real definitions are numbered from defFirst.
const (
	defEntry = 0 // the value the register held at function entry
	defUndef = 1 // clobbered by a call: no value on this path
	defFirst = 2
)

// regEffects is the canonical-register read and write set of one instruction
// as the EMITTER sees it: what its rendering reads, what it defines, and what a
// call destroys.
//
// pairCall says a call returns an unboxed record (callReturnsPair), so it also
// defines SecondReturnReg.
func regEffects(fir *FuncIR, ins Instr, clobbered []string, pairCall bool) (reads, defs, kills []string) {
	canon := func(regs []string) []string {
		out := make([]string, 0, len(regs))
		for _, r := range regs {
			if c := canonReg(r); c != "" && !isZeroReg(r) {
				out = append(out, c)
			}
		}
		return out
	}
	switch ins.Op {
	case OpCall:
		if isRegisterToken(strings.ToLower(ins.Target)) {
			reads = append(reads, canonReg(ins.Target))
		}
		// Register-convention arguments are what the call rendering binds
		// (callArgExprs; FPU arguments are not bound); before 3.4.3 ArgRegs is
		// empty and arguments are stack slots.
		reads = append(reads, canon(fir.ArgRegs)...)
		defs = canon([]string{fir.ReturnReg, fir.FpuReturnReg})
		if pairCall {
			defs = append(defs, canonReg(fir.SecondReturnReg))
		}
		kills = clobbered
		return reads, defs, kills
	case OpReturn:
		// The FPU return register is only a fallback of returnValue; it holds
		// the result when the function returns an unboxed double.
		if fir.ReturnType == "double" {
			return canon([]string{fir.ReturnReg, fir.FpuReturnReg}), nil, nil
		}
		if fir.ReturnsPair {
			return canon([]string{fir.ReturnReg, fir.SecondReturnReg}), nil, nil
		}
		return canon([]string{fir.ReturnReg}), nil, nil
	case OpBranch:
		if ins.CondKind != "cmp" && ins.CondReg != "" {
			reads = canon([]string{ins.CondReg})
		}
		return reads, nil, nil
	case OpJump:
		if isRegisterToken(strings.ToLower(ins.Target)) {
			reads = canon([]string{ins.Target})
		}
		return reads, nil, nil
	case OpLoadPool:
		if ins.Target != "" {
			defs = canon([]string{ins.Target})
		}
		return nil, defs, nil
	}
	r, w := inspectInstrRegUsage(ins, "")
	reads = canon(r)
	defs = canon(append(w, ins.DefRegs...))
	for _, pl := range ins.PoolLoads {
		defs = append(defs, canonReg(pl.Reg))
	}
	return reads, defs, nil
}

// pinnedRegs are registers whose value is fixed for the whole function (VM
// roles) or that the emitter models separately (the stack/frame pointers).
func pinnedRegs(fir *FuncIR) map[string]bool {
	out := map[string]bool{}
	for _, r := range []string{fir.ThreadReg, fir.PoolReg, fir.StackReg, fir.FrameReg, fir.LinkReg,
		fir.NullReg, fir.HeapBitsReg, fir.HeapBaseReg, fir.BarrierMaskReg, "sp", "rsp", "rbp"} {
		if r != "" {
			out[canonReg(r)] = true
		}
	}
	return out
}

// callClobbered lists the canonical registers a Dart call destroys besides the
// return registers it defines: every allocatable CPU register
// (sdk.DartCallClobberedGPRs, from linearscan.cc's BlockCpuRegisters over
// kAllCpuRegistersList) and every FPU register.
func callClobbered(fir *FuncIR) []string {
	isX86 := fir.ThreadReg == sdk.X86ThreadRegStr
	var out []string
	if gprs, ok := sdk.DartCallClobberedGPRs(fir.DartVersion, !isX86); ok {
		for _, g := range gprs {
			name := sdk.ARM64RegName(g)
			if isX86 {
				name = sdk.X86RegName(g)
			}
			if name != "" {
				out = append(out, canonReg(name))
			}
		}
	}
	if isX86 {
		for i := 0; i < 16; i++ {
			out = append(out, fmt.Sprintf("xmm%d", i))
		}
	} else {
		for i := 0; i < 32; i++ {
			out = append(out, fmt.Sprintf("v%d", i))
		}
	}
	return out
}

// entryValued reports whether register r holds a meaningful value at function
// entry: a candidate argument register or one of the seeded VM registers.
func entryValued(fir *FuncIR, r string) bool {
	for _, a := range fir.ArgRegs {
		if canonReg(a) == r {
			return true
		}
	}
	return r == canonReg(fir.CodeReg) || r == canonReg(fir.ArgsDescReg)
}

// computeJoinPhis returns, per block id, the registers that need a join
// variable there, sorted.
//
// slowPath reports the blocks that only call a stack-overflow or write-barrier
// stub. Those stubs preserve every allocatable register -- the shared slow-path
// stubs push and pop all of them around the runtime call
// (GenerateSharedStubGeneric, stub_code_compiler_{arm64,x64}.cc), and the write
// barrier saves the registers it uses -- so their call defines nothing. Taking
// it for an ordinary call made every value live across a loop's interrupt check
// a join of itself and "the call's result".
//
// elided are the blocks idiom paths skip (idiompath.go): they produce the
// same value as the fast path or never return, so their edge into the
// continuation is not a choice between values and is left out, like an
// unreachable block.
func computeJoinPhis(fir *FuncIR, slowPath func(blockID int) bool, elided map[int]bool) map[int][]string {
	n := len(fir.Blocks)
	if n == 0 {
		return nil
	}
	pinned := pinnedRegs(fir)
	clobbered := callClobbered(fir)

	type effect struct{ reads, defs, kills []string }
	effects := make([][]effect, n)
	for bi := range fir.Blocks {
		effects[bi] = make([]effect, len(fir.Blocks[bi].Instrs))
		preserving := slowPath != nil && slowPath(bi)
		swStart := switchMachineryStart(fir, &fir.Blocks[bi])
		sw := fir.SwitchDispatches[bi]
		for ii, ins := range fir.Blocks[bi].Instrs {
			if preserving && ins.Op == OpCall {
				continue
			}
			if ii >= swStart && ii < len(fir.Blocks[bi].Instrs)-1 {
				continue
			}
			if sw != nil && ii == len(fir.Blocks[bi].Instrs)-1 && ins.Op == OpJump {
				if sw.IndexReg != "" {
					if cr := canonReg(sw.IndexReg); cr != "" {
						effects[bi][ii] = effect{reads: []string{cr}}
					}
				}
				continue
			}
			pair := ins.Op == OpCall && callReturnsPair(fir, fir.Blocks[bi].Instrs, ii)
			r, d, k := regEffects(fir, ins, clobbered, pair)
			effects[bi][ii] = effect{r, d, k}
		}
	}

	// Each block's net definitions: the last definition of every register it
	// changes, with an id per defining instruction. A register pushed and
	// popped back is unchanged (stackmodel.go: a save/restore around a stub
	// call or a scratch spill), whatever the block did with it in between.
	gen := make([]map[string]int, n)
	id := defFirst
	for bi := range fir.Blocks {
		gen[bi] = map[string]int{}
		type saved struct {
			reg   string // "" for a value that is not a register
			bytes int64
			def   int
			had   bool
			slots map[int64]saved // a reservation's x64 XMM saves, by offset
		}
		var stack []saved
		restore := func(c string, s saved) {
			if s.had {
				gen[bi][c] = s.def
			} else {
				delete(gen[bi], c)
			}
		}
		reservation := func(off int64) map[int64]saved {
			if len(stack) == 0 || stack[len(stack)-1].slots == nil || off < 0 || off+16 > stack[len(stack)-1].bytes {
				return nil
			}
			return stack[len(stack)-1].slots
		}
		for ii, ef := range effects[bi] {
			op := classifyStackOp(fir, fir.Blocks[bi].Instrs[ii].Src)
			switch op.kind {
			case stackPush:
				for _, r := range op.regs {
					c := ""
					if isRegisterToken(r) {
						c = canonReg(r)
					}
					d, had := gen[bi][c]
					stack = append(stack, saved{reg: c, bytes: op.bytes, def: d, had: had})
				}
				id++
				continue
			case stackPop:
				for _, r := range op.regs {
					c := canonReg(r)
					if len(stack) > 0 && stack[len(stack)-1].reg == c && stack[len(stack)-1].bytes == op.bytes {
						restore(c, stack[len(stack)-1])
					} else {
						gen[bi][c] = id
					}
					if len(stack) > 0 {
						stack = stack[:len(stack)-1]
					}
				}
				id++
				continue
			case stackReserve:
				stack = append(stack, saved{bytes: op.bytes, slots: map[int64]saved{}})
			case stackSave:
				if slots := reservation(op.off); slots != nil {
					c := canonReg(op.regs[0])
					d, had := gen[bi][c]
					slots[op.off] = saved{reg: c, bytes: 16, def: d, had: had}
					id++
					continue
				}
			case stackRestore:
				if slots := reservation(op.off); slots != nil {
					c := canonReg(op.regs[0])
					if s, ok := slots[op.off]; ok && s.reg == c {
						restore(c, s)
						id++
						continue
					}
				}
			case stackReset:
				stack = nil
			case stackDrop:
				for left := op.bytes; left > 0 && len(stack) > 0; stack = stack[:len(stack)-1] {
					left -= stack[len(stack)-1].bytes
				}
			}
			for _, k := range ef.kills {
				gen[bi][k] = defUndef
			}
			for _, d := range ef.defs {
				gen[bi][d] = id
			}
			id++
		}
	}

	// Liveness: use/def per block, then the backward fixpoint.
	use := make([]map[string]bool, n)
	def := make([]map[string]bool, n)
	for bi := range fir.Blocks {
		use[bi], def[bi] = map[string]bool{}, map[string]bool{}
		seen := map[string]bool{}
		for _, ef := range effects[bi] {
			for _, r := range ef.reads {
				if !seen[r] {
					use[bi][r] = true
				}
			}
			for _, d := range ef.defs {
				seen[d] = true
			}
			for _, k := range ef.kills {
				seen[k] = true
			}
		}
		for r := range gen[bi] {
			def[bi][r] = true
		}
	}
	liveIn := make([]map[string]bool, n)
	for bi := range liveIn {
		liveIn[bi] = map[string]bool{}
	}
	for changed := true; changed; {
		changed = false
		for bi := n - 1; bi >= 0; bi-- {
			in := map[string]bool{}
			for r := range use[bi] {
				in[r] = true
			}
			for _, s := range fir.Blocks[bi].Succs {
				if s.BlockID < 0 || s.BlockID >= n {
					continue
				}
				for r := range liveIn[s.BlockID] {
					if !def[bi][r] {
						in[r] = true
					}
				}
			}
			if len(in) != len(liveIn[bi]) {
				liveIn[bi] = in
				changed = true
			}
		}
	}

	entryID, hasEntry := fir.entryBlockID()
	if !hasEntry {
		return nil
	}
	idom := dominators(fir)
	reachable := func(b int) bool { return b >= 0 && b < n && idom[b] >= 0 && !elided[b] }

	// Placement: the iterated dominance frontier of every register's
	// definition sites (a call's kill is a definition too: the value changes),
	// kept where the register is live.
	df := dominanceFrontiers(fir, idom, reachable)
	defSites := map[string][]int{}
	for bi := range fir.Blocks {
		for d := range gen[bi] {
			if !pinned[d] {
				defSites[d] = append(defSites[d], bi)
			}
		}
	}
	phi := make([]map[string]bool, n)
	for bi := range phi {
		phi[bi] = map[string]bool{}
	}
	universe := map[string]bool{}
	for r, sites := range defSites {
		placed := map[int]bool{}
		work := append([]int(nil), sites...)
		for len(work) > 0 {
			b := work[len(work)-1]
			work = work[:len(work)-1]
			for _, j := range df[b] {
				if placed[j] {
					continue
				}
				placed[j] = true
				work = append(work, j)
				if liveIn[j][r] {
					phi[j][r] = true
					universe[r] = true
				}
			}
		}
	}
	if len(universe) == 0 {
		return nil
	}

	// An id per join variable.
	phiID := map[[2]string]int{}
	phiDef := func(b int, r string) int {
		k := [2]string{fmt.Sprint(b), r}
		if v, ok := phiID[k]; ok {
			return v
		}
		phiID[k] = id
		id++
		return phiID[k]
	}

	// Drop the variables with an undefined or a single input, then recompute:
	// a dropped variable makes the register undefined (or a plain value) at its
	// block, which can decide another one.
	for {
		incoming := reachingDefsAtJoins(fir, reachable, entryID, universe, gen, phi, phiDef)
		removed := false
		for bi := range fir.Blocks {
			for r := range phi[bi] {
				ds := incoming[bi][r]
				delete(ds, phiDef(bi, r)) // a loop carrying the variable unchanged
				if !reachable(bi) || len(ds) < 2 || ds[defUndef] || (ds[defEntry] && !entryValued(fir, r)) {
					delete(phi[bi], r)
					removed = true
				}
			}
		}
		if !removed {
			break
		}
	}

	phis := map[int][]string{}
	for bi := range fir.Blocks {
		if len(phi[bi]) == 0 {
			continue
		}
		regs := make([]string, 0, len(phi[bi]))
		for r := range phi[bi] {
			regs = append(regs, r)
		}
		sort.Strings(regs)
		phis[bi] = regs
	}
	return phis
}

// dominanceFrontiers returns DF(b) for every block that takes part (Cooper,
// Harvey & Kennedy, "A Simple, Fast Dominance Algorithm", fig. 5). Removing a
// block whose only predecessor dominates its only successor, as an elided slow
// path is, leaves every other block's immediate dominator unchanged.
func dominanceFrontiers(fir *FuncIR, idom []int, takesPart func(int) bool) [][]int {
	n := len(fir.Blocks)
	df := make([][]int, n)
	in := make([]map[int]bool, n)
	for b := range fir.Blocks {
		if !takesPart(b) {
			continue
		}
		var preds []int
		for _, p := range fir.Blocks[b].Preds {
			if takesPart(p) {
				preds = append(preds, p)
			}
		}
		if len(preds) < 2 {
			continue
		}
		for _, p := range preds {
			for runner := p; runner != idom[b]; runner = idom[runner] {
				if in[runner] == nil {
					in[runner] = map[int]bool{}
				}
				if !in[runner][b] {
					in[runner][b] = true
					df[runner] = append(df[runner], b)
				}
				if runner == idom[runner] {
					break
				}
			}
		}
	}
	return df
}

// reachingDefsAtJoins returns, for every block, the definitions of each
// register in universe that reach its entry over its reachable predecessors. A
// join variable at a block is the definition its own instructions start from.
func reachingDefsAtJoins(fir *FuncIR, reachable func(int) bool, entryID int, universe map[string]bool,
	gen []map[string]int, phi []map[string]bool, phiDef func(int, string) int) []map[string]map[int]bool {
	n := len(fir.Blocks)
	incoming := make([]map[string]map[int]bool, n)
	out := make([]map[string]map[int]bool, n)
	for b := range fir.Blocks {
		incoming[b], out[b] = map[string]map[int]bool{}, map[string]map[int]bool{}
		for r := range universe {
			incoming[b][r], out[b][r] = map[int]bool{}, map[int]bool{}
		}
		if b == entryID {
			for r := range universe {
				incoming[b][r][defEntry] = true
			}
		}
	}
	add := func(set map[int]bool, d int) bool {
		if set[d] {
			return false
		}
		set[d] = true
		return true
	}
	for changed := true; changed; {
		changed = false
		for b := 0; b < n; b++ {
			if !reachable(b) {
				continue
			}
			for r := range universe {
				in := incoming[b][r]
				for _, p := range fir.Blocks[b].Preds {
					if !reachable(p) {
						continue
					}
					for d := range out[p][r] {
						changed = add(in, d) || changed
					}
				}
				if d, ok := gen[b][r]; ok {
					changed = add(out[b][r], d) || changed
					continue
				}
				if phi[b][r] {
					changed = add(out[b][r], phiDef(b, r)) || changed
					continue
				}
				for d := range in {
					changed = add(out[b][r], d) || changed
				}
			}
		}
	}
	return incoming
}

// joinPhiName names the join variable of register reg at block id.
func joinPhiName(blockID int, reg string) string {
	return fmt.Sprintf("phi_b%d_%s", blockID, reg)
}

// enterJoinBlock binds every join variable of block id to its register, so
// the block's reads see the variable rather than one predecessor's value.
//
// Frame slots get no variables (a reload reads what its path stored, see
// isStableSlotValue), so at a join their recorded values are replaced by the
// fixpoint's, which keeps a slot only when every predecessor stored the same
// thing; the walk's own state is just the first path it took.
func (e *emitter) enterJoinBlock(id int) {
	real := 0
	for _, p := range e.fir.Blocks[id].Preds {
		if !e.idiomSkip[p] {
			real++
		}
	}
	if real >= 2 {
		var joined map[string]string
		var joinedBool map[string]bool
		var joinedVMObj map[string]vmObjKind
		if e.blockEntryState != nil && e.blockEntryState[id] != nil {
			joined = e.blockEntryState[id].Regs
			joinedBool = e.blockEntryState[id].BoolRegs
			joinedVMObj = e.blockEntryState[id].VMObj
		}
		for k := range e.state.Regs {
			if isFrameSlotName(k) {
				delete(e.state.Regs, k)
			}
		}
		for k, v := range joined {
			if isFrameSlotName(k) {
				e.state.Regs[k] = v
			}
		}
		for k := range e.state.BoolRegs {
			if isFrameSlotName(k) {
				delete(e.state.BoolRegs, k)
			}
		}
		for k := range joinedBool {
			if isFrameSlotName(k) {
				e.state.setBoolReg(k)
			}
		}
		for k := range e.state.VMObj {
			if isFrameSlotName(k) {
				delete(e.state.VMObj, k)
			}
		}
		for k, kind := range joinedVMObj {
			if isFrameSlotName(k) {
				e.state.setVMObj(k, kind)
			}
		}
	}
	for _, r := range e.joinPhis[id] {
		name := joinPhiName(id, r)
		e.state.Regs[r] = name
		delete(e.state.RegClass, r)
		delete(e.state.ClassIDRegs, r)
		if e.blockEntryState != nil && id >= 0 && id < len(e.blockEntryState) &&
			e.blockEntryState[id] != nil && e.blockEntryState[id].BoolRegs[r] {
			e.state.setBoolReg(r)
		} else {
			delete(e.state.BoolRegs, r)
		}
		if e.blockEntryState != nil && id >= 0 && id < len(e.blockEntryState) &&
			e.blockEntryState[id] != nil && e.blockEntryState[id].VMObj[r] != vmObjNone {
			e.state.setVMObj(r, e.blockEntryState[id].VMObj[r])
		} else {
			delete(e.state.VMObj, r)
		}
		e.phiUsed[name] = true
	}
}

// emitEdgeMoves assigns the join variables of block `to` from the current state
// before control transfers there. The assignments are simultaneous, like the
// SDK's parallel move (ParallelMoveResolver): they are ordered so that no
// variable is overwritten while another assignment still reads it, and a cycle
// (a swap) is broken by saving one variable's old value in a temporary.
func (e *emitter) emitEdgeMoves(to, indent int) {
	regs := e.joinPhis[to]
	if len(regs) == 0 {
		return
	}
	type move struct{ name, val string }
	var pending []move
	for _, r := range regs {
		name := joinPhiName(to, r)
		val := e.state.lookupReg(r)
		e.phiUsed[name] = true
		if val != name {
			pending = append(pending, move{name, val})
		}
	}
	readByOthers := func(i int) bool {
		for j, m := range pending {
			if j != i && stmt.ReferencesIdent(m.val, pending[i].name) {
				return true
			}
		}
		return false
	}
	for len(pending) > 0 {
		next := -1
		for i := range pending {
			if !readByOthers(i) {
				next = i
				break
			}
		}
		if next < 0 {
			// Every remaining target is still read by another move: keep the
			// first one's old value for its readers, which frees it.
			next = 0
			*e.spillSeq++
			tmp := fmt.Sprintf("_t%d", *e.spillSeq)
			e.emit(indent, "final %s = %s;", tmp, pending[0].name)
			for j := 1; j < len(pending); j++ {
				pending[j].val = stmt.ReplaceIdent(pending[j].val, pending[0].name, tmp)
			}
		}
		e.emit(indent, "%s = %s;", pending[next].name, pending[next].val)
		pending = append(pending[:next], pending[next+1:]...)
	}
}

// phiDeclarations returns the `var` declarations of every join variable this
// emitter used, in name order.
func (e *emitter) phiDeclarations(indent int) []string {
	names := make([]string, 0, len(e.phiUsed))
	for n := range e.phiUsed {
		if !e.phiParams[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = indentStr(indent) + "var " + n + ";"
	}
	return out
}
