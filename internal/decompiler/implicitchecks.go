package decompiler

import (
	"strings"

	"aotopsy/internal/sdk"
)

// Compiler-generated implicit runtime checks and inline allocation fast paths
// (F-021):
//
//  1. Bounds checks (GenericCheckBoundInstr::EmitNativeCode, il.cc 2.10..3.13):
//     unsigned `index >= length` (plus optional `BranchIfNotSmi(index)` for
//     tagged index) -> RangeErrorSlowPath (`RangeErrorShared{With,Without}FPURegs`
//     or `kRangeErrorRuntimeEntry`).
//  2. Null checks (CheckNullInstr::EmitNativeCode, il_{arm64,x64}.cc 2.10..3.13):
//     `CompareObject(val, null)` + `b.eq`/`je` -> NullErrorSlowPath
//     (`Null{,Arg,Cast}ErrorShared{With,Without}FPURegs` or runtime entries).
//  3. Inline box-allocation fast paths (Assembler::TryAllocate /
//     TryAllocateObject, assembler_{arm64,x64}.cc 2.10..3.13 +
//     BoxAllocationSlowPath, il.cc):
//     `THR.top + size >= THR.end` diamond where the fast arm only bumps
//     `THR.top` and writes the object header tag word to the allocated object
//     register, while the slow arm calls a live-register-preserving box
//     allocation stub (`AllocateDouble`, `AllocateMint*`, `AllocateFloat32x4`,
//     `AllocateFloat64x2`, `new _Double`/`_Mint`/`_Float32x4`/`_Float64x2`) and
//     rejoins. Following the slow arm and skipping the fast arm replaces the
//     raw bump allocator machinery with the clean allocation call and
//     eliminates the spurious join phi.
//  4. Structural write-barrier triangles: fallback when expression depth
//     spilling hides `write_barrier_mask` / `HEAP_BITS >>> 32` from the
//     condition string, recognized directly from the slow-path block calling
//     an exact VM write-barrier stub (`sdk.IsExactWriteBarrierStub`) and
//     rejoining the other successor.
//
// Matching is strictly structural on IR instructions, CFG shape, and SDK stub
// classification — never on rendered pseudocode text. Implicit error throws
// inside a TryRegion or PcTryPoints (`mayBeCaught`) are preserved because they
// are live control flow into the catch handler.

// matchImplicitErrorChecks detects GenericCheckBound and CheckNull branches
// across the function. Error slow-path blocks emitted with `use_shared_stub`
// omit a trailing breakpoint (ThrowErrorSlowPathCode::EmitNativeCode,
// flow_graph_compiler.cc), so consecutive slow-path blocks in the function tail
// have spurious CFG fallthrough edges between them. A fixed-point closure
// guarantees an error block is skipped ONLY when:
//  1. Every predecessor is either an elided implicit check targeting it or an
//     itself-elided no-return error slow-path block; AND
//  2. Skipping it does not orphan any non-elided fallthrough successor whose
//     only live predecessor would be this error block.
func (e *emitter) matchImplicitErrorChecks(out map[int]idiomPath, skipped map[int]bool) {
	n := len(e.fir.Blocks)
	errKind := make([]sdk.ImplicitCheckErrorKind, n)
	for bi := range e.fir.Blocks {
		errKind[bi] = e.implicitErrorSlowPathKind(&e.fir.Blocks[bi])
	}

	type candidate struct {
		err  int
		fast int
	}
	cands := make(map[int]candidate)
	for a := range e.fir.Blocks {
		if _, done := out[a]; done || !endsInTwoWayBranch(&e.fir.Blocks[a]) {
			continue
		}
		blk := &e.fir.Blocks[a]
		taken, fall := branchTargets(blk)
		if taken < 0 || fall < 0 || taken >= n || fall >= n || taken == fall {
			continue
		}
		var errID, fastID int
		switch {
		case errKind[taken] != sdk.ImplicitErrorNone && errKind[fall] == sdk.ImplicitErrorNone:
			errID, fastID = taken, fall
		case errKind[fall] != sdk.ImplicitErrorNone && errKind[taken] == sdk.ImplicitErrorNone:
			errID, fastID = fall, taken
		default:
			continue
		}
		switch errKind[errID] {
		case sdk.ImplicitErrorRange:
			if !isBoundsCheckBranch(blk, errID == taken) {
				continue
			}
		case sdk.ImplicitErrorNull:
			if !isNullCheckBranch(e.fir, blk, errID == taken) {
				continue
			}
		default:
			continue
		}
		cands[a] = candidate{err: errID, fast: fastID}
	}
	if len(cands) == 0 {
		return
	}

	// Fixed-point pruning: start optimistic for every error block referenced by
	// a candidate check, then prune any err block with a live non-elided
	// predecessor or a non-elided fallthrough successor that has no other live
	// predecessor.
	safeErr := make(map[int]bool)
	elidedCheck := make(map[int]bool, len(cands))
	for a, c := range cands {
		safeErr[c.err] = true
		elidedCheck[a] = true
	}

	for changed := true; changed; {
		changed = false
		for errID := range safeErr {
			if !safeErr[errID] {
				continue
			}
			ok := true
			// Condition 1: every predecessor of errID must be an elided check
			// targeting errID or another itself-elided error block.
			for _, p := range e.fir.Blocks[errID].Preds {
				if p < 0 || p >= n {
					ok = false
					break
				}
				if elidedCheck[p] && cands[p].err == errID {
					continue
				}
				if safeErr[p] {
					continue
				}
				ok = false
				break
			}
			// Condition 2: every CFG successor of errID (spurious fallthrough
			// past a no-return shared stub) must either also be elided or keep
			// at least one other live (non-safeErr) predecessor so it is never
			// orphaned.
			if ok {
				for _, s := range e.fir.Blocks[errID].Succs {
					sid := s.BlockID
					if sid < 0 || sid >= n || safeErr[sid] {
						continue
					}
					hasOtherLivePred := false
					for _, sp := range e.fir.Blocks[sid].Preds {
						if sp != errID && sp >= 0 && sp < n && !safeErr[sp] && !skipped[sp] {
							hasOtherLivePred = true
							break
						}
					}
					if !hasOtherLivePred {
						ok = false
						break
					}
				}
			}
			if !ok {
				safeErr[errID] = false
				for a, c := range cands {
					if c.err == errID && elidedCheck[a] {
						elidedCheck[a] = false
					}
				}
				changed = true
			}
		}
	}

	for a := range e.fir.Blocks {
		if !elidedCheck[a] {
			continue
		}
		c := cands[a]
		out[a] = idiomPath{fast: c.fast, skip: []int{c.err}}
		skipped[c.err] = true
	}
}

// implicitErrorSlowPathKind reports whether blk is a compiler-generated
// no-return RangeError or NullError slow-path block (not inside a try region).
func (e *emitter) implicitErrorSlowPathKind(blk *Block) sdk.ImplicitCheckErrorKind {
	if blk == nil || len(blk.Instrs) == 0 || mayBeCaught(e.fir, blk) {
		return sdk.ImplicitErrorNone
	}
	s := newLiftState(e.fir.NullReg)
	thrLoaded := map[string]string{}
	var kind sdk.ImplicitCheckErrorKind
	called := false
	for _, ins := range blk.Instrs {
		if called {
			// ThrowErrorSlowPathCode emits either nothing (shared stub) or a
			// trap (`brk`/`int3`/`ud2`) after the no-return call.
			if isUnreachableTrapInstr(ins) {
				continue
			}
			return sdk.ImplicitErrorNone
		}
		switch ins.Op {
		case OpCall:
			k := sdk.ClassifyImplicitErrorStub(e.slowPathCalleeName(ins, thrLoaded))
			if k == sdk.ImplicitErrorNone {
				if name, _, ok := runtimeEntryCall(e.fir, s, ins); ok {
					k = sdk.ClassifyImplicitErrorRuntimeEntry(name)
				}
			}
			if k == sdk.ImplicitErrorNone {
				return sdk.ImplicitErrorNone
			}
			kind = k
			called = true
		case OpLoadPool:
			applyLoadPoolState(e.fir, s, ins, e.pool)
		case OpOther:
			if mem, isStore := storeMemOperand(e.fir, ins); isStore {
				if !isFrameBookkeeping(e.fir, ins) &&
					classifyStackOp(e.fir, ins.Src).kind == stackNone &&
					!isThreadMemOperand(e.fir, mem) {
					return sdk.ImplicitErrorNone
				}
			}
			e.trackTHRStubLoad(ins, thrLoaded)
			ApplyOther(e.fir, s, ins)
		default:
			return sdk.ImplicitErrorNone
		}
	}
	return kind
}

func isUnreachableTrapInstr(ins Instr) bool {
	if ins.Op != OpOther {
		return false
	}
	mn, _ := instrText(ins)
	switch mn {
	case "brk", "udf", "ud2", "int3", "nop":
		return true
	case "int":
		s := strings.ToLower(strings.TrimSpace(ins.Src))
		return s == "int 0x3" || s == "int 3"
	}
	return false
}

// isBoundsCheckBranch matches GenericCheckBoundInstr's unsigned bounds branch
// (`hs`/`ls` taken to error; `lo`/`hi` fallthrough to error) and its preceding
// `BranchIfNotSmi` bit-0 test.
func isBoundsCheckBranch(blk *Block, errIsTaken bool) bool {
	br := blk.Instrs[len(blk.Instrs)-1]
	if br.CondKind == "cmp" {
		switch br.CondCode {
		case "hs", "ls":
			return errIsTaken
		case "lo", "hi":
			return !errIsTaken
		}
	}
	// BranchIfNotSmi(index, slow_path) before unsigned compare when index is tagged.
	if br.CondKind == "bittest1" && br.CondBit == 0 {
		return errIsTaken
	}
	if br.CondKind == "bittest0" && br.CondBit == 0 {
		return !errIsTaken
	}
	// x64 BranchIfNotSmi: `test reg, 1; jne/jnz slow` (or `je/jz fast`).
	jmn, _ := instrText(br)
	var takenIsNonSmi bool
	switch jmn {
	case "jne", "jnz":
		takenIsNonSmi = true
	case "je", "jz":
		takenIsNonSmi = false
	default:
		return false
	}
	if takenIsNonSmi != errIsTaken {
		return false
	}
	for k := len(blk.Instrs) - 2; k >= 0; k-- {
		mn, ops := instrText(blk.Instrs[k])
		if mn == "test" && len(ops) == 2 {
			v, ok := parseImm(ops[1])
			return ok && v == 1 && isRegisterToken(ops[0])
		}
		if instrWritesFlags(mn) {
			return false
		}
	}
	return false
}

// isNullCheckBranch matches CheckNullInstr::EmitNativeCode:
// ARM64 `cmp reg, NULL_REG; b.eq slow`, x64 `cmp reg, [THR+object_null]; je slow`.
func isNullCheckBranch(fir *FuncIR, blk *Block, errIsTaken bool) bool {
	if len(blk.Instrs) < 2 {
		return false
	}
	br := blk.Instrs[len(blk.Instrs)-1]
	if br.CondKind != "cmp" {
		return false
	}
	switch br.CondCode {
	case "eq":
		if !errIsTaken {
			return false
		}
	case "ne":
		if errIsTaken {
			return false
		}
	default:
		return false
	}
	mn, ops := instrText(blk.Instrs[len(blk.Instrs)-2])
	if mn != "cmp" || len(ops) != 2 {
		return false
	}
	return isNullOperand(fir, ops[0]) || isNullOperand(fir, ops[1])
}

func isNullOperand(fir *FuncIR, tok string) bool {
	if fir.NullReg != "" && isRegisterToken(tok) && canonReg(tok) == canonReg(fir.NullReg) {
		return true
	}
	op := parseOperand(tok)
	if !op.isMem || !op.hasDisp || !isThreadMemOperand(fir, op) || fir.ThreadFieldNames == nil {
		return false
	}
	return fir.ThreadFieldNames[op.memDisp] == "object_null"
}

// inlineAllocDiamond matches Assembler::TryAllocate / TryAllocateObject +
// BoxAllocationSlowPath: block A loads `THR.top` into `allocReg` and compares
// `THR.top + size` against `THR.end`; `fast` only updates `THR.top` and writes
// the header tag word at `[allocReg + 0/-1]`; `slow` only calls a
// live-register-preserving box allocation stub and delivers the result into
// `allocReg`; and both rejoin at the same successor within the same try state.
func (e *emitter) inlineAllocDiamond(a int) (idiomPath, bool) {
	blk := &e.fir.Blocks[a]
	br := blk.Instrs[len(blk.Instrs)-1]
	if br.CondKind != "cmp" {
		return idiomPath{}, false
	}
	switch br.CondCode {
	case "ls", "hs", "lo", "hi":
	default:
		return idiomPath{}, false
	}
	allocReg, ok := blockThreadTopDestReg(e.fir, blk)
	if !ok {
		return idiomPath{}, false
	}
	n := len(e.fir.Blocks)
	s0, s1 := blk.Succs[0].BlockID, blk.Succs[1].BlockID
	for _, pair := range [][2]int{{s0, s1}, {s1, s0}} {
		fast, slow := pair[0], pair[1]
		if fast < 0 || fast >= n || slow < 0 || slow >= n || fast == slow {
			continue
		}
		fb, sb := &e.fir.Blocks[fast], &e.fir.Blocks[slow]
		if !onlyPred(fb, a) || !onlyPred(sb, a) {
			continue
		}
		joinF, okF := onlySucc(fb)
		joinS, okS := onlySucc(sb)
		if !okF || !okS || joinF != joinS || joinF < 0 || joinF >= n {
			continue
		}
		// Never cross a try/catch boundary by routing A -> slow -> join when
		// TryRegions or PcTryPoints place slow in a different try state from
		// A/fast/join (would prematurely close a try block on goto).
		if len(e.fir.TryRegions) > 0 || len(e.fir.PcTryPoints) > 0 {
			slowTry := mayBeCaught(e.fir, sb)
			if mayBeCaught(e.fir, blk) != slowTry || mayBeCaught(e.fir, fb) != slowTry || mayBeCaught(e.fir, &e.fir.Blocks[joinF]) != slowTry {
				continue
			}
		}
		if isInlineAllocFastPath(e.fir, fb, allocReg) && e.isInlineAllocSlowPath(sb, allocReg) {
			return idiomPath{fast: slow, skip: []int{fast}}, true
		}
	}
	return idiomPath{}, false
}

// blockThreadTopDestReg returns the canonical register loaded from `[THR+top]`
// in blk (the allocated object register of Assembler::TryAllocate /
// TryAllocateObject on ARM64 `ldp inst, end, [THR, #top]` or `ldr inst,
// [THR, #top]` and x64 `mov inst, [THR+top]`).
func blockThreadTopDestReg(fir *FuncIR, blk *Block) (string, bool) {
	if fir.ThreadFieldNames == nil || fir.ThreadReg == "" {
		return "", false
	}
	allocReg := ""
	for _, ins := range blk.Instrs {
		if ins.Op != OpOther {
			continue
		}
		mn, ops := instrText(ins)
		switch {
		case mn == "ldp" && len(ops) >= 3 && isRegisterToken(ops[0]):
			op := parseOperand(ops[2])
			if isThreadMemOperand(fir, op) && op.hasDisp && fir.ThreadFieldNames[op.memDisp] == "top" {
				allocReg = canonReg(ops[0])
			}
		case (mn == "ldr" || mn == "ldur" || mn == "mov" || mn == "movq") && len(ops) == 2 && isRegisterToken(ops[0]):
			op := parseOperand(ops[1])
			if isThreadMemOperand(fir, op) && op.hasDisp && fir.ThreadFieldNames[op.memDisp] == "top" {
				allocReg = canonReg(ops[0])
			}
		}
	}
	if allocReg == "" || isPinnedAllocDisallowedReg(fir, allocReg) {
		return "", false
	}
	return allocReg, true
}

func isPinnedAllocDisallowedReg(fir *FuncIR, cr string) bool {
	if cr == "" {
		return true
	}
	for _, pinned := range []string{fir.ThreadReg, fir.PoolReg, fir.FrameReg, fir.StackReg, fir.NullReg} {
		if pinned != "" && cr == canonReg(pinned) {
			return true
		}
	}
	return false
}

// isInlineAllocFastPath verifies that fb contains ONLY the bump-allocator fast
// path: a store to THR.top, an object header tag-word store to [allocReg+0/-1],
// register arithmetic/moves, and an optional trailing jump.
func isInlineAllocFastPath(fir *FuncIR, fb *Block, allocReg string) bool {
	if len(fb.Instrs) == 0 || fir.ThreadFieldNames == nil || allocReg == "" {
		return false
	}
	sawTopStore := false
	sawTagStore := false
	for i, ins := range fb.Instrs {
		switch ins.Op {
		case OpOther:
			if mem, isStore := storeMemOperand(fir, ins); isStore {
				if isThreadMemOperand(fir, mem) && mem.hasDisp && fir.ThreadFieldNames[mem.memDisp] == "top" {
					sawTopStore = true
					continue
				}
				if !isThreadMemOperand(fir, mem) &&
					mem.memBase != "" &&
					canonReg(mem.memBase) == allocReg &&
					(!mem.hasDisp || mem.memDisp == 0 || mem.memDisp == -1) {
					sawTagStore = true
					continue
				}
				return false
			}
		case OpJump:
			if i != len(fb.Instrs)-1 {
				return false
			}
		default:
			return false
		}
	}
	return sawTopStore && sawTagStore
}

// isInlineAllocSlowPath verifies that sb is a pure BoxAllocationSlowPath-style
// block: one call to a live-register-preserving Dart box allocation stub
// surrounded only by frame bookkeeping, live-register save/restore stack ops,
// and register moves delivering the stub result into allocReg.
func (e *emitter) isInlineAllocSlowPath(sb *Block, allocReg string) bool {
	if len(sb.Instrs) == 0 || allocReg == "" {
		return false
	}
	calls := 0
	thrLoaded := map[string]string{}
	retReg := canonReg(e.fir.ReturnReg)
	resultInAlloc := false
	for i, ins := range sb.Instrs {
		switch ins.Op {
		case OpCall:
			name := e.slowPathCalleeName(ins, thrLoaded)
			if !isBoxAllocStubName(name) {
				return false
			}
			calls++
			resultInAlloc = allocReg == retReg
		case OpLoadPool:
		case OpOther:
			if _, isStore := storeMemOperand(e.fir, ins); isStore {
				if !isFrameBookkeeping(e.fir, ins) && classifyStackOp(e.fir, ins.Src).kind == stackNone {
					return false
				}
			}
			if calls == 1 {
				mn, ops := instrText(ins)
				if (mn == "mov" || mn == "movq") && len(ops) == 2 && isRegisterToken(ops[0]) && isRegisterToken(ops[1]) {
					if canonReg(ops[0]) == allocReg && canonReg(ops[1]) == retReg {
						resultInAlloc = true
					}
				}
			}
			e.trackTHRStubLoad(ins, thrLoaded)
		case OpJump:
			if i != len(sb.Instrs)-1 {
				return false
			}
		default:
			return false
		}
	}
	return calls == 1 && resultInAlloc
}

// isBoxAllocStubName matches ONLY the Dart VM boxed-value allocation stubs
// invoked by BoxAllocationSlowPath (which wraps the stub call in
// SaveLiveRegisters / RestoreLiveRegisters). General object/array allocation
// stubs (`AllocateObject*`, `AllocateArray`, `new <UserClass>`) use
// LocationSummary::kCall and may clobber volatile registers, so they are
// deliberately excluded.
func isBoxAllocStubName(name string) bool {
	if name == "" {
		return false
	}
	base, _, _ := strings.Cut(name, "@")
	switch base {
	case "new _Double", "new _Mint", "new _Float32x4", "new _Float64x2":
		return true
	}
	qualifier, leaf := splitAllocStubLeaf(stripAllocStubPrefix(name))
	if qualifier != "" {
		return false
	}
	trimmed := strings.TrimSuffix(leaf, "Stub")
	switch trimmed {
	case "AllocateDouble", "AllocateFloat32x4", "AllocateFloat64x2",
		"AllocateMint", "AllocateMintSharedWithFPURegs", "AllocateMintSharedWithoutFPURegs":
		return true
	}
	return false
}

func stripAllocStubPrefix(name string) string {
	for _, prefix := range []string{"stub ", "_iso_stub_", "Stub_"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			return rest
		}
	}
	return name
}

func splitAllocStubLeaf(name string) (qualifier, leaf string) {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[:i], name[i+1:]
	}
	return "", name
}

// writeBarrierTriangle matches a structural write-barrier slow-path triangle:
// A branches to (s, j) where s has only pred A, only succ j, and only calls
// an exact Dart VM write-barrier stub (plus register moves / frame bookkeeping).
// This catches write barriers even when expression-depth spilling hides
// `write_barrier_mask` / `HEAP_BITS >>> 32` from the condition string.
func (e *emitter) writeBarrierTriangle(a int) (idiomPath, bool) {
	blk := &e.fir.Blocks[a]
	n := len(e.fir.Blocks)
	s0, s1 := blk.Succs[0].BlockID, blk.Succs[1].BlockID
	for _, pair := range [][2]int{{s0, s1}, {s1, s0}} {
		s, j := pair[0], pair[1]
		if s < 0 || s >= n || j < 0 || j >= n || s == j {
			continue
		}
		sb := &e.fir.Blocks[s]
		if next, ok := onlySucc(sb); !ok || next != j || !onlyPred(sb, a) {
			continue
		}
		if e.isWriteBarrierSlowPath(sb) {
			return idiomPath{fast: j, skip: []int{s}}, true
		}
	}
	return idiomPath{}, false
}

func (e *emitter) isWriteBarrierSlowPath(sb *Block) bool {
	if len(sb.Instrs) == 0 || len(sb.Instrs) > 8 {
		return false
	}
	calls := 0
	thrLoaded := map[string]string{}
	for i, ins := range sb.Instrs {
		switch ins.Op {
		case OpCall:
			name := e.slowPathCalleeName(ins, thrLoaded)
			if !sdk.IsExactWriteBarrierStub(name) {
				return false
			}
			calls++
		case OpOther:
			if _, isStore := storeMemOperand(e.fir, ins); isStore {
				if !isFrameBookkeeping(e.fir, ins) && classifyStackOp(e.fir, ins.Src).kind == stackNone {
					return false
				}
			}
			e.trackTHRStubLoad(ins, thrLoaded)
		case OpJump:
			if i != len(sb.Instrs)-1 {
				return false
			}
		default:
			return false
		}
	}
	return calls == 1
}

func (e *emitter) trackTHRStubLoad(ins Instr, thrLoaded map[string]string) {
	mn, ops := instrText(ins)
	if (mn == "ldr" || mn == "mov") && len(ops) == 2 {
		if name := e.thrStubAt(ops[1]); name != "" {
			thrLoaded[ops[0]] = name
		}
	}
}

func isThreadMemOperand(fir *FuncIR, op operand) bool {
	return fir.ThreadReg != "" && op.isMem && canonReg(op.memBase) == canonReg(fir.ThreadReg)
}

// storeMemOperand returns the destination memory operand if ins writes memory.
// Fails closed on atomic, exclusive, vector, and string store instructions so
// side-effecting writes are never silently treated as register-only ops.
func storeMemOperand(fir *FuncIR, ins Instr) (operand, bool) {
	if ins.Op != OpOther {
		return operand{}, false
	}
	mn, ops := instrText(ins)
	if fir.LinkReg != "" {
		// ARM64 stores: str*/stur*/stlr* (ops[1]), stp/stnp/stxr*/stlxr* (ops[2]),
		// stxp/stlxp (ops[3]), plus vector st1..st4 and LSE atomics (swp*/cas*/ldadd*..stset*).
		switch mn {
		case "str", "strb", "strh", "stur", "sturb", "sturh", "stlr", "stlrb", "stlrh":
			if len(ops) >= 2 {
				op := parseOperand(ops[1])
				return op, op.isMem
			}
		case "stp", "stnp":
			if len(ops) >= 3 {
				op := parseOperand(ops[2])
				return op, op.isMem
			}
		}
		if strings.HasPrefix(mn, "st") || strings.HasPrefix(mn, "swp") || strings.HasPrefix(mn, "cas") ||
			strings.HasPrefix(mn, "ldadd") || strings.HasPrefix(mn, "ldclr") || strings.HasPrefix(mn, "ldeor") ||
			strings.HasPrefix(mn, "ldset") || strings.HasPrefix(mn, "ldsmax") || strings.HasPrefix(mn, "ldsmin") ||
			strings.HasPrefix(mn, "ldumax") || strings.HasPrefix(mn, "ldumin") {
			for _, tok := range ops {
				if op := parseOperand(tok); op.isMem {
					return op, true
				}
			}
		}
		return operand{}, false
	}
	// x86-64:
	// String stores write memory implicitly via [rdi].
	if strings.HasPrefix(mn, "stos") || mn == "movsb" || mn == "movsw" || mn == "movsl" || mn == "movsq" || mn == "rep" {
		return operand{isMem: true}, true
	}
	if len(ops) == 1 {
		switch mn {
		case "inc", "dec", "neg", "not", "pop":
			op := parseOperand(ops[0])
			return op, op.isMem
		}
		if strings.HasPrefix(mn, "set") {
			op := parseOperand(ops[0])
			return op, op.isMem
		}
		return operand{}, false
	}
	if len(ops) >= 2 {
		switch mn {
		case "cmp", "test", "ucomisd", "comisd", "ucomiss", "comiss", "lea":
			return operand{}, false
		case "xchg", "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b":
			for _, tok := range ops {
				if op := parseOperand(tok); op.isMem {
					return op, true
				}
			}
			return operand{}, false
		}
		op := parseOperand(ops[0])
		return op, op.isMem
	}
	return operand{}, false
}
