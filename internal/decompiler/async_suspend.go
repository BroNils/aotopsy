package decompiler

import (
	"strings"

	"aotopsy/internal/sdk"
)

// wireX64SuspendResumeEdges rewrites Dart 2.18+ x64 SuspendInstr blocks whose
// synthetic 5-byte suspend epilogue (`mov rsp, rbp; pop rbp; ret`,
// SuspendStubABI::kResumePcDistance == 5) terminates the block right after a
// SuspendInstr stub call (AwaitStub, AwaitWithTypeCheckStub, YieldAsyncStarStub,
// SuspendSyncStarAtStartStub, SuspendSyncStarAtYieldStub).
//
// SDK @2.18.0..3.13.0 runtime/vm/compiler/backend/il.cc:8582-8595,
// runtime/vm/constants_x64.h:388:
//
//	On x64, ResumeStub skips the 5-byte `LeaveFrame(); ret;` epilogue to
//	resume right after it. Without rewiring, every post-await / post-yield
//	continuation is severed into an unreachable orphan block and the epilogue
//	emits a bogus `return tN;` right after `await`.
//
// Returns fir unchanged when no rewrite is needed; otherwise returns a shallow
// copy of fir with cloned Blocks so the caller's FuncIR is never mutated.
func wireX64SuspendResumeEdges(fir *FuncIR, symbols SymbolLookup) *FuncIR {
	if fir == nil {
		return nil
	}
	dist := sdk.SuspendStubResumePCDistance(fir.DartVersion, isARM64IR(fir))
	if dist <= 0 || len(fir.Blocks) < 2 {
		return fir
	}

	var copyFIR *FuncIR
	ensureCopy := func() *FuncIR {
		if copyFIR != nil {
			return copyFIR
		}
		cp := *fir
		cp.Blocks = make([]Block, len(fir.Blocks))
		for i := range fir.Blocks {
			cp.Blocks[i] = fir.Blocks[i]
			cp.Blocks[i].Instrs = append([]Instr(nil), fir.Blocks[i].Instrs...)
			cp.Blocks[i].Succs = append([]Succ(nil), fir.Blocks[i].Succs...)
			cp.Blocks[i].Preds = nil
		}
		copyFIR = &cp
		return copyFIR
	}

	for i := 0; i < len(fir.Blocks)-1; i++ {
		blk := &fir.Blocks[i]
		n := len(blk.Instrs)
		if !blk.IsTerm || len(blk.Succs) != 0 || n < 4 {
			continue
		}
		// Match exact 3-instruction x64 LeaveFrame(); ret; sequence:
		//   mov rsp, rbp   (3 bytes)
		//   pop rbp        (1 byte)
		//   ret            (1 byte)
		// Total byte span to next block StartVA == SuspendStubABI::kResumePcDistance (5).
		insMov := blk.Instrs[n-3]
		insPop := blk.Instrs[n-2]
		insRet := blk.Instrs[n-1]
		if insRet.Op != OpReturn ||
			strings.TrimSpace(insMov.Src) != "mov rsp, rbp" ||
			strings.TrimSpace(insPop.Src) != "pop rbp" {
			continue
		}
		nextBlk := &fir.Blocks[i+1]
		if nextBlk.StartVA <= insMov.Addr || nextBlk.StartVA-insMov.Addr != uint64(dist) {
			continue
		}
		callIns := blk.Instrs[n-4]
		if callIns.Op != OpCall {
			continue
		}
		if !isSuspendInstrCall(fir, blk.Instrs[:n-3], callIns, symbols) {
			continue
		}
		cp := ensureCopy()
		dstBlk := &cp.Blocks[i]
		dstBlk.Instrs = dstBlk.Instrs[:n-3]
		dstBlk.IsTerm = false
		dstBlk.Succs = []Succ{{BlockID: nextBlk.ID}}
	}

	if copyFIR != nil {
		return copyFIR
	}
	return fir
}

// isSuspendInstrCall reports whether callIns targets one of the SuspendInstr
// stubs (Await, AwaitWithTypeCheck, YieldAsyncStar, SuspendSyncStarAtStart,
// SuspendSyncStarAtYield) via direct symbol, THR cached entry point, or
// pool-loaded Code object.
func isSuspendInstrCall(fir *FuncIR, prefix []Instr, callIns Instr, symbols SymbolLookup) bool {
	isSuspendRole := func(name string) bool {
		switch sdk.ClassifyStubRole(fir.DartVersion, name) {
		case sdk.StubRoleAsyncAwait, sdk.StubRoleAsyncStarYield, sdk.StubRoleSyncStarSuspend:
			return true
		}
		return false
	}

	target := strings.TrimSpace(callIns.Target)
	if target == "" {
		return false
	}
	// 1. Direct call 0xVA
	if va, ok := parseHexVA(target); ok && symbols != nil {
		if name, ok2 := symbols(va); ok2 && isSuspendRole(cleanCalleeName(name)) {
			return true
		}
	}
	// 2. Indirect THR cached entry point: call [r14+off] or pool-loaded Code [reg+entry_off]
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		if _, hasIdx := parseMemIndex(target); !hasIdx {
			op := parseOperand(target)
			if op.isMem && fir.ThreadReg != "" && canonReg(op.memBase) == canonReg(fir.ThreadReg) {
				if name, ok := thrStubAtOffset(fir, op.memDisp); ok && isSuspendRole(name) {
					return true
				}
			}
			// 3. Pool-loaded Code entry point: mov reg, [r15+disp]; call [reg+entry_off]
			if op.isMem && sdk.IsCodeEntryPointOffset(fir.DartVersion, op.memDisp+1) && fir.PoolCodeAt != nil {
				baseKey := canonReg(op.memBase)
				for j := len(prefix) - 2; j >= 0; j-- {
					p := prefix[j]
					if p.Op == OpLoadPool && canonReg(p.Target) == baseKey {
						if name, ok := fir.PoolCodeAt(p.PoolIndex); ok && isSuspendRole(cleanCalleeName(name)) {
							return true
						}
						break
					}
					redefined := false
					for _, d := range p.DefRegs {
						if canonReg(d) == baseKey {
							redefined = true
							break
						}
					}
					if redefined {
						break
					}
				}
			}
		}
	}
	return false
}
