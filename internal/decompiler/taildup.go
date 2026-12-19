package decompiler

import "aotopsy/internal/sdk"

// duplicateShortTailBlocks clones tiny shared terminal blocks (e.g., shared
// `return Expr;` / `throw Expr;` tails with <= maxTailDupInstrs instructions
// and 2..maxTailDupPreds predecessors) after idiom detection, try-region
// mapping, logical CFG construction, and natural-loop detection have completed.
//
// Running after idiomPaths + buildLogicalCFG + buildLoopTree guarantees:
//   - Compiler-generated idioms (NullCheck, BoundsCheck, BoxInt64/UnboxInt64,
//     WriteBarrier, InlineAlloc, EuclideanModulo) and runtime slow paths are
//     already identified and never disturbed or orphaned.
//   - Proper hammock continuations (ipdom[idom[tid]] == tid), natural-loop
//     exit blocks, exception handler entry blocks, entry-unreachable regions,
//     switch dispatchers, and cross-try edges are excluded without rebuilding
//     CFG structures on functions that have no eligible tails.
//   - When cloning occurs, only new terminal leaf block IDs (>= nOrig) are
//     appended; existing block IDs, idioms, and loop headers remain intact,
//     and e.fir / e.lcfg / e.loopTree / e.blockTryRegion are updated cleanly.
func (e *emitter) duplicateShortTailBlocks(handlerRoots []int, handlerEntrySet map[int]bool) bool {
	fir := e.fir
	if fir == nil || len(fir.Blocks) < 3 || e.lcfg == nil {
		return false
	}
	const (
		maxTailDupInstrs = 10
		maxTailDupPreds  = 6
		maxTotalDupInsns = 64
	)

	idom := e.lcfg.idom
	ipdom := e.lcfg.ipdom
	rpoNum := e.lcfg.rpoNum

	var inAnyLoop map[int]bool
	if e.loopTree != nil && len(e.loopTree.Loops) > 0 {
		inAnyLoop = make(map[int]bool, len(e.loopTree.Loops)*4)
		for _, lp := range e.loopTree.Loops {
			for b := range lp.Body {
				inAnyLoop[b] = true
			}
		}
	}

	nOrig := len(fir.Blocks)

	type dupPlan struct {
		tailID    int
		clonePred []int // predecessors beyond the first that will get their own clone
	}
	var plans []dupPlan
	budget := maxTotalDupInsns
	for tid := 1; tid < nOrig; tid++ {
		blk := &fir.Blocks[tid]
		if !blk.IsTerm || len(blk.Succs) != 0 {
			continue
		}
		if len(blk.Instrs) == 0 || len(blk.Instrs) > maxTailDupInstrs {
			continue
		}
		if len(blk.Preds) < 2 {
			continue
		}
		if e.idiomSkip[tid] || handlerEntrySet[tid] || e.isRuntimeSlowPathBlock(tid) {
			continue
		}
		if e.implicitErrorSlowPathKind(blk) != sdk.ImplicitErrorNone {
			continue
		}
		if tid >= len(rpoNum) || rpoNum[tid] < 0 || tid >= len(idom) || idom[tid] < 0 {
			continue
		}
		// Never clone a proper hammock/diamond post-dominator continuation.
		if d := idom[tid]; d < len(ipdom) && ipdom[d] == tid {
			continue
		}
		if fir.SwitchDispatches != nil {
			if _, isSw := fir.SwitchDispatches[tid]; isSw {
				continue
			}
		}

		tailTry := e.blockTryIndex(tid)
		seenPred := make(map[int]bool, len(blk.Preds))
		var eligiblePreds []int
		allPredsSafe := true
		for _, p := range blk.Preds {
			if p < 0 || p >= nOrig || p == tid {
				allPredsSafe = false
				break
			}
			if seenPred[p] {
				continue
			}
			seenPred[p] = true
			if inAnyLoop[p] || p >= len(rpoNum) || rpoNum[p] < 0 {
				allPredsSafe = false
				break
			}
			if e.idiomSkip[p] || e.isRuntimeSlowPathBlock(p) {
				allPredsSafe = false
				break
			}
			if _, isIdiom := e.idioms[p]; isIdiom {
				allPredsSafe = false
				break
			}
			if fir.SwitchDispatches != nil {
				if _, isSw := fir.SwitchDispatches[p]; isSw {
					allPredsSafe = false
					break
				}
			}
			if e.blockTryIndex(p) != tailTry {
				allPredsSafe = false
				break
			}
			eligiblePreds = append(eligiblePreds, p)
		}
		if !allPredsSafe || len(eligiblePreds) < 2 || len(eligiblePreds) > maxTailDupPreds {
			continue
		}

		needClones := len(eligiblePreds) - 1
		cost := needClones * len(blk.Instrs)
		if cost > budget {
			continue
		}
		budget -= cost
		plans = append(plans, dupPlan{
			tailID:    tid,
			clonePred: eligiblePreds[1:],
		})
	}
	if len(plans) == 0 {
		return false
	}

	// Shallow-copy FuncIR and deep-copy Blocks so the caller's FuncIR is never mutated.
	cp := *fir
	cp.Blocks = make([]Block, nOrig, nOrig+len(plans)*2)
	for i := range fir.Blocks {
		b := fir.Blocks[i]
		b.Succs = append([]Succ(nil), b.Succs...)
		b.Instrs = append([]Instr(nil), b.Instrs...)
		b.Preds = nil
		cp.Blocks[i] = b
	}

	for _, pl := range plans {
		orig := cp.Blocks[pl.tailID]
		for _, pid := range pl.clonePred {
			newID := len(cp.Blocks)
			clone := Block{
				ID:      newID,
				StartVA: orig.StartVA,
				Instrs:  append([]Instr(nil), orig.Instrs...),
				IsTerm:  true,
			}
			cp.Blocks = append(cp.Blocks, clone)
			for si := range cp.Blocks[pid].Succs {
				if cp.Blocks[pid].Succs[si].BlockID == pl.tailID {
					cp.Blocks[pid].Succs[si].BlockID = newID
				}
			}
		}
	}

	cp.ComputePreds()
	e.fir = &cp
	if e.blockTryRegion != nil {
		for _, pl := range plans {
			if tryIdx, ok := e.blockTryRegion[pl.tailID]; ok {
				for _, pid := range pl.clonePred {
					for _, s := range cp.Blocks[pid].Succs {
						if s.BlockID >= nOrig && cp.Blocks[s.BlockID].StartVA == cp.Blocks[pl.tailID].StartVA {
							e.blockTryRegion[s.BlockID] = tryIdx
						}
					}
				}
			}
		}
	}
	e.lcfg = buildLogicalCFG(e.fir, e.idioms, e.isRuntimeSlowPathBlock, e.isNoReturnBlock, handlerRoots)
	e.loopTree = buildLoopTree(e.lcfg, e.blockTryIndex, handlerEntrySet)
	return true
}
