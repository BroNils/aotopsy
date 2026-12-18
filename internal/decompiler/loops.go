package decompiler

import "sort"

// NaturalLoop describes a single-entry natural loop identified by dominator
// back-edges on the logical CFG. Multiple latches targeting the same header
// are merged into one NaturalLoop.
type NaturalLoop struct {
	Header      int
	Latches     []int
	Body        map[int]bool
	Exits       []int
	PrimaryExit int
	Parent      *NaturalLoop
	Children    []*NaturalLoop
	Depth       int
}

// LoopTree holds the nesting forest of all natural loops in a function.
type LoopTree struct {
	Loops    []*NaturalLoop
	ByHeader map[int]*NaturalLoop
}

// buildLoopTree finds all natural loops on lcfg, merges multi-latch loops
// sharing a header, computes nesting parent/children, and chooses a
// deterministic PrimaryExit for each loop.
func buildLoopTree(lcfg *logicalCFG, blockTry func(int) int, handlerBlocks map[int]bool) *LoopTree {
	lt := &LoopTree{
		ByHeader: make(map[int]*NaturalLoop),
	}
	if lcfg == nil || lcfg.n == 0 {
		return lt
	}

	// 1. Collect all natural back-edges u -> h where h dominates u.
	for _, u := range lcfg.rpo {
		for _, h := range lcfg.succs[u] {
			if !dominates(lcfg.idom, h, u) {
				continue
			}
			lp := lt.ByHeader[h]
			if lp == nil {
				lp = &NaturalLoop{
					Header:      h,
					Body:        map[int]bool{h: true},
					PrimaryExit: -1,
				}
				lt.ByHeader[h] = lp
				lt.Loops = append(lt.Loops, lp)
			}
			lp.Latches = append(lp.Latches, u)
			// Backward walk from latch u to header h over logical predecessors.
			if !lp.Body[u] {
				lp.Body[u] = true
				work := []int{u}
				for len(work) > 0 {
					w := work[len(work)-1]
					work = work[:len(work)-1]
					for _, p := range lcfg.preds[w] {
						if p >= 0 && p < lcfg.n && lcfg.rpoNum[p] >= 0 && !lp.Body[p] {
							lp.Body[p] = true
							work = append(work, p)
						}
					}
				}
			}
		}
	}
	if len(lt.Loops) == 0 {
		return lt
	}

	// Deterministic ordering of loops (by header RPO, tie-break ID) and latches.
	sort.Slice(lt.Loops, func(i, j int) bool {
		hi, hj := lt.Loops[i].Header, lt.Loops[j].Header
		ri, rj := lcfg.rpoNum[hi], lcfg.rpoNum[hj]
		if ri != rj {
			return ri < rj
		}
		return hi < hj
	})
	for _, lp := range lt.Loops {
		sort.Ints(lp.Latches)
		lp.Latches = dedupSortedInts(lp.Latches)
	}

	// 2. Compute nesting hierarchy: smallest enclosing loop body is Parent.
	for _, inner := range lt.Loops {
		var bestParent *NaturalLoop
		for _, outer := range lt.Loops {
			if outer == inner || !outer.Body[inner.Header] {
				continue
			}
			if bestParent == nil || len(outer.Body) < len(bestParent.Body) {
				bestParent = outer
			}
		}
		if bestParent != nil {
			inner.Parent = bestParent
			bestParent.Children = append(bestParent.Children, inner)
		}
	}
	for _, lp := range lt.Loops {
		d := 0
		for p := lp.Parent; p != nil; p = p.Parent {
			d++
		}
		lp.Depth = d
	}

	// 3. Compute Exits and PrimaryExit for each loop.
	for _, lp := range lt.Loops {
		headerTry := -1
		if blockTry != nil {
			headerTry = blockTry(lp.Header)
		}
		exitHits := make(map[int]int)
		for b := range lp.Body {
			for _, s := range lcfg.succs[b] {
				if s < 0 || s >= lcfg.n || lp.Body[s] {
					continue
				}
				if handlerBlocks != nil && handlerBlocks[s] {
					continue
				}
				exitHits[s]++
			}
		}
		exits := make([]int, 0, len(exitHits))
		for ex := range exitHits {
			exits = append(exits, ex)
		}
		sort.Ints(exits)
		lp.Exits = exits
		if len(exits) == 0 {
			lp.PrimaryExit = -1
			continue
		}
		if len(exits) == 1 {
			lp.PrimaryExit = exits[0]
			continue
		}
		// Prefer ipdom[Header] if it is a direct exit in the same try region.
		if ip := lcfg.ipdom[lp.Header]; ip >= 0 && ip < lcfg.n && exitHits[ip] > 0 {
			if blockTry == nil || blockTry(ip) == headerTry {
				lp.PrimaryExit = ip
				continue
			}
		}
		// Otherwise choose the exit inside the same try region (if any) with the
		// most incoming edges from the loop body, preferring header exits, then
		// lowest StartVA / block ID.
		headerExits := make(map[int]bool)
		for _, s := range lcfg.succs[lp.Header] {
			if !lp.Body[s] {
				headerExits[s] = true
			}
		}
		best := exits[0]
		bestScore := exitScore(lcfg, best, exitHits[best], headerExits[best], exits, blockTry, headerTry)
		for _, ex := range exits[1:] {
			sc := exitScore(lcfg, ex, exitHits[ex], headerExits[ex], exits, blockTry, headerTry)
			if sc > bestScore || (sc == bestScore && lcfg.fir.Blocks[ex].StartVA < lcfg.fir.Blocks[best].StartVA) {
				best = ex
				bestScore = sc
			}
		}
		lp.PrimaryExit = best
	}

	return lt
}

func exitScore(lcfg *logicalCFG, ex, hits int, fromHeader bool, allExits []int, blockTry func(int) int, headerTry int) int {
	score := hits * 4
	if blockTry != nil && blockTry(ex) == headerTry {
		score += 100
	}
	if fromHeader {
		score += 50
	}
	// Strongly prefer an exit that converges after sibling break-handler exits
	// (e.g. `if (found) { removeAt(i); break; }` followed by post-loop code).
	for _, other := range allExits {
		if other == ex {
			continue
		}
		if postDominates(lcfg.ipdom, ex, other) {
			score += 200
			continue
		}
		for _, s := range lcfg.succs[other] {
			if s == ex {
				score += 200
				break
			}
		}
	}
	// Prefer a non-trivial continuation over a single-instruction trap/return stub.
	if ex >= 0 && ex < lcfg.n && len(lcfg.succs[ex]) > 0 {
		score += 10
	}
	return score
}

func dedupSortedInts(xs []int) []int {
	if len(xs) <= 1 {
		return xs
	}
	out := xs[:1]
	for _, x := range xs[1:] {
		if x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}

// LoopAtHeader returns the NaturalLoop whose Header is b, or nil.
func (lt *LoopTree) LoopAtHeader(b int) *NaturalLoop {
	if lt == nil {
		return nil
	}
	return lt.ByHeader[b]
}
