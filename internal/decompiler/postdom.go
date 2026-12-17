package decompiler

import "sort"

// logicalCFG is a FuncIR's control-flow graph with compiler-only elided slow
// paths (idiom slow paths and write-barrier/stack-overflow stub calls) removed.
// Dominators, sink-SCC-safe post-dominators, and natural loops are computed on
// this logical CFG so the structurer sees the true source-level control flow.
type logicalCFG struct {
	fir         *FuncIR
	n           int
	virtualExit int
	entry       int
	succs       [][]int
	preds       [][]int
	rpo         []int
	rpoNum      []int
	idom        []int
	ipdom       []int
}

func buildLogicalCFG(fir *FuncIR, idioms map[int]idiomPath, isSlowPath, isNoReturn func(int) bool, extraRoots []int) *logicalCFG {
	n := len(fir.Blocks)
	cfg := &logicalCFG{
		fir:         fir,
		n:           n,
		virtualExit: n,
		entry:       -1,
		succs:       make([][]int, n),
		preds:       make([][]int, n),
		rpoNum:      make([]int, n),
		idom:        make([]int, n),
		ipdom:       make([]int, n+1),
	}
	for i := range cfg.rpoNum {
		cfg.rpoNum[i] = -1
		cfg.idom[i] = -1
	}
	for i := range cfg.ipdom {
		cfg.ipdom[i] = -1
	}
	if n == 0 {
		return cfg
	}
	entry, ok := fir.entryBlockID()
	if !ok {
		return cfg
	}
	cfg.entry = entry

	for b := 0; b < n; b++ {
		if p, ok := idioms[b]; ok && p.fast >= 0 && p.fast < n {
			cfg.succs[b] = []int{p.fast}
			continue
		}
		if isNoReturn != nil && isNoReturn(b) {
			continue
		}
		blk := &fir.Blocks[b]
		raw := make([]int, 0, len(blk.Succs))
		seen := make(map[int]bool, len(blk.Succs))
		for _, s := range blk.Succs {
			if s.BlockID < 0 || s.BlockID >= n || seen[s.BlockID] {
				continue
			}
			seen[s.BlockID] = true
			raw = append(raw, s.BlockID)
		}
		// Exclude a runtime slow-path stub arm from a two-way branch when the
		// sibling arm is normal code, so stack-overflow/write-barrier safepoints
		// do not distort post-dominators or loop exits.
		if isSlowPath != nil && len(raw) == 2 && len(blk.Instrs) > 0 && blk.Instrs[len(blk.Instrs)-1].Op == OpBranch {
			s0, s1 := isSlowPath(raw[0]), isSlowPath(raw[1])
			if s0 && !s1 {
				raw = []int{raw[1]}
			} else if s1 && !s0 {
				raw = []int{raw[0]}
			}
		}
		cfg.succs[b] = raw
	}
	for u := 0; u < n; u++ {
		for _, v := range cfg.succs[u] {
			cfg.preds[v] = append(cfg.preds[v], u)
		}
	}

	// Build RPO from entry plus any unreached exception-handler roots so catch
	// subgraphs receive full dominators, post-dominators, and natural loops.
	visited := make([]bool, n)
	roots := []int{cfg.entry}
	cfg.rpo = logicalRPOVisited(cfg.entry, cfg.succs, visited)
	if len(extraRoots) > 0 {
		sortedRoots := append([]int(nil), extraRoots...)
		sort.Ints(sortedRoots)
		for _, r := range sortedRoots {
			if r < 0 || r >= n || visited[r] {
				continue
			}
			roots = append(roots, r)
			cfg.rpo = append(cfg.rpo, logicalRPOVisited(r, cfg.succs, visited)...)
		}
	}
	for i, b := range cfg.rpo {
		cfg.rpoNum[b] = i
	}
	cfg.idom = computeIdomMultiRoot(roots, cfg.rpo, cfg.rpoNum, cfg.preds)
	cfg.ipdom = computePostDom(cfg)
	return cfg
}

func logicalRPO(entry int, succs [][]int) []int {
	return logicalRPOVisited(entry, succs, make([]bool, len(succs)))
}

func logicalRPOVisited(entry int, succs [][]int, visited []bool) []int {
	n := len(succs)
	if entry < 0 || entry >= n || visited[entry] {
		return nil
	}
	post := make([]int, 0, n)
	type frame struct{ id, next int }
	stack := []frame{{entry, 0}}
	visited[entry] = true
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.next < len(succs[top.id]) {
			s := succs[top.id][top.next]
			top.next++
			if s >= 0 && s < n && !visited[s] {
				visited[s] = true
				stack = append(stack, frame{s, 0})
			}
			continue
		}
		post = append(post, top.id)
		stack = stack[:len(stack)-1]
	}
	for i, j := 0, len(post)-1; i < j; i, j = i+1, j-1 {
		post[i], post[j] = post[j], post[i]
	}
	return post
}

// computeIdomMultiRoot computes dominators for the main CFG rooted at roots[0]
// first, then independently computes dominators for each unreachable exception-
// handler subgraph in roots[1:]. Keeping handler roots separate prevents a
// catch-handler exit into a shared post-try join from weakening dominance inside
// the main CFG.
func computeIdomMultiRoot(roots, rpo, rpoNum []int, preds [][]int) []int {
	n := len(preds)
	idom := make([]int, n)
	for i := range idom {
		idom[i] = -1
	}
	if len(roots) == 0 {
		return idom
	}
	mainRPO := logicalRPO(roots[0], buildSuccsFromPreds(n, preds))
	mainRPONum := make([]int, n)
	for i := range mainRPONum {
		mainRPONum[i] = -1
	}
	for i, b := range mainRPO {
		mainRPONum[b] = i
	}
	mainIdom := computeIdom(roots[0], mainRPO, mainRPONum, preds)
	copy(idom, mainIdom)

	if len(roots) == 1 {
		return idom
	}
	// Collect handler-only blocks (not reachable from main entry) and compute
	// dominators for each handler root over those blocks.
	succs := buildSuccsFromPreds(n, preds)
	for _, r := range roots[1:] {
		if r < 0 || r >= n || idom[r] >= 0 {
			continue
		}
		visited := make([]bool, n)
		for i := 0; i < n; i++ {
			if idom[i] >= 0 {
				visited[i] = true
			}
		}
		subRPO := logicalRPOVisited(r, succs, visited)
		if len(subRPO) == 0 {
			continue
		}
		subRPONum := make([]int, n)
		for i := range subRPONum {
			subRPONum[i] = -1
		}
		for i, b := range subRPO {
			subRPONum[b] = i
		}
		subIdom := computeIdom(r, subRPO, subRPONum, preds)
		for _, b := range subRPO {
			if subIdom[b] >= 0 {
				idom[b] = subIdom[b]
			}
		}
	}
	return idom
}

func buildSuccsFromPreds(n int, preds [][]int) [][]int {
	succs := make([][]int, n)
	for v, ps := range preds {
		for _, u := range ps {
			if u >= 0 && u < n {
				succs[u] = append(succs[u], v)
			}
		}
	}
	return succs
}

func computeIdom(entry int, rpo, rpoNum []int, preds [][]int) []int {
	n := len(preds)
	idom := make([]int, n)
	for i := range idom {
		idom[i] = -1
	}
	if entry < 0 || entry >= n {
		return idom
	}
	idom[entry] = entry
	intersect := func(a, b int) int {
		for a != b {
			for rpoNum[a] > rpoNum[b] {
				a = idom[a]
			}
			for rpoNum[b] > rpoNum[a] {
				b = idom[b]
			}
		}
		return a
	}
	for changed := true; changed; {
		changed = false
		for _, b := range rpo {
			if b == entry {
				continue
			}
			newIdom := -1
			for _, p := range preds[b] {
				if p < 0 || p >= n || rpoNum[p] < 0 || idom[p] < 0 {
					continue
				}
				if newIdom < 0 {
					newIdom = p
					continue
				}
				newIdom = intersect(p, newIdom)
			}
			if newIdom >= 0 && idom[b] != newIdom {
				idom[b] = newIdom
				changed = true
			}
		}
	}
	return idom
}

// computePostDom computes immediate post-dominators over all reachable blocks
// using a VirtualExit node (index n). Every sink SCC (including normal exit
// blocks of size 1 and infinite loops with no exit edge) connects its canonical
// lowest-StartVA block to VirtualExit so Cooper-Harvey-Kennedy always converges
// on every reachable block.
func computePostDom(cfg *logicalCFG) []int {
	n := cfg.n
	vExit := cfg.virtualExit
	ipdom := make([]int, n+1)
	for i := range ipdom {
		ipdom[i] = -1
	}
	if len(cfg.rpo) == 0 {
		return ipdom
	}

	// Tarjan's SCC over reachable nodes to find all sink SCCs.
	index := 0
	disc := make([]int, n)
	low := make([]int, n)
	onStack := make([]bool, n)
	compOf := make([]int, n)
	for i := range disc {
		disc[i] = -1
		compOf[i] = -1
	}
	var stack []int
	var sccs [][]int

	// Iterative Tarjan to avoid call-stack overflow on large CFGs.
	type tFrame struct {
		u, next int
		entered bool
	}
	for _, start := range cfg.rpo {
		if disc[start] >= 0 {
			continue
		}
		call := []tFrame{{u: start}}
		for len(call) > 0 {
			f := &call[len(call)-1]
			u := f.u
			if !f.entered {
				f.entered = true
				disc[u] = index
				low[u] = index
				index++
				stack = append(stack, u)
				onStack[u] = true
			}
			if f.next < len(cfg.succs[u]) {
				w := cfg.succs[u][f.next]
				f.next++
				if cfg.rpoNum[w] < 0 {
					continue
				}
				if disc[w] < 0 {
					call = append(call, tFrame{u: w})
				} else if onStack[w] && disc[w] < low[u] {
					low[u] = disc[w]
				}
				continue
			}
			if low[u] == disc[u] {
				cid := len(sccs)
				var comp []int
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					onStack[w] = false
					compOf[w] = cid
					comp = append(comp, w)
					if w == u {
						break
					}
				}
				sccs = append(sccs, comp)
			}
			call = call[:len(call)-1]
			if len(call) > 0 {
				parent := call[len(call)-1].u
				if low[u] < low[parent] {
					low[parent] = low[u]
				}
			}
		}
	}

	// Build reverse CFG on 0..n where node n is VirtualExit.
	// Reverse edge v -> u exists for every forward reachable edge u -> v.
	revSuccs := make([][]int, n+1)
	revPreds := make([][]int, n+1)
	addRevEdge := func(from, to int) {
		revSuccs[from] = append(revSuccs[from], to)
		revPreds[to] = append(revPreds[to], from)
	}
	for _, u := range cfg.rpo {
		for _, v := range cfg.succs[u] {
			if cfg.rpoNum[v] >= 0 {
				addRevEdge(v, u)
			}
		}
	}

	// Connect one canonical node per sink SCC to VirtualExit.
	for cid, comp := range sccs {
		hasOut := false
		for _, u := range comp {
			for _, v := range cfg.succs[u] {
				if cfg.rpoNum[v] >= 0 && compOf[v] != cid {
					hasOut = true
					break
				}
			}
			if hasOut {
				break
			}
		}
		if hasOut {
			continue
		}
		canon := comp[0]
		for _, u := range comp[1:] {
			ua, ca := cfg.fir.Blocks[u].StartVA, cfg.fir.Blocks[canon].StartVA
			if ua < ca || (ua == ca && u < canon) {
				canon = u
			}
		}
		addRevEdge(vExit, canon)
	}

	// Sort reverse adjacency lists deterministically for reproducible RPO.
	for i := range revSuccs {
		if len(revSuccs[i]) > 1 {
			sort.Ints(revSuccs[i])
		}
	}

	revRPO := logicalRPO(vExit, revSuccs)
	revRPONum := make([]int, n+1)
	for i := range revRPONum {
		revRPONum[i] = -1
	}
	for i, b := range revRPO {
		revRPONum[b] = i
	}
	return computeIdom(vExit, revRPO, revRPONum, revPreds)
}

// postDominates reports whether a post-dominates b in the post-dominator tree.
func postDominates(ipdom []int, a, b int) bool {
	if a < 0 || b < 0 || a >= len(ipdom) || b >= len(ipdom) {
		return false
	}
	if ipdom[b] < 0 {
		return false
	}
	for {
		if a == b {
			return true
		}
		if b == ipdom[b] {
			return false
		}
		b = ipdom[b]
	}
}

// findBranchMerge selects the merge/post-dominator stop block for a conditional
// branch at root with arms arm1 and arm2.
//
// It prefers the immediate post-dominator ipdom[root] when it is a real block
// inside the allowed scope and either equals topStop or is dominated by root.
// When ipdom[root] is VirtualExit (typically because one arm has an early
// return/throw), it falls back to the RPO-earliest block reachable from both
// arms within allowed scope that equals topStop or is dominated by root.
// Returns -1 when no valid merge exists.
func (cfg *logicalCFG) findBranchMerge(root, arm1, arm2, topStop int, allowed func(int) bool) int {
	if cfg == nil || root < 0 || root >= cfg.n {
		return -1
	}
	isValidMerge := func(m int) bool {
		if m < 0 || m >= cfg.n || m == root {
			return false
		}
		if m == topStop {
			return true
		}
		if !allowed(m) {
			return false
		}
		return dominates(cfg.idom, root, m)
	}

	if ip := cfg.ipdom[root]; isValidMerge(ip) {
		return ip
	}

	// Early-exit fallback: find blocks reachable from both arms inside the
	// allowed region without traversing back-edges into root.
	r1 := cfg.reachableWithin(arm1, root, topStop, allowed)
	if len(r1) == 0 {
		return -1
	}
	r2 := cfg.reachableWithin(arm2, root, topStop, allowed)
	if len(r2) == 0 {
		return -1
	}
	best := -1
	bestRPO := int(^uint(0) >> 1)
	for b := range r1 {
		if !r2[b] || !isValidMerge(b) {
			continue
		}
		rn := cfg.rpoNum[b]
		if rn >= 0 && (rn < bestRPO || (rn == bestRPO && b < best)) {
			best = b
			bestRPO = rn
		}
	}
	return best
}

// findSwitchMerge selects the common merge block after a multi-way switch
// rooted at root with distinct case target blocks targets.
func (cfg *logicalCFG) findSwitchMerge(root int, targets []int, topStop int, allowed func(int) bool) int {
	if cfg == nil || root < 0 || root >= cfg.n || len(targets) < 2 {
		return -1
	}
	isValidMerge := func(m int) bool {
		if m < 0 || m >= cfg.n || m == root {
			return false
		}
		if m == topStop {
			return true
		}
		if !allowed(m) {
			return false
		}
		return dominates(cfg.idom, root, m)
	}
	if ip := cfg.ipdom[root]; isValidMerge(ip) {
		return ip
	}
	// Count how many distinct case arms reach each candidate merge block.
	counts := make(map[int]int)
	for _, t := range targets {
		if t < 0 || t >= cfg.n {
			continue
		}
		reach := cfg.reachableWithin(t, root, topStop, allowed)
		for b := range reach {
			if isValidMerge(b) {
				counts[b]++
			}
		}
	}
	best := -1
	bestCount := 0
	bestRPO := int(^uint(0) >> 1)
	for b, cnt := range counts {
		if cnt < 2 {
			continue
		}
		rn := cfg.rpoNum[b]
		if rn < 0 {
			continue
		}
		if cnt > bestCount || (cnt == bestCount && (rn < bestRPO || (rn == bestRPO && b < best))) {
			best = b
			bestCount = cnt
			bestRPO = rn
		}
	}
	return best
}

// reachableWithin performs a bounded forward BFS from start within allowed
// blocks, stopping at topStop (included in the returned set) and never
// crossing back-edges to root.
func (cfg *logicalCFG) reachableWithin(start, root, topStop int, allowed func(int) bool) map[int]bool {
	if start < 0 || start >= cfg.n {
		return nil
	}
	seen := make(map[int]bool)
	queue := []int{start}
	seen[start] = true
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		if u == topStop || !allowed(u) {
			continue
		}
		for _, v := range cfg.succs[u] {
			if v < 0 || v >= cfg.n || v == root || seen[v] {
				continue
			}
			// Do not follow back-edges out of the forward hammock region.
			if dominates(cfg.idom, v, u) {
				continue
			}
			if v == topStop || allowed(v) {
				seen[v] = true
				queue = append(queue, v)
			}
		}
	}
	return seen
}
