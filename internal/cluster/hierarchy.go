package cluster

import (
	"slices"
	"sort"
)

// ClassHierarchy is the class-level subtype relation of a snapshot: `extends`
// (UntaggedClass::super_type) and `implements` (UntaggedClass::interfaces) edges
// between class ids, plus the abstract bit. A transformed mixin application
// `S&M` appears as an ordinary class with super S and M among its interfaces
// (see ClassInfo.InterfacesRefID), so the two edge kinds are the whole relation.
//
// Classes of the VM snapshot (core types such as Object, List, num) are merged
// in: their Class objects, Types and interface Arrays live there, and refs below
// the isolate's first own ref point into it (Result.Types of the VM result).
type ClassHierarchy struct {
	// Parents maps a class id to its direct super types: the superclass first (if
	// any), then the interfaces. Class ids only; type arguments are ignored, which
	// is exactly what CidCheckerForRanges does (it compares RareTypes).
	Parents  map[int][]int
	Abstract map[int]bool
	// Unresolved counts interface/super type refs that could not be turned into a
	// class id (a ref that is not a Type, or a Type without a class id). Callers
	// that need a sound relation must treat a non-zero count as "incomplete".
	Unresolved int
	// lowest and highest are, for every class that has a concrete (non-abstract)
	// subtype, itself included, the lowest and the highest class id among them.
	// All of a class's concrete subtypes would take the square of a chain's
	// length to keep.
	lowest, highest map[int]int
}

// NewClassHierarchy merges the isolate result with the VM snapshot result (nil
// for unified snapshots, where everything is in iso).
func NewClassHierarchy(iso, vm *Result) *ClassHierarchy {
	h := &ClassHierarchy{Parents: map[int][]int{}, Abstract: map[int]bool{}}
	typeClass := map[int]int{}
	arrays := map[int][]int{}
	var classes []ClassInfo
	for _, r := range []*Result{vm, iso} {
		if r == nil {
			continue
		}
		for _, t := range r.Types {
			if t.ClassID >= 0 {
				typeClass[t.RefID] = int(t.ClassID)
			}
		}
		for _, a := range r.Arrays {
			arrays[a.RefID] = a.ElementRefIDs
		}
		classes = append(classes, r.Classes...)
	}
	for _, c := range classes {
		cid := int(c.ClassID)
		h.Abstract[cid] = c.IsAbstract()
		var parents []int
		if c.SuperTypeRefID > RefNull {
			if sc, ok := typeClass[c.SuperTypeRefID]; ok {
				parents = append(parents, sc)
			} else {
				h.Unresolved++
			}
		}
		if c.InterfacesRefID > RefNull {
			for _, e := range arrays[c.InterfacesRefID] {
				if ic, ok := typeClass[e]; ok {
					parents = append(parents, ic)
				} else {
					h.Unresolved++
				}
			}
		}
		h.Parents[cid] = parents
	}
	h.buildSubtypeSpans()
	return h
}

// Ancestors returns every class id cid is a subtype of (transitively, cid
// itself excluded), sorted.
func (h *ClassHierarchy) Ancestors(cid int) []int {
	seen := map[int]bool{cid: true}
	stack := []int{cid}
	var out []int
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, p := range h.Parents[c] {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
				stack = append(stack, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

// IsSubclassOrImplementor reports whether sub == super or super is an ancestor of sub.
func (h *ClassHierarchy) IsSubclassOrImplementor(sub, super int) bool {
	if sub == super {
		return true
	}
	seen := map[int]bool{sub: true}
	stack := []int{sub}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, p := range h.Parents[c] {
			if p == super {
				return true
			}
			if !seen[p] {
				seen[p] = true
				stack = append(stack, p)
			}
		}
	}
	return false
}

// CommonTypesForCIDRange returns all class ids T whose exact set of concrete
// (non-abstract) subclasses/implementors in the snapshot equals the set of
// concrete classes in [lo, hi], ordered most-specific first (when T1 is a
// subtype of T2, T1 precedes T2; ties broken by CID).
func (h *ClassHierarchy) CommonTypesForCIDRange(lo, hi int) []int {
	if h == nil || lo > hi || hi-lo > 4096 {
		return nil
	}
	var concrete []int
	for cid := lo; cid <= hi; cid++ {
		if isAbs, known := h.Abstract[cid]; known && !isAbs {
			concrete = append(concrete, cid)
		}
	}
	if len(concrete) == 0 {
		return nil
	}
	// Candidate types are those that are an ancestor (or self) of every concrete
	// class in [lo, hi].
	cand := map[int]bool{concrete[0]: true}
	for _, a := range h.Ancestors(concrete[0]) {
		cand[a] = true
	}
	for _, cid := range concrete[1:] {
		next := map[int]bool{}
		if cand[cid] {
			next[cid] = true
		}
		for _, a := range h.Ancestors(cid) {
			if cand[a] {
				next[a] = true
			}
		}
		cand = next
		if len(cand) == 0 {
			return nil
		}
	}
	// Keep only candidates whose concrete subtypes in the entire snapshot all
	// fall inside [lo, hi]. A candidate has all of `concrete` among them, so
	// every match has exactly that set.
	if h.lowest == nil {
		h.buildSubtypeSpans()
	}
	var matches []int
	for t := range cand {
		if low, ok := h.lowest[t]; ok && low >= lo && h.highest[t] <= hi {
			matches = append(matches, t)
		}
	}
	ancCount := make(map[int]int, len(matches))
	for _, t := range matches {
		ancCount[t] = len(h.Ancestors(t))
	}
	sort.Slice(matches, func(i, j int) bool {
		a, b := matches[i], matches[j]
		if ancCount[a] != ancCount[b] {
			return ancCount[a] > ancCount[b]
		}
		return a < b
	})
	return matches
}

// CommonTypeForCIDRange returns the unique most-specific class id T whose
// exact set of concrete (non-abstract) subclasses/implementors in the snapshot
// equals the set of concrete classes in [lo, hi], or (0, false) if none exists
// or the match is ambiguous.
//
// Used to recover typed `on T` catch clauses (e.g. `IndexError..RangeError` ->
// `RangeError`) on Dart 2.13+ where the precompiler strips handled_types_data.
func (h *ClassHierarchy) CommonTypeForCIDRange(lo, hi int) (int, bool) {
	matches := h.CommonTypesForCIDRange(lo, hi)
	if len(matches) == 0 {
		return 0, false
	}
	if len(matches) == 1 {
		return matches[0], true
	}
	// Prefer a unique most-specific match (one that is a subtype of every other
	// match — e.g. concrete RangeError over a single-implementor interface).
	best := -1
	for _, m := range matches {
		subOfAll := true
		for _, other := range matches {
			if !h.IsSubclassOrImplementor(m, other) {
				subOfAll = false
				break
			}
		}
		if subOfAll {
			if best >= 0 {
				return 0, false
			}
			best = m
		}
	}
	if best >= 0 {
		return best, true
	}
	return 0, false
}

func (h *ClassHierarchy) buildSubtypeSpans() {
	var concrete []int
	for cid, isAbs := range h.Abstract {
		if !isAbs {
			concrete = append(concrete, cid)
		}
	}
	sort.Ints(concrete)
	h.lowest = h.firstSubtypes(concrete)
	slices.Reverse(concrete)
	h.highest = h.firstSubtypes(concrete)
}

// firstSubtypes maps every class that one of classes is a subtype of, itself
// included, to the first of them that is. A class that is mapped has all its
// ancestors mapped, so each class is visited once.
func (h *ClassHierarchy) firstSubtypes(classes []int) map[int]int {
	first := make(map[int]int, len(h.Parents))
	for _, cid := range classes {
		stack := []int{cid}
		for len(stack) > 0 {
			c := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if _, done := first[c]; done {
				continue
			}
			first[c] = cid
			stack = append(stack, h.Parents[c]...)
		}
	}
	return first
}
