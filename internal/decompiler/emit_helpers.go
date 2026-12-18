package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

func (e *emitter) emitLoadPool(ins Instr) {
	if ins.Target == "" {
		return
	}
	dst := strings.ToLower(ins.Target)
	if e.fir.ICDataReg == sdk.X86ICDataStr {
		e.noteCallSiteLoad(dst, ins.PoolIndex)
	}
	if e.pool != nil && ins.PoolIndex >= 0 {
		if disp, ok := e.pool(ins.PoolIndex); ok {
			expr := poolExprWithMeta(e.fir, disp, ins.PoolIndex)
			if fp, fp32 := isFPReg(dst); fp {
				expr = reinterpretIntConstAsFloat(expr, fp32)
			}
			e.state.setRegFull(dst, expr)
			return
		}
	}
	if ins.PoolIndex >= 0 {
		e.state.setRegFull(dst, poolExprWithMeta(e.fir, fmt.Sprintf("pool[%d]", ins.PoolIndex), ins.PoolIndex))
		return
	}
	e.state.setRegFull(dst, ir.PoolObjConst("pool[?]", -1, ir.ValType{}))
}

// appendHelperFunctions materializes every block recorded in e.omitted as
// a standalone "dynamic _block_N() { ... }" function using a fresh
// sub-emitter (pool hints/symbols are shared; register state starts
// empty, matching flutterdec's append_helper_functions -- note this
// means a helper's arg-register aliases aren't known, a documented
// completeness gap flutterdec itself also has).
//
// Helper inlining: if a helper's body is small (<= maxInlineHelperLines
// non-empty lines), it is inlined as a comment block at the call site
// instead of emitted as a separate function. This reduces the number of
// opaque `_block_N()` calls in the output.
func (e *emitter) appendHelperFunctions() {
	const maxInlineHelperLines = 5 // helpers with <= 5 non-empty lines are inlined
	seen := map[int]bool{}
	queue := append([]int(nil), e.omitted...)
	inlined := map[int][]string{} // id → inlined body lines
	// maxInlineFanIn bounds duplication: a small helper reached from many
	// emission paths appears as `return _block_N();` at every one of them, so
	// inlining its body at each site multiplies its content (and every raw
	// register token in it) by the fan-in. On a 116-block chunked-JSON state
	// machine this exploded one function to 130k lines / 15k rawReg hits. Above
	// this fan-in the helper is kept as a single function and CALLED instead.
	const maxInlineFanIn = 3
	fanIn := map[int]int{}
	for _, line := range e.lines {
		var fid int
		if _, err := fmt.Sscanf(strings.TrimSpace(line), "return _block_%d();", &fid); err == nil {
			fanIn[fid]++
		}
	}
	for len(queue) > 0 && len(seen) < maxHelpers {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true

		sub := &emitter{fir: e.fir, symbols: e.symbols, pool: e.pool, state: newLiftState(e.fir.NullReg),
			active: make(map[int]bool), visits: make(map[int]int), omittedSet: make(map[int]bool),
			blockTryRegion: e.blockTryRegion,
			tryInfos:       e.tryInfos,
			tryMarked:      e.tryMarked,
			inlineMarked:   e.inlineMarked,
			tryOpened:      e.tryOpened,
			handlerBlocks:  e.handlerBlocks,
			// Per-FuncIR analyses are valid to share with helper sub-emitters so
			// extracted code keeps fixpoint live-in seeding and its join
			// variables; which variables a helper uses is its own.
			loopHeaders:     e.loopHeaders,
			lcfg:            e.lcfg,
			loopTree:        e.loopTree,
			blockEntryState: e.blockEntryState,
			joinPhis:        e.joinPhis,
			idioms:          e.idioms,
			idiomSkip:       e.idiomSkip,
			phiUsed:         make(map[string]bool),
			phiParams:       make(map[string]bool),
			// Shared, unlike visits: see emitter.emittedAnywhere.
			emittedAnywhere: e.emittedAnywhere,
			elidedSlowPaths: e.elidedSlowPaths,
			emittedEdges:    e.emittedEdges,
			currentBlock:    -1,
			spillSeq:        e.spillSeq}
		sub.state.Pool = e.pool
		// Pass live register state from extraction point to helper.
		// This gives the helper knowledge of register aliases (e.g. arg0,
		// THR, PP) that were live when the helper was extracted.
		if e.omittedStates != nil {
			if liveState, ok := e.omittedStates[id]; ok && liveState != nil {
				sub.state = liveState.Clone()
			}
		}
		sub.state.AttachSpillSink(e.spillSeq)
		// The join variables of the helper's entry block are its parameters.
		params := make([]string, len(e.joinPhis[id]))
		for i, r := range e.joinPhis[id] {
			params[i] = joinPhiName(id, r)
			sub.phiParams[params[i]] = true
		}
		sub.emitBlock(id, 1, 0)
		sub.lines = append(sub.phiDeclarations(1), sub.lines...)

		// Count non-empty lines (excluding labels and braces).
		nonEmpty := 0
		for _, line := range sub.lines {
			t := strings.TrimSpace(line)
			if t != "" && !strings.HasPrefix(t, "block_") && t != "{" && t != "}" {
				nonEmpty++
			}
		}

		// A helper with parameters is never inlined: its body reads them, and
		// each call site binds them differently.
		if len(params) == 0 && nonEmpty <= maxInlineHelperLines && fanIn[id] <= maxInlineFanIn {
			// Inline: store body for replacement at call sites.
			inlined[id] = sub.lines
			// Don't emit as separate function.
		} else {
			// Emit as separate function.
			e.lines = append(e.lines, fmt.Sprintf("dynamic _block_%d(%s) {", id, strings.Join(params, ", ")))
			e.lines = append(e.lines, sub.lines...)
			e.lines = append(e.lines, "}")
		}

		for _, nid := range sub.omitted {
			if !seen[nid] {
				queue = append(queue, nid)
			}
		}
		// Propagate the sub-emitter's captured live-in states into e's map so
		// nested helpers reached only through this helper are materialized with
		// their real register context. Without this the queued nested blocks
		// fell back to a fresh empty state, leaking every live-in register
		// (e.g. `if (x8 != null)`) as a raw token.
		if sub.omittedStates != nil {
			for nid, st := range sub.omittedStates {
				if _, exists := e.omittedStates[nid]; !exists {
					if e.omittedStates == nil {
						e.omittedStates = map[int]*LiftState{}
					}
					e.omittedStates[nid] = st
				}
			}
		}
		e.stats.UnresolvedCF += sub.stats.UnresolvedCF
		e.stats.PlaceholderIfs += sub.stats.PlaceholderIfs
		e.stats.TotalCalls += sub.stats.TotalCalls
		e.stats.IndirectCalls += sub.stats.IndirectCalls
		e.stats.SemanticDirectCalls += sub.stats.SemanticDirectCalls
		e.stats.SemanticIndirectCalls += sub.stats.SemanticIndirectCalls
		e.stats.RawRegisterCalls += sub.stats.RawRegisterCalls
		e.stats.TryBlocks += sub.stats.TryBlocks
		e.stats.CatchHandlers += sub.stats.CatchHandlers
		e.stats.NonLastBranch += sub.stats.NonLastBranch
		e.stats.OrphanBlocks += sub.stats.OrphanBlocks
		e.duplicatedReturns += sub.duplicatedReturns
	}

	// Replace `return _block_N();` calls with the inlined body where the
	// helper was small enough.
	//
	// This builds a fresh slice in one pass. The previous version mutated
	// e.lines from inside `for i, line := range e.lines`: range captured the
	// original slice, so after the first splice every later index was stale
	// and bodies were inserted at the wrong offsets.
	if len(inlined) > 0 {
		callSite := make(map[string]int, len(inlined))
		for id := range inlined {
			callSite[fmt.Sprintf("return _block_%d();", id)] = id
		}
		out := make([]string, 0, len(e.lines))
		for _, line := range e.lines {
			id, ok := callSite[strings.TrimSpace(line)]
			if !ok {
				out = append(out, line)
				continue
			}
			body := inlined[id]
			callIndent := leadingIndent(line)
			out = append(out, strings.Repeat("  ", callIndent)+fmt.Sprintf("// inlined _block_%d", id))
			bodyIndent := 0
			if len(body) > 0 {
				bodyIndent = leadingIndent(body[0])
			}
			for _, bl := range body {
				indent := callIndent + 1 + leadingIndent(bl) - bodyIndent
				if indent < 0 {
					indent = 0
				}
				out = append(out, strings.Repeat("  ", indent)+strings.TrimSpace(bl))
			}
		}
		e.lines = out
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
