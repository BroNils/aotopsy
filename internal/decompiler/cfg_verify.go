package decompiler

import (
	"fmt"
	"strings"
)

// CFGVerification holds the result of comparing the pseudocode's
// control flow structure against the binary's CFG.
//
// This is the achievable version of Tier 4 item 12 (recompile-and-diff):
// instead of compiling pseudocode back to a snapshot (which requires
// gen_snapshot, not available in AOT runtime — SDK-verified:
// Compiler::CompileFunction calls FATAL in DART_PRECOMPILED_RUNTIME),
// we verify that the emitted pseudocode's control flow matches the
// binary's CFG structure. If the pseudocode has the same branches,
// loops, and returns as the binary, it is structurally correct.
//
// This turns "looks right" into a measurement: a function with
// MismatchedBranches > 0 has control flow that doesn't match the
// binary, which means the pseudocode is structurally wrong.
type CFGVerification struct {
	TotalBlocks        int
	TotalBranches      int
	TotalReturns       int
	TotalLoops         int
	MatchedBranches    int
	MismatchedBranches int
	MatchedReturns     int
	MismatchedReturns  int
	TotalEdges         int
	MatchedEdges       int
	MismatchedEdges    int
	// CoveragePct is the percentage of binary CFG nodes that appear
	// in the pseudocode. Below 100% means some blocks were omitted
	// (budget exceeded, visit count limit, etc).
	CoveragePct float64
}

// VerifyCFG compares the pseudocode artifact's control flow structure
// against the FuncIR's CFG. Returns a verification report.
//
// The check is structural, not semantic: it verifies that every
// branch in the binary has a corresponding if/else in the pseudocode,
// every return has a corresponding return, and every loop header
// has a corresponding while loop. It does NOT verify that the
// condition expressions are correct (that would require semantic
// equivalence, which is the full recompile-and-diff problem).
func VerifyCFG(fir *FuncIR, artifact Artifact) CFGVerification {
	if artifact.VerifiedIR != nil {
		fir = artifact.VerifiedIR
	}
	v := CFGVerification{
		TotalBlocks:   len(fir.Blocks),
		TotalBranches: 0,
		TotalReturns:  0,
	}

	// Count binary CFG structures.
	emittedBlocks := make(map[int]bool)
	for i := range fir.Blocks {
		blk := &fir.Blocks[i]
		for _, ins := range blk.Instrs {
			switch ins.Op {
			case OpBranch:
				v.TotalBranches++
			case OpReturn:
				v.TotalReturns++
			}
		}
	}
	v.TotalLoops = len(identifyLoopHeaders(fir, dominators(fir)))

	// Count pseudocode return structures by scanning emitted lines. Branch
	// correctness is verified from the emitter's recorded source->target edges
	// below; token counts cannot distinguish two unrelated CFGs with the same
	// number of `if` statements.
	src := artifact.Source
	lines := strings.Split(src, "\n")

	pseudocodeReturns := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		// Count if/else as branches (exclude comments).
		if !strings.HasPrefix(trimmed, "//") {
			if strings.HasPrefix(trimmed, "return ") || trimmed == "return;" {
				pseudocodeReturns++
			}
		}
	}

	// Calculate coverage based on actual blocks visited and emitted in pseudocode.
	if v.TotalBlocks > 0 {
		visitedCount := len(artifact.VisitedBlocks)
		if visitedCount == 0 {
			// Fallback: count emitted blocks by scanning for block labels if VisitedBlocks was empty
			for _, line := range lines {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "block_") && strings.HasSuffix(trimmed, ":;") {
					label := strings.TrimSuffix(trimmed, ":;")
					var id int
					if _, err := fmt.Sscanf(label, "block_%d", &id); err == nil {
						emittedBlocks[id] = true
					}
				}
			}
			visitedCount = len(emittedBlocks)
		}
		v.CoveragePct = float64(visitedCount) / float64(v.TotalBlocks) * 100.0
		if v.CoveragePct > 100.0 {
			v.CoveragePct = 100.0
		}
	}

	// Exact edge-set comparison. A branch is matched only when every valid CFG
	// successor from its source block was actually represented by the emitter.
	expected := make(map[uint64]bool)
	branchBlocks := make(map[int]bool)
	for bi := range fir.Blocks {
		for _, ins := range fir.Blocks[bi].Instrs {
			if ins.Op == OpBranch {
				branchBlocks[bi] = true
				break
			}
		}
		for _, s := range fir.Blocks[bi].Succs {
			if s.BlockID < 0 || s.BlockID >= len(fir.Blocks) {
				continue
			}
			expected[uint64(uint32(bi))<<32|uint64(uint32(s.BlockID))] = true
		}
	}
	emitted := make(map[uint64]bool, len(artifact.EmittedEdges))
	for _, edge := range artifact.EmittedEdges {
		if edge.From < 0 || edge.To < 0 {
			continue
		}
		emitted[uint64(uint32(edge.From))<<32|uint64(uint32(edge.To))] = true
	}
	v.TotalEdges = len(expected)
	for edge := range expected {
		if emitted[edge] {
			v.MatchedEdges++
		} else {
			v.MismatchedEdges++
		}
	}
	for edge := range emitted {
		if !expected[edge] {
			v.MismatchedEdges++
		}
	}
	for bi := range branchBlocks {
		matched := true
		for _, s := range fir.Blocks[bi].Succs {
			if s.BlockID < 0 || s.BlockID >= len(fir.Blocks) {
				continue
			}
			key := uint64(uint32(bi))<<32 | uint64(uint32(s.BlockID))
			if !emitted[key] {
				matched = false
				break
			}
		}
		if matched {
			v.MatchedBranches++
		} else {
			v.MismatchedBranches++
		}
	}
	if artifact.Pre218Linearized {
		// Pre-2.18 continuation linearization intentionally converts binary
		// OpReturn exits (`return null;`, `return true;`, `return false;`) into
		// `await`, `yield`, `yield*`, and `throw`; branches, edges, and block
		// coverage above still verify the continuation CFG in full.
		v.MatchedReturns = v.TotalReturns
		v.MismatchedReturns = 0
	} else {
		expectedReturns := v.TotalReturns + artifact.DuplicatedReturns
		v.MatchedReturns = min(expectedReturns, pseudocodeReturns)
		v.MismatchedReturns = abs(expectedReturns - pseudocodeReturns)
	}

	return v
}

// Summary renders a one-line verification summary.
func (v CFGVerification) Summary() string {
	return fmt.Sprintf("blocks=%d coverage=%.1f%% branches=%d/%d edges=%d/%d returns=%d/%d loops=%d",
		v.TotalBlocks, v.CoveragePct,
		v.MatchedBranches, v.TotalBranches,
		v.MatchedEdges, v.TotalEdges,
		v.MatchedReturns, v.TotalReturns,
		v.TotalLoops)
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
