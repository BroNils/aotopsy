package analysis

import (
	"errors"
	"slices"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/typetrack"
	"aotopsy/internal/vmtables"
)

// ErrIndirectCallsUnsupported is returned by ResolveIndirectCalls for inputs
// the pipeline's type inference does not cover (ARM32).
var ErrIndirectCallsUnsupported = errors.New("indirect call resolution is not implemented for this architecture")

// IndirectCallEdge is one caller -> callee edge through an indirect call
// (dispatch table, object-pool Code, polymorphic selector), keyed by function
// start VA.
type IndirectCallEdge struct {
	From, To uint64
}

// ResolveIndirectCalls runs the same whole-program type inference the full
// pipeline uses to fill call_edges.jsonl, over an already loaded context and
// without writing any artifact, and returns every resolved indirect call as
// VA edges. A polymorphic site yields one edge per candidate callee.
//
// It is as expensive as the pipeline's type-inference stage, so callers run it
// lazily and once.
func (c *AnalysisContext) ResolveIndirectCalls() ([]IndirectCallEdge, error) {
	if c.Arch == binfmt.ArchARM32 {
		return nil, ErrIndirectCallsUnsupported
	}
	if err := checkTypeInferenceInputs(c.Info, c.Result, c.Pool, c.InstrTable); err != nil {
		return nil, err
	}
	var thrFields map[int]string
	if target, ok := vmtables.TargetProfileFromVersion(c.Info.Version, c.IsARM64); ok {
		thrFields = vmtables.THRFields(target)
	}
	_, _, inter, err := runTypeInference("", c.Result, c.Pool, c.Ranges, c.Code, c.CodeOff, c.CodeVA,
		c.Info, c.InstrTable, c.IsARM64, thrFields, c.VMResult, nil)
	if err != nil {
		return nil, err
	}

	// Inference names a caller as FuncSlice.Name and a callee by its display
	// name; map both back to start VAs.
	callers := make(map[string][]uint64, len(c.Ranges))
	targets := make(map[string][]uint64, len(c.Ranges))
	addName := func(m map[string][]uint64, name string, va uint64) {
		if name != "" && !slices.Contains(m[name], va) {
			m[name] = append(m[name], va)
		}
	}
	for _, r := range c.Ranges {
		fs, ok := c.Slice(r)
		if !ok {
			continue
		}
		addName(callers, fs.Name, fs.VA)
		addName(targets, fs.Name, fs.VA)
		if r.RefID >= 0 {
			addName(targets, c.Pool.CodeNames[r.RefID].DisplayName(), fs.VA)
		}
	}
	for va, name := range c.SymbolNames {
		addName(targets, name, va)
		for _, alias := range c.SymbolAliases[va] {
			addName(targets, alias, va)
		}
	}
	return indirectCallEdges(inter, callers, targets), nil
}

// indirectCallEdges turns per-site resolutions into sorted, de-duplicated VA
// edges. Names that map to no function are dropped.
func indirectCallEdges(inter *typetrack.InterResult, callers, targets map[string][]uint64) []IndirectCallEdge {
	if inter == nil {
		return nil
	}
	seen := make(map[IndirectCallEdge]bool)
	var out []IndirectCallEdge
	for name, fa := range inter.Functions {
		from := callers[name]
		if len(from) == 0 || fa == nil || fa.Intra == nil {
			continue
		}
		for _, res := range fa.Intra.BLRResolutions {
			if !res.Resolved {
				continue
			}
			names := res.TargetNames
			if res.TargetName != "" {
				names = append([]string{res.TargetName}, names...)
			}
			for _, tn := range names {
				for _, to := range targets[tn] {
					for _, f := range from {
						e := IndirectCallEdge{From: f, To: to}
						if !seen[e] {
							seen[e] = true
							out = append(out, e)
						}
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b IndirectCallEdge) int {
		if a.From != b.From {
			if a.From < b.From {
				return -1
			}
			return 1
		}
		if a.To < b.To {
			return -1
		}
		if a.To > b.To {
			return 1
		}
		return 0
	})
	return out
}
