// Package source fetches the pseudocode of a function exactly as users get it:
// the path behind `aotopsy inspect --decompile`, which is FuncIRFor after
// BuildCallSiteEvidence without whole-program type inference
// (tools/semoracle/RULES.md R19). It is the one oracle package that may import
// internal/analysis and internal/decompiler, and only for the text.
package source

import (
	"fmt"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cluster"
)

// Texts is one binary, loaded, ready to print its functions.
type Texts struct {
	deps *analysis.DecompileNativeDeps
}

// Open loads the binary at path and collects the whole-binary evidence the
// printed text depends on.
func Open(path string) (*Texts, error) {
	deps, err := analysis.BuildDecompileNativeDeps(path)
	if err != nil {
		return nil, fmt.Errorf("source: %s: %w", path, err)
	}
	return &Texts{deps: deps}, nil
}

// Close releases the binary.
func (t *Texts) Close() error { return t.deps.Ctx.Close() }

// Emit returns the pseudocode of the function containing va, or why the
// decompiler gives none. A panic of the decompiler is such a refusal, as it is
// to export-dart.
func (t *Texts) Emit(va uint64) (text string, err error) {
	ctx := t.deps.Ctx
	r := cluster.FindRangeContainingVA(ctx.Ranges, ctx.CodeVA, ctx.CodeOff, va)
	if r == nil {
		return "", fmt.Errorf("source: no function contains 0x%x", va)
	}
	defer func() {
		if rec := recover(); rec != nil {
			text, err = "", fmt.Errorf("source: 0x%x: decompiler panic: %v", va, rec)
		}
	}()
	res, err := analysis.InspectRange(t.deps, *r, false, true, false)
	if err != nil {
		return "", fmt.Errorf("source: 0x%x: %w", va, err)
	}
	return res.Decompiled, nil
}
