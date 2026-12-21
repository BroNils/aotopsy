// Package query provides an in-memory, reusable query engine over a loaded
// Dart AOT binary/container. Both single-shot CLI query commands (classes,
// functions, strings, constants, xrefs, behavior, symbols, inspect) and the
// persistent Unix-socket daemon (`aotopsy serve`) delegate directly to Engine
// so there is one source of truth for indexing, filtering, and JSON schemas.
package query

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"aotopsy/internal/analysis"
	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
	"aotopsy/internal/signal"
	"aotopsy/internal/strxref"

	"golang.org/x/arch/x86/x86asm"
)

// ErrNotFound is returned when an explicit target filter (VA, symbol name,
// pattern, or pool index) matches zero items. CLI maps this to exit code 3.
var ErrNotFound = errors.New("not found")

// Engine owns a loaded AnalysisContext and lazily-built read-only indices safe
// for concurrent access across multiple RPC requests.
type Engine struct {
	InputPath    string
	InputStamp   *InputStamp // nil for directory inputs or if the file changed during load
	BinarySHA256 string
	Ctx          *analysis.AnalysisContext
	Deps         *analysis.DecompileNativeDeps

	// Lazily constructed immutable indices.
	layoutsOnce   sync.Once
	layouts       []analysis.DartClassLayout
	libByClassRef map[int]string
	libByCodeRef  map[int]string

	callGraphOnce sync.Once
	validFuncVAs  map[uint64]bool
	callersByVA   map[uint64][]uint64
	calleesByVA   map[uint64][]uint64

	constantsOnce sync.Once
	constants     []naming.DecodedConstant

	stringsOnce sync.Once
	stringsList []StringSummary
}

// BinarySummary reports the identity of the binary served by an Engine.
type BinarySummary struct {
	InputPath          string `json:"input_path"`
	SHA256             string `json:"sha256"`
	Format             string `json:"format"`
	Arch               string `json:"arch"`
	DartVersion        string `json:"dart_version"`
	CompressedPointers bool   `json:"compressed_pointers"`
	Functions          int    `json:"functions"`
	Classes            int    `json:"classes"`
	PoolEntries        int    `json:"pool_entries"`
	ContainerKind      string `json:"container_kind,omitempty"`
	ContainerABI       string `json:"container_abi,omitempty"`
	ContainerInner     string `json:"container_inner,omitempty"`
	// InputStamp is set for regular-file inputs; see InputStamp.
	InputStamp *InputStamp `json:"input_stamp,omitempty"`
}

// OpenEngine loads any supported input (bare ELF/Mach-O, APK/AAB/IPA/XAPK, dir)
// and initializes an Engine ready for concurrent read queries.
func OpenEngine(inputPath string) (*Engine, error) {
	return OpenEngineWith(inputPath, analysis.OpenInputOptions{})
}

// OpenEngineWith is OpenEngine with explicit container resolution options
// (for example the ABI to analyse from a multi-ABI APK).
func OpenEngineWith(inputPath string, in analysis.OpenInputOptions) (*Engine, error) {
	before := statInput(inputPath, in.PreferABI)
	deps, err := analysis.BuildDecompileNativeDepsWith(inputPath, in)
	if err != nil {
		return nil, err
	}
	// Vouch for the file only if it did not change while it was being loaded.
	if after := statInput(inputPath, in.PreferABI); before == nil || after == nil || *before != *after {
		before = nil
	}
	ctx := deps.Ctx
	sha := ""
	if ctx.Bin != nil {
		s, err := ctx.Bin.SHA256()
		if err != nil {
			_ = ctx.Close()
			return nil, fmt.Errorf("hash binary: %w", err)
		}
		sha = s
	}
	return &Engine{
		InputPath:    inputPath,
		InputStamp:   before,
		BinarySHA256: sha,
		Ctx:          ctx,
		Deps:         deps,
	}, nil
}

// Close releases the underlying binary handle and any temporary extracted file.
func (e *Engine) Close() error {
	if e == nil || e.Ctx == nil {
		return nil
	}
	return e.Ctx.Close()
}

// Meta returns the immutable identity summary of the loaded binary.
func (e *Engine) Meta() BinarySummary {
	s := BinarySummary{
		InputPath:   e.InputPath,
		InputStamp:  e.InputStamp,
		SHA256:      e.BinarySHA256,
		Arch:        e.Ctx.Arch.String(),
		DartVersion: e.Ctx.DartVersion,
		Functions:   len(e.Ctx.Ranges),
	}
	if e.Ctx.Bin != nil {
		s.Format = e.Ctx.Bin.Format().String()
	}
	if e.Ctx.Info != nil && e.Ctx.Info.Version != nil {
		s.CompressedPointers = e.Ctx.Info.Version.CompressedPointers
	}
	if e.Ctx.Result != nil {
		s.Classes = len(e.Ctx.Result.Classes)
		s.PoolEntries = len(e.Ctx.Result.Pool)
	}
	if e.Ctx.Container != nil {
		s.ContainerKind = e.Ctx.Container.Kind
		s.ContainerABI = e.Ctx.Container.ABI
		s.ContainerInner = e.Ctx.Container.InnerPath
	}
	return s
}

func classifyOrigin(libURL string) string {
	switch {
	case libURL == "":
		return "unknown"
	case strings.HasPrefix(libURL, "dart:"):
		return "sdk"
	case strings.HasPrefix(libURL, "package:flutter/") ||
		strings.HasPrefix(libURL, "package:flutter_") ||
		strings.HasPrefix(libURL, "package:vector_math/") ||
		strings.HasPrefix(libURL, "package:collection/") ||
		strings.HasPrefix(libURL, "package:meta/") ||
		strings.HasPrefix(libURL, "package:typed_data/") ||
		strings.HasPrefix(libURL, "package:characters/") ||
		strings.HasPrefix(libURL, "package:material_color_utilities/"):
		return "pkg"
	case strings.HasPrefix(libURL, "package:"):
		return "app"
	default:
		return "app"
	}
}

func (e *Engine) ensureLayouts() {
	e.layoutsOnce.Do(func() {
		ctx := e.Ctx
		compressed := ctx.Info != nil && ctx.Info.Version != nil && ctx.Info.Version.CompressedPointers
		is32 := ctx.Arch.Is32Bit()
		e.layouts = analysis.BuildClassLayouts(ctx.Result, ctx.Pool, compressed, is32)

		e.libByClassRef = make(map[int]string, len(ctx.Result.Classes))
		e.libByCodeRef = make(map[int]string, len(ctx.Ranges))
		lr := analysis.NewLibraryResolver(ctx.Result, ctx.Pool)
		for _, ci := range ctx.Result.Classes {
			if url := lr.LibraryURLForClassRef(ci.RefID); url != "" {
				e.libByClassRef[ci.RefID] = url
			}
		}
		for _, r := range ctx.Ranges {
			if r.RefID >= 0 {
				if url := e.Deps.LibraryURLForCodeRef(r.RefID); url != "" {
					e.libByCodeRef[r.RefID] = url
				}
			}
		}
	})
}

func (e *Engine) displayNameForVA(va uint64) string {
	if name := e.Ctx.SymbolNames[va]; name != "" {
		return name
	}
	return fmt.Sprintf("sub_%x", va)
}

func (e *Engine) formatVAEdges(vas []uint64) []string {
	if len(vas) == 0 {
		return nil
	}
	out := make([]string, 0, len(vas))
	for _, va := range vas {
		out = append(out, e.displayNameForVA(va))
	}
	sort.Strings(out)
	return dedupSorted(out)
}

func (e *Engine) ensureCallGraph() {
	e.callGraphOnce.Do(func() {
		ctx := e.Ctx
		ranges := ctx.Ranges
		validVAs := make(map[uint64]bool, len(ranges))
		for _, r := range ranges {
			if fs, ok := ctx.Slice(r); ok && len(fs.Code) > 0 {
				validVAs[fs.VA] = true
			}
		}
		for va := range ctx.SymbolNames {
			validVAs[va] = true
		}
		e.validFuncVAs = validVAs

		type edgePair struct {
			fromVA uint64
			toVA   uint64
		}

		workers := runtime.GOMAXPROCS(0)
		if workers > 4 {
			workers = 4
		}
		if workers < 1 {
			workers = 1
		}
		perWorker := make([][]edgePair, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				var local []edgePair
				for i := w; i < len(ranges); i += workers {
					fs, ok := ctx.Slice(ranges[i])
					if !ok || len(fs.Code) == 0 {
						continue
					}
					fromVA := fs.VA
					seenTarget := make(map[uint64]bool)
					addTarget := func(target uint64) {
						if target == 0 {
							return
						}
						if canon, ok := ctx.EntryAliases[target]; ok {
							target = canon
						}
						if seenTarget[target] || !validVAs[target] {
							return
						}
						seenTarget[target] = true
						local = append(local, edgePair{
							fromVA: fromVA,
							toVA:   target,
						})
					}

					switch ctx.Arch {
					case binfmt.ArchARM64:
						for off := 0; off+4 <= len(fs.Code); off += 4 {
							raw := binary.LittleEndian.Uint32(fs.Code[off : off+4])
							pc := fromVA + uint64(off)
							if target, ok := arm64.BL(raw, pc); ok {
								addTarget(target)
							} else if target, ok := arm64.B(raw, pc); ok {
								// Tail-call branch outside current function.
								if target < fromVA || target >= fromVA+uint64(len(fs.Code)) {
									addTarget(target)
								}
							}
						}
					case binfmt.ArchARM32:
						for off := 0; off+4 <= len(fs.Code); off += 4 {
							raw := binary.LittleEndian.Uint32(fs.Code[off : off+4])
							pc := fromVA + uint64(off)
							cond := (raw >> 28) & 0xf
							if cond != 0xf && ((raw>>24)&0xf) == 0xb {
								imm24 := int32(raw&0x00ffffff) << 8 >> 8
								addTarget(uint64(uint32(int32(pc) + 8 + imm24*4)))
							} else if cond == 0xf && ((raw>>25)&0x7) == 0x5 {
								imm24 := int32(raw&0x00ffffff) << 8 >> 8
								h := int32((raw >> 24) & 1)
								addTarget(uint64(uint32(int32(pc) + 8 + imm24*4 + h*2)))
							}
						}
					default: // x86_64
						decoded := x86.Decode(fs.Code, fromVA)
						for _, d := range decoded {
							if d.Bad {
								continue
							}
							if d.Inst.Op == x86asm.CALL || d.Inst.Op == x86asm.JMP {
								if target, ok := x86.RelTarget(d.Inst, d.VA, d.Len); ok {
									if d.Inst.Op == x86asm.CALL || target < fromVA || target >= fromVA+uint64(len(fs.Code)) {
										addTarget(target)
									}
								}
							}
						}
					}
				}
				perWorker[w] = local
			}(w)
		}
		wg.Wait()

		callers := make(map[uint64][]uint64)
		callees := make(map[uint64][]uint64)
		for _, batch := range perWorker {
			for _, p := range batch {
				callees[p.fromVA] = append(callees[p.fromVA], p.toVA)
				callers[p.toVA] = append(callers[p.toVA], p.fromVA)
			}
		}
		for va, list := range callers {
			slices.Sort(list)
			callers[va] = slices.Compact(list)
		}
		for va, list := range callees {
			slices.Sort(list)
			callees[va] = slices.Compact(list)
		}
		e.callersByVA = callers
		e.calleesByVA = callees
	})
}

func (e *Engine) ensureConstants() {
	e.constantsOnce.Do(func() {
		e.ensureLayouts()
		fieldNames := make(map[int]map[int64]string, len(e.layouts))
		for _, l := range e.layouts {
			m := make(map[int64]string, len(l.Fields))
			for _, f := range l.Fields {
				m[int64(f.ByteOffset)] = f.Name
			}
			fieldNames[int(l.ClassID)] = m
		}
		e.constants = naming.ExtractConstants(e.Ctx.Result, e.Ctx.Pool, fieldNames, 32)
	})
}

func (e *Engine) ensureStrings() {
	e.stringsOnce.Do(func() {
		ctx := e.Ctx
		poolIdxByRef := make(map[int]int, len(ctx.Result.Pool))
		for _, pe := range ctx.Result.Pool {
			if pe.Kind == cluster.PoolTagged && pe.RefID > 0 {
				if _, exists := poolIdxByRef[pe.RefID]; !exists {
					poolIdxByRef[pe.RefID] = pe.Index
				}
			}
		}
		out := make([]StringSummary, 0, len(ctx.Result.Strings))
		for _, s := range ctx.Result.Strings {
			pidx := -1
			if idx, ok := poolIdxByRef[s.RefID]; ok {
				pidx = idx
			}
			out = append(out, StringSummary{
				RefID:     s.RefID,
				PoolIndex: pidx,
				IsOneByte: s.IsOneByte,
				Value:     s.Value,
			})
		}
		sort.Slice(out, func(i, j int) bool {
			return out[i].RefID < out[j].RefID
		})
		e.stringsList = out
	})
}

// ClassesReq filters the snapshot class inventory.
type ClassesReq struct {
	Filter  string `json:"filter,omitempty"`
	AppOnly bool   `json:"app_only,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

// ClassSummary describes one recovered Dart class layout.
type ClassSummary struct {
	ClassID      int32                      `json:"class_id"`
	Name         string                     `json:"name"`
	Library      string                     `json:"library,omitempty"`
	Origin       string                     `json:"origin"`
	InstanceSize int32                      `json:"instance_size"`
	Fields       []analysis.DartFieldLayout `json:"fields,omitempty"`
}

// Classes returns recovered Dart classes matching req.
func (e *Engine) Classes(req ClassesReq) []ClassSummary {
	e.ensureLayouts()
	refByCID := make(map[int32]int, len(e.Ctx.Result.Classes))
	for _, ci := range e.Ctx.Result.Classes {
		refByCID[ci.ClassID] = ci.RefID
	}
	needle := strings.ToLower(req.Filter)
	out := make([]ClassSummary, 0)
	for _, l := range e.layouts {
		lib := e.libByClassRef[refByCID[l.ClassID]]
		origin := classifyOrigin(lib)
		if req.AppOnly && origin != "app" {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(l.ClassName), needle) && !strings.Contains(strings.ToLower(lib), needle) {
			continue
		}
		out = append(out, ClassSummary{
			ClassID:      l.ClassID,
			Name:         l.ClassName,
			Library:      lib,
			Origin:       origin,
			InstanceSize: l.InstanceSize,
			Fields:       slices.Clone(l.Fields),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ClassID < out[j].ClassID
	})
	if req.Limit > 0 && len(out) > req.Limit {
		out = out[:req.Limit]
	}
	return out
}

// FunctionsReq filters the function inventory.
type FunctionsReq struct {
	Filter    string `json:"filter,omitempty"`
	Class     string `json:"class,omitempty"`
	Origin    string `json:"origin,omitempty"` // "", "app", "pkg", "sdk", "unknown"
	WithGraph bool   `json:"with_graph,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// FunctionSummary describes one function with optional callgraph edges.
type FunctionSummary struct {
	VA             string   `json:"va"`
	VAInt          uint64   `json:"va_int"`
	Size           uint32   `json:"size"`
	Name           string   `json:"name"`
	Aliases        []string `json:"aliases,omitempty"`
	Owner          string   `json:"owner,omitempty"`
	Library        string   `json:"library,omitempty"`
	Origin         string   `json:"origin"`
	IsStub         bool     `json:"is_stub,omitempty"`
	Callers        []string `json:"callers,omitempty"`
	Callees        []string `json:"callees,omitempty"`
	VirtualCallers []string `json:"virtual_callers,omitempty"`
}

// Functions returns recovered functions matching req.
func (e *Engine) Functions(req FunctionsReq) []FunctionSummary {
	e.ensureLayouts()
	if req.WithGraph {
		e.ensureCallGraph()
	}
	ctx := e.Ctx
	needle := strings.ToLower(req.Filter)
	classNeedle := strings.ToLower(req.Class)
	originFilter := strings.ToLower(req.Origin)

	out := make([]FunctionSummary, 0)
	for _, r := range ctx.Ranges {
		fs, ok := ctx.Slice(r)
		if !ok {
			continue
		}
		va := fs.VA
		name := e.displayNameForVA(va)
		owner := ""
		if r.RefID >= 0 {
			owner = ctx.Pool.CodeNames[r.RefID].OwnerName
		}
		lib := ""
		if r.RefID >= 0 {
			lib = e.libByCodeRef[r.RefID]
		}
		origin := classifyOrigin(lib)
		if originFilter != "" && origin != originFilter {
			continue
		}
		if classNeedle != "" && !strings.Contains(strings.ToLower(owner), classNeedle) {
			continue
		}
		if needle != "" {
			matched := strings.Contains(strings.ToLower(name), needle)
			if !matched {
				for _, al := range ctx.SymbolAliases[va] {
					if strings.Contains(strings.ToLower(al), needle) {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		rec := FunctionSummary{
			VA:      fmt.Sprintf("0x%x", va),
			VAInt:   va,
			Size:    r.Size,
			Name:    name,
			Aliases: slices.Clone(ctx.SymbolAliases[va]),
			Owner:   owner,
			Library: lib,
			Origin:  origin,
			IsStub:  ctx.StubVAs[va],
		}
		if req.WithGraph {
			rec.Callers = e.formatVAEdges(e.callersByVA[va])
			rec.Callees = e.formatVAEdges(e.calleesByVA[va])
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].VAInt < out[j].VAInt
	})
	if req.Limit > 0 && len(out) > req.Limit {
		out = out[:req.Limit]
	}
	return out
}

// StringsReq filters snapshot strings.
type StringsReq struct {
	Filter string `json:"filter,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// StringSummary describes one snapshot string entry.
type StringSummary struct {
	RefID     int    `json:"ref_id"`
	PoolIndex int    `json:"pool_index"`
	IsOneByte bool   `json:"is_one_byte"`
	Value     string `json:"value"`
}

// Strings returns snapshot strings matching req.
func (e *Engine) Strings(req StringsReq) []StringSummary {
	e.ensureStrings()
	needle := strings.ToLower(req.Filter)
	out := make([]StringSummary, 0)
	for _, s := range e.stringsList {
		if needle != "" && !strings.Contains(strings.ToLower(s.Value), needle) {
			continue
		}
		out = append(out, s)
		if req.Limit > 0 && len(out) >= req.Limit {
			break
		}
	}
	return out
}

// ConstantsReq filters decoded snapshot constants.
type ConstantsReq struct {
	PoolIndex *int   `json:"pool_index,omitempty"`
	RefID     *int   `json:"ref_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Filter    string `json:"filter,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// Constants returns embedded constant tables, const objects, enums, and
// immutable arrays recovered by naming.ExtractConstants.
func (e *Engine) Constants(req ConstantsReq) []naming.DecodedConstant {
	e.ensureConstants()
	needle := strings.ToLower(req.Filter)
	kindFilter := strings.ToLower(req.Kind)
	out := make([]naming.DecodedConstant, 0)
	for _, c := range e.constants {
		if req.PoolIndex != nil && c.PoolIndex != *req.PoolIndex {
			continue
		}
		if req.RefID != nil && c.RefID != *req.RefID {
			continue
		}
		if kindFilter != "" && strings.ToLower(c.Kind) != kindFilter {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(c.Preview), needle) && !strings.Contains(strings.ToLower(c.TypeName), needle) {
			continue
		}
		out = append(out, c)
		if req.Limit > 0 && len(out) >= req.Limit {
			break
		}
	}
	return out
}

// XrefsReq queries cross-references for a string, pool slot, or function.
type XrefsReq struct {
	Kind    string `json:"kind"` // "string", "pool", "function"
	Pattern string `json:"pattern"`
	Graph   bool   `json:"graph,omitempty"`
	DOT     bool   `json:"dot,omitempty"`
	Depth   int    `json:"depth,omitempty"` // default 2, max 6
	Limit   int    `json:"limit,omitempty"`
}

// XrefEdge represents one directed caller -> callee edge in a callgraph slice.
type XrefEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// XrefsResult holds cross-reference results for string, pool, or function queries.
type XrefsResult struct {
	Kind       string              `json:"kind"`
	Pattern    string              `json:"pattern"`
	PoolRefs   []strxref.Reference `json:"pool_refs,omitempty"`
	Truncated  bool                `json:"truncated,omitempty"`
	TargetVA   string              `json:"target_va,omitempty"`
	TargetName string              `json:"target_name,omitempty"`
	Callers    []string            `json:"callers,omitempty"`
	Callees    []string            `json:"callees,omitempty"`
	GraphEdges []XrefEdge          `json:"graph_edges,omitempty"`
	DOT        string              `json:"dot,omitempty"`
}

func (e *Engine) resolveFunctionPattern(pattern string) (uint64, string, bool) {
	// 1. Explicit hex VA (`0x...`) or `sub_<hex>`.
	p := strings.TrimSpace(pattern)
	if strings.HasPrefix(p, "sub_") {
		if va, ok := parseOptionalHexVA(p[4:]); ok {
			if found := cluster.FindRangeContainingVA(e.Ctx.Ranges, e.Ctx.CodeVA, e.Ctx.CodeOff, va); found != nil {
				if fs, okS := e.Ctx.Slice(*found); okS {
					return fs.VA, e.displayNameForVA(fs.VA), true
				}
			}
		}
	}
	if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
		if va, ok := parseOptionalHexVA(p); ok {
			if found := cluster.FindRangeContainingVA(e.Ctx.Ranges, e.Ctx.CodeVA, e.Ctx.CodeOff, va); found != nil {
				if fs, okS := e.Ctx.Slice(*found); okS {
					return fs.VA, e.displayNameForVA(fs.VA), true
				}
			}
		}
	}

	// 2. Exact match (case-sensitive, then case-insensitive) on canonical name or alias.
	var exactVAs, ciExactVAs []uint64
	low := strings.ToLower(p)
	for va, name := range e.Ctx.SymbolNames {
		if name == p {
			exactVAs = append(exactVAs, va)
			continue
		}
		if strings.ToLower(name) == low {
			ciExactVAs = append(ciExactVAs, va)
			continue
		}
		for _, al := range e.Ctx.SymbolAliases[va] {
			if al == p {
				exactVAs = append(exactVAs, va)
				break
			}
			if strings.ToLower(al) == low {
				ciExactVAs = append(ciExactVAs, va)
				break
			}
		}
	}
	if len(exactVAs) > 0 {
		slices.Sort(exactVAs)
		return exactVAs[0], e.displayNameForVA(exactVAs[0]), true
	}
	if len(ciExactVAs) > 0 {
		slices.Sort(ciExactVAs)
		return ciExactVAs[0], e.displayNameForVA(ciExactVAs[0]), true
	}

	// 3. Substring fallback.
	matched := analysis.MatchFunctionsByName(e.Ctx.SymbolNames, e.Ctx.SymbolAliases, p)
	if len(matched) == 0 {
		return 0, "", false
	}
	return matched[0], e.displayNameForVA(matched[0]), true
}

// Xrefs resolves cross-references for string/pool/function queries.
func (e *Engine) Xrefs(req XrefsReq) (*XrefsResult, error) {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if req.Pattern == "" {
		return nil, fmt.Errorf("xrefs: pattern is required")
	}
	res := &XrefsResult{Kind: kind, Pattern: req.Pattern}
	switch kind {
	case "string":
		needle := strings.ToLower(req.Pattern)
		var poolIndices []int
		for _, pe := range e.Ctx.Result.Pool {
			if pe.Kind != cluster.PoolTagged || pe.RefID <= 0 {
				continue
			}
			if s, ok := e.Ctx.Pool.StringForRef(pe.RefID); ok && strings.Contains(strings.ToLower(s), needle) {
				poolIndices = append(poolIndices, pe.Index)
			}
		}
		if len(poolIndices) == 0 {
			return res, fmt.Errorf("%w: no ObjectPool strings matching %q", ErrNotFound, req.Pattern)
		}
		r, err := strxref.FindPoolReferences(e.Ctx, poolIndices, strxref.Options{MaxRefs: req.Limit})
		if err != nil {
			return nil, err
		}
		res.PoolRefs = r.References
		res.Truncated = r.ScanLimitReached || r.ReferenceLimitReached
		if len(res.PoolRefs) == 0 {
			return res, fmt.Errorf("%w: no code references to string matching %q", ErrNotFound, req.Pattern)
		}
		return res, nil
	case "pool":
		idx, err := strconv.Atoi(strings.TrimSpace(req.Pattern))
		if err != nil || idx < 0 {
			return nil, fmt.Errorf("xrefs pool: invalid pool index %q", req.Pattern)
		}
		if idx >= len(e.Ctx.Result.Pool) {
			return res, fmt.Errorf("%w: PP[%d] out of range (pool has %d entries)", ErrNotFound, idx, len(e.Ctx.Result.Pool))
		}
		r, err := strxref.FindPoolReferences(e.Ctx, []int{idx}, strxref.Options{MaxRefs: req.Limit})
		if err != nil {
			return nil, err
		}
		res.PoolRefs = r.References
		res.Truncated = r.ScanLimitReached || r.ReferenceLimitReached
		if len(res.PoolRefs) == 0 {
			return res, fmt.Errorf("%w: no references to PP[%d]", ErrNotFound, idx)
		}
		return res, nil
	case "function":
		e.ensureCallGraph()
		targetVA, targetName, ok := e.resolveFunctionPattern(req.Pattern)
		if !ok {
			return res, fmt.Errorf("%w: no function matching %q", ErrNotFound, req.Pattern)
		}
		res.TargetVA = fmt.Sprintf("0x%x", targetVA)
		res.TargetName = targetName
		res.Callers = e.formatVAEdges(e.callersByVA[targetVA])
		res.Callees = e.formatVAEdges(e.calleesByVA[targetVA])

		if req.Graph || req.DOT {
			depth := req.Depth
			if depth <= 0 {
				depth = 2
			}
			if depth > 6 {
				depth = 6
			}
			edges := e.bfsFunctionGraph(targetVA, depth, 250)
			res.GraphEdges = edges
			if req.DOT {
				res.DOT = renderXrefDOT(targetName, edges)
			}
		}
		return res, nil
	default:
		return nil, fmt.Errorf("xrefs: unsupported kind %q (want string, pool, or function)", req.Kind)
	}
}

func (e *Engine) bfsFunctionGraph(rootVA uint64, maxDepth, maxEdges int) []XrefEdge {
	type qitem struct {
		va    uint64
		depth int
	}
	seenEdge := make(map[XrefEdge]bool)
	var edges []XrefEdge
	addEdge := func(from, to string) bool {
		ed := XrefEdge{From: from, To: to}
		if seenEdge[ed] {
			return true
		}
		if len(edges) >= maxEdges {
			return false
		}
		seenEdge[ed] = true
		edges = append(edges, ed)
		return true
	}

	// Outgoing BFS (callees) by exact VA (no name collision or sub_<hex> drop).
	visitedOut := map[uint64]bool{rootVA: true}
	qOut := []qitem{{va: rootVA, depth: 0}}
	for len(qOut) > 0 && len(edges) < maxEdges {
		cur := qOut[0]
		qOut = qOut[1:]
		if cur.depth >= maxDepth {
			continue
		}
		fromName := e.displayNameForVA(cur.va)
		for _, nextVA := range e.calleesByVA[cur.va] {
			if !addEdge(fromName, e.displayNameForVA(nextVA)) {
				break
			}
			if !visitedOut[nextVA] {
				visitedOut[nextVA] = true
				qOut = append(qOut, qitem{va: nextVA, depth: cur.depth + 1})
			}
		}
	}

	// Incoming BFS (callers) by exact VA.
	visitedIn := map[uint64]bool{rootVA: true}
	qIn := []qitem{{va: rootVA, depth: 0}}
	for len(qIn) > 0 && len(edges) < maxEdges {
		cur := qIn[0]
		qIn = qIn[1:]
		if cur.depth >= maxDepth {
			continue
		}
		toName := e.displayNameForVA(cur.va)
		for _, prevVA := range e.callersByVA[cur.va] {
			if !addEdge(e.displayNameForVA(prevVA), toName) {
				break
			}
			if !visitedIn[prevVA] {
				visitedIn[prevVA] = true
				qIn = append(qIn, qitem{va: prevVA, depth: cur.depth + 1})
			}
		}
	}

	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		return edges[i].To < edges[j].To
	})
	return edges
}

func renderXrefDOT(root string, edges []XrefEdge) string {
	var sb strings.Builder
	sb.WriteString("digraph xrefs {\n")
	sb.WriteString("  rankdir=LR;\n")
	fmt.Fprintf(&sb, "  %q [shape=box, style=filled];\n", root)
	for _, e := range edges {
		fmt.Fprintf(&sb, "  %q -> %q;\n", e.From, e.To)
	}
	sb.WriteString("}\n")
	return sb.String()
}

// BehaviorReq filters the behavioral/security surface report.
type BehaviorReq struct {
	Category string `json:"category,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// BehaviorFinding ties a classified security/API indicator to its exact caller
// VA, function name, and Dart library URI.
type BehaviorFinding struct {
	Category   string `json:"category"`
	Indicator  string `json:"indicator"`
	CallerVA   string `json:"caller_va,omitempty"`
	CallerName string `json:"caller_name,omitempty"`
	LibraryURL string `json:"library_url,omitempty"`
	Origin     string `json:"origin,omitempty"`
}

// BehaviorResult summarizes behavioral indicators across the loaded binary.
type BehaviorResult struct {
	Total      int               `json:"total"`
	ByCategory map[string]int    `json:"by_category"`
	Findings   []BehaviorFinding `json:"findings"`
}

func normalizeBehaviorCategory(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "encryption", "crypto":
		return "crypto"
	case "net", "url", "network", "ip":
		return "network"
	default:
		return strings.ToLower(strings.TrimSpace(cat))
	}
}

// Behavior scans recovered snapshot symbols and pool strings using
// internal/signal's classifier and resolves exact caller VAs and Library URIs.
func (e *Engine) Behavior(req BehaviorReq) (*BehaviorResult, error) {
	e.ensureLayouts()
	e.ensureCallGraph()
	ctx := e.Ctx
	catFilter := normalizeBehaviorCategory(req.Category)

	// Build a fast VA -> CodeRange RefID lookup for library URI resolution.
	refByVA := make(map[uint64]int, len(ctx.Ranges))
	for _, r := range ctx.Ranges {
		if fs, ok := ctx.Slice(r); ok && r.RefID >= 0 {
			refByVA[fs.VA] = r.RefID
		}
	}

	seen := make(map[BehaviorFinding]bool)
	findings := make([]BehaviorFinding, 0)
	byCat := make(map[string]int)

	add := func(f BehaviorFinding) {
		f.Category = normalizeBehaviorCategory(f.Category)
		if catFilter != "" && f.Category != catFilter {
			return
		}
		if seen[f] {
			return
		}
		seen[f] = true
		byCat[f.Category]++
		findings = append(findings, f)
	}

	// 1. Classify functions whose names/libraries match security-sensitive APIs
	// and report their exact caller VAs and Library URIs.
	for _, r := range ctx.Ranges {
		fs, ok := ctx.Slice(r)
		if !ok {
			continue
		}
		va := fs.VA
		name := ctx.SymbolNames[va]
		if name == "" {
			continue
		}
		lib := ""
		if r.RefID >= 0 {
			lib = e.libByCodeRef[r.RefID]
		}
		cats := classifyBehaviorFunction(name, lib)
		if len(cats) == 0 {
			continue
		}
		callerVAs := e.callersByVA[va]
		if len(callerVAs) == 0 {
			for _, cat := range cats {
				add(BehaviorFinding{
					Category:   cat,
					Indicator:  name,
					CallerVA:   fmt.Sprintf("0x%x", va),
					CallerName: name,
					LibraryURL: lib,
					Origin:     classifyOrigin(lib),
				})
			}
			continue
		}
		for _, cva := range callerVAs {
			clib := ""
			if cref, ok := refByVA[cva]; ok {
				clib = e.libByCodeRef[cref]
			}
			for _, cat := range cats {
				add(BehaviorFinding{
					Category:   cat,
					Indicator:  name,
					CallerVA:   fmt.Sprintf("0x%x", cva),
					CallerName: e.displayNameForVA(cva),
					LibraryURL: clib,
					Origin:     classifyOrigin(clib),
				})
			}
		}
	}

	// 2. Classify high-signal ObjectPool strings via signal.ClassifyString.
	for _, pe := range ctx.Result.Pool {
		if pe.Kind != cluster.PoolTagged || pe.RefID <= 0 {
			continue
		}
		s, ok := ctx.Pool.StringForRef(pe.RefID)
		if !ok || s == "" {
			continue
		}
		for _, cat := range signal.ClassifyString(ctx.DartVersion, s) {
			add(BehaviorFinding{
				Category:  cat,
				Indicator: fmt.Sprintf("PP[%d] = %q", pe.Index, truncateIndicator(s, 120)),
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].CallerVA != findings[j].CallerVA {
			return findings[i].CallerVA < findings[j].CallerVA
		}
		return findings[i].Indicator < findings[j].Indicator
	})
	total := len(findings)
	if req.Limit > 0 && len(findings) > req.Limit {
		findings = findings[:req.Limit]
	}
	return &BehaviorResult{
		Total:      total,
		ByCategory: byCat,
		Findings:   findings,
	}, nil
}

// hasIdentifierToken reports whether name contains tok as a standalone
// camelCase/snake_case/dot-delimited identifier word (preventing "rsa" from
// matching "universal" or "traversal").
func hasIdentifierToken(name, tok string) bool {
	if len(tok) == 0 || len(name) < len(tok) {
		return false
	}
	low := strings.ToLower(name)
	lowTok := strings.ToLower(tok)
	isAlpha := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }

	for off := 0; off+len(lowTok) <= len(low); {
		idx := strings.Index(low[off:], lowTok)
		if idx < 0 {
			return false
		}
		pos := off + idx
		end := pos + len(lowTok)
		leftOK := pos == 0 || !isAlpha(name[pos-1]) || (isLower(name[pos-1]) && isUpper(name[pos]))
		rightOK := end == len(name) || !isAlpha(name[end]) || (isUpper(name[end]) && isLower(name[end-1])) || (isUpper(name[pos]) && isUpper(name[end]) && end+1 < len(name) && isLower(name[end+1]))
		if leftOK && rightOK {
			return true
		}
		off = pos + 1
	}
	return false
}

func classifyBehaviorFunction(name, lib string) []string {
	lowName := strings.ToLower(name)
	lowLib := strings.ToLower(lib)
	var cats []string
	switch {
	case strings.Contains(lowLib, "dart:ffi") || strings.Contains(lowName, "dynamiclibrary.open") || strings.Contains(lowName, "dynamiclibrary.lookup"):
		cats = append(cats, "ffi")
	case strings.Contains(lowName, "badcertificatecallback") || strings.Contains(lowName, "securitycontext") || strings.Contains(lowName, "x509certificate"):
		cats = append(cats, "tls_pinning")
	case strings.Contains(lowName, "methodchannel") || strings.Contains(lowName, "eventchannel") || strings.Contains(lowName, "basicmessagechannel"):
		cats = append(cats, "platform_channel")
	case strings.Contains(lowName, "process.run") || strings.Contains(lowName, "process.start"):
		cats = append(cats, "process_exec")
	case strings.Contains(lowName, "encrypt") || strings.Contains(lowName, "decrypt") ||
		hasIdentifierToken(name, "hmac") || hasIdentifierToken(name, "aes") || hasIdentifierToken(name, "rsa") ||
		hasIdentifierToken(name, "sha256") || hasIdentifierToken(name, "pbkdf2"):
		if classifyOrigin(lib) == "app" {
			cats = append(cats, "crypto")
		}
	case strings.Contains(lowName, "httpclient") || strings.Contains(lowName, "websocket.connect") || strings.Contains(lowName, "securesocket.connect"):
		cats = append(cats, "network")
	case strings.Contains(lowName, "sharedpreferences") || strings.Contains(lowName, "fluttersecurestorage"):
		cats = append(cats, "storage")
	}
	return cats
}

func truncateIndicator(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// InspectReq configures structured per-function inspection.
type InspectReq struct {
	FuncVA     string `json:"func_va,omitempty"`
	Find       string `json:"find,omitempty"`
	Disasm     bool   `json:"disasm,omitempty"`
	Decompile  bool   `json:"decompile,omitempty"`
	Xrefs      bool   `json:"xrefs,omitempty"`
	StrictDart bool   `json:"strict_dart,omitempty"`
	MaxMatches int    `json:"max_matches,omitempty"`
	MaxSteps   int    `json:"max_steps,omitempty"`
}

// InspectItem is the JSON-friendly representation of one inspected function.
type InspectItem struct {
	VA              string           `json:"va"`
	VAInt           uint64           `json:"va_int"`
	Size            uint32           `json:"size"`
	Name            string           `json:"name"`
	Aliases         []string         `json:"aliases,omitempty"`
	LibraryURL      string           `json:"library_url,omitempty"`
	Disasm          string           `json:"disasm,omitempty"`
	Decompiled      string           `json:"decompiled,omitempty"`
	Callers         []string         `json:"callers,omitempty"`
	Callees         []string         `json:"callees,omitempty"`
	StringRefs      []string         `json:"string_refs,omitempty"`
	Stats           decompiler.Stats `json:"stats,omitempty"`
	DartFormatOK    *bool            `json:"dart_format_ok,omitempty"`
	DartFormatError string           `json:"dart_format_error,omitempty"`
}

// InspectResult holds one or more inspected functions.
type InspectResult struct {
	Matches int           `json:"matches"`
	Items   []InspectItem `json:"items"`
}

// Inspect resolves target functions and returns structured disassembly,
// decompiled Dart, incoming callers, outgoing callees, string refs, and
// optional strict `dart format` verification.
func (e *Engine) Inspect(req InspectReq) (*InspectResult, error) {
	if (req.FuncVA == "") == (req.Find == "") {
		return nil, fmt.Errorf("inspect: specify exactly one of func_va or find")
	}
	wantDisasm := req.Disasm
	wantDecomp := req.Decompile || req.StrictDart
	wantXrefs := req.Xrefs
	if !wantDisasm && !wantDecomp && !wantXrefs {
		wantDecomp = true
	}

	var targetVAs []uint64
	if req.FuncVA != "" {
		va, ok := parseOptionalHexVA(req.FuncVA)
		if !ok {
			return nil, fmt.Errorf("inspect: invalid hex VA %q", req.FuncVA)
		}
		targetVAs = []uint64{va}
	} else {
		matched := analysis.MatchFunctionsByName(e.Deps.SymbolNames, e.Deps.SymbolAliases, req.Find)
		if len(matched) == 0 {
			return nil, fmt.Errorf("%w: no functions matched %q", ErrNotFound, req.Find)
		}
		maxM := req.MaxMatches
		if maxM <= 0 {
			maxM = 5
		}
		if len(matched) > maxM {
			matched = matched[:maxM]
		}
		targetVAs = matched
	}

	if wantXrefs {
		e.ensureCallGraph()
	}

	depsCopy := *e.Deps
	if req.MaxSteps > 0 {
		maxSteps := req.MaxSteps
		depsCopy.MaxSteps = maxSteps
		depsCopy.DecompileRangeWithIR = func(r cluster.CodeRange) (*decompiler.FuncIR, decompiler.Artifact, error) {
			fir, err := e.Ctx.FuncIRFor(r)
			if err != nil {
				return nil, decompiler.Artifact{}, err
			}
			fir.MaxSteps = maxSteps
			artifact := decompiler.EmitPseudocode(fir, e.Deps.SymbolLookup, e.Deps.PoolLookup)
			verification := decompiler.VerifyCFG(fir, artifact)
			if verification.MismatchedBranches > 0 || verification.MismatchedReturns > 0 {
				artifact.Source += fmt.Sprintf("\n// CFG verification: %s\n", verification.Summary())
			}
			return fir, artifact, nil
		}
	}

	out := &InspectResult{Matches: len(targetVAs), Items: make([]InspectItem, 0, len(targetVAs))}
	for _, va := range targetVAs {
		found := cluster.FindRangeContainingVA(e.Ctx.Ranges, e.Ctx.CodeVA, e.Ctx.CodeOff, va)
		if found == nil {
			return nil, fmt.Errorf("%w: no CodeRange contains VA 0x%x", ErrNotFound, va)
		}
		res, err := analysis.InspectRange(&depsCopy, *found, wantDisasm, wantDecomp, wantXrefs)
		if err != nil {
			return nil, err
		}
		item := InspectItem{
			VA:         fmt.Sprintf("0x%x", res.VA),
			VAInt:      res.VA,
			Size:       res.Size,
			Name:       res.Name,
			Aliases:    slices.Clone(res.Aliases),
			LibraryURL: res.LibraryURL,
			Disasm:     res.Disasm,
			Decompiled: res.Decompiled,
			Callees:    slices.Clone(res.Callees),
			StringRefs: slices.Clone(res.StringRefs),
			Stats:      res.Stats,
		}
		if wantXrefs {
			item.Callers = e.formatVAEdges(e.callersByVA[res.VA])
		}
		if req.StrictDart && item.Decompiled != "" {
			formatted, fmtErr := FormatStrictDart(item.Decompiled)
			ok := fmtErr == nil
			item.DartFormatOK = &ok
			if ok {
				item.Decompiled = formatted
			} else {
				item.DartFormatError = fmtErr.Error()
			}
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		take := len(p)
		if take > rem {
			take = rem
			l.truncated = true
		}
		_, _ = l.buf.Write(p[:take])
	} else {
		l.truncated = true
	}
	return len(p), nil
}

// FormatStrictDart runs `dart format` (when available on PATH or /opt/flutter/bin/dart)
// over a reconstructed Dart function/file snippet to verify strict Dart parser
// acceptance and canonical formatting.
func FormatStrictDart(src string) (string, error) {
	dartBin, err := exec.LookPath("dart")
	if err != nil {
		if alt, err2 := exec.LookPath("/opt/flutter/bin/dart"); err2 == nil {
			dartBin = alt
		} else {
			return "", fmt.Errorf("dart CLI not found on PATH for --dart strict verification")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, dartBin, "format", "--output=show")
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(src)
	stdout := &limitedBuffer{limit: 2 << 20}
	stderr := &limitedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("dart format rejected output: %s", msg)
	}
	if stdout.truncated {
		return "", fmt.Errorf("dart format output exceeded 2 MiB limit")
	}
	return stdout.buf.String(), nil
}

// SymbolEntry is the unified schema emitted by `aotopsy symbols --format json|ghidra`.
type SymbolEntry struct {
	VA      string   `json:"va"`
	VAInt   uint64   `json:"va_int"`
	Size    uint32   `json:"size"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
	Library string   `json:"library,omitempty"`
	IsStub  bool     `json:"is_stub,omitempty"`
}

// Symbols returns all recovered symbols sorted deterministically by VA.
func (e *Engine) Symbols() []SymbolEntry {
	e.ensureLayouts()
	ctx := e.Ctx
	out := make([]SymbolEntry, 0, len(ctx.Ranges))
	seen := make(map[uint64]bool, len(ctx.Ranges))
	for _, r := range ctx.Ranges {
		fs, ok := ctx.Slice(r)
		if !ok || seen[fs.VA] {
			continue
		}
		seen[fs.VA] = true
		lib := ""
		if r.RefID >= 0 {
			lib = e.libByCodeRef[r.RefID]
		}
		out = append(out, SymbolEntry{
			VA:      fmt.Sprintf("0x%x", fs.VA),
			VAInt:   fs.VA,
			Size:    r.Size,
			Name:    e.displayNameForVA(fs.VA),
			Aliases: slices.Clone(ctx.SymbolAliases[fs.VA]),
			Library: lib,
			IsStub:  ctx.StubVAs[fs.VA],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VAInt < out[j].VAInt })
	return out
}

func sanitizeScriptSymbol(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}

func parseOptionalHexVA(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 64)
	return v, err == nil && v != 0
}

func dedupSorted(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}
