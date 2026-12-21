package analysis

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
	"aotopsy/internal/vmtables"
	"golang.org/x/arch/x86/x86asm"
)

// InspectFunctionResult holds the structured output for one inspected function.
type InspectFunctionResult struct {
	VA         uint64
	Size       uint32
	Name       string
	Aliases    []string
	LibraryURL string
	Disasm     string
	Decompiled string
	Callees    []string
	StringRefs []string
	Stats      decompiler.Stats
	FIR        *decompiler.FuncIR
	Artifact   decompiler.Artifact
}

// InspectRange produces disassembly, Dart pseudocode, and/or cross-reference
// views for one CodeRange on ARM64, x86_64, or ARM32 (disasm + xrefs).
func InspectRange(deps *DecompileNativeDeps, r cluster.CodeRange, showDisasm, showDecomp, showXrefs bool) (*InspectFunctionResult, error) {
	if deps == nil || deps.Ctx == nil {
		return nil, fmt.Errorf("inspect: nil analysis context")
	}
	ctx := deps.Ctx
	fs, ok := ctx.Slice(r)
	if !ok {
		return nil, fmt.Errorf("failed to slice code for range at offset 0x%x", r.PCOffset)
	}
	funcVA := fs.VA
	name := deps.SymbolNames[funcVA]
	if name == "" {
		name = fmt.Sprintf("sub_%x", funcVA)
	}
	out := &InspectFunctionResult{
		VA:      funcVA,
		Size:    r.Size,
		Name:    name,
		Aliases: deps.SymbolAliases[funcVA],
	}
	if r.RefID >= 0 && deps.LibraryURLForCodeRef != nil {
		out.LibraryURL = deps.LibraryURLForCodeRef(r.RefID)
	}

	dartVersion := ctx.DartVersion
	compressed := false
	var thrFields map[int]string
	if ctx.Info != nil && ctx.Info.Version != nil {
		dartVersion = ctx.Info.Version.DartVersion
		compressed = ctx.Info.Version.CompressedPointers
		if target, ok := vmtables.TargetProfileFromVersion(ctx.Info.Version, ctx.IsARM64); ok {
			thrFields = vmtables.THRFields(target)
		}
	}
	closureEntry := disasm.ClosureEntryFor(dartVersion, compressed)
	disasmLookup := disasm.PlaceholderLookup(deps.SymbolNames)

	if ctx.Arch == binfmt.ArchARM32 {
		if showDecomp {
			return nil, ErrARM32DecompileUnsupported
		}
		if showDisasm || showXrefs {
			scan := disasm.ScanARM32Function(fs.Code, funcVA, name, disasmLookup, ctx.PoolDisplay, thrFields)
			if showDisasm {
				var sb strings.Builder
				for _, inst := range scan.Insts {
					fmt.Fprintf(&sb, "0x%x %08x  %s\n", inst.Addr, inst.Raw, inst.Text)
				}
				out.Disasm = sb.String()
			}
			if showXrefs {
				seenCallees := make(map[string]bool)
				for _, e := range scan.Edges {
					label := e.TargetName
					if label == "" && e.TargetValid {
						label = fmt.Sprintf("0x%x", e.TargetPC)
					}
					if label != "" && !seenCallees[label] {
						seenCallees[label] = true
						out.Callees = append(out.Callees, label)
					}
				}
				sort.Strings(out.Callees)
				seenStrs := make(map[string]bool)
				for _, sr := range scan.StringRefs {
					if sr.Value != "" && !seenStrs[sr.Value] {
						seenStrs[sr.Value] = true
						out.StringRefs = append(out.StringRefs, sr.Value)
					}
				}
				sort.Strings(out.StringRefs)
			}
		}
		return out, nil
	}

	if showDisasm {
		if ctx.IsARM64 {
			insts := disasm.Disassemble(fs.Code, disasm.Options{
				BaseAddr: funcVA,
				Symbols:  disasmLookup,
			})
			ppAnn := disasm.PPAnnotator(ctx.PoolDisplay)
			thrAnn := disasm.THRContextAnnotator(insts, thrFields)
			ppCtxAnn := disasm.PPContextAnnotator(insts, ctx.PoolDisplay)
			closureAnn := disasm.ClosureCallAnnotator(insts, closureEntry)
			out.Disasm = disasm.Format(insts, disasmLookup, ppAnn, thrAnn, ppCtxAnn, closureAnn)
		} else {
			out.Disasm = formatX86Disasm(fs.Code, funcVA, disasmLookup, ctx.PoolDisplay, thrFields)
		}
	}

	if showDecomp || showXrefs {
		if deps.DecompileRangeWithIR == nil {
			return nil, fmt.Errorf("inspect: decompiler callback is nil")
		}
		fir, art, err := deps.DecompileRangeWithIR(r)
		if err != nil {
			return nil, err
		}
		out.FIR = fir
		out.Artifact = art
		out.Stats = art.Stats
		if showDecomp {
			out.Decompiled = art.Source
		}
		if showXrefs {
			out.Callees = collectInspectCallees(fir, deps.SymbolLookup)
			out.StringRefs = collectInspectStrings(ctx, dartVersion, fs.Code, funcVA, name, thrFields, closureEntry, disasmLookup)
		}
	}
	return out, nil
}

// WriteInspectOutput formats one InspectFunctionResult cleanly to w.
func WriteInspectOutput(w io.Writer, res *InspectFunctionResult, showDisasm, showDecomp, showXrefs bool) {
	_, _ = fmt.Fprintf(w, "=== %s @ 0x%x (size %d bytes) ===\n", res.Name, res.VA, res.Size)
	if res.LibraryURL != "" {
		_, _ = fmt.Fprintf(w, "// library: %s\n", res.LibraryURL)
	}
	if len(res.Aliases) > 1 {
		_, _ = fmt.Fprintf(w, "// aliases: %s\n", strings.Join(res.Aliases, ", "))
	}
	if showXrefs {
		_, _ = fmt.Fprintf(w, "\n// --- Cross-references (%d callees, %d strings) ---\n", len(res.Callees), len(res.StringRefs))
		for _, c := range res.Callees {
			_, _ = fmt.Fprintf(w, "//   calls -> %s\n", c)
		}
		for _, s := range res.StringRefs {
			_, _ = fmt.Fprintf(w, "//   string -> %s\n", s)
		}
	}
	if showDisasm {
		_, _ = fmt.Fprintln(w, "\n// --- Disassembly ---")
		_, _ = fmt.Fprint(w, res.Disasm)
	}
	if showDecomp {
		_, _ = fmt.Fprintln(w, "\n// --- Decompiled Dart ---")
		_, _ = fmt.Fprintln(w, res.Decompiled)
	}
}

// MatchFunctionsByName returns sorted matching VAs whose canonical name or
// alias contains substr (case-insensitive).
func MatchFunctionsByName(symbolNames map[uint64]string, symbolAliases map[uint64][]string, substr string) []uint64 {
	needle := strings.ToLower(substr)
	var vas []uint64
	for va, name := range symbolNames {
		matched := strings.Contains(strings.ToLower(name), needle)
		if !matched && symbolAliases != nil {
			for _, alias := range symbolAliases[va] {
				if strings.Contains(strings.ToLower(alias), needle) {
					matched = true
					break
				}
			}
		}
		if matched {
			vas = append(vas, va)
		}
	}
	sort.Slice(vas, func(i, j int) bool { return vas[i] < vas[j] })
	return vas
}

func formatX86Disasm(code []byte, baseVA uint64, symbols disasm.SymbolLookup, poolDisplay map[int]string, thrFields map[int]string) string {
	decoded := x86.Decode(code, baseVA)
	var b strings.Builder
	for _, d := range decoded {
		if d.Bad {
			fmt.Fprintf(&b, "0x%08x  <bad>\n", d.VA)
			continue
		}
		line := x86.InstText(d.Inst)
		var note string
		if target, ok := x86.RelTarget(d.Inst, d.VA, d.Len); ok {
			if symbols != nil {
				if name, ok := symbols(target); ok {
					note = "-> " + name
				}
			}
			if note == "" {
				note = fmt.Sprintf("-> 0x%x", target)
			}
		} else {
			for _, arg := range d.Inst.Args {
				mem, ok := arg.(x86asm.Mem)
				if !ok {
					continue
				}
				base := x86.CanonReg(mem.Base)
				if base == sdk.X86PP && mem.Index == 0 {
					if idx, ok := disasm.X64PoolIndex(mem.Disp); ok {
						if val, ok := poolDisplay[idx]; ok {
							note = fmt.Sprintf("PP[%d] = %s", idx, val)
						} else {
							note = fmt.Sprintf("PP[%d]", idx)
						}
						break
					}
				} else if base == sdk.X86THR && mem.Index == 0 {
					if field, ok := thrFields[int(mem.Disp)]; ok {
						note = "THR." + field
						break
					}
				}
			}
		}
		if note != "" {
			fmt.Fprintf(&b, "0x%08x  %-36s  ; %s\n", d.VA, line, note)
		} else {
			fmt.Fprintf(&b, "0x%08x  %s\n", d.VA, line)
		}
	}
	return b.String()
}

func collectInspectCallees(fir *decompiler.FuncIR, symbols decompiler.SymbolLookup) []string {
	targets := decompiler.CallTargetsOf(fir)
	seen := make(map[string]bool, len(targets))
	out := make([]string, 0, len(targets))
	for _, va := range targets {
		label := fmt.Sprintf("0x%x", va)
		if symbols != nil {
			if name, ok := symbols(va); ok && name != "" {
				label = fmt.Sprintf("%s (0x%x)", name, va)
			}
		}
		if !seen[label] {
			seen[label] = true
			out = append(out, label)
		}
	}
	sort.Strings(out)
	return out
}

func collectInspectStrings(ctx *AnalysisContext, dartVersion string, funcCode []byte, funcVA uint64, funcName string, thrFields map[int]string, closureEntry disasm.ClosureEntry, symbols disasm.SymbolLookup) []string {
	var raw []string
	if ctx.IsARM64 {
		insts := disasm.Disassemble(funcCode, disasm.Options{BaseAddr: funcVA, Symbols: symbols})
		refs := ExtractStringRefs(insts, ctx.PoolDisplay, funcName)
		for _, r := range refs {
			raw = append(raw, fmt.Sprintf("@0x%x PP[%d] %q", parseHexOrZero(r.PC), r.PoolIdx, r.Value))
		}
	} else {
		decoded := x86.Decode(funcCode, funcVA)
		scan := disasm.ScanX86DecodedCFG(dartVersion, closureEntry, decoded, symbols, ctx.PoolDisplay, funcName, thrFields)
		for _, r := range scan.StringRefs {
			raw = append(raw, fmt.Sprintf("@0x%x PP[%d] %q", parseHexOrZero(r.PC), r.PoolIdx, r.Value))
		}
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func parseHexOrZero(s string) uint64 {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	var v uint64
	for _, ch := range s {
		v <<= 4
		switch {
		case ch >= '0' && ch <= '9':
			v |= uint64(ch - '0')
		case ch >= 'a' && ch <= 'f':
			v |= uint64(ch-'a') + 10
		case ch >= 'A' && ch <= 'F':
			v |= uint64(ch-'A') + 10
		default:
			return 0
		}
	}
	return v
}
