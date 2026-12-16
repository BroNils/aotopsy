package analysis

import (
	"fmt"
	"math"
	"sort"

	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/naming"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
)

// SymbolNameSet is the VA-keyed naming of every code range in a snapshot.
type SymbolNameSet struct {
	// Names maps a function's start VA to its display name, covering every
	// CodeRange: Dart functions, isolate and VM stubs, and discarded-code
	// functions.
	Names map[uint64]string
	// VMForm carries the VM's own spelling for the addresses where it
	// differs from the display name -- currently type-testing stubs. Not an
	// output; the symtab differential compares against whichever notation a
	// given ELF dialect uses. Sparse.
	VMForm map[uint64]string
	// Sizes maps a function's start VA to its byte size.
	Sizes map[uint64]uint32
	// Stubs marks the addresses named here as stubs (VM, isolate, or a range
	// with no Code object) rather than Dart functions: a call into one does
	// not pass Dart arguments in registers.
	Stubs map[uint64]bool
}

// BuildSymbolNames names every code range once, for every caller.
//
// This existed three times -- LoadContext, RunDisasmStage and
// RunDisasmStageX86 -- with the copies' own comments pointing at each other
// ("mirrors LoadContext's pattern", "Same pattern as RunDisasmStage and
// LoadContext"). Triplicated naming means a name recovered in one place is
// missing in the other two, and that is exactly what happened to the isolate
// stubs: teaching LoadContext about them left the pipeline still emitting
// `sub_<pcOffset>` into functions.jsonl, call_edges.jsonl and the signal
// graph.
//
// isolateData may be nil, in which case isolate stubs are not named. image
// must carry the code bytes for the isolate stubs past the ObjectStore roots
// to be named (VMStubByCode); arm64 is the image's architecture. Every other
// input is required.
func BuildSymbolNames(
	ranges []cluster.CodeRange,
	image cluster.CodeImage,
	arm64 bool,
	pl *naming.PoolLookups,
	clResult *cluster.Result,
	info *snapshot.Info,
	table *cluster.InstructionsTable,
	fmtOpts dartfmt.Options,
	isolateData []byte,
) (SymbolNameSet, error) {
	out := SymbolNameSet{
		Names:  make(map[uint64]string, len(ranges)),
		VMForm: make(map[uint64]string),
		Sizes:  make(map[uint64]uint32, len(ranges)),
		Stubs:  make(map[uint64]bool),
	}

	// Isolate stubs: their Code objects have no owner, so the only place their
	// name survives is the ObjectStore field list in the roots section. Normal
	// LoadSnapshot callers already populated ObjectStoreRefs before building pool
	// lookups; keep this fallback for lower-level/test callers that construct a
	// cluster.Result directly.
	// From 3.13.0 the VM stubs are roots too (no VM snapshot exists), named
	// from the same section's prefix.
	var isoStubs, rootStubs map[int]string
	if len(isolateData) > 0 {
		if clResult.ObjectStoreRefs == nil {
			if err := cluster.ReadObjectStoreRefs(isolateData, clResult, info.Version); err != nil {
				return SymbolNameSet{}, fmt.Errorf("read ObjectStore roots for isolate-stub naming: %w", err)
			}
		}
		isoStubs = naming.BuildIsolateStubSymbols(clResult, info.Version.DartVersion)
		rootStubs = naming.BuildRootStubSymbols(clResult, info.Version)
	}

	// A type-testing stub's Code has the tested Type as its owner
	// (type_testing_stubs.cc, `code.set_owner(type)`).
	ttsOwnerByCodeRef := make(map[int]int, len(clResult.Codes))
	for _, ce := range clResult.Codes {
		if ce.OwnerRef >= 0 {
			ttsOwnerByCodeRef[ce.RefID] = ce.OwnerRef
		}
	}

	for _, r := range ranges {
		va, ok := image.FuncVA(r)
		if !ok {
			continue
		}
		out.Sizes[va] = r.Size
		if r.RefID < 0 {
			out.Names[va] = fmt.Sprintf("stub_%x", r.PCOffset)
			out.Stubs[va] = true
			continue
		}
		if n, ok := rootStubs[r.RefID]; ok {
			out.Names[va] = n
			out.Stubs[va] = true
			continue
		}
		if n, ok := isoStubs[r.RefID]; ok {
			out.Names[va] = n
			out.Stubs[va] = true
			continue
		}
		out.Names[va] = naming.QualifiedCodeName(r.RefID, pl, r.PCOffset)
		if owner, ok := ttsOwnerByCodeRef[r.RefID]; ok {
			if vm := pl.TypeTestingStubSDKNames[owner]; vm != "" {
				out.VMForm[va] = vm
			}
		}
	}
	vmStubs := naming.BuildVMStubSymbols(info, fmtOpts)
	for _, s := range vmStubs {
		out.Names[s.VA] = s.Name
		out.Stubs[s.VA] = true
	}
	// The isolate stubs whose ObjectStore field is past to_snapshot(): a Code
	// with no owner, not named above, whose instructions are a VM stub's.
	for _, r := range ranges {
		if r.RefID < 0 || ttsOwnerByCodeRef[r.RefID] != cluster.RefNull {
			continue
		}
		code, va, ok := image.SliceExact(r)
		if !ok || out.Stubs[va] {
			continue
		}
		if name, ok := naming.VMStubByCode(code, vmStubs, arm64); ok {
			out.Names[va] = name
			out.Stubs[va] = true
		}
	}
	for va, name := range naming.BuildDiscardedFunctionSymbols(
		clResult.Named, info.Version.CIDs, table, pl,
		image.CodeVA, image.CodeOff, info.Version.CodeIndexOneBased) {
		out.Names[va] = name
	}
	registerWriteBarrierWrapperEntries(&out, vmStubs, info.Version.DartVersion, arm64)
	return out, nil
}

// registerWriteBarrierWrapperEntries populates Names and Stubs for the
// per-register mid-range entry points inside every WriteBarrierWrappers stub
// (F-038). Entry 0 keeps the stub's canonical "WriteBarrierWrappers" name so
// ELF symbol-table comparison at the stub start VA stays exact; entries 1..N-1
// at baseVA + i*kStoreBufferWrapperSize are named "WriteBarrierWrapper_<reg>".
func registerWriteBarrierWrapperEntries(out *SymbolNameSet, vmStubs []naming.VMStub, dartVersion string, arm64 bool) {
	step, regNames, ok := sdk.WriteBarrierWrapperEntries(dartVersion, arm64)
	if !ok || len(regNames) <= 1 || step == 0 {
		return
	}
	minBytes := uint64(len(regNames)) * step

	vmSizes := make(map[uint64]uint64, len(vmStubs))
	for _, s := range vmStubs {
		if s.Name == "WriteBarrierWrappers" && len(s.Code) > 0 {
			vmSizes[s.VA] = uint64(len(s.Code))
		}
	}

	var bases []uint64
	for va, name := range out.Names {
		if name != "WriteBarrierWrappers" || !out.Stubs[va] {
			continue
		}
		sz := uint64(out.Sizes[va])
		if sz == 0 {
			sz = vmSizes[va]
		}
		if sz < minBytes {
			continue
		}
		bases = append(bases, va)
	}
	sort.Slice(bases, func(i, j int) bool { return bases[i] < bases[j] })

	for _, baseVA := range bases {
		if baseVA > math.MaxUint64-minBytes {
			continue
		}
		for i := 1; i < len(regNames); i++ {
			entryVA := baseVA + uint64(i)*step
			if _, exists := out.Names[entryVA]; exists {
				continue
			}
			out.Names[entryVA] = "WriteBarrierWrapper_" + regNames[i]
			out.Stubs[entryVA] = true
		}
	}
}
