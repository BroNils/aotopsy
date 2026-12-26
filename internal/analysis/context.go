package analysis

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/naming"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/strutil"
	"aotopsy/internal/typetrack"
	"aotopsy/internal/vmtables"
)

// ErrARM32DecompileUnsupported is returned honestly when Tier-3 pseudocode
// decompilation or Dart source export is requested on an ARM32 (armeabi-v7a)
// binary. Tier 0-2 (ELF32, snapshot/clusters, symbols, A32 disassembly, CFG,
// call edges, string refs, signals) are fully supported without fabricated
// pseudocode.
var ErrARM32DecompileUnsupported = errors.New("ARM32 (armeabi-v7a) Tier-3 pseudocode decompilation is not supported; use disassembly, CFG, call edges, string refs, and snapshot inspection")

// Context bundles everything a per-function tool (FFI-target tracing,
// CPU emulation, or any other future single-function analysis) needs
// from the existing static pipeline, built once per binary/container and
// reused across however many functions get analyzed in one run.
type AnalysisContext struct {
	Bin       binfmt.Binary
	Container *ContainerMetadata
	Info      *snapshot.Info
	Result    *cluster.Result
	VMResult  *cluster.Result
	Ranges    []cluster.CodeRange

	// InstrTable is the parsed InstructionsTable, needed to convert a
	// dispatch-table entry's code_index into a ClusterIndex (see
	// cluster.ParseDispatchTable). Nil when ParseInstructionsTable
	// failed and Ranges was built via the pre-v2.16 text-offset
	// fallback instead (see LoadContext).
	InstrTable *cluster.InstructionsTable

	Pool *naming.PoolLookups

	// PoolDisplay maps object-pool index -> human-readable display string
	// (quoted for literal strings, e.g. `"libbatteryOpt.so"`), mirroring
	// decompile_native_cmd.go's poolDisplay.
	PoolDisplay map[int]string

	// Code is the raw instructions-image byte slice; CodeVA is the
	// virtual address of Code[0]; CodeOff is the byte offset of
	// Code[0] within the isolate instructions region (subtract this
	// from a CodeRange.PCOffset to get an index into Code).
	Code    []byte
	CodeVA  uint64
	CodeOff uint64

	// SymbolNames/SymbolSizes map a function's start VA to its
	// resolved display name / byte size, covering every CodeRange
	// (Dart functions, discarded-code functions, VM/isolate stubs).
	// SymbolAliases maps a deduplicated start VA to every OTHER owner's
	// display name (F-036).
	SymbolNames   map[uint64]string
	SymbolAliases map[uint64][]string
	SymbolSizes   map[uint64]uint32
	// StubVAs marks the entries of VM and isolate stubs (SymbolNameSet.Stubs).
	StubVAs map[uint64]bool
	// EntryOffsets maps a function's payload start to the offset of its entry
	// point when that is not the start: past the monomorphic checked-entry
	// prefix (sdk.PolymorphicEntryOffsetAOT). EntryAliases maps the entry and
	// unchecked-entry addresses calls target back to the payload start.
	EntryOffsets map[uint64]uint64
	EntryAliases map[uint64]uint64

	// SymbolNamesVMForm carries the VM's OWN spelling for the addresses
	// where it differs from the display name -- currently type-testing
	// stubs, which we show as `TypeTestingStub_List<int>` and the VM writes
	// as `TypeTestingStub_dart_core__List__dart_core__int`.
	//
	// It is not an output: nothing renders it. It exists so the symtab
	// differential can compare against whichever notation a given ELF
	// dialect uses, instead of scoring every type-testing stub as a
	// disagreement on every version. Sparse -- most addresses are absent.
	SymbolNamesVMForm map[uint64]string

	Arch        binfmt.Arch
	IsARM64     bool
	DartVersion string

	// Enrichment holds lazy-built decompile maps. Nil until ensureDecompileMaps.
	Enrichment     *DecompileEnrichment
	enrichmentOnce sync.Once
	enrichmentErr  error

	// Whole-binary call-site evidence (ArgRegMasks, PairReturns), guarded by
	// its own sync.Once so BuildCallSiteEvidence never races with or deadlocks
	// against ensureDecompileMaps.
	callSiteOnce     sync.Once
	callSiteEvidence atomic.Pointer[CallSiteEvidence]

	// Optional whole-program typetrack indices attached via SetTypeInference
	// (set before EnsureDecompileMaps/FuncIRFor; read-only afterward).
	typeIndirectTargets   map[uint64]string
	typeFieldReceivers    map[uint64]int
	typeReturnClassByName map[string]int
}

// CallSiteEvidence holds whole-binary facts gathered across all direct call
// sites: argument-register masks (register CC) and two-register pair returns.
// Keyed by canonical payload start VA (normalized via EntryAliases).
type CallSiteEvidence struct {
	ArgRegMasks map[uint64][]uint8
	PairReturns map[uint64]bool
}

// SetTypeInference indexes optional whole-program typetrack output so
// FuncIRFor can wire monomorphic indirect call targets, per-PC field receiver
// classes, and callee return classes into the decompiler without running
// typetrack on single-function invocations. Must be called before concurrent
// FuncIRFor calls.
func (c *AnalysisContext) SetTypeInference(out *TypeInferenceOutput) {
	if c == nil || out == nil || out.Inter == nil {
		return
	}
	names := make([]string, 0, len(out.Inter.Functions))
	for fnName := range out.Inter.Functions {
		names = append(names, fnName)
	}
	sort.Strings(names)

	indirect := make(map[uint64]string)
	indirectConflict := make(map[uint64]bool)
	fields := make(map[uint64]int)
	fieldConflict := make(map[uint64]bool)
	retClasses := make(map[string]int)

	for _, fnName := range names {
		fa := out.Inter.Functions[fnName]
		if fa == nil || fa.Intra == nil {
			continue
		}
		if ret := fa.Intra.ExitTypes[0]; (ret.Kind == typetrack.LatticeExactClass || ret.Kind == typetrack.LatticeClassBound) && ret.ClassID > 0 {
			retClasses[fnName] = ret.ClassID
		}
		for _, res := range fa.Intra.BLRResolutions {
			if res.PC == 0 || !res.Resolved || res.Polymorphic || res.TargetName == "" {
				continue
			}
			// TypeTestingStub resolutions carry a Dart type name rather than a
			// normal callable; emitIndirectCall already handles TTS via AST.
			if strings.HasPrefix(res.TargetName, "TypeTestingStub") ||
				(res.Confidence == typetrack.ResolutionStub && strings.ContainsAny(res.TargetName, "<> ?")) {
				continue
			}
			if indirectConflict[res.PC] {
				continue
			}
			if prev, exists := indirect[res.PC]; exists && prev != res.TargetName {
				delete(indirect, res.PC)
				indirectConflict[res.PC] = true
				continue
			}
			indirect[res.PC] = res.TargetName
		}
		for _, acc := range fa.Intra.FieldAccesses {
			if acc.PC == 0 || acc.ClassID <= 0 || fieldConflict[acc.PC] {
				continue
			}
			if prev, exists := fields[acc.PC]; exists && prev != acc.ClassID {
				delete(fields, acc.PC)
				fieldConflict[acc.PC] = true
				continue
			}
			fields[acc.PC] = acc.ClassID
		}
	}
	c.typeIndirectTargets = indirect
	c.typeFieldReceivers = fields
	c.typeReturnClassByName = retClasses
}

// Image returns a CodeImage providing unified function slicing.
func (c *AnalysisContext) Image() CodeImage {
	return CodeImage{
		CodeImage: cluster.CodeImage{Code: c.Code, CodeVA: c.CodeVA, CodeOff: c.CodeOff},
		Pool:      c.Pool,
	}
}

// Slice extracts a clamped FuncSlice from a CodeRange within this AnalysisContext.
func (c *AnalysisContext) Slice(r cluster.CodeRange) (FuncSlice, bool) {
	return c.Image().Slice(r)
}

// DecompileEnrichment holds the lazy-built per-binary maps that turn a bare
// FuncIR into a fully-resolved one: field names by (class, offset), each Code's
// receiver class, closure parents, exception-handler / PcDescriptor tables,
// parameter types, generic type parameters, named-parameter names, async
// detection, and arg-reg masks. Built once on demand by ensureDecompileMaps.
type DecompileEnrichment struct {
	FieldNameResolver          func(classID int, byteOffset int64) string
	StaticFieldResolver        func(fieldID int, shared bool) string
	ReceiverClassByCode        map[int]int
	ClosureParentByFunc        map[int]string
	ClosureContextOffsetByFunc map[int]int64
	ExcHandlerInfoByCode       map[int]*cluster.ExceptionHandlerInfo
	ExcHandledTypesByCode      map[int][][]string
	PcDescByCode               map[int][]cluster.PcDescriptorEntry
	ParamTypeByCodeIndex       map[int]*cluster.NamedObject
	ClassNameToID              map[string]int
	ClassIsImplemented         map[int]bool
	BoolClassID                int
	DoubleClassID              int
	DispatchSelectors          *DispatchSelectorTable
	ClassNameForCID            func(cid int) string
	ClassRangeTypeForCID       func(lo, hi int) string
	CallSiteAt                 func(poolIndex int) (decompiler.CallSite, bool)
	RecordFieldNames           func(shape int64) (numFields int, namedFields []string, ok bool)
	FieldTypeByClassOffset     map[int]map[int64]int
	BoolFieldOffsets           map[int]map[int64]bool
	ParamFuncTypeByRef         map[int]*cluster.FuncTypeInfo
	TypeParams                 *naming.TypeParamResolver
	FuncTypeGenerics           map[int][]naming.TypeParam
	PoolByIndex                map[int]cluster.PoolEntry
	PoolCodeByIndex            map[int]string
	PoolClassByIndex           map[int]int
	AccessorFieldNames         map[int]map[int64]string
	// CalleeByVA describes the Function each code range's entry belongs to,
	// for binding the arguments of calls to it (decompiler.CalleeInfo).
	CalleeByVA map[uint64]decompiler.CalleeInfo
	// InlinedFuncNamesByCodeRef maps Code.RefID → list of inlined function
	// display names, indexed by the inlined_id_to_function Array's element
	// index. Built from Code.InlinedFuncsRef (an Array of Function refs)
	// in ensureDecompileMaps. Used by FuncIRFor to populate fir.InlineFrames
	// from CodeSourceMap entries.
	InlinedFuncNamesByCodeRef map[int][]string
	// CodeSourceMapsByRef maps CodeSourceMap ref ID → decoded CodeSourceMapInfo.
	// Built from result.CodeSourceMaps in ensureDecompileMaps.
	CodeSourceMapsByRef map[int]*cluster.CodeSourceMapInfo
	// DecodedStackMapsByCodeRef maps Code.RefID → decoded CompressedStackMaps
	// entries. Built from result.CompressedStackMaps payloads via
	// cluster.DecodeCompressedStackMaps in ensureDecompileMaps. Used by
	// FuncIRFor to populate fir.StackMaps for register liveness at safepoints.
	DecodedStackMapsByCodeRef map[int][]cluster.StackMapEntry
	// CodeSourceMapRefByCodeRef maps Code.RefID → CodeSourceMap ref ID.
	// Built in ensureDecompileMaps so wireInlineFrames can look up the CSM
	// ref in O(1) instead of looping through result.Codes per function.
	CodeSourceMapRefByCodeRef map[int]int
	// Pre218ContByFunc maps an outer async/async*/sync* Function.RefID to its
	// compiler-generated `:async_op` / `:sync_op` continuation CodeRange on
	// Dart < 2.18.0 (F-020).
	Pre218ContByFunc map[int]pre218ContTarget
	// Pre218ContKindByFunc maps a `:async_op` / `:sync_op` Function.RefID to
	// "async", "async*", or "sync*" so standalone continuation decompilation
	// folds continuation.dart helper calls too.
	Pre218ContKindByFunc map[int]string
}

// LoadContext opens libPath and runs the full static-analysis setup
// pipeline once. Callers must call Close() when done (closes the
// underlying ELF file).
func LoadContext(libPath string) (ctx *AnalysisContext, err error) {
	return LoadContextWith(libPath, OpenInputOptions{})
}

// LoadContextWith is LoadContext with explicit container resolution options.
func LoadContextWith(libPath string, in OpenInputOptions) (ctx *AnalysisContext, err error) {
	sc, err := LoadSnapshotWith(libPath, in, dartfmtOptionsDefault())
	if err != nil {
		return nil, err
	}
	if err := sc.RequireCompleteVM(); err != nil {
		_ = sc.Close()
		return nil, err
	}
	ctx, err = analysisContextFromSnapshot(sc)
	if err != nil {
		_ = sc.Close()
		return nil, err
	}
	return ctx, nil
}

// analysisContextFromSnapshot projects the already-opened SnapshotContext into
// the richer per-function context without reopening the input path. The caller
// retains ownership of sc.Bin. This distinction matters inside the main pipeline:
// reopening opts.LibPath after provenance has been bound to sc.Bin would allow a
// path replacement to mix two different binaries into one output generation.
func analysisContextFromSnapshot(sc *SnapshotContext) (*AnalysisContext, error) {
	if sc == nil || sc.Bin == nil || sc.Info == nil || sc.Result == nil || sc.Pool == nil {
		return nil, fmt.Errorf("incomplete snapshot context")
	}
	if err := sc.RequireCompleteVM(); err != nil {
		return nil, err
	}
	syms, err := BuildSymbolNames(sc.Ranges, sc.Image().CodeImage, sc.IsARM64, sc.Pool, sc.Result, sc.Info,
		sc.Table, dartfmtOptionsDefault(), sc.Info.IsolateData.Data)
	if err != nil {
		return nil, err
	}
	entryOffsets, entryAliases := buildCodeEntries(sc.Ranges, sc.Image().CodeImage, sc.Result, sc.Info.Version.DartVersion, sc.Arch)

	return &AnalysisContext{
		Bin:               sc.Bin,
		Container:         sc.Container,
		Info:              sc.Info,
		Result:            sc.Result,
		VMResult:          sc.VMResult,
		Ranges:            sc.Ranges,
		InstrTable:        sc.Table,
		Pool:              sc.Pool,
		PoolDisplay:       sc.PoolDisplay,
		Code:              sc.Code,
		CodeVA:            sc.CodeVA,
		CodeOff:           sc.CodeOff,
		SymbolNames:       syms.Names,
		SymbolAliases:     syms.Aliases,
		SymbolNamesVMForm: syms.VMForm,
		SymbolSizes:       syms.Sizes,
		StubVAs:           syms.Stubs,
		EntryOffsets:      entryOffsets,
		EntryAliases:      entryAliases,
		Arch:              sc.Arch,
		IsARM64:           sc.IsARM64,
		DartVersion:       sc.Info.Version.DartVersion,
	}, nil
}

func (c *AnalysisContext) Close() error {
	if c == nil || c.Bin == nil {
		return nil
	}
	return c.Bin.Close()
}

// SymbolLookup adapts Context.SymbolNames to the func(uint64)(string,bool)
// shape internal/decompiler/internal/disasm callers expect. A call to a
// function with a monomorphic entry lands past its payload start (EntryAliases),
// and is named after the function all the same.
func (c *AnalysisContext) SymbolLookup(va uint64) (string, bool) {
	if name, ok := c.SymbolNames[va]; ok {
		return name, ok
	}
	if start, ok := c.EntryAliases[va]; ok {
		name, ok := c.SymbolNames[start]
		return name, ok
	}
	return "", false
}

// buildCodeEntries finds, for every Code whose entry is not its payload start,
// the entry offset (EntryOffsets, by payload start) and the addresses calls may
// target -- entry and unchecked entry -- mapped back to the payload start
// (EntryAliases). From each Code's payload_info (sdk.CodeEntryOffsets,
// sdk.ARM32CodeEntryOffsets).
func buildCodeEntries(ranges []cluster.CodeRange, img cluster.CodeImage, result *cluster.Result, dartVersion string, arch binfmt.Arch) (offsets map[uint64]uint64, aliases map[uint64]uint64) {
	offsets, aliases = map[uint64]uint64{}, map[uint64]uint64{}
	payloadInfo := make(map[int]int64, len(result.Codes))
	for _, ce := range result.Codes {
		payloadInfo[ce.RefID] = ce.PayloadInfo
	}
	for _, r := range ranges {
		pi, ok := payloadInfo[r.RefID]
		if r.RefID < 0 || !ok {
			continue
		}
		start, ok := img.FuncVA(r)
		if !ok {
			continue
		}
		entry, unchecked := sdk.CodeEntryOffsets(dartVersion, arch == binfmt.ArchARM64, pi)
		if arch == binfmt.ArchARM32 {
			entry, unchecked = sdk.ARM32CodeEntryOffsets(dartVersion, pi)
		}
		if entry > 0 && entry < int64(r.Size) {
			offsets[start] = uint64(entry)
			aliases[start+uint64(entry)] = start
		}
		if unchecked > 0 && unchecked < int64(r.Size) {
			aliases[start+uint64(unchecked)] = start
		}
	}
	return offsets, aliases
}

// PoolLookup adapts Context.PoolDisplay to the func(int)(string,bool)
// shape decompiler.EmitPseudocode expects.
func (c *AnalysisContext) PoolLookup(idx int) (string, bool) {
	s, ok := c.PoolDisplay[idx]
	if !ok {
		return "", false
	}
	return s, true
}

// ensureDecompileMaps builds, once, the per-binary maps that turn a bare
// FuncIR into a fully-resolved one: field names by (class, offset), each Code's
// receiver class, closure parents, and exception-handler / PcDescriptor tables.
// FuncIRFor used to omit all of these (they lived only in the cmd path), so
// pipeline-level decompilation left `.fNN` field offsets and receiver fields
// unresolved. Built lazily because not every Context consumer decompiles.
// ownRegisterParams decides whether a function that may use the register
// calling convention does, from its own code: a register-CC function receives
// its first min(F, registers) fixed parameters in the convention's registers
// (Function::MaxNumberOfParametersInRegisters, ComputeCallingConvention), and
// one forced onto the stack reads them from [FP+...] instead. So it uses
// registers when it reads some parameter register before writing it and every
// one it reads is among those min(F, registers). It returns all of them: the
// signature has F parameters whether or not each one is read.
func ownRegisterParams(fir *decompiler.FuncIR, fixed int) ([]int, bool) {
	live := decompiler.LiveInArgIndices(fir)
	k := min(fixed, len(fir.ArgRegs))
	if len(live) == 0 || k == 0 {
		return nil, false
	}
	for _, i := range live {
		if i >= k {
			return nil, false
		}
	}
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	return idx, true
}

func mergeSortedInts(a, b []int) []int {
	seen := make(map[int]bool, len(a)+len(b))
	out := make([]int, 0, len(a)+len(b))
	for _, v := range a {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// buildCalleeByVA maps each code range's entry address to what a call into it
// needs: the Function's fixed and optional parameter counts, and whether it
// must use the stack calling convention. A Function whose parameter counts the
// snapshot does not carry is marked ParamsUnknown: its call is a Dart call,
// with arguments that cannot be bound from the counts.
func (c *AnalysisContext) buildCalleeByVA() map[uint64]decompiler.CalleeInfo {
	out := make(map[uint64]decompiler.CalleeInfo)
	for va := range c.StubVAs {
		sym := c.SymbolNames[va]
		returnsBool := sym == "InstanceOf" || strings.HasSuffix(sym, "_InstanceOfStub") || sym == "InstanceOfStub"
		out[va] = decompiler.CalleeInfo{Stub: true, ReturnsBool: returnsBool}
	}
	var typeByRef map[int]int32
	if c.Result != nil && len(c.Result.Types) > 0 {
		typeByRef = make(map[int]int32, len(c.Result.Types))
		for i := range c.Result.Types {
			if c.Result.Types[i].ClassID > 0 {
				typeByRef[c.Result.Types[i].RefID] = c.Result.Types[i].ClassID
			}
		}
	}
	img := cluster.CodeImage{CodeVA: c.CodeVA, CodeOff: c.CodeOff}
	for _, r := range c.Ranges {
		if r.Size == 0 || r.RefID < 0 {
			continue
		}
		ci, ok := c.Pool.CodeNames[r.RefID]
		if !ok {
			continue
		}
		va, ok := img.FuncVA(r)
		if !ok || c.StubVAs[va] {
			continue
		}
		returnsBool := false
		returnClassID := 0
		var fpuParamMask uint64
		fpuParamCount := 0
		if c.Enrichment != nil {
			ce := cluster.CodeEntry{RefID: r.RefID, OwnerRef: r.OwnerRef, ClusterIndex: r.Index}
			if owner, okO := naming.ResolveCodeOwner(ce, c.Pool.RefToNamed, c.Enrichment.ParamTypeByCodeIndex, c.Pool.CT); okO && owner != nil {
				resultTypeRef := owner.ResultTypeRefID
				if owner.SignatureRefID > 0 {
					if ft, okFT := c.Enrichment.ParamFuncTypeByRef[owner.SignatureRefID]; okFT {
						resultTypeRef = ft.ResultTypeRefID
						if c.Enrichment.TypeParams != nil && ci.MayUseRegisterCC && ci.ParamCountKnown && ci.FixedParamsWithReceiver <= 64 {
							vmDoubleCID := 0
							if c.Pool.CT != nil {
								vmDoubleCID = int(c.Pool.CT.Double)
							}
							isDoubles := c.Enrichment.TypeParams.ParamNonNullDoubles(*ft, c.Enrichment.DoubleClassID, vmDoubleCID)
							// Only fixed positional parameters can be unboxed (flow_graph.cc:100
							// @3.12.2 boxes every optional one). The type list starts with the
							// implicit receiver exactly when HasImplicit, as the callee side
							// reads it (enrichSignatureAndAsync); num_fixed_parameters counts
							// the receiver too, so the first fixed positional parameter is
							// slot FixedParamsWithReceiver - NumFixed.
							first := 0
							if ft.HasImplicit {
								first = 1
							}
							lead := ci.FixedParamsWithReceiver - ft.NumFixed
							if lead >= 0 && first+ft.NumFixed <= len(isDoubles) {
								for pi := 0; pi < ft.NumFixed; pi++ {
									if isDoubles[first+pi] {
										fpuParamMask |= uint64(1) << (lead + pi)
										fpuParamCount++
									}
								}
							}
							// The declared type only says which parameters MAY be unboxed: the
							// SDK decides from TFA's inferred-type unboxing metadata
							// (dart_calling_conventions.cc:70-99, flow_graph.cc:105-118
							// @3.12.2), which the AOT snapshot does not carry, and boxes a
							// declared double for natives, entry points, dynamically
							// extendable classes and selector partitions that see other
							// values. Only the callee's own code proves the FPU lane.
							returnsDouble := ft.ResultTypeRefID > cluster.RefNull && c.Pool.ExactTypeName(ft.ResultTypeRefID) == "double"
							if fpuParamCount > 0 && !c.calleeReadsFpuArgs(r, fpuParamCount, returnsDouble) {
								fpuParamMask, fpuParamCount = 0, 0
							}
						}
					}
				}
				if resultTypeRef > cluster.RefNull {
					if cid := int(typeByRef[resultTypeRef]); cid > 0 {
						if !c.Enrichment.ClassIsImplemented[cid] {
							returnClassID = cid
						}
						if c.Enrichment.BoolClassID > 0 && cid == c.Enrichment.BoolClassID {
							returnsBool = true
						}
					}
					if !returnsBool && c.Pool.ExactTypeName(resultTypeRef) == "bool" {
						returnsBool = true
					}
				} else if owner.NameRefID >= 0 {
					if fnName, okN := c.Pool.StringForRef(owner.NameRefID); okN && fnName == "==" {
						// Dart language specification guarantees `operator ==` returns `bool`.
						returnsBool = true
					}
				}
			}
		}
		if returnClassID == 0 && len(c.typeReturnClassByName) > 0 {
			if sym := c.SymbolNames[va]; sym != "" {
				if cid := c.typeReturnClassByName[sym]; cid > 0 && !c.Enrichment.ClassIsImplemented[cid] {
					returnClassID = cid
				}
			}
		}
		switch {
		case ci.IsAllocationStub || (!ci.MayUseRegisterCC && !ci.MustUseStackCC):
			// A Function-owned Code always gets one of the two convention
			// dispositions (naming.functionCallConventionDisposition); a VM,
			// type-testing or allocation stub gets neither.
			out[va] = decompiler.CalleeInfo{Stub: true, ReturnsBool: returnsBool, ReturnClassID: returnClassID}
		case ci.MustUseStackCC:
			out[va] = decompiler.CalleeInfo{MustUseStackCC: true, ReturnsBool: returnsBool, ReturnClassID: returnClassID}
		case ci.MayUseRegisterCC && ci.ParamCountKnown:
			out[va] = decompiler.CalleeInfo{
				FixedParams:    ci.FixedParamsWithReceiver,
				OptionalParams: ci.OptionalParams,
				ReturnsBool:    returnsBool,
				ReturnClassID:  returnClassID,
				FpuParamMask:   fpuParamMask,
				FpuParamCount:  fpuParamCount,
			}
		case ci.MayUseRegisterCC:
			out[va] = decompiler.CalleeInfo{ParamsUnknown: true, ReturnsBool: returnsBool, ReturnClassID: returnClassID}
		}
	}
	// Calls land on the entry or the unchecked entry, not the payload start.
	for alias, start := range c.EntryAliases {
		if info, ok := out[start]; ok {
			out[alias] = info
		}
	}
	return out
}

// calleeReadsFpuArgs reports whether r's own code, built with the version's
// register calling convention, reads exactly the first n FPU argument
// registers on entry. A boxed-double callee is never given those registers,
// so its code never reads them before writing them. Code that cannot be
// decoded proves nothing, and the caller then binds the parameter as boxed.
func (c *AnalysisContext) calleeReadsFpuArgs(r cluster.CodeRange, n int, returnsDouble bool) bool {
	cc, ok := sdk.DartRegisterCallingConvention(c.DartVersion, c.IsARM64)
	if !ok {
		return false
	}
	fs, ok := c.Slice(r)
	if !ok || len(fs.Code) == 0 {
		return false
	}
	if off := c.EntryOffsets[fs.VA]; off > 0 && off < uint64(len(fs.Code)) {
		fs.VA += off
		fs.Code = fs.Code[off:]
	}
	compressed := c.Info != nil && c.Info.Version != nil && c.Info.Version.CompressedPointers
	var fir *decompiler.FuncIR
	if c.IsARM64 {
		fir = decompiler.BuildARM64IR(fs.Name, c.DartVersion, compressed, disasm.Disassemble(fs.Code, disasm.Options{BaseAddr: fs.VA}), cc)
	} else {
		xinsts, err := decompiler.DecodeX86Range(fs.Code, fs.VA)
		if err != nil {
			return false
		}
		fir = decompiler.BuildX86IR(fs.Name, c.DartVersion, compressed, xinsts, cc)
	}
	if returnsDouble {
		fir.ReturnType = "double"
	}
	live := decompiler.LiveInFpuArgIndices(fir)
	if len(live) != n {
		return false
	}
	for i, idx := range live {
		if idx != i {
			return false
		}
	}
	return true
}

// EnsureDecompileMaps eagerly initializes lazy decompilation enrichment maps
// once in a thread-safe manner so concurrent callers of FuncIRFor perform zero
// mutations on AnalysisContext.
func (c *AnalysisContext) EnsureDecompileMaps() error {
	return c.ensureDecompileMaps()
}

func (c *AnalysisContext) ensureDecompileMaps() error {
	c.enrichmentOnce.Do(func() {
		c.enrichmentErr = c.buildDecompileMaps()
	})
	return c.enrichmentErr
}

func (c *AnalysisContext) buildDecompileMaps() error {
	if c.Result == nil || c.Pool == nil || c.Info == nil {
		return nil
	}
	// BuildCallSiteEvidence may have populated one enrichment sub-map before the
	// decompiler asks for the rest. Preserve that work: replacing the whole
	// struct here made only the FIRST FuncIRFor call see ArgRegMasks, then silently
	// erased the whole-binary evidence for every subsequent function.
	if c.Enrichment == nil {
		c.Enrichment = &DecompileEnrichment{}
	}
	result := c.Result
	pl := c.Pool
	ct := c.Info.Version.CIDs
	// Field names by (classID, byteOffset) for proven class receivers only.
	layouts := BuildClassLayouts(result, pl, c.Info.Version.CompressedPointers, c.Arch == binfmt.ArchARM32)
	perClass := map[int32]map[int32]string{}
	c.Enrichment.ClassNameToID = BuildClassNameToID(layouts)
	c.Enrichment.CallSiteAt = BuildCallSiteLookup(result, pl, c.Info.Version.DartVersion)
	// Straight from the Class objects, not from layouts: BuildClassLayouts
	// drops classes with a zero instance size (variable-length ones such as the
	// typed-data and string classes), which are exactly the ones cid-range
	// tests name.
	cidNames := make(map[int]string, len(result.Classes))
	cidImplemented := make(map[int]bool)
	if c.VMResult != nil {
		for _, ci := range c.VMResult.Classes {
			if ci.ClassID > 0 && ci.IsImplemented() {
				cidImplemented[int(ci.ClassID)] = true
			}
			if ci.ClassID <= 0 || ci.NameRefID < 0 {
				continue
			}
			if s, ok := pl.VmRefToStr[ci.NameRefID]; ok && s != "" {
				cidNames[int(ci.ClassID)] = s
			}
		}
	}
	for _, ci := range result.Classes {
		if ci.ClassID > 0 && ci.IsImplemented() {
			cidImplemented[int(ci.ClassID)] = true
		}
		if ci.ClassID <= 0 || ci.NameRefID < 0 {
			continue
		}
		if s, ok := pl.StringForRef(ci.NameRefID); ok && s != "" {
			cidNames[int(ci.ClassID)] = s
			if ci.LibraryRefID >= 0 && pl.ResolveObjectName(ci.LibraryRefID) == "dart:core" {
				if s == "bool" {
					c.Enrichment.BoolClassID = int(ci.ClassID)
				} else if s == "double" {
					c.Enrichment.DoubleClassID = int(ci.ClassID)
				}
			}
		}
	}
	c.Enrichment.ClassIsImplemented = cidImplemented
	c.Enrichment.ClassNameForCID = func(cid int) string { return cidNames[cid] }
	for _, cl := range layouts {
		if perClass[cl.ClassID] == nil {
			perClass[cl.ClassID] = map[int32]string{}
		}
		for _, f := range cl.Fields {
			if strings.HasPrefix(f.Name, "f_0x") || strings.HasPrefix(f.Name, "field_0x") {
				continue
			}
			perClass[cl.ClassID][f.ByteOffset] = f.Name
		}
	}
	coreVMFields := sdk.CoreVMFieldTable(c.Info.Version.DartVersion, c.Info.Version.CompressedPointers, ct)
	c.Enrichment.FieldNameResolver = func(classID int, byteOffset int64) string {
		if classID <= 0 {
			return ""
		}
		// Accessor-recovered names first: a get:/set: accessor on this class
		// names the field it touches, recovering names the AOT precompiler
		// dropped from the Field objects (see buildAccessorFieldNames).
		if m, ok := c.Enrichment.AccessorFieldNames[classID]; ok {
			if n, ok2 := m[byteOffset]; ok2 {
				return n
			}
		}
		if m, ok := perClass[int32(classID)]; ok {
			if n, ok2 := m[int32(byteOffset)]; ok2 {
				return n
			}
		}
		// Drift-gated VM-native Untagged* layouts (Array, GrowableObjectArray,
		// String, LinkedHashBase/Map/Set, TypedData, Closure, Context, Record,
		// SuspendState, AbstractType/Type/TypeArguments, Mint, Double).
		if m, ok := coreVMFields[classID]; ok {
			if f, ok2 := m[byteOffset]; ok2 && f.Name != "" {
				return f.Name
			}
		}
		return ""
	}

	// Receiver class per Code, via owner Function -> (PatchClass hop) -> Class.
	firstEntryWithCode := -1
	if c.InstrTable != nil {
		firstEntryWithCode = int(c.InstrTable.FirstEntryWithCode)
	}
	c.Enrichment.ParamTypeByCodeIndex = naming.CodeIndexToFunc(result, ct, c.Info.Version.CodeIndexOneBased, firstEntryWithCode)
	classByRef := make(map[int]*cluster.ClassInfo, len(result.Classes))
	for i := range result.Classes {
		classByRef[result.Classes[i].RefID] = &result.Classes[i]
	}
	effectiveClassRef := func(owner *cluster.NamedObject) int {
		ref := owner.OwnerRefID
		if o, ok := pl.RefToNamed[ref]; ok && ct.PatchClass != 0 && o.CID == ct.PatchClass {
			ref = o.OwnerRefID
		}
		return ref
	}
	c.Enrichment.ReceiverClassByCode = make(map[int]int, len(result.Codes))
	for _, ce := range result.Codes {
		if owner, ok := naming.ResolveCodeOwner(ce, pl.RefToNamed, c.Enrichment.ParamTypeByCodeIndex, ct); ok && owner != nil {
			if classRef := effectiveClassRef(owner); classRef > 0 {
				if ci, ok2 := classByRef[classRef]; ok2 {
					c.Enrichment.ReceiverClassByCode[ce.RefID] = int(ci.ClassID)
				}
			}
		}
	}

	// Static-field names by FieldTable slot ID (and separate shared table on
	// Dart >= 3.5.0), built from surviving static Field objects (F-026).
	// Top-level library statics (`::` owner) are qualified as `global.<name>`
	// so downstream local-only passes (DSE, CSE, copy-prop, naming) treat them
	// as heap/global state rather than function-local variables.
	staticByID := make(map[int]string)
	sharedStaticByID := make(map[int]string)
	dartVer := c.Info.Version.DartVersion
	for _, fi := range result.Fields {
		if !fi.IsStatic() || fi.StaticFieldID < 0 || fi.NameRefID < 0 {
			continue
		}
		rawName, ok := pl.StringForRef(fi.NameRefID)
		if !ok || rawName == "" {
			continue
		}
		fieldIdent := strutil.SanitizeDartIdent(strutil.ScrubDartPrivateKeys(rawName))
		if fieldIdent == "" {
			continue
		}
		display := "global." + fieldIdent
		if clsName := pl.ResolveOwnerName(&cluster.NamedObject{OwnerRefID: fi.OwnerRefID}); clsName != "" {
			if clsIdent := strutil.SanitizeDartIdent(strutil.ScrubDartPrivateKeys(clsName)); clsIdent != "" {
				display = clsIdent + "." + fieldIdent
			}
		}
		if fi.IsShared(dartVer) {
			if _, exists := sharedStaticByID[int(fi.StaticFieldID)]; !exists {
				sharedStaticByID[int(fi.StaticFieldID)] = display
			}
		} else {
			if _, exists := staticByID[int(fi.StaticFieldID)]; !exists {
				staticByID[int(fi.StaticFieldID)] = display
			}
		}
	}
	if len(staticByID) > 0 || len(sharedStaticByID) > 0 {
		c.Enrichment.StaticFieldResolver = func(fieldID int, shared bool) string {
			if shared {
				return sharedStaticByID[fieldID]
			}
			return staticByID[fieldID]
		}
	}

	// Field TYPE by (ownerClassID, byteOffset) -> the field's declared type's
	// class ID, for typing field-load chains (`this.a.b`). Shared helper so the
	// cmd decompile path types chains identically.
	c.Enrichment.FieldTypeByClassOffset = BuildFieldTypeByClassOffset(result, pl, c.Info.Version.CompressedPointers, cidImplemented)
	if len(coreVMFields) > 0 {
		if c.Enrichment.FieldTypeByClassOffset == nil {
			c.Enrichment.FieldTypeByClassOffset = make(map[int]map[int64]int, len(coreVMFields))
		}
		for cid, fm := range coreVMFields {
			for off, cf := range fm {
				if cf.FieldCID <= 0 {
					continue
				}
				m := c.Enrichment.FieldTypeByClassOffset[cid]
				if m == nil {
					m = make(map[int64]int)
					c.Enrichment.FieldTypeByClassOffset[cid] = m
				}
				if _, exists := m[off]; !exists {
					m[off] = cf.FieldCID
				}
			}
		}
	}
	c.Enrichment.BoolFieldOffsets = BuildBoolFieldOffsets(result, pl, c.Info.Version.CompressedPointers, c.Enrichment.BoolClassID)

	c.Enrichment.ClosureParentByFunc = naming.BuildClosureParents(result, pl)
	if dartVer != "" && !snapshot.VersionAtLeast(dartVer, "2.18.0") {
		c.Enrichment.Pre218ContByFunc, c.Enrichment.Pre218ContKindByFunc = buildPre218Continuations(
			result, pl, c.Ranges, c.Enrichment.ParamTypeByCodeIndex)
	}

	// Signature enrichment (parameter types, generics, named params) + the pool
	// index needed for SuspendState async detection, so every FuncIRFor caller
	// gets an equally-enriched FuncIR.
	c.Enrichment.ParamFuncTypeByRef = make(map[int]*cluster.FuncTypeInfo, len(result.FuncTypes))
	for i := range result.FuncTypes {
		c.Enrichment.ParamFuncTypeByRef[result.FuncTypes[i].RefID] = &result.FuncTypes[i]
	}
	c.Enrichment.ClosureContextOffsetByFunc = BuildClosureContextOffsets(result, pl, c.Enrichment.ParamFuncTypeByRef, c.Info.Version.DartVersion, c.Info.Version.CompressedPointers)
	c.Enrichment.TypeParams = naming.NewTypeParamResolver(result, pl)
	c.Enrichment.CalleeByVA = c.buildCalleeByVA()
	c.Enrichment.FuncTypeGenerics = naming.BuildFuncTypeParamNames(result, pl)
	c.Enrichment.PoolByIndex = make(map[int]cluster.PoolEntry, len(result.Pool))
	c.Enrichment.PoolCodeByIndex = make(map[int]string)
	c.Enrichment.PoolClassByIndex = make(map[int]int)
	codeByRef := make(map[int]cluster.CodeEntry, len(result.Codes))
	for _, ce := range result.Codes {
		codeByRef[ce.RefID] = ce
	}
	for i := range result.Pool {
		pe := result.Pool[i]
		c.Enrichment.PoolByIndex[pe.Index] = pe
		if pe.SnapshotBehavior == cluster.PoolResetToBootstrapNative {
			c.Enrichment.PoolCodeByIndex[pe.Index] = "CallBootstrapNative"
			continue
		}
		if pe.Kind != cluster.PoolTagged {
			continue
		}
		cid, cidOK := pl.RefCID[pe.RefID]
		if !cidOK && pe.RefID > cluster.RefNull && pe.RefID < pl.BaseObjLimit {
			cid, cidOK = pl.VmRefCID[pe.RefID]
		}
		if cidOK && cid > 0 {
			c.Enrichment.PoolClassByIndex[pe.Index] = cid
		}
		if pl.CT == nil || !cidOK || cid != pl.CT.Code {
			continue
		}
		if name := pl.ResolveObjectName(pe.RefID); name != "" {
			c.Enrichment.PoolCodeByIndex[pe.Index] = name
			continue
		}
		if ce, ok2 := codeByRef[pe.RefID]; ok2 && ce.TextOffset > 0 && uint64(ce.TextOffset) >= c.CodeOff {
			delta := uint64(ce.TextOffset) - c.CodeOff
			if delta <= ^uint64(0)-c.CodeVA {
				if name, ok3 := c.SymbolNames[c.CodeVA+delta]; ok3 && name != "" {
					c.Enrichment.PoolCodeByIndex[pe.Index] = name
					continue
				}
			}
		}
		if name, ok2 := pl.CodeRefDisplay[pe.RefID]; ok2 && name != "" {
			c.Enrichment.PoolCodeByIndex[pe.Index] = name
			continue
		}
		if ci, ok2 := pl.CodeNames[pe.RefID]; ok2 && ci.FuncName != "" {
			c.Enrichment.PoolCodeByIndex[pe.Index] = ci.DisplayName()
		}
	}

	// Exception handlers + PcDescriptors per Code, for ground-truth try/catch.
	arrayByRef := make(map[int]*cluster.ArrayInfo, len(result.Arrays))
	for i := range result.Arrays {
		arrayByRef[result.Arrays[i].RefID] = &result.Arrays[i]
	}
	ehByRef := make(map[int]*cluster.ExceptionHandlerInfo, len(result.ExceptionHandlers))
	for i := range result.ExceptionHandlers {
		ehByRef[result.ExceptionHandlers[i].RefID] = &result.ExceptionHandlers[i]
	}
	pdByRef := make(map[int][]cluster.PcDescriptorEntry, len(result.PcDescriptors))
	for i := range result.PcDescriptors {
		pdByRef[result.PcDescriptors[i].RefID] = result.PcDescriptors[i].Entries
	}
	c.Enrichment.ExcHandlerInfoByCode = make(map[int]*cluster.ExceptionHandlerInfo)
	c.Enrichment.ExcHandledTypesByCode = make(map[int][][]string)
	c.Enrichment.PcDescByCode = make(map[int][]cluster.PcDescriptorEntry)
	for _, ce := range result.Codes {
		if ce.ExceptionHandlersRef >= 0 {
			if eh, ok := ehByRef[ce.ExceptionHandlersRef]; ok {
				c.Enrichment.ExcHandlerInfoByCode[ce.RefID] = eh
				if eh.HandledTypesRef >= 0 {
					if outer, ok := arrayByRef[eh.HandledTypesRef]; ok && len(outer.ElementRefIDs) > 0 {
						perHandler := make([][]string, len(outer.ElementRefIDs))
						anyNonEmpty := false
						for hi, arrRef := range outer.ElementRefIDs {
							inner, ok := arrayByRef[arrRef]
							if !ok || len(inner.ElementRefIDs) == 0 {
								continue
							}
							names := make([]string, len(inner.ElementRefIDs))
							hasAny := false
							for ti, tref := range inner.ElementRefIDs {
								if tn := pl.ExactTypeName(tref); tn != "" {
									names[ti] = tn
									hasAny = true
								}
							}
							if hasAny {
								perHandler[hi] = names
								anyNonEmpty = true
							}
						}
						if anyNonEmpty {
							c.Enrichment.ExcHandledTypesByCode[ce.RefID] = perHandler
						}
					}
				}
			}
		}
		if ce.PcDescriptorsRef >= 0 {
			if e, ok := pdByRef[ce.PcDescriptorsRef]; ok {
				c.Enrichment.PcDescByCode[ce.RefID] = e
			}
		}
	}

	// Class hierarchy for exact CID-range type recovery (e.g. IndexError..RangeError
	// -> RangeError in typed `on T` catch clauses, _Smi.._Mint -> int,
	// _OneByteString.._TwoByteString -> String, BwRect..BwCircle -> BwShape).
	c.Enrichment.DispatchSelectors = BuildDispatchSelectorTable(c)
	hierarchy := cluster.NewClassHierarchy(result, c.VMResult)
	classNameForCID := c.Enrichment.ClassNameForCID
	c.Enrichment.ClassRangeTypeForCID = func(lo, hi int) string {
		if classNameForCID == nil || hierarchy == nil || hierarchy.Unresolved != 0 {
			return ""
		}
		matches := hierarchy.CommonTypesForCIDRange(lo, hi)
		if len(matches) == 0 {
			return ""
		}
		var publicMatches []int
		for _, cid := range matches {
			name := classNameForCID(cid)
			if name != "" && !strings.HasPrefix(name, "_") && !strings.ContainsAny(name, "@& \t\r\n") {
				publicMatches = append(publicMatches, cid)
			}
		}
		if len(publicMatches) == 1 {
			return classNameForCID(publicMatches[0])
		}
		if len(publicMatches) > 1 {
			subOfAll := true
			for _, other := range publicMatches[1:] {
				if !hierarchy.IsSubclassOrImplementor(publicMatches[0], other) {
					subOfAll = false
					break
				}
			}
			if subOfAll {
				return classNameForCID(publicMatches[0])
			}
		}
		if cid, ok := hierarchy.CommonTypeForCIDRange(lo, hi); ok {
			return classNameForCID(cid)
		}
		return ""
	}

	// Dart 2.19+ RecordShape field-name lookup (positional `$1`/`$2`/`$3` always
	// work when fieldNamesIdx == 0; named fields come from 3.0.5+ ObjectStore.record_field_names).
	if c.DartVersion != "" && snapshot.VersionAtLeast(c.DartVersion, "2.19.0") {
		var recordNameSets [][]string
		if recIdx, ok := vmtables.ObjectStoreRecordFieldNamesIndex(c.DartVersion); ok && recIdx >= 0 && recIdx < len(result.ObjectStoreRefs) {
			rootRef := result.ObjectStoreRefs[recIdx]
			if table, okT := arrayByRef[rootRef]; okT && table != nil && len(table.ElementRefIDs) > 0 {
				recordNameSets = make([][]string, len(table.ElementRefIDs))
				for idx, arrRef := range table.ElementRefIDs {
					if idx == 0 || arrRef <= cluster.RefNull {
						continue
					}
					nameArr, okA := arrayByRef[arrRef]
					if !okA || nameArr == nil {
						continue
					}
					names := make([]string, 0, len(nameArr.ElementRefIDs))
					valid := true
					for _, sRef := range nameArr.ElementRefIDs {
						s, okS := pl.StringForRef(sRef)
						if !okS || s == "" {
							valid = false
							break
						}
						names = append(names, s)
					}
					if valid {
						recordNameSets[idx] = names
					}
				}
			}
		}
		c.Enrichment.RecordFieldNames = func(shape int64) (int, []string, bool) {
			if shape < 0 {
				return 0, nil, false
			}
			numFields := int(uint64(shape) & 0xffff)
			fieldNamesIdx := int(uint64(shape) >> 16)
			if numFields <= 0 || numFields > 4096 {
				return 0, nil, false
			}
			if fieldNamesIdx == 0 {
				return numFields, nil, true
			}
			if fieldNamesIdx >= len(recordNameSets) || recordNameSets[fieldNamesIdx] == nil {
				return 0, nil, false
			}
			names := recordNameSets[fieldNamesIdx]
			if len(names) > numFields {
				return 0, nil, false
			}
			return numFields, names, true
		}
	}

	// Inline frames: build Code.RefID → inlined function name list from
	// Code.InlinedFuncsRef (an Array of Function refs), and CodeSourceMap
	// ref → decoded CodeSourceMapInfo. These populate fir.InlineFrames in
	// FuncIRFor, restoring the inline frame annotations the old
	// funcir_builder.go wired before the refactor dropped them.
	c.Enrichment.CodeSourceMapsByRef = make(map[int]*cluster.CodeSourceMapInfo, len(result.CodeSourceMaps))
	for i := range result.CodeSourceMaps {
		c.Enrichment.CodeSourceMapsByRef[result.CodeSourceMaps[i].RefID] = &result.CodeSourceMaps[i]
	}
	c.Enrichment.InlinedFuncNamesByCodeRef = make(map[int][]string)
	for _, ce := range result.Codes {
		if ce.InlinedFuncsRef < 0 {
			continue
		}
		arr, ok := arrayByRef[ce.InlinedFuncsRef]
		if !ok {
			continue
		}
		names := make([]string, len(arr.ElementRefIDs))
		for i, fnRef := range arr.ElementRefIDs {
			names[i] = pl.FunctionDisplayName(fnRef)
		}
		c.Enrichment.InlinedFuncNamesByCodeRef[ce.RefID] = names
	}

	// GC stack maps, from the CompressedStackMaps cluster (<=2.15) or the
	// InstructionsTable rodata (every 3.x build). See DecodeAllStackMaps --
	// the decoding lives there because stack_maps.jsonl needs the same
	// answer and two copies would drift.
	decodedStackMaps, err := DecodeAllStackMaps(result, c.InstrTable)
	if err != nil {
		c.enrichmentErr = fmt.Errorf("decode stack maps: %w", err)
		return c.enrichmentErr
	}
	c.Enrichment.DecodedStackMapsByCodeRef = decodedStackMaps

	// Build Code.RefID → CodeSourceMap ref ID map for O(1) lookup in
	// wireInlineFrames (avoids looping through result.Codes per function).
	c.Enrichment.CodeSourceMapRefByCodeRef = make(map[int]int, len(result.Codes))
	for _, ce := range result.Codes {
		if ce.CodeSourceMapRef >= 0 {
			c.Enrichment.CodeSourceMapRefByCodeRef[ce.RefID] = ce.CodeSourceMapRef
		}
	}

	c.buildAccessorFieldNames()
	return nil
}

// buildAccessorFieldNames recovers instance-field names that the AOT precompiler
// dropped (Precompiler::DropFields drops Field objects in PRODUCT builds), using
// the accessor functions that survive for dynamic dispatch. A get:X / set:X
// accessor's NAME is the field name, and its body touches exactly one field
// offset on the receiver; mapping (ownerClass, offset) -> X recovers the name for
// EVERY access to that field across the binary. This is a deterministic recovery
// (not a fuzzy string correlation): measured 554-1396 real field names per
// binary that no existing tool (blutter included) recovers. Only unambiguous
// accessors (exactly one distinct field offset in the body) are accepted, so it
// never fabricates.
func isASCIIIdent(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
		} else if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func (c *AnalysisContext) buildAccessorFieldNames() {
	c.Enrichment.AccessorFieldNames = map[int]map[int64]string{}

	for _, r := range c.Ranges {
		if r.RefID < 0 || r.Size == 0 {
			continue
		}
		classID, ok := c.Enrichment.ReceiverClassByCode[r.RefID]
		if !ok || classID <= 0 {
			continue
		}
		// Static getters/setters (e.g. GestureBinding.get:instance) have no
		// `this` receiver; their body reads THR.field_table_values, not an
		// instance field of classID.
		ce := cluster.CodeEntry{RefID: r.RefID, OwnerRef: r.OwnerRef, ClusterIndex: r.Index}
		if owner, okO := naming.ResolveCodeOwner(ce, c.Pool.RefToNamed, c.Enrichment.ParamTypeByCodeIndex, c.Pool.CT); okO && owner != nil && owner.IsStatic {
			continue
		}
		// Resolve the accessor name from THIS CodeRange's own CodeNames entry
		// (r.RefID), NOT c.SymbolNames[funcVA]: when Dart deduplicates identical
		// getters/setters across distinct classes (DedupInstructions),
		// SymbolNames[funcVA] holds only the first class's symbol and would stamp
		// the wrong field name onto the other class.
		ci, okCI := c.Pool.CodeNames[r.RefID]
		if !okCI {
			continue
		}
		base := ci.FuncName
		if i := strings.LastIndex(base, "."); i >= 0 {
			base = base[i+1:]
		}
		var fieldName string
		switch {
		case strings.HasPrefix(base, "get:"):
			fieldName = base[4:]
		case strings.HasPrefix(base, "set:"):
			fieldName = base[4:]
		default:
			continue
		}
		if !isASCIIIdent(fieldName) {
			continue
		}
		fir, err := c.funcIRFor(r, true, false) // already inside enrichmentOnce.Do
		if err != nil || fir == nil {
			continue
		}
		off, okOff := decompiler.SingleReceiverFieldOffset(fir)
		if !okOff {
			continue
		}
		if c.Enrichment.AccessorFieldNames[classID] == nil {
			c.Enrichment.AccessorFieldNames[classID] = map[int64]string{}
		}
		// A getter and setter agree on the name; first writer wins, and both
		// map to the same name anyway.
		if _, exists := c.Enrichment.AccessorFieldNames[classID][off]; !exists {
			c.Enrichment.AccessorFieldNames[classID][off] = fieldName
		}
	}
}

// FuncIRFor builds the arch-neutral FuncIR for one CodeRange, mirroring
// decompile_native_cmd.go's buildFuncIR closure (arity inference is left
// to the caller -- ArgRegIndices requires a whole-binary call-edge
// aggregation pass that's only worth paying for when a caller actually
// needs it, see resolveArgRegIndices's doc comment in decompile_native_cmd.go).
func (c *AnalysisContext) FuncIRFor(r cluster.CodeRange) (*decompiler.FuncIR, error) {
	return c.funcIRFor(r, true, true)
}

func (c *AnalysisContext) funcIRFor(r cluster.CodeRange, resolvePre218Cont, ensureMaps bool) (*decompiler.FuncIR, error) {
	if c.Arch == binfmt.ArchARM32 {
		return nil, ErrARM32DecompileUnsupported
	}
	fs, ok := c.Slice(r)
	if !ok {
		return nil, fmt.Errorf("empty function range")
	}
	name := c.SymbolNames[fs.VA]
	if name == "" {
		name = fs.Name
	}
	payloadVA := fs.VA
	// The function begins at its entry point. With a monomorphic entry, the
	// bytes before it are the checked-entry prefix (the switchable-call miss
	// trampoline and the receiver class-id check, MonomorphicCheckedEntryAOT)
	// that only a switchable call enters; decompiled as the function's code it
	// buried the real body in the `else` of an orphan class-id test (F-029).
	if off := c.EntryOffsets[fs.VA]; off > 0 && off < uint64(len(fs.Code)) {
		fs.VA += off
		fs.Code = fs.Code[off:]
	}

	if ensureMaps {
		if err := c.ensureDecompileMaps(); err != nil {
			return nil, err
		}
	}

	// A register table existing in this SDK version does not prove that this
	// Function uses it. Generic/closure/FFI functions are stack-only, and an
	// otherwise eligible function can be forced to the stack by precompiler-only
	// unboxing metadata that full AOT snapshots do not serialize. We therefore
	// wire argument registers only when snapshot metadata says the function MAY
	// use register CC and independent evidence agrees: multi-call-site setup,
	// or the function's own code (ownRegisterParams below).
	var cc sdk.RegisterCallingConvention
	var argRegIndices []int
	var ci naming.CodeNameInfo
	hasCI := false
	cs := c.callSiteEvidence.Load()
	if c.Pool != nil && r.RefID >= 0 {
		ci, hasCI = c.Pool.CodeNames[r.RefID]
	}
	isStubLike := c.StubVAs[payloadVA] || ci.IsAllocationStub
	// In dwarf_stack_traces_mode (--obfuscate / --split-debug-info), ordinary
	// Dart functions either have r.RefID < 0 (discarded Code) or a Code with no
	// CodeNameInfo entry (hasCI == false). Function-owned Codes with unknown kind
	// already get MayUseRegisterCC from functionCallConventionDisposition; Codes
	// with hasCI && !MayUseRegisterCC && !MustUseStackCC are non-Function stubs
	// (such as TypeTestingStub) and must NOT be given Dart register CC.
	mayUseRegisterCC := !isStubLike && !strings.HasPrefix(name, "TypeTestingStub") && (ci.MayUseRegisterCC || (!hasCI && !ci.MustUseStackCC))
	if mayUseRegisterCC && cs != nil && cs.ArgRegMasks != nil {
		if masks := cs.ArgRegMasks[payloadVA]; len(masks) > 0 {
			if idx, confident := disasm.ResolveArgRegIndices(masks); confident {
				if candidate, ok := sdk.DartRegisterCallingConvention(c.DartVersion, c.IsARM64); ok {
					valid := true
					for _, i := range idx {
						if i < 0 || i >= len(candidate.GPR) {
							valid = false
							break
						}
					}
					if valid {
						cc = candidate
						argRegIndices = idx
					}
				}
			}
		}
	}

	// Without call-site agreement, the function's own code is evidence too:
	// built with the candidate convention, see whether it reads parameter
	// registers. ownRegisterParams decides when ParamCountKnown is set; when
	// Function.signature_ was dropped in PRODUCT AOT (ParamCountKnown == false)
	// on a non-stub MayUseRegisterCC function (SDK @3.9.2 runtime/vm/object.cc:
	// 27945-28005 Function::MaxNumberOfParametersInRegisters), LiveInArgIndices
	// proves which kCpuRegistersForArgs entries are live-in without trusting
	// ParamTypeNames or fabricating unread parameters.
	ownEvidence := false
	if cc.GPRNames == nil && mayUseRegisterCC && (!ci.ParamCountKnown || ci.FixedParamsWithReceiver > 0) {
		if candidate, ok := sdk.DartRegisterCallingConvention(c.DartVersion, c.IsARM64); ok {
			cc, ownEvidence = candidate, true
		}
	}

	var fir *decompiler.FuncIR
	// Info is nil only for synthetic contexts (ffitrace tests); real analyses
	// always carry the snapshot profile.
	compressed := c.Info != nil && c.Info.Version != nil && c.Info.Version.CompressedPointers
	if c.IsARM64 {
		insts := disasm.Disassemble(fs.Code, disasm.Options{BaseAddr: fs.VA})
		fir = decompiler.BuildARM64IR(name, c.DartVersion, compressed, insts, cc)
	} else {
		xinsts, err := decompiler.DecodeX86Range(fs.Code, fs.VA)
		if err != nil {
			return nil, fmt.Errorf("decode x86 function %s: %w", name, err)
		}
		fir = decompiler.BuildX86IR(name, c.DartVersion, compressed, xinsts, cc)
	}
	if ownEvidence {
		hasLiveFpu := len(decompiler.LiveInFpuArgIndices(fir)) > 0
		if ci.ParamCountKnown && ci.FixedParamsWithReceiver > 0 {
			if idx, ok := ownRegisterParams(fir, ci.FixedParamsWithReceiver); ok {
				argRegIndices = idx
			} else {
				fir.ArgRegs = nil
				if !hasLiveFpu {
					fir.FpuArgRegs = nil
				}
			}
		} else {
			if len(decompiler.LiveInArgIndices(fir)) == 0 {
				fir.ArgRegs = nil
			}
			if !hasLiveFpu {
				fir.FpuArgRegs = nil
			}
		}
	} else if len(argRegIndices) > 0 && len(fir.ArgRegs) > 0 {
		// Cross-call-site local windows miss register parameters forwarded
		// verbatim from a caller's own entry register. Merge any proven
		// live-in register parameter from the callee's CFG, bounded by
		// FixedParamsWithReceiver when the snapshot knows the fixed count.
		if live := decompiler.LiveInArgIndices(fir); len(live) > 0 {
			if ci.ParamCountKnown {
				limit := min(ci.FixedParamsWithReceiver, len(fir.ArgRegs))
				filtered := live[:0]
				for _, idx := range live {
					if idx < limit {
						filtered = append(filtered, idx)
					}
				}
				live = filtered
			}
			if len(live) > 0 {
				argRegIndices = mergeSortedInts(argRegIndices, live)
			}
		}
	}
	fir.ArgRegIndices = argRegIndices
	fir.IsStub = c.StubVAs[payloadVA] || ci.IsAllocationStub
	fir.IsFfiTrampoline = ci.FuncKind == cluster.FunctionKindFfiTrampoline
	fir.IsClosure = ci.FuncKind == cluster.FunctionKindClosure || (ci.FuncKind == cluster.FunctionKindImplicitClosure && ci.IsStatic)
	fir.IsTearOff = ci.FuncKind == cluster.FunctionKindImplicitClosure && !ci.IsStatic
	if ci.ParamCountKnown {
		if ci.OptionalParams > 0 {
			fir.HasOptionalParams = true
		} else if ci.FixedParamsWithReceiver > 0 {
			fir.KnownFixedParams = ci.FixedParamsWithReceiver
		}
	}
	if ci.ReceiverKnown && ci.HasImplicitReceiver {
		fir.HasImplicitReceiver = true
	}
	// Both tables, not just the stub one. ThreadFieldNames is what
	// applyStore consults to recognise the vm_tag store that marks an FFI
	// call target, so leaving it nil disables that detection silently --
	// see ThreadFieldOffsets. Both are keyed per architecture and per Dart
	// version by the same profile, so this is correct for ARM64 and x86_64
	// across 2.x and 3.x alike.
	var profile *snapshot.VersionProfile
	if c.Info != nil {
		profile = c.Info.Version
	}
	if target, ok := vmtables.TargetProfileFromVersion(profile, c.IsARM64); ok {
		fir.ThreadStubOffsets = vmtables.ThreadStubOffsets(target)
		fir.ThreadFieldNames = ThreadFieldOffsets(target)
	}

	// Enrich: field names, receiver class, closure parent, and ground-truth
	// try/catch -- the metadata that turns `.fNN` into `.fieldName` and recovers
	// exception structure on the pipeline path (previously only the cmd path had
	// these). ensureDecompileMaps already ran above before reading c.Enrichment.
	if aliases := c.SymbolAliases[payloadVA]; len(aliases) > 0 {
		fir.AlsoNames = aliases
	}

	if c.Enrichment == nil {
		return fir, nil
	}
	if bfo := c.Enrichment.BoolFieldOffsets; len(bfo) > 0 {
		fir.FieldIsBool = func(classID int, byteOffset int64) bool {
			if m, ok := bfo[classID]; ok {
				return m[byteOffset]
			}
			return false
		}
	}
	fir.FieldNameResolver = c.Enrichment.FieldNameResolver
	fir.StaticFieldResolver = c.Enrichment.StaticFieldResolver
	fir.ClassNameToID = c.Enrichment.ClassNameToID
	fir.ClassIsImplemented = c.Enrichment.ClassIsImplemented
	fir.ClassNameForCID = c.Enrichment.ClassNameForCID
	fir.ClassRangeTypeForCID = c.Enrichment.ClassRangeTypeForCID
	fir.ExceptionReg = sdk.ExceptionObjectReg(c.IsARM64)
	fir.StackTraceReg = sdk.StackTraceObjectReg(c.IsARM64)
	fir.CallSiteAt = c.Enrichment.CallSiteAt
	fir.RecordFieldNames = c.Enrichment.RecordFieldNames
	if poolCodes := c.Enrichment.PoolCodeByIndex; len(poolCodes) > 0 {
		fir.PoolCodeAt = func(poolIdx int) (string, bool) {
			name, ok := poolCodes[poolIdx]
			return name, ok && name != ""
		}
	}
	if poolClasses := c.Enrichment.PoolClassByIndex; len(poolClasses) > 0 {
		fir.PoolClassAt = func(poolIdx int) int {
			return poolClasses[poolIdx]
		}
	}
	if indirectTargets := c.typeIndirectTargets; len(indirectTargets) > 0 {
		fir.IndirectTargetAt = func(pc uint64) (string, bool) {
			name, ok := indirectTargets[pc]
			return name, ok && name != ""
		}
	}
	if fieldReceivers := c.typeFieldReceivers; len(fieldReceivers) > 0 {
		fir.FieldReceiverClassAt = func(pc uint64) int {
			return fieldReceivers[pc]
		}
	}
	var pairs map[uint64]bool
	if cs != nil {
		pairs = cs.PairReturns
	}
	fir.ReturnsPair = pairs[payloadVA]
	if callees := c.Enrichment.CalleeByVA; len(callees) > 0 {
		fir.CalleeAt = func(va uint64) (decompiler.CalleeInfo, bool) {
			ci, ok := callees[va]
			if ok && !ci.Stub {
				start := va
				if s, aliased := c.EntryAliases[va]; aliased {
					start = s
				}
				ci.ReturnsPair = pairs[start]
			}
			return ci, ok
		}
	}
	if c.Enrichment.DispatchSelectors != nil {
		fir.DispatchSelectorAt = c.Enrichment.DispatchSelectors.Lookup
	}
	if c.Enrichment.FieldTypeByClassOffset != nil {
		fir.FieldTypeResolver = func(classID int, off int64) int {
			if m, ok := c.Enrichment.FieldTypeByClassOffset[classID]; ok {
				return m[off]
			}
			return 0
		}
	}
	if r.RefID >= 0 {
		if !(ci.ReceiverKnown && !ci.HasImplicitReceiver) || fir.IsTearOff {
			if cid, ok := c.Enrichment.ReceiverClassByCode[r.RefID]; ok && cid > 0 {
				fir.ReceiverClassID = cid
			}
		}
		if len(c.Enrichment.ClosureParentByFunc) > 0 || len(c.Enrichment.ClosureContextOffsetByFunc) > 0 ||
			len(c.Enrichment.Pre218ContByFunc) > 0 || len(c.Enrichment.Pre218ContKindByFunc) > 0 {
			ce := cluster.CodeEntry{RefID: r.RefID, OwnerRef: r.OwnerRef, ClusterIndex: r.Index}
			if owner, ok := naming.ResolveCodeOwner(ce, c.Pool.RefToNamed, c.Enrichment.ParamTypeByCodeIndex, c.Pool.CT); ok {
				if parent := c.Enrichment.ClosureParentByFunc[owner.RefID]; parent != "" &&
					parent != fir.Name && !strings.HasPrefix(fir.Name, parent+"_") {
					fir.EnclosingFunction = parent
				}
				if off, okOff := c.Enrichment.ClosureContextOffsetByFunc[owner.RefID]; okOff && off > 0 {
					fir.ClosureContextOffset = off
				}
				if kind := c.Enrichment.Pre218ContKindByFunc[owner.RefID]; kind != "" {
					fir.Pre218ContinuationKind = kind
				}
				if resolvePre218Cont {
					if target, okCont := c.Enrichment.Pre218ContByFunc[owner.RefID]; okCont && target.Range.RefID != r.RefID {
						if contIR, errCont := c.funcIRFor(target.Range, false, ensureMaps); errCont == nil && contIR != nil {
							contIR.Pre218ContinuationKind = target.Kind
							fir.Pre218ContinuationIR = contIR
						}
					}
				}
			}
		}
		c.wireTryCatch(fir, r)
		c.enrichSignatureAndAsync(fir, r)
		c.wireInlineFrames(fir, r)
		c.wireSwitchCases(fir, r)
		if sms, ok := c.Enrichment.DecodedStackMapsByCodeRef[r.RefID]; ok && len(sms) > 0 {
			fir.StackMaps = sms
		}
	}
	return fir, nil
}

// enrichSignatureAndAsync attaches exact serialized signature metadata and the
// Function modifier to fir. Function.kind_tag_ is present in Full AOT across
// every supported release and its two ModifierBits distinguish async, sync* and
// async* exactly; no pool/load heuristic is needed.
func (c *AnalysisContext) enrichSignatureAndAsync(fir *decompiler.FuncIR, r cluster.CodeRange) {
	// ensureDecompileMaps early-returns on a minimal Context (nil Result/Pool/Info),
	// leaving the enrichment resolvers nil; nothing to attach then.
	if c.Pool == nil || c.Enrichment == nil {
		return
	}
	ce := cluster.CodeEntry{RefID: r.RefID, OwnerRef: r.OwnerRef, ClusterIndex: r.Index}
	if owner, ok := naming.ResolveCodeOwner(ce, c.Pool.RefToNamed, c.Enrichment.ParamTypeByCodeIndex, c.Pool.CT); ok && owner != nil {
		if owner.HasKindTag {
			fir.SuspendModifierKnown = true
			switch owner.FuncModifier {
			case cluster.FunctionModifierAsync:
				fir.IsAsync = true
			case cluster.FunctionModifierSyncStar:
				fir.IsSyncStar = true
			case cluster.FunctionModifierAsyncStar:
				fir.IsAsync = true
				fir.IsAsyncStar = true
			}
		}
		// Return type is serialized metadata, not a naming convention. Dart 2.10
		// stores result_type directly on Function; 2.12+ reaches it through the
		// FunctionType signature. ExactTypeName is deliberately exact-or-empty so
		// unresolved generics/nullability degrade to dynamic instead of a plausible
		// but fabricated signature.
		resultTypeRef := owner.ResultTypeRefID
		if owner.SignatureRefID > 0 {
			if ft, ok := c.Enrichment.ParamFuncTypeByRef[owner.SignatureRefID]; ok {
				resultTypeRef = ft.ResultTypeRefID
				if c.Enrichment.TypeParams != nil {
					names := c.Enrichment.TypeParams.ParamTypeNames(*ft)
					isBool := c.Enrichment.TypeParams.ParamNonNullBools(*ft, c.Enrichment.BoolClassID)
					vmDoubleCID := 0
					if c.Pool != nil && c.Pool.CT != nil {
						vmDoubleCID = int(c.Pool.CT.Double)
					}
					isDouble := c.Enrichment.TypeParams.ParamNonNullDoubles(*ft, c.Enrichment.DoubleClassID, vmDoubleCID)
					if ft.HasImplicit && len(names) > 0 {
						names = names[1:] // drop the implicit receiver's own type
						if len(isBool) > 0 {
							isBool = isBool[1:]
						}
						if len(isDouble) > 0 {
							isDouble = isDouble[1:]
						}
						fir.ParamTypesDroppedImplicit = true
					}
					fir.ParamTypeNames = names
					if len(isBool) == len(names) {
						fir.ParamIsBool = isBool
					} else if len(names) > 0 {
						// Fail closed when bool class ID was absent: never treat
						// untrusted or legacy param types as non-nullable bool.
						fir.ParamIsBool = make([]bool, len(names))
					}
					if len(isDouble) == len(names) {
						fir.ParamIsDouble = isDouble
					} else if len(names) > 0 {
						fir.ParamIsDouble = make([]bool, len(names))
					}
					fir.NamedParamNames = c.Enrichment.TypeParams.NamedParamNames(*ft)
				}
			}
			if params := c.Enrichment.FuncTypeGenerics[owner.SignatureRefID]; len(params) > 0 {
				out := make([]string, len(params))
				for i, p := range params {
					out[i] = p.String()
				}
				fir.TypeParamNames = out
			}
		}
		if resultTypeRef > cluster.RefNull {
			fir.ReturnType = c.Pool.ExactTypeName(resultTypeRef)
		}
	}
}

// wireInlineFrames populates fir.InlineFrames from the CodeSourceMap and
// inlined_id_to_function Array, restoring the inline frame annotations that
// tell the emitter which blocks contain code inlined from another function.
// The old funcir_builder.go wired this; the refactor dropped it, leaving
// annotateInlineFrames as dead code.
func (c *AnalysisContext) wireInlineFrames(fir *decompiler.FuncIR, r cluster.CodeRange) {
	if c.Enrichment == nil {
		return
	}
	inlinedNames, hasNames := c.Enrichment.InlinedFuncNamesByCodeRef[r.RefID]
	if !hasNames || len(inlinedNames) == 0 {
		return
	}
	// Find this Code's CodeSourceMap ref via the pre-built O(1) map.
	csmRef, ok := c.Enrichment.CodeSourceMapRefByCodeRef[r.RefID]
	if !ok || csmRef < 0 {
		return
	}
	csm, ok := c.Enrichment.CodeSourceMapsByRef[csmRef]
	if !ok || len(csm.Entries) == 0 {
		return
	}
	// For each block, find the inline stack at the block's start VA. The CSM
	// entries use PC offsets relative to the payload start -- which is not the
	// entry point when the Code has a monomorphic entry.
	payloadVA, ok := c.Image().FuncVA(r)
	if !ok {
		return
	}
	for bi := range fir.Blocks {
		blockVA := fir.Blocks[bi].StartVA
		pcOffset := uint32(blockVA - payloadVA)
		frames, _, ok := csm.InlineStackAt(pcOffset)
		if !ok || len(frames) <= 1 {
			continue // frames[0] is the root function; >1 means inlined
		}
		// Resolve frame indices to function names. frames is a stack of
		// inlined function indices into the inlined_id_to_function Array.
		// Index 0 is the root function (already named by fir.Name), so we
		// skip it and report only the inlined callees.
		var names []string
		for _, idx := range frames[1:] { // skip root
			if int(idx) >= 0 && int(idx) < len(inlinedNames) {
				if n := inlinedNames[idx]; n != "" {
					names = append(names, n)
				}
			}
		}
		if len(names) > 0 {
			if fir.InlineFrames == nil {
				fir.InlineFrames = make(map[uint64][]string)
			}
			fir.InlineFrames[blockVA] = names
		}
	}
}

// wireTryCatch attaches ground-truth exception-handler, exact per-call
// PcDescriptors try points, and try-region metadata to fir.
func (c *AnalysisContext) wireTryCatch(fir *decompiler.FuncIR, r cluster.CodeRange) {
	ehInfo, ok := c.Enrichment.ExcHandlerInfoByCode[r.RefID]
	if !ok || ehInfo == nil || len(ehInfo.Handlers) == 0 {
		return
	}
	funcVA, ok := c.Image().FuncVA(r)
	if !ok {
		return
	}
	handlers := ehInfo.Handlers
	handledTypes := c.Enrichment.ExcHandledTypesByCode[r.RefID]
	fir.ExceptionHandlers = make([]decompiler.ExceptionHandlerEntry, len(handlers))
	for i, h := range handlers {
		var types []string
		if i < len(handledTypes) && len(handledTypes[i]) > 0 {
			types = handledTypes[i]
		}
		fir.ExceptionHandlers[i] = decompiler.ExceptionHandlerEntry{
			PCOffset:        h.PCOffset,
			OuterTryIndex:   h.OuterTryIndex,
			NeedsStacktrace: h.NeedsStacktrace,
			HasCatchAll:     h.HasCatchAll,
			IsGenerated:     h.IsGenerated,
			HandlerVA:       funcVA + uint64(h.PCOffset),
			HandledTypes:    types,
		}
	}
	entries, ok := c.Enrichment.PcDescByCode[r.RefID]
	if !ok || len(entries) == 0 {
		return
	}
	for _, e := range entries {
		if e.TryIndex == cluster.InvalidTryIndex {
			fir.PcTryPoints = append(fir.PcTryPoints, decompiler.PcTryPoint{
				ReturnVA: funcVA + uint64(e.PCOffset),
				TryIndex: -1,
			})
			continue
		}
		if e.TryIndex >= 0 && e.TryIndex < len(fir.ExceptionHandlers) {
			fir.PcTryPoints = append(fir.PcTryPoints, decompiler.PcTryPoint{
				ReturnVA: funcVA + uint64(e.PCOffset),
				TryIndex: e.TryIndex,
			})
		}
	}
	regions := cluster.BuildTryRegions(entries, r.Size)
	regions = cluster.ExpandOuterTryRegions(regions, handlers)
	for _, reg := range regions {
		if reg.TryIndex < 0 || reg.TryIndex >= len(fir.ExceptionHandlers) {
			continue
		}
		h := fir.ExceptionHandlers[reg.TryIndex]
		fir.TryRegions = append(fir.TryRegions, decompiler.TryRegionEntry{
			StartVA:   funcVA + uint64(reg.StartPC),
			EndVA:     funcVA + uint64(reg.EndPC),
			TryIndex:  reg.TryIndex,
			Handler:   h,
			HandlerVA: funcVA + uint64(h.PCOffset),
		})
	}
}

// wireSwitchCases recovers a switch's real case targets from its jump table.
//
// Dart AOT compiles a switch with >= 16 integer cases to an IndirectGotoInstr
// (kJumpTableMinExpressions = 16, kernel_to_il.cc). Both architectures emit the
// same shape, and both keep the targets in the object pool:
//
//	ARM64 (il_arm64.cc IndirectGotoInstr::EmitNativeCode)
//	  LoadObject(offset_reg, offsets_)      // TypedData, kTypedDataInt32ArrayCid
//	  ldr  offset_reg, [offset_reg + index*4]
//	  adr  target_reg, -entry_offset        // = the Code's entry
//	  add  target_reg, target_reg, offset_reg
//	  br   target_reg
//
//	x86_64 (il_x64.cc)
//	  LoadObject(offset_reg, offsets_)
//	  movsxd offset_reg, [offset_reg + index*4]
//	  leaq TMP, [rip - entry_to_rip_offset] // = the Code's entry
//	  addq TMP, offset_reg
//	  jmp  TMP
//
// So element i of that Int32Array is the byte offset from the start of the
// function's code to case i's block, and recovery is exact: find the pool-loaded Int32Array,
// add each element to the payload start, look up the block.
//
// This replaces a fabrication. The previous version was ARM64-only and, when it
// fired, took *every block after the indirect jump, in address order* and
// labelled them case 0, 1, 2, ... up to 64 -- without reading the table at all.
// Both the case indices and the block mapping were invented, so the emitted
// `switch` was a confident wrong answer. Measured against the real tables, all
// offsets land exactly on block starts on every sample and both architectures,
// including 2.12.0's older instruction shape.
//
// Finding no table is a normal outcome, not a failure: an indirect jump in AOT
// code is usually not a switch at all. dart-3.7.0-sampleapp2-x64 has 45 jump
// tables in the whole binary against 270 indirect jumps in 400 functions.
func (c *AnalysisContext) wireSwitchCases(fir *decompiler.FuncIR, r cluster.CodeRange) {
	if len(fir.Blocks) == 0 || c.Result == nil || len(c.Result.Int32Arrays) == 0 {
		return
	}
	// The offsets are from the start of the code the assembler emitted, the
	// payload start (not the entry point past a monomorphic prefix).
	payloadVA, ok := c.Image().FuncVA(r)
	if !ok {
		return
	}
	blockByVA := make(map[uint64]int, len(fir.Blocks))
	for i := range fir.Blocks {
		blockByVA[fir.Blocks[i].StartVA] = fir.Blocks[i].ID
	}
	for bi := range fir.Blocks {
		for insIdx, ins := range fir.Blocks[bi].Instrs {
			if ins.Op != decompiler.OpLoadPool || ins.PoolIndex < 0 {
				continue
			}
			pe, ok := c.Enrichment.PoolByIndex[ins.PoolIndex]
			if !ok || pe.Kind != cluster.PoolTagged {
				continue
			}
			table, ok := c.Result.Int32Arrays[pe.RefID]
			if !ok || len(table) < 8 || len(table)%4 != 0 {
				continue
			}
			cases := make([]decompiler.SwitchCase, 0, len(table)/4)
			for i := 0; i+4 <= len(table); i += 4 {
				off := uint64(binary.LittleEndian.Uint32(table[i:]))
				id, ok := blockByVA[payloadVA+off]
				if !ok {
					// One unmapped target invalidates the whole table: a
					// partially recovered switch would silently renumber the
					// cases after the gap.
					cases = nil
					break
				}
				cases = append(cases, decompiler.SwitchCase{Index: i / 4, BlockID: id})
			}
			if len(cases) < 2 {
				continue
			}
			dispBI, path := findSwitchDispatchBlock(fir, bi, c.IsARM64)
			if dispBI < 0 {
				continue
			}
			tableLoadIdx := -1
			var indexReg string
			if dispBI == bi {
				tableLoadIdx = insIdx
				// ARM64 large pool index materializes `add tableReg, x27, #page, lsl #12`
				// immediately before the OpLoadPool ldr.
				if insIdx > 0 && isARM64PoolPageAdd(fir.Blocks[bi].Instrs[insIdx-1], ins.Target, fir.PoolReg) {
					tableLoadIdx = insIdx - 1
				}
				indexReg, _ = extractSwitchIndexRegAt(&fir.Blocks[bi], insIdx, ins.Target, c.IsARM64)
			} else {
				// Dart 2.10..2.13: Constant(offsets) + CheckBound/LoadIndexed are
				// separate IL instructions from IndirectGotoInstr (`adr`/`leaq` +
				// `add` + `br`/`jmp`). Search every block on the path for the
				// LoadIndexed index register and skip IndirectGotoInstr's own
				// machinery (plus any LoadIndexed right before adr/leaq in dispBI)
				// so neither adr/leaq nor an in-place offset reload pollutes state.
				tableLoadIdx = findIndirectGotoStart(&fir.Blocks[dispBI], c.IsARM64)
				for pi, pbi := range path {
					startIdx := -1
					if pi == 0 {
						startIdx = insIdx
					}
					if reg, matchIdx := extractSwitchIndexRegAt(&fir.Blocks[pbi], startIdx, ins.Target, c.IsARM64); reg != "" {
						indexReg = reg
						if pbi == dispBI && matchIdx >= 0 && matchIdx < tableLoadIdx {
							tableLoadIdx = matchIdx
						}
						break
					}
				}
			}
			fir.AddSwitchDispatch(&decompiler.SwitchDispatch{
				BlockID:      dispBI,
				IndexReg:     indexReg,
				TableLoadIdx: tableLoadIdx,
				Cases:        cases,
			})
			break
		}
	}
}

// findSwitchDispatchBlock locates the block ending in IndirectGotoInstr's
// indirect jump (`br reg` / `jmp reg`) reachable from the block that loaded
// the jump-table Int32Array, returning both its block index and the shortest
// block path from startBI. In Dart 2.14..3.13 it is always startBI itself;
// in Dart 2.10..2.13 Constant(offsets) may precede a bounds-check branch
// (`CheckBound`) or `InstanceCall(_Int32List.[])` before reaching
// IndirectGotoInstr.
func findSwitchDispatchBlock(fir *decompiler.FuncIR, startBI int, isARM64 bool) (int, []int) {
	if startBI < 0 || startBI >= len(fir.Blocks) {
		return -1, nil
	}
	visited := make([]bool, len(fir.Blocks))
	parent := make([]int, len(fir.Blocks))
	for i := range parent {
		parent[i] = -1
	}
	queue := []int{startBI}
	visited[startBI] = true
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		blk := &fir.Blocks[cur]
		if fir.SwitchDispatches[cur] == nil && findIndirectGotoStart(blk, isARM64) >= 0 {
			var rev []int
			for p := cur; p >= 0; p = parent[p] {
				rev = append(rev, p)
			}
			for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
				rev[i], rev[j] = rev[j], rev[i]
			}
			return cur, rev
		}
		for _, s := range blk.Succs {
			if s.BlockID >= 0 && s.BlockID < len(fir.Blocks) && !visited[s.BlockID] {
				visited[s.BlockID] = true
				parent[s.BlockID] = cur
				queue = append(queue, s.BlockID)
			}
		}
	}
	return -1, nil
}

// findIndirectGotoStart reports the instruction index where IndirectGotoInstr's
// entry-point PC-relative computation (`adr` on ARM64, RIP-relative `lea`/`leaq`
// on x64) begins in a block ending in a register-indirect OpJump, or -1 if blk
// is not an IndirectGotoInstr dispatch block.
func findIndirectGotoStart(blk *decompiler.Block, isARM64 bool) int {
	if blk == nil || len(blk.Instrs) < 3 {
		return -1
	}
	last := blk.Instrs[len(blk.Instrs)-1]
	if last.Op != decompiler.OpJump || last.Target == "" || strings.HasPrefix(last.Target, "0x") {
		return -1
	}
	// IndirectGotoInstr emits at most 5 instructions before the final br/jmp:
	//   ARM64: adr + optional AddImmediate (1-2 insns) + add + br
	//   x64:   leaq [rip-...] + optional sarq + addq + jmp
	lo := len(blk.Instrs) - 6
	if lo < 0 {
		lo = 0
	}
	for i := len(blk.Instrs) - 2; i >= lo; i-- {
		ins := blk.Instrs[i]
		if ins.Op != decompiler.OpOther {
			continue
		}
		s := strings.ToLower(strings.TrimSpace(ins.Src))
		if isARM64 {
			if strings.HasPrefix(s, "adr ") {
				return i
			}
		} else {
			if (strings.HasPrefix(s, "lea ") || strings.HasPrefix(s, "leaq ")) && strings.Contains(s, "rip") {
				return i
			}
		}
	}
	return -1
}

// isARM64PoolPageAdd checks for `add <tableReg>, <poolReg>, #..., lsl #12`
// emitted right before `ldr <tableReg>, [<tableReg>, #off]` for large pool offsets.
func isARM64PoolPageAdd(ins decompiler.Instr, tableReg, poolReg string) bool {
	if ins.Op != decompiler.OpOther || tableReg == "" || poolReg == "" {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(ins.Src))
	if !strings.HasPrefix(s, "add ") {
		return false
	}
	parts := strings.Split(s[4:], ",")
	if len(parts) < 3 {
		return false
	}
	return strings.TrimSpace(parts[0]) == strings.ToLower(tableReg) &&
		strings.TrimSpace(parts[1]) == strings.ToLower(poolReg)
}

// extractSwitchIndexRegAt recovers the register holding the Smi-tagged switch
// index (and its instruction index) from IndirectGotoInstr's
// ElementAddressForRegIndex sequence right after LoadObject(tableReg, offsets_)
// (il_arm64.cc:6154, il_x64.cc:6512):
//
//	ARM64: add x16, <tableReg>, wN, sxtw #1   (or lsl #1 / uxtw #1)
//	x64:   movsxd <dst>, [<tableReg>+2*<idxReg>+0x17] (or <idxReg>*2)
func extractSwitchIndexRegAt(blk *decompiler.Block, loadIdx int, tableReg string, isARM64 bool) (string, int) {
	tbl := strings.ToLower(strings.TrimSpace(tableReg))
	if tbl == "" {
		return "", -1
	}
	for i := loadIdx + 1; i < len(blk.Instrs); i++ {
		ins := blk.Instrs[i]
		if ins.Op == decompiler.OpJump {
			break
		}
		s := strings.ToLower(strings.TrimSpace(ins.Src))
		if isARM64 {
			// `add x16, x2, w1, sxtw #1` or `add x16, x2, x1, lsl #1`
			if strings.HasPrefix(s, "add ") {
				parts := strings.Split(s[4:], ",")
				if len(parts) >= 3 && strings.TrimSpace(parts[1]) == tbl {
					idx := strings.TrimSpace(parts[2])
					if idx != "" && !strings.HasPrefix(idx, "#") {
						return idx, i
					}
				}
			}
			// Direct indexed load `[tableReg, idxReg, ...]`
			if lb := strings.IndexByte(s, '['); lb >= 0 {
				if rb := strings.IndexByte(s[lb:], ']'); rb > 0 {
					inside := s[lb+1 : lb+rb]
					parts := strings.Split(inside, ",")
					if len(parts) >= 2 && strings.TrimSpace(parts[0]) == tbl {
						idx := strings.TrimSpace(parts[1])
						if idx != "" && !strings.HasPrefix(idx, "#") {
							return idx, i
						}
					}
				}
			}
		} else {
			// x64: `movsxd rcx, [rcx+2*rax+0x17]` or `[rcx+rax*2+0x17]`
			if lb := strings.IndexByte(s, '['); lb >= 0 {
				if rb := strings.IndexByte(s[lb:], ']'); rb > 0 {
					inside := strings.ReplaceAll(s[lb+1:lb+rb], " ", "")
					terms := strings.Split(inside, "+")
					if len(terms) >= 2 && terms[0] == tbl {
						for _, term := range terms[1:] {
							if a, b, hasMul := strings.Cut(term, "*"); hasMul {
								if a == "2" || a == "4" {
									return b, i
								}
								if b == "2" || b == "4" {
									return a, i
								}
							}
						}
					}
				}
			}
		}
	}
	return "", -1
}

// BuildCallSiteEvidence runs the whole-binary pass over every direct call site
// that FuncIRFor needs facts about a function's callers for. Per callee it
// aggregates:
//
//   - ArgRegMasks: the argument-register mask observed at each call site (Dart
//     >= 3.4.3 register calling convention). FuncIRFor sets
//     FuncIR.ArgRegIndices for callees with >= 2 agreeing sites.
//   - PairReturns: the callees a call site reads the second return register
//     after (Dart >= 2.19.0 unboxed record returns, decompiler.
//     PairReturnCallTargets). FuncIRFor sets FuncIR.ReturnsPair and
//     CalleeInfo.ReturnsPair from it.
//
// It is opt-in (a caller that decompiles calls it once before its loop)
// because it disassembles every function.
func (c *AnalysisContext) BuildCallSiteEvidence() {
	c.callSiteOnce.Do(func() {
		ev := &CallSiteEvidence{
			ArgRegMasks: make(map[uint64][]uint8),
			PairReturns: make(map[uint64]bool),
		}
		defer func() {
			c.callSiteEvidence.Store(ev)
		}()
		switch c.Arch {
		case binfmt.ArchARM64, binfmt.ArchX86_64:
		default:
			// There is no A32 call-site scan, and the else branch below is the x86
			// scan: an ARM32 image would be decoded as x86. Empty evidence is the
			// honest answer; ARM32 decompile is refused anyway
			// (ErrARM32DecompileUnsupported).
			return
		}
		_, registerCC := sdk.DartRegisterCallingConvention(c.DartVersion, c.IsARM64)
		_, pairReturns := sdk.PairReturnSecondReg(c.DartVersion, c.IsARM64)
		if !registerCC && !pairReturns {
			return
		}
		var isFunction func(va uint64) bool
		compressed := c.Info != nil && c.Info.Version != nil && c.Info.Version.CompressedPointers
		if pairReturns {
			// Only a call into a Dart function proves anything: a stub keeps its
			// own ABI and may preserve every register. buildCalleeByVA knows which
			// targets are Functions.
			if err := c.ensureDecompileMaps(); err != nil || c.Enrichment == nil || c.Enrichment.CalleeByVA == nil {
				pairReturns = false
			} else {
				callees := c.Enrichment.CalleeByVA
				isFunction = func(va uint64) bool {
					ci, ok := callees[va]
					return ok && !ci.Stub
				}
			}
		}
		symLk := func(va uint64) (string, bool) { s, ok := c.SymbolLookup(va); return s, ok && s != "" }
		var thrFields map[int]string
		if c.Info != nil {
			if target, ok := vmtables.TargetProfileFromVersion(c.Info.Version, c.IsARM64); ok {
				thrFields = vmtables.THRFields(target)
			}
		}
		for _, r := range c.Ranges {
			fs, ok := c.Slice(r)
			if !ok {
				continue
			}
			fVA := fs.VA
			var fir *decompiler.FuncIR
			if c.IsARM64 {
				insts := disasm.Disassemble(fs.Code, disasm.Options{BaseAddr: fVA})
				if len(insts) == 0 {
					continue
				}
				if registerCC {
					for _, e := range disasm.ExtractCallEdgesCFG(c.SymbolNames[fVA], insts, symLk, nil, nil) {
						if e.Kind == "bl" && e.TargetValid && e.ArgRegMask != 0 {
							target := canonicalVA(e.TargetPC, c.EntryAliases)
							ev.ArgRegMasks[target] = append(ev.ArgRegMasks[target], e.ArgRegMask)
						}
					}
				}
				if pairReturns {
					fir = decompiler.BuildARM64IR(c.SymbolNames[fVA], c.DartVersion, compressed, insts, sdk.RegisterCallingConvention{})
				}
			} else {
				if registerCC {
					scan := disasm.ScanX86FunctionCFG(c.DartVersion, disasm.ClosureEntryFor(c.DartVersion, compressed), fs.Code, fVA, symLk, c.PoolDisplay, c.SymbolNames[fVA], thrFields)
					for _, e := range scan.Edges {
						if e.Kind == "call" && e.TargetValid && e.ArgRegMask != 0 {
							target := canonicalVA(e.TargetPC, c.EntryAliases)
							ev.ArgRegMasks[target] = append(ev.ArgRegMasks[target], e.ArgRegMask)
						}
					}
				}
				if pairReturns {
					if xinsts, err := decompiler.DecodeX86Range(fs.Code, fVA); err == nil {
						fir = decompiler.BuildX86IR(c.SymbolNames[fVA], c.DartVersion, compressed, xinsts, sdk.RegisterCallingConvention{})
					}
				}
			}
			if fir == nil {
				continue
			}
			for _, va := range decompiler.PairReturnCallTargets(fir, isFunction) {
				va = canonicalVA(va, c.EntryAliases)
				ev.PairReturns[va] = true
			}
		}
	})
}

// FindStringRefs returns every ref ID (app-isolate OR VM-isolate --
// both tables, per this session's own VM-string resolution fixes)
// whose string value contains substr (case-insensitive), sorted ascending.
// Cheap: a linear scan over the already-parsed string tables, no function
// disassembly involved.
func (c *AnalysisContext) FindStringRefs(substr string) []int {
	needle := strings.ToLower(substr)
	var refs []int
	if c.Pool == nil {
		return refs
	}
	for refID, s := range c.Pool.RefToStr {
		if strings.Contains(strings.ToLower(s), needle) {
			refs = append(refs, refID)
		}
	}
	for refID, s := range c.Pool.VmRefToStr {
		// Only the VM base-object prefix is addressable from the app snapshot's
		// ref namespace. A numerically-equal VM string above that prefix is an
		// unrelated object and must not be turned into an app pool xref.
		if refID <= cluster.RefNull || refID >= c.Pool.BaseObjLimit {
			continue
		}
		if _, appOwnsRef := c.Pool.RefToStr[refID]; appOwnsRef {
			continue
		}
		if strings.Contains(strings.ToLower(s), needle) {
			refs = append(refs, refID)
		}
	}
	sort.Ints(refs)
	return refs
}

// PoolIndicesForRefIDs returns every object-pool index whose entry is a
// PoolTagged reference to one of the given ref IDs -- i.e. every pool
// slot a real function could load via LDR/MOV [PP+idx*8] to get one of
// these strings. Cheap: a linear scan over the already-parsed pool
// entries, no function disassembly involved.
func (c *AnalysisContext) PoolIndicesForRefIDs(refIDs map[int]bool) []int {
	var indices []int
	if c.Result == nil {
		return indices
	}
	for _, pe := range c.Result.Pool {
		if pe.Kind == cluster.PoolTagged && refIDs[pe.RefID] {
			indices = append(indices, pe.Index)
		}
	}
	return indices
}
