package naming

// This file merges vmstubs.go, discardedfuncs.go, typeteststubs.go, and ttscall.go
// into a single stubs.go for reduced file count.

import (
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

// VMStub is one named stub of the VM snapshot: where it loads, its name, and
// its instructions.
type VMStub struct {
	VA   uint64
	Name string
	// Code is the stub's range in the VM instructions image, the whole range
	// or nil when the image does not hold all of it.
	Code []byte
}

// BuildVMStubSymbols parses the VM-isolate snapshot region (info.VmData,
// a separate stream from the app's own isolate snapshot -- see
// ARCHITECTURE.md's "Stub naming" section) and returns the stub Code objects
// with a known name (vmtables.VMStubNames), in address order. The VM
// isolate's Code cluster order matches VM_STUB_CODE_LIST's macro
// expansion order exactly (verified against two real compiled samples:
// index 0 is always a ~12-byte function, consistent with the trivially
// small GetCStackPointer), so result.Codes[i] (in its ORIGINAL,
// creation-order slice position -- NOT cluster.ResolveCodeRanges' output,
// which is sorted by PCOffset instead) is named names[i].
//
// Returns nothing on any failure or unverified version -- this is a
// best-effort convenience layered on top of the existing stub_<hex>/sub_<hex>
// fallback, not a required pipeline step.
func BuildVMStubSymbols(info *snapshot.Info, opts dartfmt.Options) []VMStub {
	debug := os.Getenv("AOTOPSY_DEBUG_VMSTUBS") != ""
	var out []VMStub
	if info == nil || !snapshot.IsExactSupportedProfile(info.Version) {
		if debug {
			fmt.Fprintln(os.Stderr, "vmstubs: exact supported snapshot profile unavailable")
		}
		return out
	}
	names := vmtables.VMStubNamesInImageOrder(info.Version.DartVersion)
	if names == nil || len(info.VmData.Data) == 0 || info.VmHeader == nil || len(info.VmInstructions.Data) == 0 {
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: names=%v vmDataLen=%d vmHeader=%v vmInstrLen=%d\n", names != nil, len(info.VmData.Data), info.VmHeader != nil, len(info.VmInstructions.Data))
		}
		return out
	}

	clusterStart, err := snapshot.FindClusterDataStart(info.VmData.Data)
	if err != nil {
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: FindClusterDataStart: %v\n", err)
		}
		return out
	}
	result, err := cluster.ScanClusters(info.VmData.Data, clusterStart, info.Version, true, opts)
	if err != nil {
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: ScanClusters: %v\n", err)
		}
		return out
	}
	if err := cluster.ReadFill(info.VmData.Data, result, info.Version, true, info.VmHeader.TotalSize, opts); err != nil {
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: ReadFill: %v\n", err)
		}
		return out
	}
	var ranges []cluster.CodeRange
	table, err := cluster.ParseInstructionsTable(info.VmData.Data, &result.Header, info.Version, info.VmHeader)
	switch {
	case err != nil && result.Header.InstructionTableDataOffset == 0 && info.Version.CodeTextOffsetDelta:
		// Dart 2.10..2.15 have no rodata InstructionsTable in either VM or
		// isolate snapshots; Deserializer::ReadInstructions accumulates
		// previous_text_offset_ directly into bare instructions image offsets
		// (SDK @2.10.0 clustered_snapshot.cc:6666-6668, SDK @2.15.0
		// app_snapshot.cc:7730-7732, image_snapshot.cc:1570-1574;
		// instruction_table_data_offset enters at SDK @2.16.0 app_snapshot.cc:8186).
		ranges = cluster.ResolveCodeRangesFromTextOffset(result.Codes)
	case err != nil:
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: ParseInstructionsTable: %v\n", err)
		}
		return out
	default:
		ranges, err = cluster.ResolveCodeRanges(result.Codes, table)
		if err != nil {
			if debug {
				fmt.Fprintf(os.Stderr, "vmstubs: ResolveCodeRanges: %v\n", err)
			}
			return out
		}
	}
	image, codeOff, payloadLen, err := snapshot.CodeRegion(info.VmInstructions.Data, info.Version)
	if err != nil {
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: CodeRegion: %v\n", err)
		}
		return out
	}
	if debug {
		fmt.Fprintf(os.Stderr, "vmstubs: codes=%d ranges=%d names=%d\n", len(result.Codes), len(ranges), len(names))
	}
	if codeOff > math.MaxUint32 || payloadLen > math.MaxUint32-codeOff {
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: code extent overflows uint32: off=%d len=%d\n", codeOff, payloadLen)
		}
		return out
	}
	codeEndOffset := uint32(codeOff + payloadLen)
	if codeOff > math.MaxUint64-info.VmInstructions.VA {
		if debug {
			fmt.Fprintf(os.Stderr, "vmstubs: code VA overflows uint64: base=0x%x off=0x%x\n", info.VmInstructions.VA, codeOff)
		}
		return out
	}
	codeVA := info.VmInstructions.VA + codeOff

	// Zip names against ranges sorted by ADDRESS, not by Code-cluster index.
	//
	// This used to walk result.Codes in cluster order and assign names[i],
	// which put VM_STUB_CODE_LIST entry 0 (`JumpToFrame`) at the lowest
	// address. The symbol table of a 3.12.2 build says `JumpToFrame` is at
	// the HIGHEST: the image is laid out in reverse, and the 9
	// type-testing stubs sit in the middle rather than in an unnamed tail.
	// Every name was wrong. See vmtables.VMStubNamesInImageOrder for the
	// derivation and the ground truth it came from.
	sorted := make([]cluster.CodeRange, len(ranges))
	copy(sorted, ranges)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].PCOffset != sorted[j].PCOffset {
			return sorted[i].PCOffset < sorted[j].PCOffset
		}
		return sorted[i].RefID < sorted[j].RefID
	})
	cluster.SetLastRangeSize(sorted, codeEndOffset)

	if len(sorted) != len(names) && debug {
		// A mismatch means the composed list and the image disagree about
		// how many stubs exist, so the zip is offset and every name after
		// the divergence is wrong. Report it rather than emit them.
		fmt.Fprintf(os.Stderr, "vmstubs: %d ranges but %d composed names -- refusing to name\n",
			len(sorted), len(names))
	}
	if len(sorted) != len(names) {
		return out
	}

	im := cluster.CodeImage{Code: image, CodeVA: codeVA, CodeOff: codeOff}
	out = make([]VMStub, 0, len(sorted))
	for i, r := range sorted {
		funcVA, ok := im.FuncVA(r)
		if !ok {
			if debug {
				fmt.Fprintf(os.Stderr, "vmstubs: invalid range[%d] pc=0x%x size=%d (codeOff=0x%x)\n", i, r.PCOffset, r.Size, codeOff)
			}
			return nil
		}
		code, _, _ := im.SliceExact(r)
		out = append(out, VMStub{VA: funcVA, Name: names[i], Code: code})
	}
	return out
}

// BuildDiscardedFunctionSymbols names Instructions that have NO owning Code
// object in the snapshot -- Dart AOT release builds discard most Function's
// Code wrapper by default (Code::IsDiscarded, gated on
// FLAG_dwarf_stack_traces_mode, which Flutter enables for release builds) to
// shrink the snapshot, keeping only the raw instructions. This is the SAME
// population `cluster.ResolveStubRanges` calls "stubs" (InstructionsTable
// indices 0..FirstEntryWithCode-1) -- confirmed via dart-lang/sdk's
// FunctionSerializationCluster::WriteFill/GetCodeAndEntryPointByIndex
// (runtime/vm/app_snapshot.cc) that this is NOT a small, fixed set of VM
// runtime stubs at all: a real sample showed ~93000 such entries, i.e. most
// ordinary Dart functions in a real release build. Confirmed by name
// resolution succeeding on real production and test Dart samples after wiring
// this in (previously displayed as opaque `stub_<hex>`/`sub_<hex>`).
//
// The name is recoverable WITHOUT any Code object or external DWARF/symbols
// file: every Function object retains a `code_index` scalar (serialized
// unconditionally in FullAOT mode, right after Function's normal ref
// fields -- already captured by this project as NamedObject.CodeIndex, see
// internal/cluster/fill.go) that indexes into the SAME global numbering
// scheme Dart's own Deserializer::GetCodeAndEntryPointByIndex uses at
// runtime for stack-trace symbolication:
//
//	idx := code_index - 1          // slot 0 is reserved for LazyCompile
//	if idx < table.FirstEntryWithCode {
//	    // discarded: idx is a direct index into the InstructionsTable's
//	    // own PCOffset array (NOT the Code cluster).
//	} else {
//	    // has a real Code object; idx - FirstEntryWithCode is the
//	    // Code cluster index (the case ResolveCodeRanges already handles).
//	}
//
// `base` (non-root-unit/deferred-loading-unit code_index bias) is assumed
// 0 -- correct for a normal, non-split (`--split-debug-info`/deferred
// component) APK, which is what every real sample analyzed by this project
// so far is. A future deferred-loading-unit sample would need to thread
// `num_base_objects` through; not attempted since no such sample exists to
// verify against (this project's own "don't guess wrong" rule).
//
// This ALSO reveals a real, pre-existing bug in cmd/aotopsy/refinfo.go's
// `-find-owner-of-code-ref` (already flagged in ARCHITECTURE.md as
// "buggy for some Dart versions" without a root cause): it compares
// `no.CodeIndex == target.ClusterIndex` directly, but the real relationship
// requires subtracting both the reserved LazyCompile slot AND
// FirstEntryWithCode first, exactly as coded here.
func BuildDiscardedFunctionSymbols(named []cluster.NamedObject, ct *snapshot.CIDTable, table *cluster.InstructionsTable, pl *PoolLookups, codeVA, codeOff uint64, codeIndexOneBased bool) map[uint64]string {
	out := make(map[uint64]string)
	if table == nil || ct == nil || pl == nil {
		return out
	}
	firstEntryWithCode := int(table.FirstEntryWithCode)
	for i := range named {
		no := &named[i]
		if no.CID != ct.Function || no.CodeIndex <= 0 {
			continue
		}
		// code_index is 1-based for Dart >=2.16 (0=LazyCompile stub).
		// For <=2.15, code_index is 0-based (direct index).
		idx := no.CodeIndex
		if codeIndexOneBased {
			idx = no.CodeIndex - 1 // slot 0 reserved for LazyCompile
		}
		// FP-5: Deferred loading unit support would subtract a base bias
		// here, but NumBaseObjects from the cluster header is NOT that bias —
		// it is the count of VM-isolate base objects already accounted for in
		// ref numbering. The deferred loading unit bias comes from a separate
		// Deserializer field not available in the cluster header. Until a
		// deferred loading unit sample exists, this remains a no-op.
		if idx < 0 || idx >= firstEntryWithCode || idx >= len(table.Entries) {
			continue // not a discarded entry (or out of range) -- already handled by the normal Code cluster path
		}
		name := pl.FunctionDisplayNameOf(no)
		if name == "" {
			continue
		}
		funcVA, ok := cluster.CodeImage{CodeVA: codeVA, CodeOff: codeOff}.VAAt(table.Entries[idx].PCOffset)
		if !ok {
			continue
		}
		out[funcVA] = name
	}
	return out
}

// Type-testing stubs.
//
// A Code whose owner is neither a Function nor a Class looked like corrupt
// data, and the residue was large: after every other naming path had run,
// 409 of 8045 Codes on the 3.9.2 ARM64 sample still had no name, and 100 %
// of them failed the same way -- no Function claimed their cluster index,
// and Code.OwnerRef pointed at an object that is not in RefToNamed.
//
// Measured rather than guessed, the OwnerRefs split cleanly in two:
//
//	324  point at a Type (CID 49), each at a DIFFERENT one
//	 85  all share ref 1, which is Object::null() in every version
//
// The first group is not corruption. dart-lang/sdk, verified at tag 3.9.2:
//
//	runtime/vm/type_testing_stubs.cc
//	  const char* name = namer_.StubNameForType(type);
//	  ...
//	  code.set_owner(type);              // <- the owner IS the type
//
// So these are type-testing stubs, and the SDK names them
// `TypeTestingStub_<library url>_<Class>[__<type argument>...]`
// (TypeTestingStubNamer::WriteStubNameForTypeTo). They were rendering as
// `sub_<pcOffset>`.
//
// The second group is a Code with a genuinely null owner. Nothing in the
// isolate snapshot names it, so it stays a placeholder -- an honest one.
//
// The old v2.x failure mode is intentionally kept fail-closed rather than
// approximated. Type class ids, TypeParameter canonical names, generic
// argument vectors and nullability are now captured across the supported
// layouts, but a TTS Code receives a name only when the exact identity can be
// reconstructed. buildTypeNames below remains the looser pool-display path;
// PoolLookups.TypeTestingStubNames is the exact Code/call-target path.

// buildTypeNames maps a Type's reference ID to its Dart-source display name,
// type arguments included. Returns nil when the Dart version cannot resolve a
// Type to its class, in which case callers simply find nothing.
//
// It produces the BARE best-effort type name for display. Do not use it to
// identify a Code or indirect TTS target; those require the exact map built by
// buildExactTypeTestingStubNames.
//
// It also returns the TypeArguments names -- `<int, String>` for a
// TypeArguments object reached directly, as the object pool holds them -- since
// both come from the same three lookups.
func buildTypeNames(result *cluster.Result, l *PoolLookups, ct *snapshot.CIDTable, dartVersion string) (typeNames, argNames map[int]string) {
	// This was OFF below 2.16 for two reasons, both of which are now gone.
	//
	// The first was a real 2.12.0 sample resolving ALL 251 type-owned Codes
	// to the SAME class ("TypeParameters"). That collapse does not reproduce:
	// Type class ids resolve at parse time now (cluster.ReadFill), and the
	// same sample yields 2187 names over 1885 distinct classes, the most
	// common being `TypeTestingStub_Future` x8, with 389 carrying type
	// arguments.
	//
	// The second was the COMPARISON rather than the names. Below 2.16 the ELF
	// speaks the assembler dialect, which spells a stub the way
	// TypeTestingStubNamer does --
	// `TypeTestingStub_dart_core__List__dart_core__int` -- while we show Dart
	// source form, `TypeTestingStub_List<int>`. Switching the namer on used to
	// cost about 4 points on 2.13-2.15 with the agreement count UNCHANGED:
	// hundreds of newly named functions, none of them scoring. That is fixed
	// at the source -- PoolLookups.TypeTestingStubSDKNames generates the VM
	// spelling too, and the differential compares against whichever notation
	// the symbol table uses. See docs/findings-repo/015.
	if len(result.Types) == 0 {
		return nil, nil
	}
	classNames := make(map[int32]string)
	for i := range result.Classes {
		ci := result.Classes[i]
		no, ok := l.RefToNamed[ci.RefID]
		if !ok {
			continue
		}
		name := l.ResolveIsolateName(no)
		if name != "" {
			classNames[ci.ClassID] = name
		}
	}
	// className resolves a Type ref to its class name, for the recursion
	// below. Built once.
	typeByRef := make(map[int]*cluster.TypeInfo, len(result.Types))
	for i := range result.Types {
		typeByRef[result.Types[i].RefID] = &result.Types[i]
	}
	taByRef := make(map[int]*cluster.TypeArgumentsInfo, len(result.TypeArguments))
	for i := range result.TypeArguments {
		taByRef[result.TypeArguments[i].RefID] = &result.TypeArguments[i]
	}
	nameOfClass := func(cid int32) string {
		if n, ok := classNames[cid]; ok {
			return n
		}
		if ct != nil {
			return cluster.CidNameV(int(cid), ct)
		}
		return ""
	}

	out := make(map[int]string, len(result.Types))
	for _, t := range result.Types {
		name := nameOfClass(t.ClassID)
		if name == "" {
			continue
		}
		if args, ok := typeArgsString(&t, typeByRef, taByRef, nameOfClass, 0); ok {
			name += args
		}
		out[t.RefID] = name
	}

	// TypeArguments objects, from the same inputs. They are built here rather
	// than in their own pass because they need exactly typeByRef, taByRef and
	// nameOfClass -- three maps this function has already assembled, and which
	// a second pass would have to build identically or drift from.
	argNames = make(map[int]string, len(result.TypeArguments))
	for i := range result.TypeArguments {
		ta := &result.TypeArguments[i]
		if s, ok := typeArgsListString(ta, typeByRef, taByRef, nameOfClass, 0); ok {
			argNames[ta.RefID] = s
		}
	}
	return out, argNames
}

// TypeTestingStubName wraps a caller-supplied type-name map with the readable
// stub prefix. It is retained for display-oriented callers/tests; TypeNames is
// intentionally best-effort and may omit unresolved generic detail. Code
// identities and call targets MUST use PoolLookups.TypeTestingStubNames, whose
// builder is exact-or-empty.
//
// The bare type name is the useful unit -- a Type in the object pool is just a
// type, not a stub -- so buildTypeNames produces that and the stub prefix is
// added here. Previously only the prefixed form existed, which is why 76% of
// the Types the pool displays could be named and were not: the name was being
// computed and then made unusable by the prefix.
func TypeTestingStubName(typeNames map[int]string, ref int) string {
	if n := typeNames[ref]; n != "" {
		return fmt.Sprintf("TypeTestingStub_%s", n)
	}
	return ""
}

// typeArgsString renders a Type's type arguments as "<A, B>", or reports
// ok=false when they cannot be rendered.
//
// The stub for List<double> and the one for List<String> both used to
// call themselves TypeTestingStub_List, and that is the single largest
// category of symbol-table disagreement: the unstripped ELF says
// "assert type is List<double>".
//
// It is deliberately all-or-nothing. An argument is rendered only when it
// resolves to a captured Type whose class is named; anything else -- a
// TypeParameter (the ELF writes those as X0, X1, and nothing in the
// snapshot capture gives us the index), a FunctionType, an unresolved ref
// -- makes the whole list unavailable and the caller keeps the bare class
// name. A partially-rendered argument list would be a name that looks
// precise and is not, which is the failure mode TTS naming is already
// switched off for on 2.10-2.15.
func typeArgsString(
	t *cluster.TypeInfo,
	typeByRef map[int]*cluster.TypeInfo,
	taByRef map[int]*cluster.TypeArgumentsInfo,
	nameOfClass func(int32) string,
	depth int,
) (string, bool) {
	// Generic types nest (List<Map<String, int>>), but a cycle in the
	// captured refs would not terminate.
	if depth > 4 || t == nil || t.ArgumentsRef <= 0 {
		return "", false
	}
	return typeArgsListString(taByRef[t.ArgumentsRef], typeByRef, taByRef, nameOfClass, depth)
}

// typeArgsListString renders a TypeArguments object as "<A, B>".
//
// Split out of typeArgsString so the same rendering serves a TypeArguments
// object reached directly -- which is how the object pool holds them. Several
// hundred pool slots per binary are a bare TypeArguments, and they used to
// render as the placeholder `<TypeArguments>` while this exact function could
// have named 82% of them.
//
// The all-or-nothing rule is typeArgsString's and is the point of sharing the
// code rather than copying it: one unresolvable element makes the whole list
// unavailable, because a partially-rendered argument list is a name that looks
// precise and is not.
func typeArgsListString(
	ta *cluster.TypeArgumentsInfo,
	typeByRef map[int]*cluster.TypeInfo,
	taByRef map[int]*cluster.TypeArgumentsInfo,
	nameOfClass func(int32) string,
	depth int,
) (string, bool) {
	if depth > 4 || ta == nil || ta.Length == 0 || len(ta.TypeRefs) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(ta.TypeRefs))
	for _, ref := range ta.TypeRefs {
		at, ok := typeByRef[ref]
		if !ok {
			return "", false
		}
		an := nameOfClass(at.ClassID)
		if an == "" {
			return "", false
		}
		if nested, ok := typeArgsString(at, typeByRef, taByRef, nameOfClass, depth+1); ok {
			an += nested
		}
		parts = append(parts, an)
	}
	return "<" + strings.Join(parts, ", ") + ">", true
}

// Indirect calls that invoke a type-testing stub.
//
// dart-lang/sdk, verified at tag 3.12.2,
// runtime/vm/compiler/backend/flow_graph_compiler_x64.cc:
//
//	void FlowGraphCompiler::GenerateIndirectTTSCall(Assembler* assembler,
//	                                                Register reg_to_call,
//	                                                intptr_t sub_type_cache_index) {
//	  __ LoadWordFromPoolIndex(TypeTestABI::kSubtypeTestCacheReg,
//	                           sub_type_cache_index);
//	  __ Call(compiler::FieldAddress(
//	      reg_to_call,
//	      compiler::target::AbstractType::type_test_stub_entry_point_offset()));
//	}
//
// `reg_to_call` holds the AbstractType, so the callee is that type's testing
// stub -- the same stub named in typeteststubs.go.
//
// On the 3.12.2 x86_64 sample every one of the 1128 `CALL [reg+disp]` sites
// uses the SAME displacement, 0x7, because both shapes that reach an entry
// point through a field are at offset 8 with the heap tag subtracted:
// Code::entry_point_offset and AbstractType::type_test_stub_entry_point_offset.
// The displacement therefore says nothing about which of the two it is; only
// what the register holds does. Of those 1128:
//
//	405  the register came from a pool <vm:Code>   -- a VM stub, still unnamed
//	111  the register came from a pool Type        -- resolved here
//	491  the register came from an object field    -- a runtime type, so there
//	                                                  is no static answer
//	121  no provenance recovered
//
// Only the 111 are resolvable without inventing anything, and this handles
// exactly those.

// viaPoolIndex matches the provenance annotation the disassembler attaches to
// a register loaded from the object pool: "pp[123]" or "pp[123] <Type>".
var viaPoolIndex = regexp.MustCompile(`(?i)^pp\[(\d+)\]`)

// PoolIndexFromVia extracts only the pool index from a provenance annotation.
// The display suffix is intentionally ignored: it is human-readable context,
// not proof that the slot contains a callable object.
func PoolIndexFromVia(via string) (int, bool) {
	m := viaPoolIndex.FindStringSubmatch(via)
	if m == nil {
		return 0, false
	}
	idx, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return idx, true
}

// PoolCallTarget resolves PP provenance only through an independently-built
// pool-index -> exact callable map. It never promotes the display text after
// "PP[n]" into a callee identity.
func PoolCallTarget(via string, byPoolIndex map[int]string) string {
	if len(byPoolIndex) == 0 {
		return ""
	}
	idx, ok := PoolIndexFromVia(via)
	if !ok {
		return ""
	}
	return byPoolIndex[idx]
}

// BuildTTSCallTargets maps an object-pool INDEX to the type-testing stub name
// for the type in that slot, for slots that hold a Type at all. Returns nil
// when no type-testing stub names are available, so callers resolve nothing
// rather than guessing.
func BuildTTSCallTargets(pool []cluster.PoolEntry, pl *PoolLookups) map[int]string {
	if pl == nil || len(pl.TypeTestingStubNames) == 0 {
		return nil
	}
	out := make(map[int]string)
	for _, pe := range pool {
		if pe.Kind != cluster.PoolTagged {
			continue
		}
		if name := pl.TypeTestingStubNames[pe.RefID]; name != "" {
			out[pe.Index] = name
		}
	}
	return out
}

// TtsCallTarget returns the type-testing stub a call site invokes, given the
// provenance annotation of the called register, or "" when the site is not
// one of these.
func TtsCallTarget(via string, byPoolIndex map[int]string) string {
	return PoolCallTarget(via, byPoolIndex)
}
