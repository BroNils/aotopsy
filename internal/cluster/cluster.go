// Package cluster parses Dart AOT clustered snapshot data to recover
// object references, string values, function names, and code mappings.
package cluster

import (
	"fmt"
	"os"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

var debugAlloc = os.Getenv("DEFLUTTER_DEBUG_ALLOC") != ""

// Header holds the clustered snapshot section header fields.
type Header struct {
	NumBaseObjects             int64
	NumObjects                 int64
	NumCanonicalClusters       int64 // v2.12-2.13 only (SplitCanonical); 0 otherwise
	NumClusters                int64
	InitialFieldTableLen       int64 // v2.x only; 0 for v3.x
	InstructionsTableLen       int64
	InstructionTableDataOffset int64
}

// ClusterMeta describes one cluster read from the alloc section.
type ClusterMeta struct {
	Index       int
	CID         int
	IsCanonical bool
	IsImmutable bool
	Count       int64 // number of objects allocated
	StartRef    int   // first ref index assigned during alloc
	StopRef     int   // one past last ref index
	StartOffset int   // byte offset where this cluster's tag was read
	EndOffset   int   // byte offset after this cluster's alloc data

	// Instance-specific: set only for AllocInstance clusters.
	// next_field_offset_in_words from alloc; used by fill parser
	// to determine how many pointer fields each instance has.
	NextFieldOffsetInWords int32
	// instance_size_in_words from the same alloc record. Keeping both values is
	// necessary to validate next_field_offset before it drives retained field
	// allocation and byte-offset arithmetic in the fill parser.
	InstanceSizeInWords int32

	// Code-specific: main (non-deferred) count from alloc.
	// In fill, main codes read ReadUnsigned(payload_info) + refs,
	// deferred codes read only refs.
	MainCount int64

	// Code-specific: set of discarded code indices (DiscardedBit set in state_bits).
	// v2.14+: discarded codes in fill skip all refs; only ReadInstructions is called.
	DiscardedCodes map[int64]bool

	// Per-object lengths from alloc, for variable-length fill clusters.
	// Set for Array, WeakArray, Context, TypeArguments, ExceptionHandlers,
	// TypedData, ObjectPool, ContextScope, Record.
	Lengths []int64

	// Class-specific: predefined class CIDs from alloc phase.
	PredefCIDs []int64
}

// ParsedString holds a recovered string value and its ref index.
type ParsedString struct {
	RefID     int
	Value     string
	IsOneByte bool
}

// CodeEntry holds a Code object's ref, owner ref, and instruction metadata.
type CodeEntry struct {
	RefID                int
	OwnerRef             int   // ref ID of the owning Function/Closure/FfiTrampolineData
	ClusterIndex         int   // implicit instructions_index_ (main codes only; -1 for deferred)
	PayloadInfo          int64 // raw payload_info from fill (0 for deferred)
	TextOffset           int64 // text_offset_delta from fill (v2.10-v2.15 only; 0 otherwise)
	ExceptionHandlersRef int   // ref ID of ExceptionHandlers object (ref index 1); -1 if not captured
	PcDescriptorsRef     int   // ref ID of PcDescriptors object (ref index 2); -1 if not captured
	// CodeSourceMapRef and InlinedFuncsRef are refs, but the serializer writes
	// them as NULL when the binary was built with dwarf stack traces:
	//
	//	if (FLAG_precompiled_mode && FLAG_dwarf_stack_traces_mode) {
	//	  WriteFieldValue(inlined_id_to_function_, Array::null());
	//	  WriteFieldValue(code_source_map_, CodeSourceMap::null());
	//	}
	//	                        -- app_snapshot.cc:2911-2913 @3.13.0
	//
	// The ref count does not change, so parsing is unaffected; the objects
	// simply are not there. Measured on the corpus: every sample carries
	// thousands of CodeSourceMaps except the obfuscated production one, which
	// carries zero. Inline attribution is therefore unavailable on exactly
	// the binaries built that way, and that is a property of the input, not
	// a parse failure.
	CodeSourceMapRef int // ref ID of CodeSourceMap object (ref index 5 in 3.x AOT, ref index 6 in 2.10-2.15 AOT); -1 if not captured
	InlinedFuncsRef  int // ref ID of inlined_id_to_function Array (ref index 4 in 3.x AOT, ref index 5 in 2.10-2.15 AOT); -1 if not captured

	// CompressedStackMapsRef is the ref ID of the CompressedStackMaps object.
	//
	// Written in AOT only up to 2.15.0. From 2.16.0 the serializer guards it
	// with `if (s->kind() == Snapshot::kFullJIT)`, so an AOT snapshot has no
	// such ref at all and the Code cluster writes one fewer ref:
	//
	//	2.10.0-2.14.0  clustered_snapshot.cc  InCurrentLoadingUnit[OrRoot](...)
	//	2.15.0         app_snapshot.cc        InCurrentLoadingUnitOrRoot(...)
	//	2.16.0+        app_snapshot.cc        kind() == kFullJIT
	//
	// That boundary is carried by CodeNumRefs (7 for 2.10-2.15, absent after),
	// not by a version comparison here -- fill_code.go gates on numRefs == 7.
	// Saying "2.x" would be wrong: 2.16.0-2.19.0 are 2.x and do not have it.
	// Confirmed on the corpus: 3611 CompressedStackMaps on dart-2.12.0-arm64,
	// zero on every 3.x sample.
	//
	// -1 if not captured or not present in this version's AOT format.
	CompressedStackMapsRef int
}

// PoolEntryKind distinguishes ObjectPool entry types.
type PoolEntryKind uint8

const (
	PoolTagged    PoolEntryKind = iota // tagged object ref
	PoolImmediate                      // raw int64
	PoolNative                         // native function (no snapshot data)
	PoolEmpty                          // non-snapshotable (v3.x behavior != 0)
)

// ObjectPoolBuilderEntry::SnapshotBehavior values (SDK @3.9.2
// runtime/vm/compiler/assembler/object_pool_builder.h:29-50, Dart 3.3+).
const (
	PoolSnapshotable              uint8 = 0
	PoolNotSnapshotable           uint8 = 1
	PoolResetToBootstrapNative    uint8 = 2
	PoolResetToSwitchableCallMiss uint8 = 3
	PoolSetToZero                 uint8 = 4
)

// PoolEntry is one entry in the isolate ObjectPool.
type PoolEntry struct {
	Index            int
	Kind             PoolEntryKind
	SnapshotBehavior uint8 // valid for v3.3+ non-snapshotable entries and 2.10..2.14 native wrappers
	RefID            int   // valid when Kind == PoolTagged
	Imm              int64 // valid when Kind == PoolImmediate
}

// TypedDataPayload stores a bounded raw little-endian payload extracted from a
// TypedData or ExternalTypedData cluster object.
type TypedDataPayload struct {
	RefID       int
	CID         int
	ElementSize int
	Length      int
	External    bool
	Data        []byte
	// Omitted marks a payload over the per-object (256 KB) or per-snapshot
	// (32 MB) capture cap: the object exists, its bytes were not read, and
	// Data is nil.
	Omitted bool
}

// Result holds all parsed cluster data.
type Result struct {
	Header      Header
	Clusters    []ClusterMeta
	Strings     []ParsedString
	Named       []NamedObject    // named objects extracted from fill (Function, Class, Library, etc.)
	FuncTypes   []FuncTypeInfo   // FunctionType parameter counts extracted from fill
	Classes     []ClassInfo      // class layout data extracted from fill
	Types       []TypeInfo       // Type objects' resolved type_class_id, extracted from fill (v3.x only)
	RecordTypes []RecordTypeInfo // RecordType shape/field vector/nullability needed for exact TTS names
	Fields      []FieldInfo      // field layout data extracted from fill
	Codes       []CodeEntry      // Code objects with owner refs, extracted from fill
	Arrays      []ArrayInfo      // Array/ImmutableArray elements, extracted from fill
	Pool        []PoolEntry      // ObjectPool entries extracted from fill
	// Int32Arrays maps a TypedDataInt32Array's ref to its raw little-endian
	// payload. These are captured because one of them is a switch's jump
	// table: IndirectGotoInstr keeps its targets in `const TypedData& offsets_`
	// of kTypedDataInt32ArrayCid, one int32 per case, each the byte offset
	// from the Code's entry to that case's block. See readFillTypedData.
	Int32Arrays map[int][]byte
	// TypedDataByRef captures bounded raw payloads for ALL TypedData and
	// ExternalTypedData objects in the snapshot (Uint8List, Int32List,
	// Float64List, etc.) for embedded constant-table decoding and `constants`.
	TypedDataByRef map[int]TypedDataPayload
	MintValues     map[int]int64 // Mint/Smi ref→int64 value from alloc phase
	// DoubleValues are the doubles by ref. ReadFill keeps them only when the
	// caller has made the map before; the product reads none.
	DoubleValues map[int]float64
	FillStart    int // byte offset where the fill section begins
	FillEnd      int // byte offset right after the last cluster's fill data (set by ReadFill; 0 if not run). See ParseDispatchTable.
	// AllocComplete is set only when every declared cluster's alloc record was
	// consumed successfully and the final reference count agrees with the
	// snapshot header's num_objects. Best-effort ScanClusters may return a
	// partial Result with diagnostics, but semantic consumers must not treat the
	// current stream position as FillStart in that case.
	AllocComplete bool

	// ObjectStoreRefs holds the isolate roots section's ObjectStore field
	// refs, in serialized order -- ObjectStore::from() through
	// to_snapshot(kFullAOT), the same range ObjectStoreAOTFieldCount counts.
	// Set by ReadObjectStoreRefs (which LoadContext calls early, so the
	// names are available when symbol names are built) and by
	// ParseDispatchTable, which reads the same prefix on its way to the
	// dispatch table. Nil when neither ran.
	//
	// Index i is the i-th field of that range, so a per-version list of
	// field NAMES turns these into named objects. The 89 `RW(Code, *_stub)`
	// entries are the only place an isolate stub's name exists in the
	// snapshot: their Code objects carry a null owner.
	ObjectStoreRefs []int
	// RootsPrefixRefs holds the RootsPrefixRefCount refs read before the
	// ObjectStore fields (3.13.0+: the Roots struct, see
	// snapshot.VersionProfile.RootsPrefixRefCount), set together with
	// ObjectStoreRefs. Its stub-handle segment names the VM stubs
	// (naming.BuildRootStubSymbols).
	RootsPrefixRefs []int
	Diags           []dartfmt.Diag

	// RODataStringsUnreadable counts RO-data string objects whose header or
	// payload lies outside the data image (or whose length is invalid); they
	// are missing from Strings or present with an empty Value.
	RODataStringsUnreadable int

	// unboxedByClassID memoizes classUnboxedBitmaps' index.
	unboxedByClassID map[int32]uint64

	// Captured object data (previously skipped):
	Instances         []InstanceInfo         // Instance field values
	Contexts          []ContextInfo          // Context captured variables (empty in AOT — runtime-allocated)
	TypeArguments     []TypeArgumentsInfo    // TypeArguments type refs
	ExceptionHandlers []ExceptionHandlerInfo // Exception handler tables
	ICData            []ICDataInfo           // ICData call-site→class→target mappings (empty in AOT — JIT-only)
	CallSites         []CallSiteInfo         // UnlinkedCall / MegamorphicCache objects (call-site pool entries)
	Scripts           []ScriptInfo           // Script URLs + line/col metadata
	LoadingUnits      []LoadingUnitInfo      // Loading unit / deferred library metadata

	// ClosureData: alternative to Context for closure resolution in AOT.
	// ClosureData objects ARE serialized in AOT (unlike Context objects).
	// Each ClosureData has parent_function and closure refs, enabling
	// closure → parent function mapping without runtime Context data.
	ClosureData []ClosureDataInfo

	// PcDescriptors holds decoded PcDescriptors streams, keyed by ref ID via
	// PcDescriptorsInfo.RefID and reached from CodeEntry.PcDescriptorsRef.
	// Their try_index values are the only source for try/catch region extents.
	PcDescriptors []PcDescriptorsInfo

	// CodeSourceMaps holds decoded CodeSourceMap streams, reached from
	// CodeEntry.CodeSourceMapRef. Gives PC -> inlined-function stack and raw
	// token position; see CodeSourceMapInfo for why that is not file:line.
	CodeSourceMaps []CodeSourceMapInfo

	// CompressedStackMaps holds raw CompressedStackMaps payloads (not decoded
	// yet — no consumer exists). Captured for completeness so future
	// decompilation quality improvements can access which registers are live
	// at safepoints without re-parsing the snapshot.
	CompressedStackMaps []CompressedStackMapsInfo

	// TypeParameters holds TypeParameters objects: a function's or class's own
	// generic parameter declarations. Consumed via FuncTypeInfo.TypeParamsRefID
	// to reconstruct `<T>` in decompiler signatures (gap §2.3).
	TypeParameters []TypeParametersInfo

	// Closures holds Closure objects' function refs, enabling closure
	// dispatch BLR resolution. Each Closure's function ref (index 3 in
	// ReadFromTo) points to the Function the closure wraps.
	Closures []ClosureInfo

	// FfiTrampolines holds decoded FfiTrampolineData metadata: C function
	// signatures, Dart signature types, callback targets, and callback IDs.
	FfiTrampolines []FfiTrampolineInfo
}

// ScanClusters reads the clustered snapshot header and cluster tags from
// snapshot data. clusterStart is the offset within data where the clustered
// section begins (after the snapshot header's null-terminated features string).
// A concrete supported profile is mandatory: a coarse header/tag family is not
// enough to choose CIDs, alloc/fill layouts or roots. isVM indicates whether
// this is the VM snapshot (affects canonical set handling for strings).
func ScanClusters(data []byte, clusterStart int, profile *snapshot.VersionProfile, isVM bool, opts dartfmt.Options) (*Result, error) {
	if clusterStart < 0 || clusterStart >= len(data) {
		return nil, fmt.Errorf("cluster: start offset %d beyond data length %d", clusterStart, len(data))
	}
	if !snapshot.IsExactSupportedProfile(profile) {
		return nil, fmt.Errorf("cluster: exact supported snapshot profile required")
	}

	s, err := dartfmt.NewStreamAt(data, clusterStart)
	if err != nil {
		return nil, fmt.Errorf("cluster: stream start: %w", err)
	}
	maxSteps := opts.EffectiveMaxSteps()

	var diags dartfmt.Diags
	result := &Result{}

	// Read header values (count depends on version).
	// Header counts use WriteUnsigned in all versions (even 2.10/2.13).
	result.Header.NumBaseObjects, err = s.ReadUnsigned()
	if err != nil {
		return nil, fmt.Errorf("cluster header: num_base_objects: %w", err)
	}
	result.Header.NumObjects, err = s.ReadUnsigned()
	if err != nil {
		return nil, fmt.Errorf("cluster header: num_objects: %w", err)
	}
	if result.Header.NumObjects < 0 {
		return nil, fmt.Errorf("cluster: negative num_objects %d", result.Header.NumObjects)
	}
	if result.Header.NumObjects < result.Header.NumBaseObjects {
		return nil, fmt.Errorf("cluster: num_objects %d is smaller than num_base_objects %d", result.Header.NumObjects, result.Header.NumBaseObjects)
	}
	// Header field evolution:
	//   2.10      (HF=4): base, objects, clusters, field_table_len
	//   2.12-2.13 (HF=5, SplitCanonical): base, objects, canonical_clusters, clusters, field_table_len
	//   2.14-2.16 (HF=5): base, objects, clusters, field_table_len, instr_table_len
	//   2.17      (HF=6): base, objects, clusters, field_table_len, instr_table_len, instr_table_rodata
	//   2.18+     (HF=5): base, objects, clusters, instr_table_len, instr_table_rodata
	if profile.SplitCanonical {
		// v2.12-2.13: field 3 = num_canonical_clusters, field 4 = num_clusters
		result.Header.NumCanonicalClusters, err = s.ReadUnsigned()
		if err != nil {
			return nil, fmt.Errorf("cluster header: num_canonical_clusters: %w", err)
		}
		result.Header.NumClusters, err = s.ReadUnsigned()
		if err != nil {
			return nil, fmt.Errorf("cluster header: num_clusters: %w", err)
		}
	} else {
		result.Header.NumClusters, err = s.ReadUnsigned()
		if err != nil {
			return nil, fmt.Errorf("cluster header: num_clusters: %w", err)
		}
	}
	if profile.FillRefUnsigned {
		result.Header.InitialFieldTableLen, err = s.ReadUnsigned()
		if err != nil {
			return nil, fmt.Errorf("cluster header: initial_field_table_len: %w", err)
		}
	}
	if profile.HeaderFields >= 5 && !profile.SplitCanonical {
		result.Header.InstructionsTableLen, err = s.ReadUnsigned()
		if err != nil {
			return nil, fmt.Errorf("cluster header: instructions_table_len: %w", err)
		}
	}
	if (profile.HeaderFields >= 6 || !profile.FillRefUnsigned) && !profile.SplitCanonical && !profile.PreCanonicalSplit {
		result.Header.InstructionTableDataOffset, err = s.ReadUnsigned()
		if err != nil {
			return nil, fmt.Errorf("cluster header: instruction_table_data_offset: %w", err)
		}
	}

	// Total clusters = canonical + non-canonical for split format. These values
	// come directly from the snapshot, so validate them before summing or
	// converting to int. An overflowing int64 sum used to wrap negative, bypass
	// maxSteps, and reach make(..., cap=negative) below.
	canonicalClusters := result.Header.NumCanonicalClusters
	nonCanonicalClusters := result.Header.NumClusters
	if canonicalClusters < 0 || nonCanonicalClusters < 0 {
		return nil, fmt.Errorf("cluster: negative cluster count canonical=%d noncanonical=%d", canonicalClusters, nonCanonicalClusters)
	}
	if canonicalClusters > int64(maxSteps) || nonCanonicalClusters > int64(maxSteps) ||
		canonicalClusters > int64(maxSteps)-nonCanonicalClusters {
		return nil, fmt.Errorf("cluster: total cluster count canonical=%d noncanonical=%d exceeds max_steps %d", canonicalClusters, nonCanonicalClusters, maxSteps)
	}
	nc64 := canonicalClusters + nonCanonicalClusters
	nc := int(nc64)

	maxInt := int64(^uint(0) >> 1)
	if result.Header.NumBaseObjects < 0 || result.Header.NumBaseObjects >= maxInt {
		return nil, fmt.Errorf("cluster: num_base_objects %d cannot fit reference index", result.Header.NumBaseObjects)
	}
	if debugAlloc {
		fmt.Fprintf(os.Stderr, "HEADER: base=%d objs=%d canonical=%d clusters=%d nc=%d field_table=%d instr_table=%d instr_offset=%d\n",
			result.Header.NumBaseObjects, result.Header.NumObjects,
			result.Header.NumCanonicalClusters, result.Header.NumClusters, nc,
			result.Header.InitialFieldTableLen, result.Header.InstructionsTableLen,
			result.Header.InstructionTableDataOffset)
	}

	// Read cluster tags from alloc section.
	// Do not reserve the attacker-declared count up front. Valid snapshots grow
	// this slice normally; malformed snapshots with a huge count must not turn a
	// tiny file into a gigabyte-scale allocation before the first tag is read.
	result.Clusters = make([]ClusterMeta, 0, initialCaptureCap(nc64, s.Remaining()))
	ct := profile.CIDs
	nextRef := int(result.Header.NumBaseObjects) + 1
	allocFailed := false
	var captureBytes int64
	for i := 0; i < nc; i++ {
		tagPos := s.Position()

		var cid int
		var canonical, immutable bool

		var tagErr error
		switch profile.Tags {
		case snapshot.TagStyleCidShift1:
			// v2.14+ / early v3.x: Read<uint64_t>((cid << 1) | canonical).
			cidAndCanonical, err := s.ReadTagged64()
			if err != nil {
				tagErr = err
				break
			}
			cid, canonical = DecodeTagsOld(cidAndCanonical)
		case snapshot.TagStyleObjectHeader:
			// v3.4.3+: Read<uint32_t>(ClassIdTag | CanonicalBit | ImmutableBit).
			tags, err := s.ReadTagged32()
			if err != nil {
				tagErr = err
				break
			}
			cid, canonical, immutable = DecodeTags(tags, profile.DartVersion)
		case snapshot.TagStyleCidInt32:
			// v2.10-2.13: Read<int32_t>(cid). Signed VLE (endMarker=192), value = CID directly.
			// Canonical determined by cluster loop position (first NumCanonicalClusters are canonical).
			rawCid, err := s.ReadTagged32()
			if err != nil {
				tagErr = err
				break
			}
			cid = int(int32(rawCid))
			// In split-canonical format, clusters before NumCanonicalClusters are canonical.
			if profile.SplitCanonical {
				canonical = i < int(result.Header.NumCanonicalClusters)
			}
		}
		if tagErr != nil {
			if opts.Mode == dartfmt.ModeStrict {
				return nil, fmt.Errorf("cluster %d/%d tags at 0x%x: %w", i, nc, tagPos, tagErr)
			}
			diags.Addf(uint64(tagPos), dartfmt.DiagTruncated,
				"cluster %d/%d: tags: %v", i, nc, tagErr)
			allocFailed = true
			break
		}

		cm := ClusterMeta{
			Index:       i,
			CID:         cid,
			IsCanonical: canonical,
			IsImmutable: immutable,
			StartRef:    nextRef,
			StartOffset: tagPos,
		}

		// Skip alloc data for this cluster using version-aware CID dispatch.
		// Mint clusters are handled separately to capture ref→value mapping.
		allocPos := s.Position()
		var count int64
		var mintVals []int64
		var err error
		if ClassifyAlloc(cid, ct) == AllocMint {
			count, mintVals, err = readMintAlloc(s, profile.PreCanonicalSplit, maxSteps)
		} else {
			count, err = skipAllocV(s, &cm, canonical, ct, isVM, profile, maxSteps)
		}
		if len(mintVals) > 0 && (err == nil || opts.Mode != dartfmt.ModeStrict) {
			if result.MintValues == nil {
				result.MintValues = make(map[int]int64, len(mintVals))
			}
			for j, v := range mintVals {
				result.MintValues[nextRef+j] = v
			}
		}
		if opts.MaxBytes > 0 {
			captureBytes += int64(len(cm.Lengths))*8 + int64(len(cm.PredefCIDs))*8 + int64(len(mintVals))*24
			if captureBytes > int64(opts.MaxBytes) {
				return nil, fmt.Errorf("cluster %d (CID %d): alloc capture %d bytes exceeds max_bytes %d", i, cid, captureBytes, opts.MaxBytes)
			}
		}
		if err != nil {
			name := CidNameV(cid, ct)
			if name == "" {
				name = fmt.Sprintf("CID_%d", cid)
			}
			if debugAlloc {
				ak := ClassifyAlloc(cid, ct)
				fmt.Fprintf(os.Stderr, "ALLOC[%3d] CID=%-4d %-24s kind=%-2d count=%-6d pos=0x%06x ERR: %v\n",
					i, cid, name, ak, count, s.Position(), err)
			}
			if opts.Mode == dartfmt.ModeStrict {
				return nil, fmt.Errorf("cluster %d (CID %d %s) alloc skip at 0x%x: %w", i, cid, name, allocPos, err)
			}
			diags.Addf(uint64(allocPos), dartfmt.DiagTruncated,
				"cluster %d (CID %d %s): alloc skip: %v", i, cid, name, err)
			allocFailed = true
			cm.EndOffset = s.Position()
			if count < 0 || count > maxInt-int64(nextRef) {
				return nil, fmt.Errorf("cluster %d (CID %d): object count %d overflows reference index %d", i, cid, count, nextRef)
			}
			cm.StopRef = nextRef + int(count)
			result.Clusters = append(result.Clusters, cm)
			break
		}
		if count < 0 || count > maxInt-int64(nextRef) {
			return nil, fmt.Errorf("cluster %d (CID %d): object count %d overflows reference index %d", i, cid, count, nextRef)
		}
		cm.Count = count
		cm.StopRef = nextRef + int(count)
		cm.EndOffset = s.Position()
		nextRef = cm.StopRef
		result.Clusters = append(result.Clusters, cm)

		if debugAlloc {
			name := CidNameV(cid, ct)
			if name == "" {
				name = fmt.Sprintf("CID_%d", cid)
			}
			ak := ClassifyAlloc(cid, ct)
			fmt.Fprintf(os.Stderr, "ALLOC[%3d] CID=%-4d %-24s kind=%-2d count=%-6d tag=0x%06x end=0x%06x refs=%d-%d\n",
				i, cid, name, ak, count, cm.StartOffset, cm.EndOffset, cm.StartRef, cm.StopRef)
		}
	}

	result.FillStart = s.Position()
	if !allocFailed && len(result.Clusters) == nc {
		gotObjects := int64(nextRef - 1)
		if gotObjects != result.Header.NumObjects {
			return result, fmt.Errorf("cluster: allocated reference count %d disagrees with header num_objects %d", gotObjects, result.Header.NumObjects)
		}
		result.AllocComplete = true
	}
	if debugAlloc {
		fmt.Fprintf(os.Stderr, "ALLOC: nc=%d, FillStart=0x%06x totalRefs=%d expectedObjs=%d deficit=%d\n",
			nc, result.FillStart, nextRef-1, result.Header.NumObjects, result.Header.NumObjects-int64(nextRef-1))
	}
	result.Diags = diags.Items()
	return result, nil
}

// FindClusterDataStart moved to snapshot.FindClusterDataStart: it parses
// the snapshot header, and keeping a second copy here meant a correction
// to the header layout had to land in two packages.
