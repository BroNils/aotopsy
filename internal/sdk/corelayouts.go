package sdk

import "aotopsy/internal/snapshot"

// CoreVMField describes one deterministic field of a VM-native Untagged* class
// from runtime/vm/raw_object.h and runtime/vm/compiler/runtime_offsets_extracted.h.
type CoreVMField struct {
	Name     string
	FieldCID int // >0 when the loaded field value has a fixed VM target CID
}

// CoreVMLayout holds the 64-bit AOT byte offsets (untagged, i.e. raw disp + 1)
// of core VM-native Untagged* classes for a specific Dart version and pointer
// compression mode. Every offset here is drift-gated against all 23 supported
// SDKs (2.10.0..3.13.0) in TestCoreVMLayoutsMatchSDK.
//
// Unused / absent fields in a given Dart version are -1.
type CoreVMLayout struct {
	ArrayTypeArgsOff int64
	ArrayLengthOff   int64
	ArrayDataOff     int64

	GrowableTypeArgsOff int64
	GrowableLengthOff   int64
	GrowableDataOff     int64

	StringLengthOff   int64
	OneByteStringData int64
	TwoByteStringData int64

	LinkedHashTypeArgsOff    int64
	LinkedHashIndexOff       int64
	LinkedHashHashMaskOff    int64
	LinkedHashDataOff        int64
	LinkedHashUsedDataOff    int64
	LinkedHashDeletedKeysOff int64

	PointerBaseDataOff        int64
	TypedDataBaseLengthOff    int64
	TypedDataViewTypedDataOff int64
	TypedDataViewOffsetOff    int64

	MintValueOff   int64
	DoubleValueOff int64

	RecordShapeOff         int64
	RecordElementsStartOff int64
	RecordFieldSize        int64

	SuspendStatePCOff            int64
	SuspendStateFuncDataOff      int64
	SuspendStateThenCallbackOff  int64
	SuspendStateErrorCallbackOff int64

	AbstractTypeTTSEntryOff int64
	AbstractTypeFlagsOff    int64
	TypeArgumentsFieldOff   int64 // Type::arguments_offset()
	TypeArgsLengthOff       int64 // TypeArguments::length_offset()
	TypeArgsHashOff         int64 // TypeArguments::hash_offset()
	TypeArgsTypesOff        int64 // TypeArguments::types_offset() (-1 on 2.10)
	TypeArgsElemSize        int64 // 4 (compressed >= 2.14) / 8 (uncompressed)

	IsolateGroupClassTableOff       int64 // IsolateGroup::class_table_offset() (2.19+)
	IsolateGroupCachedClassTableOff int64 // IsolateGroup::cached_class_table_table_offset() (2.13+)
	IsolateGroupObjectStoreOff      int64 // IsolateGroup::object_store_offset() (2.13+)
}

// CoreVMObjectLayout returns the 64-bit AOT Untagged* field offsets for
// dartVersion and compressed pointer mode. Returns (_, false) for unsupported
// versions.
// SDK @2.10.0..3.13.0 runtime/vm/compiler/runtime_offsets_extracted.h (PRODUCT AOT blocks).
func CoreVMObjectLayout(dartVersion string, compressed bool) (CoreVMLayout, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return CoreVMLayout{}, false
	}
	// Dart 2.13.0 defined DART_COMPRESSED_POINTERS in headers but did not compress
	// object fields until 2.14.0 (same boundary as ClosureObjectLayout).
	compFields := compressed && snapshot.VersionAtLeast(dartVersion, "2.14.0")

	l := CoreVMLayout{
		ArrayTypeArgsOff:                8,
		ArrayLengthOff:                  16,
		ArrayDataOff:                    24,
		GrowableTypeArgsOff:             8,
		GrowableLengthOff:               16,
		GrowableDataOff:                 24,
		StringLengthOff:                 8,
		OneByteStringData:               16,
		TwoByteStringData:               16,
		LinkedHashTypeArgsOff:           8,
		LinkedHashIndexOff:              16,
		LinkedHashHashMaskOff:           24,
		LinkedHashDataOff:               32,
		LinkedHashUsedDataOff:           40,
		LinkedHashDeletedKeysOff:        48,
		PointerBaseDataOff:              -1,
		TypedDataBaseLengthOff:          16,
		TypedDataViewTypedDataOff:       -1,
		TypedDataViewOffsetOff:          32,
		MintValueOff:                    8,
		DoubleValueOff:                  8,
		RecordShapeOff:                  -1,
		RecordElementsStartOff:          -1,
		RecordFieldSize:                 -1,
		SuspendStatePCOff:               -1,
		SuspendStateFuncDataOff:         -1,
		SuspendStateThenCallbackOff:     -1,
		SuspendStateErrorCallbackOff:    -1,
		AbstractTypeTTSEntryOff:         8,
		AbstractTypeFlagsOff:            -1,
		TypeArgumentsFieldOff:           32,
		TypeArgsLengthOff:               16,
		TypeArgsHashOff:                 -1,
		TypeArgsTypesOff:                -1,
		TypeArgsElemSize:                8,
		IsolateGroupClassTableOff:       -1,
		IsolateGroupCachedClassTableOff: -1,
		IsolateGroupObjectStoreOff:      -1,
	}

	if snapshot.VersionAtLeast(dartVersion, "2.12.0") {
		l.TypeArgsTypesOff = 40
	}

	if snapshot.VersionAtLeast(dartVersion, "2.13.0") {
		l.IsolateGroupCachedClassTableOff = 32
		l.IsolateGroupObjectStoreOff = 40
	}

	if compressed && dartVersion == "2.13.0" {
		l.TypedDataViewOffsetOff = 24
		l.TypeArgumentsFieldOff = 24
	}

	if snapshot.VersionAtLeast(dartVersion, "2.14.0") {
		// LinkedHashMap_* was unified into LinkedHashBase_* with hash_mask first,
		// index moved to the end (SDK @2.14.0 runtime/vm/raw_object.h).
		if compFields {
			l.ArrayLengthOff = 12
			l.ArrayDataOff = 16
			l.GrowableLengthOff = 12
			l.GrowableDataOff = 16
			l.LinkedHashHashMaskOff = 12
			l.LinkedHashDataOff = 16
			l.LinkedHashUsedDataOff = 20
			l.LinkedHashDeletedKeysOff = 24
			l.LinkedHashIndexOff = 28
			l.TypedDataBaseLengthOff = 20
			l.TypedDataViewOffsetOff = 28
			l.TypeArgsLengthOff = 12
			l.TypeArgumentsFieldOff = 28
			l.TypeArgsTypesOff = 24
			l.TypeArgsElemSize = 4
		} else {
			l.LinkedHashHashMaskOff = 16
			l.LinkedHashDataOff = 24
			l.LinkedHashUsedDataOff = 32
			l.LinkedHashDeletedKeysOff = 40
			l.LinkedHashIndexOff = 48
		}
	}

	if snapshot.VersionAtLeast(dartVersion, "2.15.0") {
		l.TypeArgumentsFieldOff = 24
	}

	if snapshot.VersionAtLeast(dartVersion, "2.17.6") {
		l.PointerBaseDataOff = 8
		l.TypedDataViewTypedDataOff = 24
	}

	if snapshot.VersionAtLeast(dartVersion, "2.18.0") {
		l.SuspendStatePCOff = 16
		l.SuspendStateFuncDataOff = 24
		if compFields {
			l.SuspendStateThenCallbackOff = 28
			l.SuspendStateErrorCallbackOff = 32
		} else {
			l.SuspendStateThenCallbackOff = 32
			l.SuspendStateErrorCallbackOff = 40
		}
	}

	if snapshot.VersionAtLeast(dartVersion, "2.19.0") {
		l.AbstractTypeFlagsOff = 16
		l.IsolateGroupClassTableOff = 16
		l.IsolateGroupCachedClassTableOff = 24
		l.IsolateGroupObjectStoreOff = 32
		if compFields {
			l.RecordElementsStartOff = 16
			l.RecordFieldSize = 4
		} else {
			l.TypeArgumentsFieldOff = 32
			l.RecordElementsStartOff = 24
			l.RecordFieldSize = 8
		}
	}

	if snapshot.VersionAtLeast(dartVersion, "3.0.5") {
		l.RecordElementsStartOff = 16
		if compFields {
			l.RecordShapeOff = 12
			l.RecordFieldSize = 4
			l.TypeArgsHashOff = 16
		} else {
			l.RecordShapeOff = 8
			l.RecordFieldSize = 8
			l.TypeArgsHashOff = 24
		}
	}

	if snapshot.VersionAtLeast(dartVersion, "3.1.0") {
		if compFields {
			l.TypeArgumentsFieldOff = 32
		} else {
			l.TypeArgumentsFieldOff = 40
		}
	}

	return l, true
}

// CoreVMFieldTable builds a CID -> (untagged byteOffset -> CoreVMField) map for
// all VM-native Untagged* classes present in ct. Purely CID-driven so it works
// identically on --obfuscate builds without relying on any class/field names.
func CoreVMFieldTable(dartVersion string, compressed bool, ct *snapshot.CIDTable) map[int]map[int64]CoreVMField {
	if ct == nil {
		return nil
	}
	l, ok := CoreVMObjectLayout(dartVersion, compressed)
	if !ok {
		return nil
	}
	out := make(map[int]map[int64]CoreVMField, 24)
	put := func(cid int, off int64, name string, fieldCID int) {
		if cid <= 0 || off < 0 {
			return
		}
		m := out[cid]
		if m == nil {
			m = make(map[int64]CoreVMField, 6)
			out[cid] = m
		}
		m[off] = CoreVMField{Name: name, FieldCID: fieldCID}
	}

	for _, cid := range []int{ct.Array, ct.ImmutableArray} {
		put(cid, l.ArrayTypeArgsOff, "typeArguments", ct.TypeArguments)
		put(cid, l.ArrayLengthOff, "length", 0)
	}
	// SDK @3.9.2 runtime/vm/raw_object.h:1820-1828: UntaggedWeakArray inherits
	// UntaggedObject (offset 8 is next_seen_by_gc_, NOT typeArguments).
	put(ct.WeakArray, l.ArrayLengthOff, "length", 0)

	put(ct.GrowableObjectArray, l.GrowableTypeArgsOff, "typeArguments", ct.TypeArguments)
	put(ct.GrowableObjectArray, l.GrowableLengthOff, "length", 0)
	put(ct.GrowableObjectArray, l.GrowableDataOff, "data", ct.Array)

	for _, cid := range []int{ct.String, ct.OneByteString, ct.TwoByteString} {
		put(cid, l.StringLengthOff, "length", 0)
	}

	for _, cid := range []int{ct.Map, ct.ConstMap, ct.Set, ct.ConstSet} {
		put(cid, l.LinkedHashTypeArgsOff, "typeArguments", ct.TypeArguments)
		put(cid, l.LinkedHashIndexOff, "index", 0)
		put(cid, l.LinkedHashHashMaskOff, "hashMask", 0)
		put(cid, l.LinkedHashDataOff, "data", ct.Array)
		put(cid, l.LinkedHashUsedDataOff, "usedData", 0)
		put(cid, l.LinkedHashDeletedKeysOff, "deletedKeys", 0)
	}

	// TypedDataBase / TypedData / ExternalTypedData / TypedDataView + concrete TypedData & ByteDataView CIDs.
	// SDK @3.9.2 runtime/vm/class_id.h:318-326: stride is 3 (internal, view, external)
	// or 4 (internal, view, external, unmodifiable_view); ByteDataView (and
	// UnmodifiableByteDataView when stride == 4) also inherit UntaggedTypedDataView.
	typedDataCIDs := []int{ct.TypedData, ct.ExternalTypedData, ct.TypedDataView}
	typedDataViewCIDs := []int{ct.TypedDataView}
	if ct.TypedDataInt8ArrayCid > 0 && ct.ByteDataViewCid > ct.TypedDataInt8ArrayCid && ct.TypedDataCidStride > 0 {
		for cid := ct.TypedDataInt8ArrayCid; cid < ct.ByteDataViewCid; cid++ {
			typedDataCIDs = append(typedDataCIDs, cid)
			rem := (cid - ct.TypedDataInt8ArrayCid) % ct.TypedDataCidStride
			if rem == 1 || (ct.TypedDataCidStride == 4 && rem == 3) {
				typedDataViewCIDs = append(typedDataViewCIDs, cid)
			}
		}
		typedDataCIDs = append(typedDataCIDs, ct.ByteDataViewCid)
		typedDataViewCIDs = append(typedDataViewCIDs, ct.ByteDataViewCid)
		if ct.TypedDataCidStride == 4 {
			typedDataCIDs = append(typedDataCIDs, ct.ByteDataViewCid+1)
			typedDataViewCIDs = append(typedDataViewCIDs, ct.ByteDataViewCid+1)
		}
	}
	for _, cid := range typedDataCIDs {
		put(cid, l.PointerBaseDataOff, "data", 0)
		put(cid, l.TypedDataBaseLengthOff, "length", 0)
	}
	for _, cid := range typedDataViewCIDs {
		put(cid, l.TypedDataViewTypedDataOff, "typedData", 0)
		put(cid, l.TypedDataViewOffsetOff, "offsetInBytes", 0)
	}

	put(ct.Mint, l.MintValueOff, "value", 0)
	put(ct.Double, l.DoubleValueOff, "value", 0)
	put(ct.Record, l.RecordShapeOff, "shape", 0)

	put(ct.SuspendState, l.SuspendStatePCOff, "pc", 0)
	put(ct.SuspendState, l.SuspendStateFuncDataOff, "functionData", 0)
	put(ct.SuspendState, l.SuspendStateThenCallbackOff, "thenCallback", ct.Closure)
	put(ct.SuspendState, l.SuspendStateErrorCallbackOff, "errorCallback", ct.Closure)

	for _, cid := range []int{ct.Type, ct.FunctionType, ct.RecordType, ct.TypeParameter} {
		put(cid, l.AbstractTypeTTSEntryOff, "typeTestStubEntryPoint", 0)
		put(cid, l.AbstractTypeFlagsOff, "flags", 0)
	}
	put(ct.Type, l.TypeArgumentsFieldOff, "typeArguments", ct.TypeArguments)
	put(ct.TypeArguments, l.TypeArgsLengthOff, "length", 0)
	put(ct.TypeArguments, l.TypeArgsHashOff, "hash", 0)

	if clo, okC := ClosureObjectLayout(dartVersion, compressed); okC {
		put(ct.Closure, clo.InstantiatorTAOff, "instantiatorTypeArguments", ct.TypeArguments)
		put(ct.Closure, clo.FunctionTAOff, "functionTypeArguments", ct.TypeArguments)
		put(ct.Closure, clo.DelayedTAOff, "delayedTypeArguments", ct.TypeArguments)
		put(ct.Closure, clo.FunctionOff, "function", ct.Function)
		put(ct.Closure, clo.ContextOff, "context", ct.Context)
		put(ct.Closure, clo.HashOff, "hash", 0)
		put(ct.Closure, clo.EntryPointOff, "entryPoint", 0)
		put(ct.Closure, clo.LengthAndFlagsOff, "lengthAndFlags", 0)
	}
	if ctxL, okX := ContextObjectLayout(dartVersion, compressed); okX {
		put(ct.Context, ctxL.NumVarsOff, "numVariables", 0)
		put(ct.Context, ctxL.ParentOff, "parent", ct.Context)
	}

	return out
}
