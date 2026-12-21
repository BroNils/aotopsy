package analysis

import (
	"aotopsy/internal/cluster"
	"aotopsy/internal/naming"
	"aotopsy/internal/sdk"
)

// BuildFieldTypeByClassOffset maps (ownerClassID, field byte offset) -> the
// field's declared type's class ID. This types field-load chains (`this.a.b`):
// loading field `a` of a known class yields an object whose class is `a`'s
// declared type, so the next `.b` resolves. Only populated where the type
// resolves to a concrete class; elsewhere it stays unknown (honest).
//
// A field whose declared class is in implemented (ClassIsImplemented: VM and
// isolate classes another class implements) stays untyped, since the value may
// be an implementing class.
//
// Shared by Context.ensureDecompileMaps and the cmd funcIRBuilder so both the
// pipeline and cmd decompile paths type field chains identically instead of one
// silently lacking it.
func BuildFieldTypeByClassOffset(result *cluster.Result, pl *naming.PoolLookups, compressedPtrs bool, implemented map[int]bool) map[int]map[int64]int {
	wordSize := int64(8)
	if compressedPtrs {
		wordSize = 4
	}
	classByRef := make(map[int]*cluster.ClassInfo, len(result.Classes))
	for i := range result.Classes {
		classByRef[result.Classes[i].RefID] = &result.Classes[i]
	}
	typeClassByRef := make(map[int]int32, len(result.Types))
	for i := range result.Types {
		if result.Types[i].ClassID > 0 {
			typeClassByRef[result.Types[i].RefID] = result.Types[i].ClassID
		}
	}
	out := map[int]map[int64]int{}
	owners := NewLibraryResolver(result, pl)
	for i := range result.Fields {
		f := &result.Fields[i]
		if f.HostOffset < 0 || f.TypeRefID < 0 {
			continue
		}
		// Field.host_offset_or_field_id is serialized as a reference. For an
		// instance field that ref resolves to a Smi/Mint containing the WORD
		// offset; it is not itself the byte offset. Keep this coordinate system
		// identical to BuildClassLayouts and typetrack.FieldByOwnerOffset.
		wordOff, ok := result.MintValues[int(f.HostOffset)]
		if !ok || wordOff < 0 {
			continue
		}
		tc, ok := typeClassByRef[f.TypeRefID]
		if !ok || tc <= 0 || implemented[int(tc)] {
			continue
		}
		ownerClass, ok := classByRef[owners.EffectiveClassRef(f.OwnerRefID)]
		if !ok || ownerClass.ClassID <= 0 {
			continue
		}
		ocid := int(ownerClass.ClassID)
		if out[ocid] == nil {
			out[ocid] = map[int64]int{}
		}
		out[ocid][wordOff*wordSize] = int(tc)
	}
	return out
}

// BuildBoolFieldOffsets maps (ownerClassID, field byte offset) -> true ONLY for
// instance fields whose declared type is non-nullable `dart:core.bool`
// (TypeNullabilityNonNullable). Nullable `bool?` and legacy `bool*` are
// excluded because `null` shares bit 4 == 0 with `true`.
func BuildBoolFieldOffsets(result *cluster.Result, pl *naming.PoolLookups, compressedPtrs bool, boolClassID int) map[int]map[int64]bool {
	if boolClassID <= 0 {
		return nil
	}
	wordSize := int64(8)
	if compressedPtrs {
		wordSize = 4
	}
	classByRef := make(map[int]*cluster.ClassInfo, len(result.Classes))
	for i := range result.Classes {
		classByRef[result.Classes[i].RefID] = &result.Classes[i]
	}
	nonNullBoolTypeRef := make(map[int]bool)
	for i := range result.Types {
		t := &result.Types[i]
		if int(t.ClassID) == boolClassID && t.Nullability == cluster.TypeNullabilityNonNullable {
			nonNullBoolTypeRef[t.RefID] = true
		}
	}
	if len(nonNullBoolTypeRef) == 0 {
		return nil
	}
	out := map[int]map[int64]bool{}
	owners := NewLibraryResolver(result, pl)
	for i := range result.Fields {
		f := &result.Fields[i]
		if f.HostOffset < 0 || !nonNullBoolTypeRef[f.TypeRefID] {
			continue
		}
		wordOff, ok := result.MintValues[int(f.HostOffset)]
		if !ok || wordOff < 0 {
			continue
		}
		ownerClass, ok := classByRef[owners.EffectiveClassRef(f.OwnerRefID)]
		if !ok || ownerClass.ClassID <= 0 {
			continue
		}
		ocid := int(ownerClass.ClassID)
		if out[ocid] == nil {
			out[ocid] = map[int64]bool{}
		}
		out[ocid][wordOff*wordSize] = true
	}
	return out
}

// BuildClassNameToID maps a class name to its class ID, from class layouts.
// Shared by both FuncIR-building paths so the decompiler's explicit-type
// injection (which resolves a class name to an ID) works identically.
func BuildClassNameToID(layouts []DartClassLayout) map[string]int {
	m := make(map[string]int, len(layouts))
	ambiguous := make(map[string]bool)
	for _, cl := range layouts {
		if cl.ClassName == "" || cl.ClassID <= 0 || ambiguous[cl.ClassName] {
			continue
		}
		if existing, ok := m[cl.ClassName]; ok && existing != int(cl.ClassID) {
			delete(m, cl.ClassName)
			ambiguous[cl.ClassName] = true
			continue
		}
		m[cl.ClassName] = int(cl.ClassID)
	}
	return m
}

// BuildClosureContextOffsets computes, for Dart 3.13+ variable-length Closure
// layouts (where ContextOff < 0), the exact byte offset of the context/receiver
// element (`ElementsStart + ContextIndex * ElementSize`) for each closure
// Function ref whose three UntaggedClosure::ContextIndex booleans
// (HasDelayedTypeArgumentsField, HasInstantiatorTypeArgumentsField,
// HasFunctionTypeArgumentsField) are all provable from snapshot metadata.
// Functions where any flag is uncertain (e.g. generic owner class or dropped
// signature) are omitted (fail-closed).
func BuildClosureContextOffsets(
	result *cluster.Result,
	pl *naming.PoolLookups,
	funcTypes map[int]*cluster.FuncTypeInfo,
	dartVersion string,
	compressed bool,
) map[int]int64 {
	cloLayout, ok := sdk.ClosureObjectLayout(dartVersion, compressed)
	if !ok || cloLayout.ContextOff >= 0 || cloLayout.ElementsStart < 0 || cloLayout.ElementSize <= 0 {
		return nil
	}
	classByRef := make(map[int]*cluster.ClassInfo, len(result.Classes))
	for i := range result.Classes {
		classByRef[result.Classes[i].RefID] = &result.Classes[i]
	}
	owners := NewLibraryResolver(result, pl)
	out := make(map[int]int64)
	for refID, no := range pl.RefToNamed {
		if no == nil || (no.FuncKind != cluster.FunctionKindClosure && no.FuncKind != cluster.FunctionKindImplicitClosure) {
			continue
		}
		// 1. HasDelayedTypeArgumentsField = function.IsGeneric()
		if no.SignatureRefID <= cluster.RefNull {
			continue
		}
		ft, okFT := funcTypes[no.SignatureRefID]
		if !okFT {
			continue
		}
		hasDelayed := ft.TypeParamsRefID > cluster.RefNull

		// 2. HasInstantiatorTypeArgumentsField = !function.HasInstantiatedSignature(kCurrentClass)
		// When the enclosing class has no type parameters, the signature is
		// guaranteed instantiated with respect to the class (false).
		ownerClass, okCls := classByRef[owners.EffectiveClassRef(no.OwnerRefID)]
		if !okCls || ownerClass.TypeParamsRefID > cluster.RefNull {
			continue
		}
		hasInst := false

		// 3. HasFunctionTypeArgumentsField = function.HasGenericParent()
		// = FunctionType::NumParentTypeArguments() > 0 (raw_object.h:3060,
		// object.h:3113,10043). Unlike ClosureData.parent_function (which
		// Precompiler wraps in a WeakSerializationReference under
		// --dwarf-stack-traces), packed_type_parameter_counts_ is serialized
		// unconditionally on FunctionType. Fail closed if not captured.
		hasFuncTA := false
		if no.FuncKind == cluster.FunctionKindClosure {
			if !ft.HasTypeParamCounts {
				continue
			}
			hasFuncTA = ft.NumParentTypeArguments > 0
		}

		ctxIdx := int64(0)
		if hasDelayed {
			ctxIdx++
		}
		if hasInst {
			ctxIdx++
		}
		if hasFuncTA {
			ctxIdx++
		}
		out[refID] = cloLayout.ElementsStart + ctxIdx*cloLayout.ElementSize
	}
	return out
}
