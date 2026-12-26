package facts

import (
	"slices"
	"strings"
)

// TypedData is a class of typed lists whose elements lie in the object itself.
type TypedData struct {
	Name string // Int8 for the class of an Int8List
	Size int    // of an element
	// Signed says that a load of an element extends its sign. It means nothing for elements of
	// 16 bytes.
	Signed bool
	FP     bool
	// Clamped says that an integer out of the range is stored as the nearest one in it (SDK
	// @3.13.0 sdk/lib/_internal/vm/lib/typed_data_patch.dart:2494, 5407).
	Clamped bool

	kind int // position in CLASS_LIST_TYPED_DATA
}

// typedData is CLASS_LIST_TYPED_DATA, in the order of the class ids (SDK @2.10.0
// runtime/vm/class_id.h:107-121, @3.13.0 runtime/vm/class_id.h:138-152).
var typedData = func() []TypedData {
	all := []TypedData{
		{Name: "Int8", Size: 1, Signed: true}, {Name: "Uint8", Size: 1}, {Name: "Uint8Clamped", Size: 1, Clamped: true},
		{Name: "Int16", Size: 2, Signed: true}, {Name: "Uint16", Size: 2},
		{Name: "Int32", Size: 4, Signed: true}, {Name: "Uint32", Size: 4},
		{Name: "Int64", Size: 8, Signed: true}, {Name: "Uint64", Size: 8},
		{Name: "Float32", Size: 4, Signed: true, FP: true}, {Name: "Float64", Size: 8, Signed: true, FP: true},
		{Name: "Float32x4", Size: 16, FP: true}, {Name: "Int32x4", Size: 16}, {Name: "Float64x2", Size: 16, FP: true},
	}
	for n := range all {
		all[n].kind = n
	}
	return all
}()

// TypedDataAllocatedBy is what the allocation stub of that name makes, such as
// AllocateInt8Array.
func TypedDataAllocatedBy(stub string) (TypedData, bool) {
	name, isAllocation := strings.CutPrefix(stub, "Allocate")
	name, isArray := strings.CutSuffix(name, "Array")
	n := slices.IndexFunc(typedData, func(t TypedData) bool { return t.Name == name })
	if !isAllocation || !isArray || n < 0 {
		return TypedData{}, false
	}
	return typedData[n], true
}

// TypedDataClass is the id of a class of typed lists.
func (i *Image) TypedDataClass(t TypedData) int32 {
	return int32(i.ct.TypedDataInt8ArrayCid + t.kind*i.ct.TypedDataCidStride)
}

// TypedDataOf is the class of typed lists with that id.
func (i *Image) TypedDataOf(class int32) (TypedData, bool) {
	n := slices.IndexFunc(typedData, func(t TypedData) bool { return i.TypedDataClass(t) == class })
	if n < 0 {
		return TypedData{}, false
	}
	return typedData[n], true
}

// TypedDataPointerOff is where a typed list has the raw pointer to its first element: in its
// first field (SDK @2.10.0 runtime/vm/compiler/runtime_offsets_extracted.h:5384, @3.13.0
// runtime/vm/raw_object.h:3353, 3408).
const TypedDataPointerOff = 8

// TypedDataPayload is the distance of the first element of a typed list from the start of the
// object.
func (i *Image) TypedDataPayload() int64 { return i.payload }
