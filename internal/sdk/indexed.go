package sdk

import "aotopsy/internal/snapshot"

// IndexedLayout holds the 64-bit AOT object-header / payload byte offsets used
// by Dart's LoadIndexedInstr / StoreIndexedInstr (ElementAddressForRegIndex /
// ElementAddressForIntIndex -> target::Instance::DataOffsetFor(cid) in
// runtime/vm/compiler/runtime_api.cc).
//
// ARM64 and x86_64 share identical 64-bit layouts across Dart 2.10.0..3.13.0.
type IndexedLayout struct {
	ArrayDataOff         int64 // Array::data_offset() (24 uncompressed & 2.13 compressed; 16 compressed >= 2.14)
	ArrayLengthOff       int64 // Array::length_offset() (16 uncompressed & 2.13 compressed; 12 compressed >= 2.14)
	ArrayElemSize        int64 // Array::kBytesPerElement (8 uncompressed & 2.13 compressed; 4 compressed >= 2.14)
	OneByteStringDataOff int64 // OneByteString::data_offset() (16)
	TwoByteStringDataOff int64 // TwoByteString::data_offset() (16)
	TypedDataPayloadOff  int64 // TypedData::payload_offset() (24)
}

// IndexedObjectLayout returns the 64-bit AOT indexed-container byte offsets
// for dartVersion and compressed pointer mode. Returns (_, false) for
// unsupported versions. Verified across all 23 supported Dart versions
// (2.10.0..3.13.0) in TestIndexedLayoutMatchSDK.
func IndexedObjectLayout(dartVersion string, compressed bool) (IndexedLayout, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return IndexedLayout{}, false
	}
	// Dart 2.13.0 had DART_COMPRESSED_POINTERS in headers but Array elements
	// were still 8-byte uncompressed words (data_offset=24, length_offset=16)
	// until Dart 2.14.0 (data_offset=16, length_offset=12, elem_size=4).
	if compressed && snapshot.VersionAtLeast(dartVersion, "2.14.0") {
		return IndexedLayout{
			ArrayDataOff:         16,
			ArrayLengthOff:       12,
			ArrayElemSize:        4,
			OneByteStringDataOff: 16,
			TwoByteStringDataOff: 16,
			TypedDataPayloadOff:  24,
		}, true
	}
	return IndexedLayout{
		ArrayDataOff:         24,
		ArrayLengthOff:       16,
		ArrayElemSize:        8,
		OneByteStringDataOff: 16,
		TwoByteStringDataOff: 16,
		TypedDataPayloadOff:  24,
	}, true
}

// ArrayElementIndex maps an untagged byte offset (raw disp + 1) on a proven
// Array object to its 0-based element index, or (0, false) if outside the
// element payload or misaligned.
func (l IndexedLayout) ArrayElementIndex(byteOff int64) (int, bool) {
	if l.ArrayElemSize <= 0 || byteOff < l.ArrayDataOff {
		return 0, false
	}
	delta := byteOff - l.ArrayDataOff
	if delta%l.ArrayElemSize != 0 {
		return 0, false
	}
	return int(delta / l.ArrayElemSize), true
}

// ValidIndexedDataDisp reports whether a tagged heap displacement
// (DataOffsetFor(cid) - kHeapObjectTag) and index left-shift amount (`shift`,
// where -1 denotes Smi-tagged 1-byte `asr #1`) match a valid Dart AOT
// LoadIndexed/StoreIndexed container layout for this version and pointer mode.
func (l IndexedLayout) ValidIndexedDataDisp(disp int64, shift int64) bool {
	if disp < 0 {
		return false
	}
	byteOff := disp + 1 // undo kHeapObjectTag
	// Array / ImmutableArray: unboxed shift = log2(elemSize), Smi-tagged shift = log2(elemSize) - 1.
	if byteOff == l.ArrayDataOff {
		if l.ArrayElemSize == 4 && (shift == 1 || shift == 2) {
			return true
		}
		if l.ArrayElemSize == 8 && (shift == 2 || shift == 3) {
			return true
		}
	}
	// OneByteString (1B/elem): unboxed shift 0, Smi-tagged shift -1.
	if byteOff == l.OneByteStringDataOff && (shift == -1 || shift == 0) {
		return true
	}
	// TwoByteString (2B/elem): unboxed shift 1, Smi-tagged shift 0.
	if byteOff == l.TwoByteStringDataOff && (shift == 0 || shift == 1) {
		return true
	}
	// TypedData (1, 2, 4, 8, or 16 bytes/elem; unboxed or Smi-tagged).
	if byteOff == l.TypedDataPayloadOff && shift >= -1 && shift <= 4 {
		return true
	}
	return false
}
