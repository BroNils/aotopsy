package sdk

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// TestCoreVMLayoutsMatchSDK drift-gates every offset in CoreVMObjectLayout
// against runtime/vm/compiler/runtime_offsets_extracted.h across all 23
// supported Dart versions (2.10.0..3.13.0), both ARM64 and X64, both
// uncompressed and compressed pointer modes.
func TestCoreVMLayoutsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	reCont := regexp.MustCompile(`\\\n\s*`)
	reSplit := regexp.MustCompile(`(?m)^#if `)

	parseVal := func(block, key string) (int64, bool) {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(key) + `\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;`)
		m := re.FindStringSubmatch(block)
		if m == nil {
			return 0, false
		}
		v, err := strconv.ParseInt(m[1], 0, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}

	for _, v := range snapshot.SupportedVersions() {
		v := v
		t.Run(v, func(t *testing.T) {
			hdrSrc, err := sdktest.SDKFileAtTag("runtime/vm/compiler/runtime_offsets_extracted.h", v)
			if err != nil {
				t.Fatal(err)
			}
			flat := reCont.ReplaceAllString(hdrSrc, " ")
			parts := reSplit.Split(flat, -1)
			hasAnyAOT := strings.Contains(flat, "AOT_Closure_")

			for _, archMacro := range []string{"TARGET_ARCH_ARM64", "TARGET_ARCH_X64"} {
				var uncompBlock, compBlock string
				for _, p := range parts[1:] {
					hdr := p
					if nl := strings.IndexByte(p, '\n'); nl >= 0 {
						hdr = p[:nl]
					}
					if !strings.Contains(hdr, archMacro) || strings.Contains(hdr, "!defined(PRODUCT)") {
						continue
					}
					if hasAnyAOT && !strings.Contains(p, "AOT_Closure_") {
						continue
					}
					isComp := strings.Contains(hdr, "defined(DART_COMPRESSED_POINTERS)") &&
						!strings.Contains(hdr, "!defined(DART_COMPRESSED_POINTERS)")
					if isComp {
						compBlock = p
					} else {
						uncompBlock = p
					}
				}
				if uncompBlock == "" {
					t.Fatalf("%s@%s: missing uncompressed AOT block", archMacro, v)
				}
				checkMode := func(compressed bool, blk string) {
					l, ok := CoreVMObjectLayout(v, compressed)
					if !ok {
						t.Fatalf("CoreVMObjectLayout(%s, %v) returned !ok", v, compressed)
					}
					lookup := func(name string) (int64, bool) {
						if val, found := parseVal(blk, "AOT_"+name); found {
							return val, true
						}
						return parseVal(blk, name)
					}
					checkField := func(name string, got int64) {
						want, found := lookup(name)
						if !found {
							if got != -1 {
								t.Errorf("%s comp=%v %s: got %d, absent in SDK", archMacro, compressed, name, got)
							}
							return
						}
						if got != want {
							t.Errorf("%s comp=%v %s: got %d, SDK=%d", archMacro, compressed, name, got, want)
						}
					}
					checkField("Array_type_arguments_offset", l.ArrayTypeArgsOff)
					checkField("Array_length_offset", l.ArrayLengthOff)
					checkField("Array_data_offset", l.ArrayDataOff)
					checkField("GrowableObjectArray_type_arguments_offset", l.GrowableTypeArgsOff)
					checkField("GrowableObjectArray_length_offset", l.GrowableLengthOff)
					checkField("GrowableObjectArray_data_offset", l.GrowableDataOff)
					checkField("String_length_offset", l.StringLengthOff)
					checkField("OneByteString_data_offset", l.OneByteStringData)
					checkField("TwoByteString_data_offset", l.TwoByteStringData)

					lhPrefix := "LinkedHashBase_"
					if !snapshot.VersionAtLeast(v, "2.14.0") {
						lhPrefix = "LinkedHashMap_"
					}
					checkField(lhPrefix+"type_arguments_offset", l.LinkedHashTypeArgsOff)
					checkField(lhPrefix+"index_offset", l.LinkedHashIndexOff)
					checkField(lhPrefix+"hash_mask_offset", l.LinkedHashHashMaskOff)
					checkField(lhPrefix+"data_offset", l.LinkedHashDataOff)
					checkField(lhPrefix+"used_data_offset", l.LinkedHashUsedDataOff)
					checkField(lhPrefix+"deleted_keys_offset", l.LinkedHashDeletedKeysOff)

					checkField("PointerBase_data_offset", l.PointerBaseDataOff)
					checkField("TypedDataBase_length_offset", l.TypedDataBaseLengthOff)
					checkField("TypedDataView_typed_data_offset", l.TypedDataViewTypedDataOff)
					checkField("TypedDataView_offset_in_bytes_offset", l.TypedDataViewOffsetOff)

					checkField("Mint_value_offset", l.MintValueOff)
					checkField("Double_value_offset", l.DoubleValueOff)
					checkField("Record_shape_offset", l.RecordShapeOff)
					checkField("Record_elements_start_offset", l.RecordElementsStartOff)

					checkField("SuspendState_pc_offset", l.SuspendStatePCOff)
					checkField("SuspendState_function_data_offset", l.SuspendStateFuncDataOff)
					checkField("SuspendState_then_callback_offset", l.SuspendStateThenCallbackOff)
					checkField("SuspendState_error_callback_offset", l.SuspendStateErrorCallbackOff)

					checkField("AbstractType_type_test_stub_entry_point_offset", l.AbstractTypeTTSEntryOff)
					checkField("AbstractType_flags_offset", l.AbstractTypeFlagsOff)
					checkField("Type_arguments_offset", l.TypeArgumentsFieldOff)
					checkField("TypeArguments_length_offset", l.TypeArgsLengthOff)
					checkField("TypeArguments_hash_offset", l.TypeArgsHashOff)
					checkField("TypeArguments_types_offset", l.TypeArgsTypesOff)

					checkField("IsolateGroup_class_table_offset", l.IsolateGroupClassTableOff)
					checkField("IsolateGroup_cached_class_table_table_offset", l.IsolateGroupCachedClassTableOff)
					checkField("IsolateGroup_object_store_offset", l.IsolateGroupObjectStoreOff)
				}
				checkMode(false, uncompBlock)
				if compBlock != "" {
					checkMode(true, compBlock)
				}
			}
		})
	}
}

func TestCoreVMFieldTableWeakArrayAndTypedDataViews(t *testing.T) {
	ct := &snapshot.CIDTable{
		Array:                 80,
		ImmutableArray:        81,
		WeakArray:             82,
		TypeArguments:         19,
		TypedData:             100,
		ExternalTypedData:     101,
		TypedDataView:         102,
		TypedDataInt8ArrayCid: 110,
		ByteDataViewCid:       118,
		TypedDataCidStride:    4,
	}
	tbl := CoreVMFieldTable("3.9.2", true, ct)
	l, ok := CoreVMObjectLayout("3.9.2", true)
	if !ok {
		t.Fatal("CoreVMObjectLayout(3.9.2, true) failed")
	}
	if _, hasTA := tbl[ct.WeakArray][l.ArrayTypeArgsOff]; hasTA {
		t.Fatalf("WeakArray must not register typeArguments at offset %d", l.ArrayTypeArgsOff)
	}
	if got := tbl[ct.WeakArray][l.ArrayLengthOff].Name; got != "length" {
		t.Fatalf("WeakArray length field = %q, want length", got)
	}
	// Concrete view CIDs: Int8ArrayView (111), UnmodifiableInt8ArrayView (113), ByteDataView (118), UnmodifiableByteDataView (119).
	for _, cid := range []int{111, 113, 118, 119} {
		if got := tbl[cid][l.TypedDataViewTypedDataOff].Name; got != "typedData" {
			t.Errorf("view cid %d missing typedData field (got %q)", cid, got)
		}
		if got := tbl[cid][l.TypedDataViewOffsetOff].Name; got != "offsetInBytes" {
			t.Errorf("view cid %d missing offsetInBytes field (got %q)", cid, got)
		}
		if got := tbl[cid][l.TypedDataBaseLengthOff].Name; got != "length" {
			t.Errorf("view cid %d missing length field (got %q)", cid, got)
		}
	}
	// Internal TypedData (110) must NOT carry view-only typedData field.
	if _, hasView := tbl[110][l.TypedDataViewTypedDataOff]; hasView {
		t.Errorf("internal TypedData cid 110 unexpectedly has typedData view field")
	}
}
