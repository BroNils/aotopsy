package sdk

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

func TestIndexedLayoutMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	reCont := regexp.MustCompile(`\\\n\s*`)
	reSplit := regexp.MustCompile(`(?m)^#if `)

	parseVal := func(block, key string) (int64, bool) {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(key) + `\s*=\s*(0x[0-9a-fA-F]+|\d+)`)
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
					hasAOT := strings.Contains(p, "AOT_Array_data_offset")
					if !hasAOT && strings.Contains(flat, "AOT_Array_data_offset") {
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
					t.Fatalf("%s@%s: could not locate uncompressed AOT block", archMacro, v)
				}
				checkMode := func(compressed bool, blk string) {
					prefix := ""
					if strings.Contains(blk, "AOT_Array_data_offset") {
						prefix = "AOT_"
					}
					got, ok := IndexedObjectLayout(v, compressed)
					if !ok {
						t.Fatalf("IndexedObjectLayout(%s, %v) returned !ok", v, compressed)
					}
					checkExact := func(name string, gotVal int64) {
						want, found := parseVal(blk, prefix+name)
						if !found {
							t.Fatalf("%s compressed=%v: missing %s in SDK header", archMacro, compressed, prefix+name)
						}
						if gotVal != want {
							t.Errorf("%s compressed=%v %s: got %d, SDK = %d", archMacro, compressed, name, gotVal, want)
						}
					}
					checkExact("Array_data_offset", got.ArrayDataOff)
					checkExact("Array_length_offset", got.ArrayLengthOff)
					checkExact("OneByteString_data_offset", got.OneByteStringDataOff)
					checkExact("TwoByteString_data_offset", got.TwoByteStringDataOff)
					if elemSize, found := parseVal(blk, prefix+"Array_element_size"); found {
						if got.ArrayElemSize != elemSize {
							t.Errorf("%s compressed=%v Array_element_size: got %d, SDK = %d", archMacro, compressed, got.ArrayElemSize, elemSize)
						}
					}
					// TypedData payload offset was renamed from TypedData_data_offset
					// to TypedData_payload_offset in Dart 3.x.
					if tdOff, found := parseVal(blk, prefix+"TypedData_payload_offset"); found {
						if got.TypedDataPayloadOff != tdOff {
							t.Errorf("%s compressed=%v TypedData_payload_offset: got %d, SDK = %d", archMacro, compressed, got.TypedDataPayloadOff, tdOff)
						}
					} else if tdOff, found := parseVal(blk, prefix+"TypedData_data_offset"); found {
						if got.TypedDataPayloadOff != tdOff {
							t.Errorf("%s compressed=%v TypedData_data_offset: got %d, SDK = %d", archMacro, compressed, got.TypedDataPayloadOff, tdOff)
						}
					} else {
						t.Fatalf("%s compressed=%v: missing TypedData_{payload,data}_offset in SDK header", archMacro, compressed)
					}
				}
				checkMode(false, uncompBlock)
				if compBlock != "" {
					checkMode(true, compBlock)
				}
			}
		})
	}
}
