package sdk

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

var (
	reARM32PoolStart = regexp.MustCompile(`ObjectPool_elements_start_offset\s*=\s*(?:0x8|8)\s*;`)
	reARM32PoolElem  = regexp.MustCompile(`ObjectPool_element_size\s*=\s*(?:0x4|4)\s*;`)
)

// TestARM32ConstantsMatchSDK guards internal/sdk/arm32.go against Dart SDK
// drift across every supported release.
//
// Run: AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run TestARM32ConstantsMatchSDK
func TestARM32ConstantsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)

	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			constArm, err := sdktest.SDKFileAtTag("runtime/vm/constants_arm.h", tag)
			if err != nil {
				t.Fatalf("read constants_arm.h @%s: %v", tag, err)
			}
			requireSDKText(t, constArm, "const Register PP = R5;", "ARM32 PP register")
			requireSDKText(t, constArm, "const Register CODE_REG = R6;", "ARM32 CODE_REG")
			requireSDKText(t, constArm, "const Register THR = R10;", "ARM32 THR register")
			requireSDKText(t, constArm, "const Register ARGS_DESC_REG = R4;", "ARM32 ARGS_DESC_REG")
			requireSDKText(t, constArm, "const Register DISPATCH_TABLE_REG = NOTFP;", "ARM32 DISPATCH_TABLE_REG")
			requireSDKText(t, constArm, "FP = R11,", "ARM32 Android/Linux FP")
			requireSDKText(t, constArm, "NOTFP = R7,", "ARM32 Android/Linux NOTFP")

			if snapshot.VersionAtLeast(tag, "2.19.0") {
				dt, err := sdktest.SDKFileAtTag("runtime/vm/dispatch_table.h", tag)
				if err != nil {
					t.Fatalf("read dispatch_table.h @%s: %v", tag, err)
				}
				requireSDKText(t, dt, "kOriginElement = 1023;", "ARM32 DispatchTable kOriginElement")
				requireSDKText(t, dt, "kLargestSmallOffset = 2046;", "ARM32 DispatchTable kLargestSmallOffset")
			} else {
				dt, err := sdktest.SDKFileAtTag("runtime/vm/dispatch_table.cc", tag)
				if err != nil {
					t.Fatalf("read dispatch_table.cc @%s: %v", tag, err)
				}
				requireSDKText(t, dt, "return 1023;", "ARM32 DispatchTable OriginElement")
				requireSDKText(t, dt, "return 2046;", "ARM32 DispatchTable LargestSmallOffset")
			}

			offsets, err := sdktest.SDKFileAtTag("runtime/vm/compiler/runtime_offsets_extracted.h", tag)
			if err != nil {
				t.Fatalf("read runtime_offsets_extracted.h @%s: %v", tag, err)
			}
			armBlock := extractTargetArchARMBlock(offsets)
			if armBlock == "" {
				t.Fatalf("could not locate TARGET_ARCH_ARM block in runtime_offsets_extracted.h @%s", tag)
			}
			if !reARM32PoolStart.MatchString(armBlock) {
				t.Errorf("TARGET_ARCH_ARM ObjectPool_elements_start_offset != 8 at %s", tag)
			}
			if !reARM32PoolElem.MatchString(armBlock) {
				t.Errorf("TARGET_ARCH_ARM ObjectPool_element_size != 4 at %s", tag)
			}

			// stack_maps.jsonl spill offsets: FP + (kFirstLocalSlotFromFp - i) * 4.
			frame, err := sdktest.SDKFileAtTag("runtime/vm/stack_frame_arm.h", tag)
			if err != nil {
				t.Fatalf("read stack_frame_arm.h @%s: %v", tag, err)
			}
			requireSDKText(t, frame, "kFirstLocalSlotFromFp = "+strconv.FormatInt(FirstLocalSlotFromFP, 10)+";", "ARM32 kFirstLocalSlotFromFp")
		})
	}
}

// TestARM32LayoutConstantsMatchSDK drift-gates the 32-bit object layout the
// cluster readers depend on (ARM32String*, ARM32PcDescriptorsHeaderSize,
// ARM32CompressedStackMapsHeaderSize, ARM32InstanceSize) against the PRODUCT
// TARGET_ARCH_ARM AOT block of runtime_offsets_extracted.h. The synthetic
// fixtures in internal/cluster encode the same assumptions, so without this
// gate a reordered 32-bit header (as 2.19.0 did for String) would leave every
// unit test green.
//
// Run: AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run TestARM32LayoutConstantsMatchSDK
func TestARM32LayoutConstantsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		t.Run(tag, func(t *testing.T) {
			src, err := sdktest.SDKFileAtTag("runtime/vm/compiler/runtime_offsets_extracted.h", tag)
			if err != nil {
				t.Fatalf("read runtime_offsets_extracted.h @%s: %v", tag, err)
			}
			blk := armProductAOTBlock(src)
			if blk == "" {
				t.Fatalf("no PRODUCT TARGET_ARCH_ARM AOT block @%s", tag)
			}
			// first returns the value of the first AOT_ name present.
			first := func(names ...string) (int64, string) {
				for _, n := range names {
					m := regexp.MustCompile(`\bAOT_` + n + `\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;`).FindStringSubmatch(blk)
					if m != nil {
						v, err := strconv.ParseInt(m[1], 0, 64)
						if err != nil {
							t.Fatalf("AOT_%s @%s: %v", n, tag, err)
						}
						return v, n
					}
				}
				t.Fatalf("none of %v in the ARM AOT block @%s", names, tag)
				return 0, ""
			}
			val := func(names ...string) int64 {
				v, _ := first(names...)
				return v
			}
			wantLen := int64(ARM32StringLengthOffset)
			if !snapshot.VersionAtLeast(tag, "2.19.0") {
				wantLen = ARM32StringLengthOffsetPre219
			}
			csm, csmName := first("CompressedStackMaps_HeaderSize", "CompressedStackMaps_ObjectHeaderSize", "CompressedStackMaps_InstanceSize")
			if csmName == "CompressedStackMaps_ObjectHeaderSize" {
				payload, _ := first("CompressedStackMaps_PayloadHeaderSize")
				csm += payload
			}
			for _, c := range []struct {
				fact string
				got  int64
				want int64
			}{
				{"OneByteString data offset", val("OneByteString_data_offset"), ARM32StringDataOffset},
				{"TwoByteString data offset", val("TwoByteString_data_offset"), ARM32StringDataOffset},
				{"String length offset", val("String_length_offset"), wantLen},
				{"PcDescriptors header", val("PcDescriptors_HeaderSize", "PcDescriptors_InstanceSize"), ARM32PcDescriptorsHeaderSize},
				{"CodeSourceMap header", val("CodeSourceMap_HeaderSize", "CodeSourceMap_InstanceSize"), ARM32PcDescriptorsHeaderSize},
				{"CompressedStackMaps header (" + csmName + ")", csm, ARM32CompressedStackMapsHeaderSize},
				{"Instance size", val("Instance_InstanceSize"), ARM32InstanceSize},
			} {
				if c.got != c.want {
					t.Errorf("%s @%s = %d, want %d", c.fact, tag, c.got, c.want)
				}
			}
		})
	}
}

// armProductAOTBlock returns the PRODUCT TARGET_ARCH_ARM section holding the
// AOT_ offsets. Two header layouts exist: 3.x puts PRODUCT in each section's
// own `#if`, 2.x wraps arch sections in an outer `#if !defined(PRODUCT) ...
// #else` whose PRODUCT half comes last. Taking the last ARM section that is
// not itself `!defined(PRODUCT)` and carries AOT_ names covers both.
func armProductAOTBlock(src string) string {
	flat := regexp.MustCompile(`\\\n\s*`).ReplaceAllString(src, " ")
	var blk string
	for _, p := range regexp.MustCompile(`(?m)^#if `).Split(flat, -1)[1:] {
		hdr, _, _ := strings.Cut(p, "\n")
		if !strings.Contains(hdr, "defined(TARGET_ARCH_ARM)") || strings.Contains(hdr, "!defined(PRODUCT)") ||
			!strings.Contains(p, "AOT_OneByteString_data_offset") {
			continue
		}
		blk = p
	}
	return blk
}

// extractTargetArchARMBlock returns the first `#if defined(TARGET_ARCH_ARM)`
// section up to the matching `#endif` so assertions cannot match IA32/ARM64.
func extractTargetArchARMBlock(src string) string {
	const marker = "defined(TARGET_ARCH_ARM)"
	idx := 0
	for {
		rel := strings.Index(src[idx:], marker)
		if rel < 0 {
			return ""
		}
		start := idx + rel
		// Exclude TARGET_ARCH_ARM64 (which would not match the closing ')' anyway,
		// so marker already matches TARGET_ARCH_ARM exclusively).
		end := strings.Index(src[start:], "#endif")
		if end < 0 {
			return src[start:]
		}
		block := src[start : start+end]
		if strings.Contains(block, "ObjectPool_elements_start_offset") {
			return block
		}
		idx = start + end + len("#endif")
	}
}

// TestARM32PolymorphicEntryOffsetMatchesSDK re-derives
// ARM32PolymorphicEntryOffsetAOT from the TARGET_ARCH_ARM block of
// Instructions in runtime/vm/object.h at every supported tag.
func TestARM32PolymorphicEntryOffsetMatchesSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		t.Run(tag, func(t *testing.T) {
			src, err := sdktest.SDKFileAtTag("runtime/vm/object.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			v, ok := polymorphicEntryOffsets(src)["arm"]
			if !ok {
				t.Fatalf("%s: no kPolymorphicEntryOffsetAOT for TARGET_ARCH_ARM", tag)
			}
			if want := ARM32PolymorphicEntryOffsetAOT(tag); v != want {
				t.Errorf("%s: SDK kPolymorphicEntryOffsetAOT = %d, table says %d", tag, v, want)
			}
		})
	}
}

func TestARM32CodeEntryOffsets(t *testing.T) {
	for _, tc := range []struct {
		version          string
		payloadInfo      int64
		entry, unchecked int64
	}{
		{"2.18.0", 0, 0, 0},
		{"2.18.0", 1, 12, 12},
		{"2.19.0", 1, 16, 16},
		{"3.14.0", 0x20<<1 | 1, 16, 16 + 0x20},
		{"3.14.0", 0x8 << 1, 0, 0x8},
	} {
		e, u := ARM32CodeEntryOffsets(tc.version, tc.payloadInfo)
		if e != tc.entry || u != tc.unchecked {
			t.Errorf("ARM32CodeEntryOffsets(%s, %#x) = %d, %d; want %d, %d", tc.version, tc.payloadInfo, e, u, tc.entry, tc.unchecked)
		}
	}
}

func TestARM32PoolIndexFromOffset(t *testing.T) {
	if idx, ok := ARM32PoolIndexFromOffset(7); !ok || idx != 0 {
		t.Fatalf("offset 7 = (%d, %v), want (0, true)", idx, ok)
	}
	if idx, ok := ARM32PoolIndexFromOffset(11); !ok || idx != 1 {
		t.Fatalf("offset 11 = (%d, %v), want (1, true)", idx, ok)
	}
	if idx, ok := ARM32PoolIndexFromOffset(7 + 4*42); !ok || idx != 42 {
		t.Fatalf("offset %d = (%d, %v), want (42, true)", 7+4*42, idx, ok)
	}
	for _, bad := range []int32{-4, 0, 3, 6, 8, 9, 10} {
		if idx, ok := ARM32PoolIndexFromOffset(bad); ok {
			t.Errorf("offset %d unexpectedly resolved to pool index %d", bad, idx)
		}
	}
}
