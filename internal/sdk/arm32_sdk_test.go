package sdk

import (
	"regexp"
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
// drift across representative 2.x and 3.x releases.
//
// Run: AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run TestARM32ConstantsMatchSDK
func TestARM32ConstantsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)

	tags := []string{"2.12.0", "2.18.0", "2.19.0", "3.4.3", "3.12.2", "3.14.0"}
	for _, tag := range tags {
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
		})
	}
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
