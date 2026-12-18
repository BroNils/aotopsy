package sdk

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// SDK drift gate for framed and frameless incoming stack parameter offsets
// across all 23 supported Dart SDK versions (2.10.0..3.13.0):
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run TestStackFrameParamLayoutMatchSDK

var (
	reParamEndSlotFromFp       = regexp.MustCompile(`kParamEndSlotFromFp\s*=\s*(-?\d+)\s*;`)
	reFirstLocalSlotFromFp     = regexp.MustCompile(`kFirstLocalSlotFromFp\s*=\s*(-?\d+)\s*;`)
	reLastParamSlotFromEntrySp = regexp.MustCompile(`kLastParamSlotFromEntrySp\s*=\s*(-?\d+)\s*;`)
	reBareFrameLayout          = regexp.MustCompile(`(?s)bare_instructions_frame_layout\s*=\s*\{([^}]+)\}`)
)

func TestStackFrameParamLayoutMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				isARM64 bool
				hdr     string
			}{
				{"arm64", ArchARM64, "runtime/vm/stack_frame_arm64.h"},
				{"x64", ArchX86, "runtime/vm/stack_frame_x64.h"},
			} {
				src, err := sdktest.SDKFileAtTag(tc.hdr, tag)
				if err != nil {
					t.Fatal(err)
				}
				mEnd := reParamEndSlotFromFp.FindStringSubmatch(src)
				if mEnd == nil {
					t.Fatalf("%s %s: kParamEndSlotFromFp not found in %s", tag, tc.name, tc.hdr)
				}
				gotEnd, err := strconv.ParseInt(mEnd[1], 10, 64)
				if err != nil {
					t.Fatalf("%s %s: parse kParamEndSlotFromFp: %v", tag, tc.name, err)
				}
				wantEnd, ok := ParamEndSlotFromFP(tag, tc.isARM64)
				if !ok || gotEnd != wantEnd {
					t.Fatalf("%s %s: kParamEndSlotFromFp = %d, want %d (ok=%v)", tag, tc.name, gotEnd, wantEnd, ok)
				}

				mLocal := reFirstLocalSlotFromFp.FindStringSubmatch(src)
				if mLocal == nil {
					t.Fatalf("%s %s: kFirstLocalSlotFromFp not found in %s", tag, tc.name, tc.hdr)
				}
				gotLocal, err := strconv.ParseInt(mLocal[1], 10, 64)
				if err != nil {
					t.Fatalf("%s %s: parse kFirstLocalSlotFromFp: %v", tag, tc.name, err)
				}
				if gotLocal != FirstLocalSlotFromFP {
					t.Fatalf("%s %s: kFirstLocalSlotFromFp = %d, want %d", tag, tc.name, gotLocal, FirstLocalSlotFromFP)
				}

				mSP := reLastParamSlotFromEntrySp.FindStringSubmatch(src)
				if mSP == nil {
					t.Fatalf("%s %s: kLastParamSlotFromEntrySp not found in %s", tag, tc.name, tc.hdr)
				}
				gotSP, err := strconv.ParseInt(mSP[1], 10, 64)
				if err != nil {
					t.Fatalf("%s %s: parse kLastParamSlotFromEntrySp: %v", tag, tc.name, err)
				}
				wantSP, ok := LastParamSlotFromEntrySP(tag, tc.isARM64)
				if !ok || gotSP != wantSP {
					t.Fatalf("%s %s: kLastParamSlotFromEntrySp = %d, want %d (ok=%v)", tag, tc.name, gotSP, wantSP, ok)
				}
			}

			sfCC, err := sdktest.SDKFileAtTag("runtime/vm/stack_frame.cc", tag)
			if err != nil {
				t.Fatal(err)
			}
			bm := reBareFrameLayout.FindStringSubmatch(sfCC)
			if bm == nil {
				t.Fatalf("%s: bare_instructions_frame_layout not found in runtime/vm/stack_frame.cc", tag)
			}
			if !strings.Contains(bm[1], "kParamEndSlotFromFp") || !strings.Contains(bm[1], "kLastParamSlotFromEntrySp") {
				t.Fatalf("%s: bare_instructions_frame_layout drifted:\n%s", tag, bm[1])
			}

			apiH, err := sdktest.SDKFileAtTag("runtime/vm/compiler/runtime_api.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(apiH, "kIntSpillFactor = sizeof(int64_t) / kWordSize") ||
				!strings.Contains(apiH, "kDoubleSpillFactor = sizeof(double) / kWordSize") {
				t.Fatalf("%s: kIntSpillFactor/kDoubleSpillFactor drifted in runtime_api.h", tag)
			}
		})
	}
}
