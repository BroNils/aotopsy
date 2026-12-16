package sdk

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// SDK drift gate for WriteBarrierWrappers mid-range entry layout across all
// supported Dart SDK versions (2.10.0..3.13.0):
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run TestStoreBufferWrapperSizeAndStubMatchSDK

var (
	reStoreBufferWrapperSize = regexp.MustCompile(`kStoreBufferWrapperSize\s*=\s*(\d+)\s*;`)
	reGenWBWrappers          = regexp.MustCompile(`(?s)GenerateWriteBarrierWrappersStub\([^)]*\)\s*\{(.*?)\n\}`)
	reWBOffsetForReg         = regexp.MustCompile(`(?s)WriteBarrierWrappersOffsetForRegister\([^)]*\)\s*\{(.*?)\n  \}`)
)

func TestStoreBufferWrapperSizeAndStubMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			for _, tc := range []struct {
				name     string
				isARM64  bool
				constHdr string
				stubCC   string
			}{
				{"arm64", true, "runtime/vm/constants_arm64.h", "runtime/vm/compiler/stub_code_compiler_arm64.cc"},
				{"x64", false, "runtime/vm/constants_x64.h", "runtime/vm/compiler/stub_code_compiler_x64.cc"},
			} {
				hdr, err := sdktest.SDKFileAtTag(tc.constHdr, tag)
				if err != nil {
					t.Fatal(err)
				}
				m := reStoreBufferWrapperSize.FindStringSubmatch(hdr)
				if m == nil {
					t.Fatalf("%s %s: kStoreBufferWrapperSize not found in %s", tag, tc.name, tc.constHdr)
				}
				gotSize, err := strconv.ParseUint(m[1], 10, 64)
				if err != nil {
					t.Fatalf("%s %s: parse kStoreBufferWrapperSize %q: %v", tag, tc.name, m[1], err)
				}
				wantSize, ok := StoreBufferWrapperSize(tag, tc.isARM64)
				if !ok || gotSize != wantSize {
					t.Fatalf("%s %s: kStoreBufferWrapperSize = %d, want %d (ok=%v)", tag, tc.name, gotSize, wantSize, ok)
				}

				stubSrc, err := sdktest.SDKFileAtTag(tc.stubCC, tag)
				if err != nil {
					t.Fatal(err)
				}
				gm := reGenWBWrappers.FindStringSubmatch(stubSrc)
				if gm == nil {
					t.Fatalf("%s %s: GenerateWriteBarrierWrappersStub not found in %s", tag, tc.name, tc.stubCC)
				}
				body := gm[1]
				if !strings.Contains(body, "for (intptr_t i = 0; i < kNumberOfCpuRegisters; ++i)") ||
					!strings.Contains(body, "kDartAvailableCpuRegs") ||
					!strings.Contains(body, "end - start == kStoreBufferWrapperSize") {
					t.Fatalf("%s %s: GenerateWriteBarrierWrappersStub body drifted:\n%s", tag, tc.name, body)
				}
			}

			threadH, err := sdktest.SDKFileAtTag("runtime/vm/thread.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			tm := reWBOffsetForReg.FindStringSubmatch(threadH)
			if tm == nil {
				t.Fatalf("%s: WriteBarrierWrappersOffsetForRegister not found in runtime/vm/thread.h", tag)
			}
			if !strings.Contains(tm[1], "for (intptr_t i = 0; i < kNumberOfCpuRegisters; ++i)") ||
				!strings.Contains(tm[1], "kDartAvailableCpuRegs") ||
				!strings.Contains(tm[1], "index * kStoreBufferWrapperSize") {
				t.Fatalf("%s: WriteBarrierWrappersOffsetForRegister drifted:\n%s", tag, tm[1])
			}
		})
	}
}
