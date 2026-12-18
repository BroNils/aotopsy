package sdk

import (
	"regexp"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// SDK drift gate for ExceptionObjectReg and StackTraceObjectReg:
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run TestExceptionRegsMatchSDK
//
// Checks kExceptionObjectReg and kStackTraceObjectReg in constants_arm64.h and
// constants_x64.h across every supported Dart SDK version.

var (
	reExceptionObjectReg  = regexp.MustCompile(`kExceptionObjectReg\s*=\s*(\w+)\s*;`)
	reStackTraceObjectReg = regexp.MustCompile(`kStackTraceObjectReg\s*=\s*(\w+)\s*;`)
)

func TestExceptionRegsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			for _, arch := range []struct {
				arm64  bool
				consts string
			}{
				{true, "runtime/vm/constants_arm64.h"},
				{false, "runtime/vm/constants_x64.h"},
			} {
				consts, err := sdktest.SDKFileAtTag(arch.consts, tag)
				if err != nil {
					t.Fatal(err)
				}
				aliases := sdkRegisterAliases(consts)
				check := func(label string, re *regexp.Regexp, want string) {
					defs := re.FindAllStringSubmatch(consts, -1)
					if len(defs) == 0 {
						t.Fatalf("%s: %s defines no %s", tag, arch.consts, label)
					}
					for _, d := range defs {
						n, ok := sdkRegisterNumber(d[1], arch.arm64, aliases)
						got := X86RegName(n)
						if arch.arm64 {
							got = ARM64RegName(n)
						}
						if !ok || got != want {
							t.Fatalf("%s: %s %s = %s (%q), want %q", tag, arch.consts, label, d[1], got, want)
						}
					}
				}
				check("kExceptionObjectReg", reExceptionObjectReg, ExceptionObjectReg(arch.arm64))
				check("kStackTraceObjectReg", reStackTraceObjectReg, StackTraceObjectReg(arch.arm64))
			}
		})
	}
}
