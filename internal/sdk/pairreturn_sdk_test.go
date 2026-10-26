package sdk

import (
	"regexp"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// SDK drift gate for PairReturnSecondReg:
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run PairReturnSecondRegMatchesSDK
//
// The unboxed record return exists exactly where raw_object.h has the
// kUnboxedRecord state and FlowGraph::ReturnRepresentationOf maps it to
// kPairOfTagged; its second register is CallingConventions::kSecondReturnReg.

var reSecondReturnReg = regexp.MustCompile(`kSecondReturnReg\s*=\s*(\w+)\s*;`)

func TestPairReturnSecondRegMatchesSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			raw, err := sdktest.SDKFileAtTag("runtime/vm/raw_object.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			fg, err := sdktest.SDKFileAtTag("runtime/vm/compiler/backend/flow_graph.cc", tag)
			if err != nil {
				t.Fatal(err)
			}
			sdkHas := strings.Contains(raw, "kUnboxedRecord") &&
				strings.Contains(fg, "has_unboxed_record_return()") && strings.Contains(fg, "return kPairOfTagged;")
			for _, arch := range []struct {
				arm64  bool
				consts string
			}{{true, "runtime/vm/constants_arm64.h"}, {false, "runtime/vm/constants_x64.h"}} {
				got, ok := PairReturnSecondReg(tag, arch.arm64)
				if ok != sdkHas {
					t.Fatalf("%s arm64=%v: PairReturnSecondReg ok=%v, SDK has the unboxed record return: %v", tag, arch.arm64, ok, sdkHas)
				}
				if !ok {
					continue
				}
				consts, err := sdktest.SDKFileAtTag(arch.consts, tag)
				if err != nil {
					t.Fatal(err)
				}
				defs := reSecondReturnReg.FindAllStringSubmatch(consts, -1)
				if len(defs) == 0 {
					t.Fatalf("%s: %s defines no kSecondReturnReg", tag, arch.consts)
				}
				aliases := sdkRegisterAliases(consts)
				for _, d := range defs {
					n, ok := sdkRegisterNumber(d[1], arch.arm64, aliases)
					name := X86RegName(n)
					if arch.arm64 {
						name = ARM64RegName(n)
					}
					if !ok || name != got {
						t.Fatalf("%s: %s kSecondReturnReg = %s, PairReturnSecondReg = %q", tag, arch.consts, d[1], got)
					}
				}
			}
		})
	}
}
