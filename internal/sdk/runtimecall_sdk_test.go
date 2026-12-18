package sdk

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// The runtime-call registers (ARM64RuntimeEntryStr and friends) re-derived
// from the code that emits a runtime call, at every supported tag. Until 2.16
// it is RuntimeEntry::CallInternal (runtime_entry_<arch>.cc), from 2.17
// Assembler::CallRuntime (assembler_<arch>.cc); both files are read and the
// non-leaf sequence must be in one of them.
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run RuntimeCallRegistersMatchSDK
var (
	reRuntimeCallARM64 = regexp.MustCompile(`ldr\(\s*(R\d+),\s*compiler::Address\(\s*THR,[^;]*;\s*(?:__\s*)?LoadImmediate\(\s*(R\d+),\s*argument_count\s*\)`)
	reRuntimeCallX64   = regexp.MustCompile(`movq\(\s*(R\w+),\s*compiler::Address\(\s*THR,[^;]*;\s*(?:__\s*)?LoadImmediate\(\s*(R\w+),\s*compiler::Immediate\(\s*argument_count\s*\)\s*\)`)
)

func TestRuntimeCallRegistersMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			for _, c := range []struct {
				arch        string
				re          *regexp.Regexp
				entry, argc string
			}{
				{"arm64", reRuntimeCallARM64, ARM64RuntimeEntryStr, ARM64RuntimeArgcStr},
				{"x64", reRuntimeCallX64, X86RuntimeEntryStr, X86RuntimeArgcStr},
			} {
				var src strings.Builder
				for _, p := range []string{"runtime/vm/runtime_entry_" + c.arch + ".cc", "runtime/vm/compiler/assembler/assembler_" + c.arch + ".cc"} {
					s, err := sdktest.SDKFileAtTag(p, tag)
					if err != nil && !errors.Is(err, sdktest.ErrSDKFileNotFound) {
						t.Fatal(err)
					}
					src.WriteString(s)
				}
				m := c.re.FindStringSubmatch(src.String())
				if m == nil {
					t.Fatalf("%s %s: no non-leaf runtime call sequence", tag, c.arch)
				}
				name := func(r string) string {
					if c.arch == "arm64" {
						return "x" + strings.TrimPrefix(r, "R") // R5 -> x5
					}
					return strings.ToLower(r)
				}
				if got := name(m[1]); got != c.entry {
					t.Errorf("%s %s: entry register %s, table says %s", tag, c.arch, got, c.entry)
				}
				if got := name(m[2]); got != c.argc {
					t.Errorf("%s %s: argument-count register %s, table says %s", tag, c.arch, got, c.argc)
				}
			}
		})
	}
}
