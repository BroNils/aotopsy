package sdk

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

var rePolymorphicEntryAOT = regexp.MustCompile(`kPolymorphicEntryOffsetAOT\s*=\s*(\d+)\s*;`)

// TestPolymorphicEntryOffsetMatchesSDK re-derives PolymorphicEntryOffsetAOT
// from runtime/vm/object.h at every supported tag:
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run PolymorphicEntryOffsetMatchesSDK
func TestPolymorphicEntryOffsetMatchesSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			src, err := sdktest.SDKFileAtTag("runtime/vm/object.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			got := polymorphicEntryOffsets(src)
			for _, arch := range []string{"x64", "arm64"} {
				v, ok := got[arch]
				if !ok {
					t.Fatalf("%s: no kPolymorphicEntryOffsetAOT for %s", tag, arch)
				}
				if want := PolymorphicEntryOffsetAOT(tag, arch == "arm64"); v != want {
					t.Errorf("%s %s: SDK kPolymorphicEntryOffsetAOT = %d, table says %d", tag, arch, v, want)
				}
			}
		})
	}
}

// polymorphicEntryOffsets maps "x64"/"arm64"/"arm" to the
// kPolymorphicEntryOffsetAOT of the TARGET_ARCH_* block it is defined in.
func polymorphicEntryOffsets(src string) map[string]int {
	out := map[string]int{}
	arch := ""
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#if") || strings.HasPrefix(t, "#elif") {
			switch {
			case strings.Contains(t, "TARGET_ARCH_X64"):
				arch = "x64"
			case strings.Contains(t, "TARGET_ARCH_ARM64"):
				arch = "arm64"
			case strings.Contains(t, "defined(TARGET_ARCH_ARM)"):
				arch = "arm"
			default:
				arch = ""
			}
			continue
		}
		if m := rePolymorphicEntryAOT.FindStringSubmatch(t); m != nil && arch != "" {
			if v, err := strconv.Atoi(m[1]); err == nil {
				out[arch] = v
			}
		}
	}
	return out
}
