package sdk

import (
	"regexp"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// SDK drift gate for Field::StaticBit, Field::SharedBit, and
// FieldTable::FieldOffsetFor across all supported Dart SDK versions:
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run TestFieldKindBitsAndTableOffsetMatchSDK

var (
	reFieldKindEnum   = regexp.MustCompile(`(?s)enum\s*\{\s*kConstBit\s*=\s*0\s*,([^}]+)\}`)
	reFieldUsingBit   = regexp.MustCompile(`using\s+(\w+Bit)\s*=\s*BitField<decltype\(UntaggedField::kind_bits_\)`)
	reFieldOffsetBody = regexp.MustCompile(`(?s)FieldTable::FieldOffsetFor\([^)]*\)\s*\{([^}]+)\}`)
)

func parseFieldKindBitsFromObjectH(src string) (staticBit, sharedBit int, ok bool) {
	staticBit, sharedBit = -1, -1
	if m := reFieldKindEnum.FindStringSubmatch(src); m != nil {
		items := []string{"kConstBit"}
		for _, raw := range strings.Split(m[1], "\n") {
			if idx := strings.Index(raw, "//"); idx >= 0 {
				raw = raw[:idx]
			}
			for _, part := range strings.Split(raw, ",") {
				tok := strings.TrimSpace(part)
				if tok == "" {
					continue
				}
				if eq := strings.IndexByte(tok, '='); eq >= 0 {
					tok = strings.TrimSpace(tok[:eq])
				}
				if tok != "" {
					items = append(items, tok)
				}
			}
		}
		for i, name := range items {
			switch name {
			case "kStaticBit":
				staticBit = i
			case "kSharedBit":
				sharedBit = i
			}
		}
		return staticBit, sharedBit, staticBit >= 0
	}
	matches := reFieldUsingBit.FindAllStringSubmatch(src, -1)
	if len(matches) == 0 {
		return -1, -1, false
	}
	for i, m := range matches {
		switch m[1] {
		case "StaticBit":
			staticBit = i
		case "SharedBit":
			sharedBit = i
		}
	}
	return staticBit, sharedBit, staticBit >= 0
}

func TestFieldKindBitsAndTableOffsetMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag, func(t *testing.T) {
			objH, err := sdktest.SDKFileAtTag("runtime/vm/object.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			gotStatic, gotShared, ok := parseFieldKindBitsFromObjectH(objH)
			if !ok {
				t.Fatalf("%s: could not parse Field kind_bits from object.h", tag)
			}
			if gotStatic != FieldStaticBit {
				t.Fatalf("%s: Field StaticBit = %d, want %d", tag, gotStatic, FieldStaticBit)
			}
			wantShared, hasShared := FieldSharedBit(tag)
			if hasShared {
				if gotShared != wantShared {
					t.Fatalf("%s: Field SharedBit = %d, want %d", tag, gotShared, wantShared)
				}
			} else if gotShared >= 0 {
				t.Fatalf("%s: unexpected Field SharedBit = %d (expected absent)", tag, gotShared)
			}

			ftCC, err := sdktest.SDKFileAtTag("runtime/vm/field_table.cc", tag)
			if err != nil {
				t.Fatal(err)
			}
			m := reFieldOffsetBody.FindStringSubmatch(ftCC)
			if m == nil {
				t.Fatalf("%s: FieldTable::FieldOffsetFor not found in field_table.cc", tag)
			}
			body := m[1]
			if !strings.Contains(body, "field_id * sizeof(ObjectPtr)") &&
				!strings.Contains(body, "field_id * sizeof(InstancePtr)") {
				t.Fatalf("%s: unexpected FieldTable::FieldOffsetFor body: %q", tag, strings.TrimSpace(body))
			}
		})
	}
}
