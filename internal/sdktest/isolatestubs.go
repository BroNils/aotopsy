package sdktest

import (
	"fmt"
	"regexp"
	"strings"

	"aotopsy/internal/cmacro"
)

// matchStubRe is one MATCH(member, Name) line of StubCode::NameOfStub.
var matchStubRe = regexp.MustCompile(`(?m)^\s*MATCH\((\w+),\s*(\w+)\)`)

// IsolateStubNamesAtTag maps an ObjectStore Code field to the name the SDK
// gives the isolate stub it holds, for one exact Dart release tag.
//
// That name is StubCode::NameOfStub's: `"_iso_stub_" #name "Stub"` for every
// OBJECT_STORE_STUB_CODE_LIST(DO) entry `DO(member, name)` plus the MATCH
// lines NameOfStub adds after it (the method-extractor stubs up to 3.3.0,
// whose fields are named `*_code`). The returned name is the bare `name`,
// the spelling vmtables.VMStubNames uses for VM stubs (stub_code.cc and
// object_store.h, e.g. @3.3.0 stub_code.cc :373-393).
//
// A release with no OBJECT_STORE_STUB_CODE_LIST (3.13.0: the stubs are VM
// roots there) yields an empty map.
func IsolateStubNamesAtTag(tag string) (map[string]string, error) {
	header, err := SDKFileAtTag("runtime/vm/object_store.h", tag)
	if err != nil {
		return nil, err
	}
	stubCode, err := SDKFileAtTag("runtime/vm/stub_code.cc", tag)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	add := func(field, name string) error {
		field, name = strings.TrimSpace(field), strings.TrimSpace(name)
		if field == "" || name == "" {
			return fmt.Errorf("%s: empty stub list entry", tag)
		}
		if prev, ok := out[field]; ok && prev != name {
			return fmt.Errorf("%s: field %s named both %s and %s", tag, field, prev, name)
		}
		out[field] = name
		return nil
	}
	if strings.Contains(header, "#define OBJECT_STORE_STUB_CODE_LIST(") {
		macros, err := cmacro.ParseMacros(header)
		if err != nil {
			return nil, fmt.Errorf("%s: parse object_store.h macros: %w", tag, err)
		}
		rows, err := cmacro.ExpandRawAllCallbacks(macros, "OBJECT_STORE_STUB_CODE_LIST")
		if err != nil {
			return nil, fmt.Errorf("%s: expand OBJECT_STORE_STUB_CODE_LIST: %w", tag, err)
		}
		for i, row := range rows {
			if len(row) != 2 {
				return nil, fmt.Errorf("%s: OBJECT_STORE_STUB_CODE_LIST row %d has %d columns, want 2", tag, i, len(row))
			}
			if err := add(row[0], row[1]); err != nil {
				return nil, err
			}
		}
	}
	start := strings.Index(stubCode, "StubCode::NameOfStub(")
	if start < 0 {
		return nil, fmt.Errorf("%s: stub_code.cc has no StubCode::NameOfStub", tag)
	}
	body := stubCode[start:]
	if end := strings.Index(body, "\n}\n"); end >= 0 {
		body = body[:end]
	}
	for _, m := range matchStubRe.FindAllStringSubmatch(body, -1) {
		if err := add(m[1], m[2]); err != nil {
			return nil, err
		}
	}
	return out, nil
}
