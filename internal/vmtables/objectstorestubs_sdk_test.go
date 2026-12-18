package vmtables

import (
	"regexp"
	"strings"
	"testing"

	"aotopsy/internal/cmacro"
	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// TestObjectStoreStubFieldsMatchSDK regenerates the committed table from
// object_store.h (field indices) and stub_code.cc / OBJECT_STORE_STUB_CODE_LIST
// (stub names, sdktest.IsolateStubNamesAtTag) and fails on any drift.
//
// The table is INDICES into the isolate roots section, so drift is silent and
// dangerous in a specific way: a shifted index still resolves to a Code, and
// that Code still gets a confident name -- just the wrong one. Nothing errors,
// the pipeline runs, and a stub is mislabelled in every call site that
// references it.
//
// Regenerate with:
//
//	go run tools/extract_thr.go -write-objectstore-stubs
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/vmtables/ -run ObjectStoreStubFields
func TestObjectStoreStubFieldsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)

	for _, version := range snapshot.SupportedVersions() {
		want, ok := objectStoreStubFields[version]
		if !ok {
			t.Errorf("supported Dart %s has no committed ObjectStore stub table", version)
			continue
		}
		src, err := sdktest.SDKFileAtTag("runtime/vm/object_store.h", version)
		if err != nil {
			t.Fatalf("%s: fetch object_store.h: %v", version, err)
		}
		body := src
		if i := strings.Index(src, "class ObjectStore {"); i >= 0 {
			body = src[i:]
		} else if i := strings.Index(src, "class ObjectStore :"); i >= 0 {
			body = src[i:]
		}
		macros, err := cmacro.ParseMacros(src)
		if err != nil {
			t.Fatalf("%s: parse object_store.h macros: %v", version, err)
		}
		rows, err := cmacro.ExpandRawAllCallbacks(macros, "OBJECT_STORE_FIELD_LIST")
		if err != nil {
			t.Fatalf("%s: expand OBJECT_STORE_FIELD_LIST: %v", version, err)
		}
		names := make([]string, 0, len(rows))
		for i, row := range rows {
			if len(row) != 2 {
				t.Fatalf("%s: OBJECT_STORE_FIELD_LIST row %d has %d columns, want 2", version, i, len(row))
			}
			names = append(names, strings.TrimSpace(row[1]))
		}
		fromRe := regexp.MustCompile(`ObjectPtr\* from\(\)\s*\{\s*return[^&]*&(\w+)_\)`)
		aotRe := regexp.MustCompile(`kFullAOT:\s*\n?\s*return[^&]*&(\w+)_\)`)
		fm, am := fromRe.FindStringSubmatch(body), aotRe.FindStringSubmatch(body)
		if fm == nil || am == nil {
			t.Fatalf("%s: could not locate from()/to_snapshot(kFullAOT)", version)
		}
		idx := func(n string) int {
			for i, x := range names {
				if x == n {
					return i
				}
			}
			return -1
		}
		i0, i1 := idx(fm[1]), idx(am[1])
		if i0 < 0 || i1 < 0 {
			t.Fatalf("%s: from/to not found among %d fields", version, len(names))
		}
		sel := names[i0 : i1+1]
		stubNames, err := sdktest.IsolateStubNamesAtTag(version)
		if err != nil {
			t.Fatalf("%s: %v", version, err)
		}
		var got []objectStoreStubField
		for i, n := range sel {
			if name, ok := stubNames[n]; ok {
				got = append(got, objectStoreStubField{i, n, name})
			} else if strings.HasSuffix(n, "_stub") {
				t.Errorf("%s: stub field %s has no StubCode::NameOfStub name", version, n)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: SDK has %d stub fields, table has %d", version, len(got), len(want))
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%s: entry %d: SDK %+v, table %+v", version, i, got[i], want[i])
			}
		}

		wantRecordIdx := -1
		for i, n := range sel {
			if n == "record_field_names" {
				wantRecordIdx = i
				break
			}
		}
		gotRecordIdx, gotRecord := objectStoreRecordFieldNamesIndex[version]
		if wantRecordIdx < 0 {
			if gotRecord {
				t.Errorf("%s: record_field_names absent from SDK root range but committed at index %d", version, gotRecordIdx)
			}
		} else if !gotRecord || gotRecordIdx != wantRecordIdx {
			t.Errorf("%s: record_field_names index = (%d,%v), SDK = (%d,true)", version, gotRecordIdx, gotRecord, wantRecordIdx)
		}
	}
}
