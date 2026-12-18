package main

import (
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/naming"
)

func TestSplitExportOwnerAndMethod(t *testing.T) {
	tests := []struct {
		name       string
		funcName   string
		ci         naming.CodeNameInfo
		wantOwner  string
		wantMethod string
	}{
		{
			name:       "unnamed constructor stays in owner class",
			funcName:   "new Foo_1a2b",
			ci:         naming.CodeNameInfo{OwnerName: "Foo", FuncName: "Foo", IsConstructor: true},
			wantOwner:  "Foo",
			wantMethod: "Foo_1a2b",
		},
		{
			name:       "named constructor stays in owner class without phantom new class",
			funcName:   "new Foo.bar_1a2b",
			ci:         naming.CodeNameInfo{OwnerName: "Foo", FuncName: "Foo.bar", IsConstructor: true},
			wantOwner:  "Foo",
			wantMethod: "bar_1a2b",
		},
		{
			name:       "closure inside named constructor stays in owner class",
			funcName:   "new Foo.bar.<anonymous closure>_1a2b",
			ci:         naming.CodeNameInfo{OwnerName: "Foo", FuncName: "Foo.bar.<anonymous closure>"},
			wantOwner:  "Foo",
			wantMethod: "bar.<anonymous closure>_1a2b",
		},
		{
			name:       "closure inside class getter keeps dotted path",
			funcName:   "MyClass.get:items.<anonymous closure>_1a2b",
			ci:         naming.CodeNameInfo{OwnerName: "MyClass", FuncName: "get:items.<anonymous closure>"},
			wantOwner:  "MyClass",
			wantMethod: "get:items.<anonymous closure>_1a2b",
		},
		{
			name:       "closure inside top-level function does not invent class",
			funcName:   "main.<anonymous closure>_1a2b",
			ci:         naming.CodeNameInfo{OwnerName: "", FuncName: "main.<anonymous closure>"},
			wantOwner:  "",
			wantMethod: "main.<anonymous closure>_1a2b",
		},
		{
			name:       "normal instance method",
			funcName:   "Client.fetch_420",
			ci:         naming.CodeNameInfo{OwnerName: "Client", FuncName: "fetch"},
			wantOwner:  "Client",
			wantMethod: "fetch_420",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotOwner, gotMethod := analysis.SplitExportOwnerAndMethod(tc.funcName, tc.ci)
			if gotOwner != tc.wantOwner || gotMethod != tc.wantMethod {
				t.Errorf("SplitExportOwnerAndMethod(%q) = (%q, %q), want (%q, %q)",
					tc.funcName, gotOwner, gotMethod, tc.wantOwner, tc.wantMethod)
			}
		})
	}
}
