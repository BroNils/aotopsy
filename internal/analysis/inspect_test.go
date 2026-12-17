package analysis

import (
	"bytes"
	"strings"
	"testing"

	"aotopsy/internal/cluster"
)

func TestMatchFunctionsByNameCanonicalAndAlias(t *testing.T) {
	names := map[uint64]string{
		0x3000: "App.verifyToken",
		0x1000: "Object.toString",
		0x2000: "sub_2000",
	}
	aliases := map[uint64][]string{
		0x2000: {"sub_2000", "AuthService.VerifyPin"},
	}
	got := MatchFunctionsByName(names, aliases, "verify")
	if len(got) != 2 || got[0] != 0x2000 || got[1] != 0x3000 {
		t.Fatalf("MatchFunctionsByName = %#x, want [0x2000 0x3000]", got)
	}
	if empty := MatchFunctionsByName(names, aliases, "nonexistent"); len(empty) != 0 {
		t.Fatalf("expected empty slice, got %#x", empty)
	}
}

func TestWriteInspectOutputSections(t *testing.T) {
	res := &InspectFunctionResult{
		VA:         0x12340,
		Size:       64,
		Name:       "Auth.login",
		Aliases:    []string{"Auth.login", "Auth.signIn"},
		LibraryURL: "package:app/auth.dart",
		Disasm:     "0x00012340  ret\n",
		Decompiled: "void login() {\n  return;\n}",
		Callees:    []string{"HttpClient.post (0x20000)"},
		StringRefs: []string{`@0x12344 PP[7] "https://example.invalid"`},
	}
	var buf bytes.Buffer
	WriteInspectOutput(&buf, res, true, true, true)
	out := buf.String()
	for _, want := range []string{
		"=== Auth.login @ 0x12340 (size 64 bytes) ===",
		"// library: package:app/auth.dart",
		"// aliases: Auth.login, Auth.signIn",
		"// --- Cross-references (1 callees, 1 strings) ---",
		"//   calls -> HttpClient.post (0x20000)",
		`//   string -> @0x12344 PP[7] "https://example.invalid"`,
		"// --- Disassembly ---",
		"0x00012340  ret",
		"// --- Decompiled Dart ---",
		"void login()",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("WriteInspectOutput missing %q in:\n%s", want, out)
		}
	}
}

func TestInspectRangeSyntheticAndNilGuards(t *testing.T) {
	if _, err := InspectRange(nil, cluster.CodeRange{}, true, false, false); err == nil {
		t.Fatal("expected error for nil deps")
	}
	// Synthetic ARM64 context with Info == nil (ret = 0xd65f03c0).
	armDeps := &DecompileNativeDeps{
		Ctx: &AnalysisContext{
			IsARM64:     true,
			DartVersion: "3.9.2",
			Code:        []byte{0xc0, 0x03, 0x5f, 0xd6},
			CodeVA:      0x1000,
			CodeOff:     0,
		},
		SymbolNames: map[uint64]string{0x1000: "Synthetic.ret"},
	}
	r := cluster.CodeRange{PCOffset: 0, Size: 4, RefID: -1}
	res, err := InspectRange(armDeps, r, true, false, false)
	if err != nil {
		t.Fatalf("ARM64 synthetic InspectRange failed: %v", err)
	}
	if res.Name != "Synthetic.ret" || !strings.Contains(res.Disasm, "RET") {
		t.Fatalf("unexpected ARM64 inspect result: name=%q disasm=%q", res.Name, res.Disasm)
	}
	if _, err := InspectRange(armDeps, r, false, true, false); err == nil {
		t.Fatal("expected error when DecompileRangeWithIR is nil and showDecomp=true")
	}

	// Synthetic x86_64 context with Info == nil (ret = 0xc3).
	x64Deps := &DecompileNativeDeps{
		Ctx: &AnalysisContext{
			IsARM64:     false,
			DartVersion: "3.9.2",
			Code:        []byte{0xc3},
			CodeVA:      0x2000,
			CodeOff:     0,
		},
		SymbolNames: map[uint64]string{0x2000: "Synthetic.x64Ret"},
	}
	xr := cluster.CodeRange{PCOffset: 0, Size: 1, RefID: -1}
	xres, err := InspectRange(x64Deps, xr, true, false, false)
	if err != nil {
		t.Fatalf("x64 synthetic InspectRange failed: %v", err)
	}
	if xres.Name != "Synthetic.x64Ret" || !strings.Contains(xres.Disasm, "RET") {
		t.Fatalf("unexpected x64 inspect result: name=%q disasm=%q", xres.Name, xres.Disasm)
	}
}
