package analysis

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/frida"
	"aotopsy/internal/snapshot"
)

func fridaHookContext(isARM64 bool) *AnalysisContext {
	code := make([]byte, 0x40)
	for i := range code {
		code[i] = byte(i)
	}
	return &AnalysisContext{
		Code:         code,
		CodeVA:       0x1000,
		Ranges:       []cluster.CodeRange{{RefID: 1, PCOffset: 0, Size: 0x20}, {RefID: 2, PCOffset: 0x20, Size: 0x20}},
		EntryOffsets: map[uint64]uint64{0x1000: 24},
		IsARM64:      isARM64,
	}
}

// Static calls land past the monomorphic checked-entry prefix
// (sdk.PolymorphicEntryOffsetAOT); the hook must sit there, guarded by the
// bytes found there, or it never fires for direct calls.
func TestFridaHookUsesEntryPointAndGuardBytes(t *testing.T) {
	ctx := fridaHookContext(true)
	fir := &decompiler.FuncIR{ArgRegs: []string{"x1", "x2"}, ArgRegIndices: []int{0}}
	h, ok := ctx.FridaHook(ctx.Ranges[0], "A.f", fir)
	if !ok || h.VA != 0x1000+24 || h.Name != "A.f" || !bytes.Equal(h.GuardBytes, ctx.Code[24:28]) {
		t.Fatalf("monomorphic entry hook = %+v ok=%v", h, ok)
	}
	if len(h.ArgRegs) != 1 || h.ArgRegs[0] != "x1" {
		t.Fatalf("ArgRegs = %v", h.ArgRegs)
	}
	h, ok = ctx.FridaHook(ctx.Ranges[1], "B.g", nil)
	if !ok || h.VA != 0x1020 || !bytes.Equal(h.GuardBytes, ctx.Code[0x20:0x24]) || h.ArgRegs != nil {
		t.Fatalf("plain entry hook = %+v ok=%v", h, ok)
	}
	x64 := fridaHookContext(false)
	if h, ok := x64.FridaHook(x64.Ranges[1], "B.g", nil); !ok || !bytes.Equal(h.GuardBytes, x64.Code[0x20:0x28]) {
		t.Fatalf("x86_64 guard = %x ok=%v, want 8 bytes", h.GuardBytes, ok)
	}
}

// --func takes any address inside a function; the script must still hook
// that function's entry, never the address the user typed.
func TestEmitSingleFuncFridaHooksEntryNotTypedVA(t *testing.T) {
	ctx := fridaHookContext(true)
	r := cluster.FindRangeContainingVA(ctx.Ranges, ctx.CodeVA, ctx.CodeOff, 0x1010)
	if r == nil {
		t.Fatal("no range")
	}
	fir := &decompiler.FuncIR{Name: "A.f"}
	hook, ok := ctx.FridaHook(*r, "A.f", fir)
	if !ok {
		t.Fatal("no hook")
	}
	out := filepath.Join(t.TempDir(), "hooks.js")
	if err := EmitSingleFuncFrida("libapp.so", true, fir, hook, out, frida.FridaOptions{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "va: 0x1018,") || strings.Contains(string(b), "va: 0x1010,") {
		t.Fatalf("script does not hook the entry 0x1018:\n%s", b)
	}
}

// frida-export attaches each installed function at the same entry point and
// guard as every other generator (AnalysisContext.FridaHook), and refuses an
// installed function the analysed binary has no code for.
func TestFridaHookSitesUseSharedHookBuilder(t *testing.T) {
	ctx := fridaHookContext(true)
	sites, err := fridaHookSites(ctx, []frida.FridaFunction{{VA: "0x1000", Name: "A.f"}, {VA: "0x1020", Name: "B.g"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []frida.FridaHookSite{
		{VA: "0x1000", EntryVA: "0x1018", Guard: "18191a1b"},
		{VA: "0x1020", EntryVA: "0x1020", Guard: "20212223"},
	}
	if len(sites) != 2 || sites[0] != want[0] || sites[1] != want[1] {
		t.Fatalf("sites = %+v, want %+v", sites, want)
	}
	if _, err := fridaHookSites(ctx, []frida.FridaFunction{{VA: "0x5000", Name: "X.y"}}); err == nil {
		t.Fatal("installed function without code accepted")
	}
}

// frida-export's runtime contract has arm64 and x64 shapes only; an ARM32
// build used to be labelled "x64" and fail on a misleading provenance
// mismatch.
func TestBuildFridaMetadataRefusesARM32(t *testing.T) {
	ctx := &AnalysisContext{
		Info:        &snapshot.Info{Version: snapshot.ProfileForVersion("3.9.2")},
		Arch:        binfmt.ArchARM32,
		DartVersion: "3.9.2",
	}
	// The directory is empty: the refusal must come before any artifact is read.
	_, err := BuildFridaMetadata(ctx, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "armeabi-v7a") {
		t.Fatalf("err = %v, want an explicit ARM32 refusal", err)
	}
}

// The runtime module is what was actually opened inside a container, not a
// guess from the input's file suffix: an unpacked iOS app directory loads
// App, not libapp.so.
func TestFridaModuleName(t *testing.T) {
	cases := []struct {
		inner, fallback, want string
	}{
		{"Payload/Runner.app/Frameworks/App.framework/App", "Runner.app", "App"},
		{"lib/arm64-v8a/libapp.so", "base.apk", "libapp.so"},
		{"config.arm64_v8a.apk!lib/arm64-v8a/libapp.so", "app.xapk", "libapp.so"},
		{`Runner.app\Frameworks\App.framework\App`, "Runner.app", "App"},
		{"", "dart-3.9.2-arm64.so", "dart-3.9.2-arm64.so"},
	}
	for _, tc := range cases {
		ctx := &AnalysisContext{Container: &ContainerMetadata{InnerPath: tc.inner}}
		if got := FridaModuleName(ctx, tc.fallback); got != tc.want {
			t.Errorf("FridaModuleName(%q, %q) = %q, want %q", tc.inner, tc.fallback, got, tc.want)
		}
	}
	if got := FridaModuleName(&AnalysisContext{}, "libapp.so"); got != "libapp.so" {
		t.Errorf("bare binary: %q", got)
	}
}
