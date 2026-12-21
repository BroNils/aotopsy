package frida

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/snapshot"
)

func exportMetaWithHookSite(t *testing.T) FridaMetadata {
	t.Helper()
	meta := finalizeTestMetadata(t, FridaMetadata{
		SchemaVersion:      MetadataSchemaVersion,
		SourceSHA256:       testSourceSHA256,
		SourceSize:         1234,
		ModuleName:         "libapp.so",
		DartVersion:        "3.9.2",
		Architecture:       "arm64",
		CompressedPointers: true,
		PointerSize:        4,
		THRReg:             "x26",
		PPReg:              "x27",
		DTReg:              "x21",
		HeapBaseMode:       "heap_bits",
		HeapBaseReg:        "x28",
		HeaderBitOffset:    12,
		HeaderBitWidth:     20,
		Functions:          []FridaFunction{{Name: "User.login", VA: "0x1000", Size: 64}},
	})
	prof := snapshot.ProfileForVersion("3.9.2")
	prof.CompressedPointers = true
	meta.DartLayout = BuildDartLayout(prof, true)
	meta.HookSites = []FridaHookSite{{VA: "0x1000", EntryVA: "0x1018", Guard: "fd7bbfa9"}}
	return meta
}

// frida-export hooks each installed function at its entry point (where static
// calls land), guarded, and decodes return values with the shared decoder,
// while its events keep naming the function by its payload start.
func TestGenerateFridaScriptHooksEntryWithGuardAndDecoder(t *testing.T) {
	meta := exportMetaWithHookSite(t)
	script, err := GenerateFridaScript(meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`{addr: "0x1000", name: "User.login", entry: "0x1018", guard: "fd7bbfa9"}`,
		"function decodeDartVal(val, ctx)",
		"decodeDartVal(retval, this.context)",
		"verifyGuardBytes(addr, hook.guard)",
		"parseInt(hook.entry || hook.addr, 16)",
		"function_va: h.addr",
		`heapReg: "x28"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("export script missing %q", want)
		}
	}
	if nodeBin, err := exec.LookPath("node"); err == nil {
		p := filepath.Join(t.TempDir(), "frida_hooks.js")
		if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(nodeBin, "--check", p).CombinedOutput(); err != nil {
			t.Fatalf("node --check: %v\n%s", err, out)
		}
	}
}

func TestValidateMetadataRejectsInconsistentHookSites(t *testing.T) {
	for name, mutate := range map[string]func(*FridaMetadata){
		"wrong function": func(m *FridaMetadata) { m.HookSites[0].VA = "0x2000" },
		"bad entry":      func(m *FridaMetadata) { m.HookSites[0].EntryVA = "1018" },
		"bad guard":      func(m *FridaMetadata) { m.HookSites[0].Guard = "xyz" },
		"extra site":     func(m *FridaMetadata) { m.HookSites = append(m.HookSites, m.HookSites[0]) },
	} {
		meta := exportMetaWithHookSite(t)
		mutate(&meta)
		if err := ValidateMetadata(meta); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidateMetadata(exportMetaWithHookSite(t)); err != nil {
		t.Fatalf("consistent hook sites rejected: %v", err)
	}
}
