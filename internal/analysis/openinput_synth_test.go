package analysis

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"aotopsy/internal/synthbin"
)

// Hermetic container fixtures: the synthetic ARM32 ELF below and the ELF64 /
// Mach-O builders in internal/synthbin all pass snapshot.ExtractIdentity, so the
// OpenInput container logic runs in CI without a samples/ corpus.

const synthARM32Feature = "product arm android no-compressed-pointers"

func synthARM32ELF(t *testing.T) []byte {
	t.Helper()
	return buildSyntheticARM32DartSOBytes(t, synthbin.DartHash, synthARM32Feature)
}

func writeTree(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for rel, data := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeManyFiles(t *testing.T, dir string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d", i)), []byte{1}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
