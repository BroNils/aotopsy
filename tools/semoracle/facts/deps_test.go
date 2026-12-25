package facts

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const oracle = "aotopsy/tools/semoracle/"

// allowed are the product packages an oracle package may reach, directly or not:
// the format layer and the SDK facts. Everything else in internal/ is, or can lead
// to, the code under test (tools/semoracle/RULES.md R16).
var allowed = []string{
	"aotopsy/internal/elfx", "aotopsy/internal/binfmt", "aotopsy/internal/snapshot", "aotopsy/internal/cluster",
	"aotopsy/internal/sdk", "aotopsy/internal/vmtables", "aotopsy/internal/dartfmt",
	"aotopsy/internal/arch", "aotopsy/internal/arch/arm64", "aotopsy/internal/arch/x86",
}

func forbidden(imports []string) []string {
	return slices.DeleteFunc(imports, func(p string) bool {
		return !strings.HasPrefix(p, "aotopsy/internal/") || slices.Contains(allowed, p)
	})
}

// goList runs `go list` with the oracle's build tag in the module root.
func goList(t *testing.T, args ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-tags", "semoracle"}, args...)...)
	cmd.Dir = filepath.Join("..", "..", "..")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v\n%s", args, err, stderr.String())
	}
	return strings.Fields(string(out))
}

func TestImports(t *testing.T) {
	for _, name := range []string{"mem", "facts", "machine", "text", "replay", "judge"} {
		t.Run(name, func(t *testing.T) {
			if bad := forbidden(goList(t, "-deps", oracle+name)); len(bad) > 0 {
				t.Errorf("%s depends on %v", name, bad)
			}
		})
	}
	// These reach the decompiler through text/source, which fetches the text.
	for _, name := range []string{"run", "cmd/oracle"} {
		t.Run(name, func(t *testing.T) {
			if bad := forbidden(goList(t, "-f", `{{join .Imports "\n"}}`, oracle+name)); len(bad) > 0 {
				t.Errorf("%s imports %v", name, bad)
			}
		})
	}
	t.Run("product", func(t *testing.T) {
		for _, p := range goList(t, "-deps", "aotopsy/cmd/aotopsy") {
			if strings.HasPrefix(p+"/", oracle) {
				t.Errorf("aotopsy depends on %s", p)
			}
		}
	})
}
