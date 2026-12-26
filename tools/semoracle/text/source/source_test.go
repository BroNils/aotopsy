package source

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The text the oracle judges is the one a user reads: Emit gives what
// `aotopsy inspect --decompile` prints for the same function, without the header
// lines and the newline Println appends (tools/semoracle/RULES.md R19).
func TestSourceIsWhatUsersGet(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	so := filepath.Join(home, "dev", "backward_gt", "out", "dart-3.13.0-arm64.so")
	if _, err := os.Stat(so); err != nil {
		t.Skipf("sample %s is absent", so)
	}
	bin := filepath.Join(t.TempDir(), "aotopsy")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "aotopsy/cmd/aotopsy").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "inspect", so, "--find", "bwInterp", "--decompile").Output()
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	head, printed, ok := strings.Cut(string(out), "// --- Decompiled Dart ---\n")
	m := regexp.MustCompile(`(?m)^=== bwInterp\S* @ 0x([0-9a-f]+) `).FindStringSubmatch(head)
	if !ok || m == nil {
		t.Fatalf("inspect printed no bwInterp:\n%s", out)
	}
	va, err := strconv.ParseUint(m[1], 16, 64)
	if err != nil {
		t.Fatal(err)
	}

	texts, err := Open(so)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = texts.Close() }()
	got, err := texts.Emit(va)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSuffix(printed, "\n"); got != want {
		t.Errorf("Emit(0x%x) is not what inspect prints\n--- Emit ---\n%s\n--- inspect ---\n%s", va, got, want)
	}

	if _, err := texts.Emit(1); err == nil {
		t.Error("Emit(1) gave text for an address outside every function")
	}
}
