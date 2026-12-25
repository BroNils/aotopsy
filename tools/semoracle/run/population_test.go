package run

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/tools/semoracle/judge"
)

func TestReadPins(t *testing.T) {
	pins, err := ReadPins(strings.NewReader(hashA + "  dart-1-arm64.so\n" + hashB + "  dart-1-x64.so\n"))
	if err != nil || len(pins) != 2 || pins["dart-1-x64.so"] != hashB {
		t.Errorf("%v, %v", pins, err)
	}
	for name, text := range map[string]string{
		"empty":      "",
		"no hash":    "dart-1-x64.so\n",
		"short hash": "abcd  dart-1-x64.so\n",
		"a path":     hashA + "  out/dart-1-x64.so\n",
		"twice":      hashA + "  a.so\n" + hashB + "  a.so\n",
	} {
		if _, err := ReadPins(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFind(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	pins := map[string]string{}
	write := func(dir, name string, pinned bool) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		if pinned {
			pins[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
		}
	}
	write(second, "dart-1-arm64.so", true)
	write(first, "dart-2-x64.so", true)
	// Of other populations and architectures, or no binaries.
	write(second, "dart-3-cmp-x64.so", false)
	write(second, "dart-3-bw-arm32.so", false)
	write(second, "SHA256SUMS", false)
	dirs := []string{first, second}

	bins, problems := Find(pins, dirs)
	if len(problems) > 0 || len(bins) != 2 || bins[0].Sample != "dart-1-arm64" || bins[0].Path != filepath.Join(second, "dart-1-arm64.so") || bins[0].SHA256 != pins["dart-1-arm64.so"] {
		t.Fatalf("%+v, %q", bins, problems)
	}

	write(second, "dart-4-x64.so", false)
	_, problems = Find(pins, dirs)
	expect(t, "extra", problems, []string{"extra binary", "dart-4-x64.so"})
	write(second, "dart-4-x64.so", true)

	write(second, "dart-2-x64.so", false)
	_, problems = Find(pins, dirs)
	expect(t, "in two places", problems, []string{"extra binary", filepath.Join(second, "dart-2-x64.so")})
	if err := os.Remove(filepath.Join(second, "dart-2-x64.so")); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(first, "dart-2-x64.so"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(second, "dart-1-arm64.so")); err != nil {
		t.Fatal(err)
	}
	bins, problems = Find(pins, dirs)
	expect(t, "changed", problems, []string{"changed binary", "dart-2-x64.so"})
	expect(t, "missing", problems, []string{"missing binary", "dart-1-arm64.so"})
	if len(problems) != 2 || len(bins) != 1 {
		t.Errorf("%+v, %q", bins, problems)
	}

	_, problems = Find(pins, []string{filepath.Join(first, "nowhere")})
	expect(t, "no directory", problems, []string{"nowhere"})
}

func TestResultsFile(t *testing.T) {
	results := recorded()
	results[0], results[4] = results[4], results[0]
	var out strings.Builder
	if err := WriteResults(&out, results); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 || !strings.Contains(lines[0], `"VA":4096`) || !strings.Contains(lines[0], "arm64") || !strings.Contains(lines[4], `"VA":8192`) || !strings.Contains(lines[4], "x64") {
		t.Errorf("%s", out.String())
	}
	if results[0].Sample != "dart-1-x64" {
		t.Error("the results of the caller are in another order now")
	}
}

func TestSummary(t *testing.T) {
	results := append(recorded(), result("dart-1-x64", "g", 0x9000, judge.Unmodelled, "handlers"), result("dart-1-x64", "h", 0x9100, judge.Unreadable, "syntax"))
	got := Summary(results)
	for _, want := range []string{"arm64", "x64", "total", "honest args", "5 of 7", "71.4%"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if Summary(nil) == "" {
		t.Error("nothing about no functions")
	}
}
