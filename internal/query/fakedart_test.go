package query

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestFormatStrictDart needs a `dart` executable on PATH even on CI runners
// (Linux, macOS, Windows) where the Dart SDK is not installed. Following the
// same self-binary pattern as internal/sdktest/fakegh_test.go, installFakeDart
// copies the compiled test binary to <dir>/dart[.exe], and TestMain executes
// the fake formatter when fakeDartModeEnv is set.
const fakeDartModeEnv = "AOTOPSY_FAKE_DART_MODE"

const (
	fakeDartFormat   = "format"
	fakeDartOversize = "oversize"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeDartModeEnv); mode != "" {
		os.Exit(runFakeDart(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func installFakeDart(t *testing.T, mode string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := "dart"
	if runtime.GOOS == "windows" {
		name = "dart.exe"
	}
	binDir := t.TempDir()
	dst := filepath.Join(binDir, name)
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv(fakeDartModeEnv, mode)
}

func runFakeDart(mode string, args []string) int {
	if len(args) != 2 || args[0] != "format" || args[1] != "--output=show" {
		fmt.Fprintf(os.Stderr, "unexpected dart args: %v\n", args)
		return 2
	}
	srcBytes, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
		return 1
	}
	src := string(srcBytes)
	switch mode {
	case fakeDartFormat:
		if strings.Contains(src, "broken(") {
			fmt.Fprintln(os.Stderr, "Could not format because the source could not be parsed.")
			return 65
		}
		if strings.Contains(src, "int add(int a,int b){return a+b;}") {
			fmt.Print("int add(int a, int b) {\n  return a + b;\n}\n")
			return 0
		}
		fmt.Print(src)
		return 0
	case fakeDartOversize:
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("a"), (2<<20)+128))
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown fake dart mode: %s\n", mode)
		return 3
	}
}
