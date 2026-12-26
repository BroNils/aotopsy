package query

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"aotopsy/internal/analysis"
)

func TestMatchesDaemonInputSkipsHashingForUnchangedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(path, []byte("container bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := analysis.OpenInputOptions{PreferABI: "armeabi-v7a"}
	meta := &BinarySummary{SHA256: "abc123", Arch: "arm32", InputStamp: statInput(path, in.PreferABI)}
	if meta.InputStamp == nil {
		t.Fatal("statInput(regular file) = nil")
	}

	hashes := 0
	digest := func(string, analysis.OpenInputOptions) (string, string, error) {
		hashes++
		return "ABC123", "arm32", nil
	}

	if !matchesDaemonInput(meta, path, in, digest) || hashes != 0 {
		t.Fatalf("unchanged file: match=%v hashes=%d, want a match without hashing", matchesDaemonInput(meta, path, in, digest), hashes)
	}

	// A different ABI selects a different binary: the stamp must not vouch for it.
	if !matchesDaemonInput(meta, path, analysis.OpenInputOptions{PreferABI: "x86_64"}, digest) || hashes != 1 {
		t.Fatalf("different ABI must fall back to hashing (hashes=%d)", hashes)
	}

	// Changed size or content falls back to hashing and is judged by the digest.
	if err := os.WriteFile(path, []byte("container bytes, edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	hashes = 0
	mismatch := func(string, analysis.OpenInputOptions) (string, string, error) {
		hashes++
		return "other", "arm32", nil
	}
	if matchesDaemonInput(meta, path, in, mismatch) || hashes != 1 {
		t.Fatalf("modified file: want hashing and a mismatch (hashes=%d)", hashes)
	}

	// A failing digest never matches.
	failing := func(string, analysis.OpenInputOptions) (string, string, error) { return "", "", errors.New("boom") }
	if matchesDaemonInput(meta, path, in, failing) {
		t.Fatal("digest error must not match")
	}
}

// Both slices of a universal Mach-O share the whole-file SHA-256, so a daemon
// serving the arm64 slice must not answer a request for the x86_64 slice.
func TestMatchesDaemonInputRequiresTheSameSlice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "App")
	if err := os.WriteFile(path, []byte("universal"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemon := &BinarySummary{SHA256: "same-whole-file-digest", Arch: "arm64"}
	asks := func(arch string) func(string, analysis.OpenInputOptions) (string, string, error) {
		return func(string, analysis.OpenInputOptions) (string, string, error) {
			return "SAME-WHOLE-FILE-DIGEST", arch, nil
		}
	}
	in := analysis.OpenInputOptions{PreferABI: "x86_64"}
	if matchesDaemonInput(daemon, path, in, asks("x64")) {
		t.Fatal("a daemon on the arm64 slice matched a request resolving to the x64 slice")
	}
	if !matchesDaemonInput(daemon, path, analysis.OpenInputOptions{}, asks("arm64")) {
		t.Fatal("same digest and same slice must match")
	}
}

func TestStatInputIgnoresDirectories(t *testing.T) {
	if st := statInput(t.TempDir(), ""); st != nil {
		t.Fatalf("statInput(dir) = %+v, want nil (a directory mtime does not track nested files)", st)
	}
}
