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
	meta := &BinarySummary{SHA256: "abc123", InputStamp: statInput(path, in.PreferABI)}
	if meta.InputStamp == nil {
		t.Fatal("statInput(regular file) = nil")
	}

	hashes := 0
	digest := func(string, analysis.OpenInputOptions) (string, error) {
		hashes++
		return "ABC123", nil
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
	mismatch := func(string, analysis.OpenInputOptions) (string, error) { hashes++; return "other", nil }
	if matchesDaemonInput(meta, path, in, mismatch) || hashes != 1 {
		t.Fatalf("modified file: want hashing and a mismatch (hashes=%d)", hashes)
	}

	// A failing digest never matches.
	failing := func(string, analysis.OpenInputOptions) (string, error) { return "", errors.New("boom") }
	if matchesDaemonInput(meta, path, in, failing) {
		t.Fatal("digest error must not match")
	}
}

func TestStatInputIgnoresDirectories(t *testing.T) {
	if st := statInput(t.TempDir(), ""); st != nil {
		t.Fatalf("statInput(dir) = %+v, want nil (a directory mtime does not track nested files)", st)
	}
}
