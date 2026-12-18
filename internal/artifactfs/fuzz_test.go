package artifactfs

import (
	"path/filepath"
	"strings"
	"testing"
)

// FuzzValidateRelativePath asserts ValidateRelativePath never panics and never
// accepts traversal, absolute paths, NUL bytes, or empty/dot segments across
// both slash and backslash separators.
func FuzzValidateRelativePath(f *testing.F) {
	for _, seed := range []string{
		"", ".", "..", "../escape", `..\escape`, "a/../../b", "/etc/passwd", `a\b`,
		"dir/file.txt", "CON", "aux.dart", "foo\x00bar", "a//b", "a/./b",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, rel string) {
		if err := ValidateRelativePath(rel); err != nil {
			return
		}
		norm := strings.ReplaceAll(rel, `\`, "/")
		if rel == "" || strings.HasPrefix(norm, "/") || strings.ContainsRune(rel, '\x00') {
			t.Fatalf("ValidateRelativePath accepted unsafe path %q", rel)
		}
		for _, seg := range strings.Split(norm, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("ValidateRelativePath accepted unsafe segment %q in %q", seg, rel)
			}
		}
		if !filepath.IsLocal(filepath.FromSlash(norm)) {
			t.Fatalf("ValidateRelativePath accepted non-local path %q", rel)
		}
	})
}
