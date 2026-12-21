package analysis

import (
	"path/filepath"
	"strings"
	"testing"
)

// container.txt lands in a shareable export tree; it must name the input,
// not reveal where it sits on the user's disk.
func TestContainerManifestRecordsInputBaseNameOnly(t *testing.T) {
	input := filepath.Join(t.TempDir(), "private-dir", "app-release.apk")
	got := containerManifest(&ContainerMetadata{Kind: "apk", InputPath: input, InnerPath: "lib/arm64-v8a/libapp.so"}, "arm64", "3.9.2")
	if !strings.Contains(got, "input: app-release.apk\n") || strings.Contains(got, "private-dir") {
		t.Fatalf("container.txt leaks the local path:\n%s", got)
	}
	if !strings.Contains(got, "inner_path: lib/arm64-v8a/libapp.so\n") || !strings.Contains(got, "dart_version: 3.9.2\n") {
		t.Fatalf("container.txt lost fields:\n%s", got)
	}
}
