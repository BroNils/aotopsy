package analysis

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveLiveTempFilesDeletesLeakedExtractions(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "a.zip")
	writeZipFiles(t, archive, map[string][]byte{"entry": []byte("payload")})
	zr, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = zr.Close() }()

	leaked, _, _, err := extractZipEntryToTemp(zr.File[0], "aotopsy-leak-*", 1<<20, &archiveWorkBudget{})
	if err != nil {
		t.Fatal(err)
	}
	released, _, _, err := extractZipEntryToTemp(zr.File[0], "aotopsy-released-*", 1<<20, &archiveWorkBudget{})
	if err != nil {
		t.Fatal(err)
	}
	if err := removeTempFile(released); err != nil {
		t.Fatal(err)
	}

	RemoveLiveTempFiles()
	if _, err := os.Stat(leaked); !os.IsNotExist(err) {
		t.Fatalf("leaked extraction %s survived RemoveLiveTempFiles (stat err %v)", leaked, err)
	}
	liveTempFiles.mu.Lock()
	defer liveTempFiles.mu.Unlock()
	if len(liveTempFiles.paths) != 0 {
		t.Fatalf("registry not empty after RemoveLiveTempFiles: %v", liveTempFiles.paths)
	}
}

func TestOpenedInputCloseForgetsItsTempFile(t *testing.T) {
	apk := filepath.Join(t.TempDir(), "arm32.apk")
	writeZipFiles(t, apk, map[string][]byte{"lib/armeabi-v7a/libapp.so": synthARM32ELF(t)})
	opened, err := OpenInput(apk, OpenInputOptions{})
	if err != nil {
		t.Fatal(err)
	}
	liveTempFiles.mu.Lock()
	_, tracked := liveTempFiles.paths[opened.BinaryPath]
	liveTempFiles.mu.Unlock()
	if !tracked {
		t.Fatalf("extracted binary %s is not tracked for interrupt cleanup", opened.BinaryPath)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	liveTempFiles.mu.Lock()
	defer liveTempFiles.mu.Unlock()
	if _, still := liveTempFiles.paths[opened.BinaryPath]; still {
		t.Fatalf("Close left %s in the tracking registry", opened.BinaryPath)
	}
}
