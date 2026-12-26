package main

import (
	"archive/zip"
	"debug/elf"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/synthbin"
)

func writeAPK(t *testing.T, name string, files map[string][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for n, data := range files {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenToolInputAcceptsContainers(t *testing.T) {
	arm64 := synthbin.ELF64(elf.EM_AARCH64, "product arm64 android no-compressed-pointers")
	apk := writeAPK(t, "app.apk", map[string][]byte{"lib/arm64-v8a/libapp.so": arm64})

	in, err := openToolInput(apk, nil)
	if err != nil {
		t.Fatalf("openToolInput(APK): %v", err)
	}
	if !in.ARM64 || !in.Temporary || in.BinaryPath == apk {
		t.Fatalf("APK input = %+v, want an ARM64 extraction", in)
	}
	extracted := in.BinaryPath
	if _, err := os.Stat(extracted); err != nil {
		t.Fatalf("extracted binary missing: %v", err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(extracted); !os.IsNotExist(err) {
		t.Fatalf("Close left the extraction %s behind", extracted)
	}

	bare := filepath.Join(t.TempDir(), "libapp.so")
	if err := os.WriteFile(bare, arm64, 0o600); err != nil {
		t.Fatal(err)
	}
	in, err = openToolInput(bare, nil)
	if err != nil {
		t.Fatalf("openToolInput(bare): %v", err)
	}
	defer func() { _ = in.Close() }()
	if in.Temporary || in.BinaryPath != bare {
		t.Fatalf("bare input = %+v, want the file itself", in)
	}
}

func TestGhidraAndIDAAcceptContainers(t *testing.T) {
	x64APK := writeAPK(t, "x64.apk", map[string][]byte{
		"lib/x86_64/libapp.so": synthbin.ELF64(elf.EM_X86_64, "product x64 android no-compressed-pointers"),
	})
	// Before containers were accepted these stopped at "open input ELF: not an
	// ELF"; now they get as far as the ARM64-only check.
	for name, run := range map[string]func([]string) error{"ghidra": cmdGhidra, "ida": cmdIDA} {
		if err := run([]string{x64APK}); err == nil || !strings.Contains(err.Error(), "ARM64-only") {
			t.Errorf("%s on an x86_64 APK = %v, want the ARM64-only refusal", name, err)
		}
	}

	arm64APK := writeAPK(t, "arm64.apk", map[string][]byte{
		"lib/arm64-v8a/libapp.so": synthbin.ELF64(elf.EM_AARCH64, "product arm64 android no-compressed-pointers"),
	})
	if err := cmdGhidra([]string{arm64APK, "--gui"}); err == nil || !strings.Contains(err.Error(), "--gui") {
		t.Errorf("ghidra --gui on an APK = %v, want a refusal explaining the extraction is temporary", err)
	}
}

func TestFingerprintAcceptsContainers(t *testing.T) {
	apk := writeAPK(t, "app.apk", map[string][]byte{
		"lib/arm64-v8a/libapp.so": synthbin.ELF64(elf.EM_AARCH64, "product arm64 android no-compressed-pointers"),
	})
	out := filepath.Join(t.TempDir(), "fp.json")
	if err := cmdFingerprint([]string{"--lib", apk, "--out", out}); err != nil {
		t.Fatalf("cmdFingerprint(APK): %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Path         string `json:"path"`
		SnapshotHash string `json:"snapshot_hash"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Path != apk+"!lib/arm64-v8a/libapp.so" || rep.SnapshotHash != synthbin.DartHash {
		t.Fatalf("report = %+v, want the container entry and the snapshot hash", rep)
	}
}
