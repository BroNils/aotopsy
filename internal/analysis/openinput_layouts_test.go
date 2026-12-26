package analysis

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/synthbin"
)

func hasWarning(meta ContainerMetadata, parts ...string) bool {
	for _, w := range meta.MetadataWarnings {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(w, p)
		}
		if ok {
			return true
		}
	}
	return false
}

func TestOpenInputDirKnownLayoutIgnoresScanBudget(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string][]byte{"lib/armeabi-v7a/libapp.so": synthARM32ELF(t)})
	// Sorts before lib/ and used to exhaust the 4096-entry walk budget.
	writeManyFiles(t, filepath.Join(root, "assets", "flutter_assets", "assets", "images"), maxDirWalkEntries+100)

	opened, err := OpenInput(root, OpenInputOptions{})
	if err != nil {
		t.Fatalf("OpenInput(asset-heavy dir): %v", err)
	}
	defer func() { _ = opened.Close() }()
	if opened.Meta.InnerPath != "lib/armeabi-v7a/libapp.so" || opened.Meta.ABI != "armeabi-v7a" {
		t.Fatalf("unexpected meta: %+v", opened.Meta)
	}
}

func TestOpenInputDirWalkFallbackReportsItsLimits(t *testing.T) {
	so := synthARM32ELF(t)

	t.Run("depth limit is named when nothing else is found", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string][]byte{"a/b/c/d/e/f/g/lib/armeabi-v7a/libapp.so": so})
		_, err := OpenInput(root, OpenInputOptions{})
		if !errors.Is(err, ErrNoAOTBinary) || !strings.Contains(err.Error(), "depth limit") {
			t.Fatalf("OpenInput(deep dir) = %v, want ErrNoAOTBinary naming the depth limit", err)
		}
	})

	t.Run("entry budget is named when nothing is found", func(t *testing.T) {
		root := t.TempDir()
		writeManyFiles(t, filepath.Join(root, "x"), maxDirWalkEntries+100)
		_, err := OpenInput(root, OpenInputOptions{})
		if !errors.Is(err, ErrNoAOTBinary) || !strings.Contains(err.Error(), "entry limit") {
			t.Fatalf("OpenInput(huge dir) = %v, want ErrNoAOTBinary naming the entry limit", err)
		}
	})

	t.Run("a candidate found before the budget ran out is kept", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string][]byte{"build/out/lib/armeabi-v7a/libapp.so": so})
		writeManyFiles(t, filepath.Join(root, "zz"), maxDirWalkEntries+100)
		opened, err := OpenInput(root, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput: %v", err)
		}
		defer func() { _ = opened.Close() }()
		if opened.Meta.InnerPath != "build/out/lib/armeabi-v7a/libapp.so" {
			t.Fatalf("unexpected inner path %q", opened.Meta.InnerPath)
		}
		if !hasWarning(opened.Meta, "entry limit") {
			t.Fatalf("want a warning naming the entry limit, got %q", opened.Meta.MetadataWarnings)
		}
	})
}

func TestOpenInputDirMetadataIsScopedToFlutterAssets(t *testing.T) {
	noticesZ := zlibCompress(t, []byte("realpkg\n\nMIT\n"))
	root := t.TempDir()
	writeTree(t, root, map[string][]byte{
		"lib/armeabi-v7a/libapp.so":                        synthARM32ELF(t),
		"assets/flutter_assets/NOTICES.Z":                  noticesZ,
		"META-INF/NOTICES":                                 []byte("decoypkg\n\nGPL\n"),
		"AAA/NOTICES.Z":                                    zlibCompress(t, []byte("decoyz\n\nGPL\n")),
		"assets/flutter_assets/packages/p/NOTICES":         []byte("nestedpkg\n\nBSD\n"),
		"assets/flutter_assets/packages/p/kernel_blob.bin": []byte("x"),
	})
	opened, err := OpenInput(root, OpenInputOptions{})
	if err != nil {
		t.Fatalf("OpenInput: %v", err)
	}
	defer func() { _ = opened.Close() }()
	if len(opened.Meta.Dependencies) != 1 || opened.Meta.Dependencies[0].Name != "realpkg" {
		t.Fatalf("dependencies = %+v, want only realpkg from assets/flutter_assets/NOTICES.Z", opened.Meta.Dependencies)
	}

	stray := t.TempDir()
	writeTree(t, stray, map[string][]byte{"elsewhere/kernel_blob.bin": []byte("x")})
	if _, err := OpenInput(stray, OpenInputOptions{}); !errors.Is(err, ErrNoAOTBinary) || errors.Is(err, ErrFlutterDebugBuild) {
		t.Fatalf("OpenInput(stray kernel_blob.bin) = %v, want plain ErrNoAOTBinary", err)
	}
}

func TestOpenInputDirMetadataFailuresAreWarnings(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string][]byte{
		"lib/armeabi-v7a/libapp.so":       synthARM32ELF(t),
		"assets/flutter_assets/NOTICES.Z": []byte("not zlib"),
	})
	writeManyFiles(t, filepath.Join(root, "assets", "flutter_assets", "x"), 1)
	opened, err := OpenInput(root, OpenInputOptions{})
	if err != nil {
		t.Fatalf("OpenInput: %v", err)
	}
	defer func() { _ = opened.Close() }()
	if !hasWarning(opened.Meta, "NOTICES.Z") {
		t.Fatalf("want a warning naming NOTICES.Z, got %q", opened.Meta.MetadataWarnings)
	}
}

func TestOpenInputDirMacOSAppBundle(t *testing.T) {
	app := t.TempDir()
	fw := filepath.Join(app, "Contents", "Frameworks", "App.framework")
	writeTree(t, app, map[string][]byte{
		"Contents/Frameworks/App.framework/Versions/A/App": synthbin.MachO(macho.CpuArm64, 0),
	})
	// Real macOS framework bundles expose the binary through symlinks, which the
	// scan must never follow.
	if err := os.Symlink("A", filepath.Join(fw, "Versions", "Current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Versions/Current/App", filepath.Join(fw, "App")); err != nil {
		t.Fatal(err)
	}

	opened, err := OpenInput(app, OpenInputOptions{})
	if err != nil {
		t.Fatalf("OpenInput(.app): %v", err)
	}
	defer func() { _ = opened.Close() }()
	want := filepath.ToSlash(filepath.Join("Contents", "Frameworks", "App.framework", "Versions", "A", "App"))
	if opened.Meta.InnerPath != want || opened.Meta.ABI != "macos" || opened.Meta.Format != binfmt.FormatMachO {
		t.Fatalf("unexpected meta: %+v", opened.Meta)
	}
}

// Once the best ABI is selected and the preferred metadata is loaded, later
// nested APKs cannot change the result and must not even be extracted: the
// second one here is not a zip, so touching it would fail the open.
func TestOpenInputXAPKStopsExtractingWhenResultCannotImprove(t *testing.T) {
	var manifest bytes.Buffer
	encodeTestStandardMessage(&manifest, map[string]any{"assets/a.png": []any{}})
	first := buildTestZIPBytes(t, map[string][]byte{
		"lib/arm64-v8a/libapp.so":                 synthbin.ELF64(elf.EM_AARCH64, "product arm64 android no-compressed-pointers"),
		"assets/flutter_assets/NOTICES.Z":         zlibCompress(t, []byte("realpkg\n\nMIT\n")),
		"assets/flutter_assets/AssetManifest.bin": manifest.Bytes(),
	})
	xapk := filepath.Join(t.TempDir(), "bundle.xapk")
	writeZipFiles(t, xapk, map[string][]byte{
		"a_base.apk":    first,
		"b_garbage.apk": []byte("this is not a zip archive"),
	})
	opened, err := OpenInput(xapk, OpenInputOptions{})
	if err != nil {
		t.Fatalf("OpenInput: %v", err)
	}
	defer func() { _ = opened.Close() }()
	if opened.Meta.ABI != "arm64-v8a" || len(opened.Meta.Dependencies) != 1 || len(opened.Meta.Assets) != 1 {
		t.Fatalf("unexpected meta: %+v", opened.Meta)
	}
}

func TestOpenInputIPAUniversalMachO(t *testing.T) {
	fat := synthbin.Fat(
		synthbin.FatEntry{CPU: macho.CpuAmd64, Subtype: 3, Data: synthbin.MachO(macho.CpuAmd64, 3)},
		synthbin.FatEntry{CPU: macho.CpuArm64, Subtype: 0, Data: synthbin.MachO(macho.CpuArm64, 0)},
	)
	ipa := filepath.Join(t.TempDir(), "Runner.ipa")
	writeZipFiles(t, ipa, map[string][]byte{"Payload/Runner.app/Frameworks/App.framework/App": fat})

	opened, err := OpenInput(ipa, OpenInputOptions{})
	if err != nil {
		t.Fatalf("OpenInput(IPA with universal App): %v", err)
	}
	defer func() { _ = opened.Close() }()
	want := sha256.Sum256(fat)
	if opened.Meta.ABI != "ios" || opened.Meta.BinarySHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("unexpected meta: %+v", opened.Meta)
	}
	bin, err := OpenBinary(opened.BinaryPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bin.Close() }()
	if bin.Arch() != binfmt.ArchARM64 {
		t.Fatalf("slice arch = %v, want arm64", bin.Arch())
	}
}

func TestOpenInputIPAFairPlayEncrypted(t *testing.T) {
	ipa := filepath.Join(t.TempDir(), "AppStore.ipa")
	writeZipFiles(t, ipa, map[string][]byte{
		"Payload/Runner.app/Frameworks/App.framework/App": synthbin.MachO(macho.CpuArm64, 0, synthbin.EncryptionInfoCmd(1)),
	})
	if _, err := OpenInput(ipa, OpenInputOptions{}); !errors.Is(err, binfmt.ErrEncrypted) {
		t.Fatalf("OpenInput(encrypted IPA) = %v, want binfmt.ErrEncrypted", err)
	}
}

func TestOpenInputMetadataFailuresNeverHideTheBinary(t *testing.T) {
	so := synthARM32ELF(t)

	t.Run("NOTICES.Z expansion bomb", func(t *testing.T) {
		var bomb bytes.Buffer
		zw := zlib.NewWriter(&bomb)
		zeros := make([]byte, 1<<20)
		for i := 0; i < 33; i++ {
			if _, err := zw.Write(zeros); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		apk := filepath.Join(t.TempDir(), "bomb.apk")
		writeZipFiles(t, apk, map[string][]byte{
			"lib/armeabi-v7a/libapp.so":       so,
			"assets/flutter_assets/NOTICES.Z": bomb.Bytes(),
		})
		opened, err := OpenInput(apk, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput: %v", err)
		}
		defer func() { _ = opened.Close() }()
		if !hasWarning(opened.Meta, "NOTICES.Z", "exceeds") || len(opened.Meta.Dependencies) != 0 {
			t.Fatalf("want a NOTICES.Z limit warning and no dependencies, got warnings=%q deps=%v", opened.Meta.MetadataWarnings, opened.Meta.Dependencies)
		}
	})

	t.Run("NOTICES with a bad CRC", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("lib/armeabi-v7a/libapp.so")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(so)
		marker := []byte("MARKERPKG_dio\n\nMIT\n")
		w2, err := zw.CreateHeader(&zip.FileHeader{Name: "assets/flutter_assets/NOTICES", Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w2.Write(marker)
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		idx := bytes.Index(raw, marker)
		if idx < 0 {
			t.Fatal("marker not found in archive")
		}
		raw[idx] ^= 0xff
		apk := filepath.Join(t.TempDir(), "crc.apk")
		if err := os.WriteFile(apk, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		opened, err := OpenInput(apk, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput: %v", err)
		}
		defer func() { _ = opened.Close() }()
		if !hasWarning(opened.Meta, "assets/flutter_assets/NOTICES", "checksum") {
			t.Fatalf("want a warning naming the NOTICES entry and the checksum error, got %q", opened.Meta.MetadataWarnings)
		}
	})

	t.Run("too many NOTICES names", func(t *testing.T) {
		var sb strings.Builder
		for i := 0; i < maxFlutterDependencies+1; i++ {
			fmt.Fprintf(&sb, "pkg%d\n\nMIT\n--------------------------------------------------------------------------------\n", i)
		}
		if _, err := DecodeFlutterNoticesText([]byte(sb.String())); !errors.Is(err, ErrMetadataLimitExceeded) {
			t.Fatalf("DecodeFlutterNoticesText(too many names) = %v, want ErrMetadataLimitExceeded", err)
		}
	})
}
