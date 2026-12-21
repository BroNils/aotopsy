package analysis

import (
	"archive/zip"
	"debug/elf"
	"debug/macho"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/synthbin"
)

// isolateTempDir points os.TempDir at an empty directory and returns it, so a
// test can prove that no extracted binary is left behind.
func isolateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, dir)
	}
	return dir
}

func assertNoLeftoverTemps(t *testing.T, dir string) {
	t.Helper()
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		var names []string
		for _, e := range left {
			names = append(names, e.Name())
		}
		t.Fatalf("temp files left behind: %v", names)
	}
}

func TestOpenInputRemovesExtractionsOnEveryPath(t *testing.T) {
	malformedELF := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, make([]byte, 32)...)
	arm32 := synthARM32ELF(t)
	arm64 := synthbin.ELF64(elf.EM_AARCH64, "product arm64 android no-compressed-pointers")
	x64 := synthbin.ELF64(elf.EM_X86_64, "product x64 android no-compressed-pointers")
	nested := func(files map[string][]byte) []byte { return buildTestZIPBytes(t, files) }

	for _, tc := range []struct {
		name    string
		files   map[string][]byte
		wantErr string
	}{
		{"malformed binary", map[string][]byte{"lib/arm64-v8a/libapp.so": malformedELF}, "malformed"},
		{"ABI directory contradicts the ELF machine", map[string][]byte{"lib/x86_64/libapp.so": arm32}, "contradicts"},
		{"nested APK that is not a zip", map[string][]byte{"base.apk": []byte("not a zip")}, "open nested APK"},
		{"nested APK with a malformed binary", map[string][]byte{"split.apk": nested(map[string][]byte{"lib/arm64-v8a/libapp.so": malformedELF})}, "malformed"},
		{"requested ABI absent", map[string][]byte{"lib/arm64-v8a/libapp.so": arm64}, "requested ABI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := isolateTempDir(t)
			archive := filepath.Join(t.TempDir(), "in.xapk")
			writeZipFiles(t, archive, tc.files)
			opts := OpenInputOptions{}
			if tc.wantErr == "requested ABI" {
				opts.PreferABI = "x86_64"
			}
			_, err := OpenInput(archive, opts)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("OpenInput = %v, want an error containing %q", err, tc.wantErr)
			}
			assertNoLeftoverTemps(t, tmp)
		})
	}

	t.Run("success removes the extraction on Close", func(t *testing.T) {
		tmp := isolateTempDir(t)
		archive := filepath.Join(t.TempDir(), "in.xapk")
		writeZipFiles(t, archive, map[string][]byte{
			"a_x64.apk":   nested(map[string][]byte{"lib/x86_64/libapp.so": x64}),
			"z_arm64.apk": nested(map[string][]byte{"lib/arm64-v8a/libapp.so": arm64}),
		})
		opened, err := OpenInput(archive, OpenInputOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// Priority across nested APKs, not archive order: arm64 beats x86_64
		// even though the x86_64 split sorts first.
		if opened.Meta.ABI != "arm64-v8a" {
			t.Fatalf("selected ABI %q, want arm64-v8a", opened.Meta.ABI)
		}
		if err := opened.Close(); err != nil {
			t.Fatal(err)
		}
		assertNoLeftoverTemps(t, tmp)
	})
}

func TestOpenInputIgnoresUnsafeAndMisplacedEntries(t *testing.T) {
	arm32 := synthARM32ELF(t)
	macApp := synthbin.MachO(macho.CpuArm64, 0)
	for name, files := range map[string]map[string][]byte{
		"parent traversal":    {"lib/arm64-v8a/../armeabi-v7a/libapp.so": arm32},
		"backslash separator": {`lib\armeabi-v7a\libapp.so`: arm32},
		"nested below ABI dir": {
			"lib/armeabi-v7a/sub/libapp.so": arm32,
		},
		"wrong framework name": {"Payload/Runner.app/Frameworks/Other.framework/App": macApp},
		"app without a name":   {"Payload/.app/Frameworks/App.framework/App": macApp},
		"extra path segment":   {"Payload/Runner.app/Frameworks/App.framework/App/x": macApp},
		"outside Payload":      {"Runner.app/Frameworks/App.framework/App": macApp},
	} {
		t.Run(name, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "in.ipa")
			writeZipFiles(t, archive, files)
			if _, err := OpenInput(archive, OpenInputOptions{}); !errors.Is(err, ErrNoAOTBinary) {
				t.Fatalf("OpenInput = %v, want ErrNoAOTBinary", err)
			}
		})
	}

	valid := filepath.Join(t.TempDir(), "ok.ipa")
	writeZipFiles(t, valid, map[string][]byte{"Payload/Runner.app/Frameworks/App.framework/App": macApp})
	opened, err := OpenInput(valid, OpenInputOptions{})
	if err != nil {
		t.Fatalf("the canonical IPA layout must open: %v", err)
	}
	_ = opened.Close()
}

// writeDuplicateEntries builds a zip whose entries repeat a name, which a map
// cannot express.
func writeDuplicateEntries(t *testing.T, path string, entries []struct {
	name string
	data []byte
}) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenInputDuplicateEntryNamesFirstMetadataWins(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "dup.apk")
	type entry = struct {
		name string
		data []byte
	}
	writeDuplicateEntries(t, archive, []entry{
		{"lib/armeabi-v7a/libapp.so", synthARM32ELF(t)},
		{"assets/flutter_assets/NOTICES.Z", zlibCompress(t, []byte("firstpkg\n\nMIT\n"))},
		{"assets/flutter_assets/NOTICES.Z", zlibCompress(t, []byte("secondpkg\n\nMIT\n"))},
	})
	opened, err := OpenInput(archive, OpenInputOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = opened.Close() }()
	if len(opened.Meta.Dependencies) != 1 || opened.Meta.Dependencies[0].Name != "firstpkg" {
		t.Fatalf("dependencies = %+v, want only the first entry's firstpkg", opened.Meta.Dependencies)
	}
}

func TestOpenInputDirNeverFollowsSymlinks(t *testing.T) {
	arm32 := synthARM32ELF(t)

	t.Run("symlinked lib directory", func(t *testing.T) {
		outside := t.TempDir()
		writeTree(t, outside, map[string][]byte{"armeabi-v7a/libapp.so": arm32})
		root := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(root, "lib")); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenInput(root, OpenInputOptions{}); !errors.Is(err, ErrNoAOTBinary) {
			t.Fatalf("OpenInput = %v, want ErrNoAOTBinary (the symlink must not be followed)", err)
		}
	})

	t.Run("symlinked binary", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "libapp.so")
		if err := os.WriteFile(outside, arm32, 0o600); err != nil {
			t.Fatal(err)
		}
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "lib", "armeabi-v7a"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "lib", "armeabi-v7a", "libapp.so")); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenInput(root, OpenInputOptions{}); !errors.Is(err, ErrNoAOTBinary) {
			t.Fatalf("OpenInput = %v, want ErrNoAOTBinary", err)
		}
	})
}

func TestReadZipEntryBoundedHonoursTheCumulativeBudget(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "a.zip")
	writeZipFiles(t, archive, map[string][]byte{"e": []byte("0123456789")})
	zr, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = zr.Close() }()

	spent := &archiveWorkBudget{declared: maxArchiveWorkBytes}
	if _, err := readZipEntryBounded(zr.File[0], 1<<20, spent); !errors.Is(err, ErrMetadataLimitExceeded) {
		t.Fatalf("readZipEntryBounded with an exhausted declared budget = %v, want ErrMetadataLimitExceeded", err)
	}
	spent = &archiveWorkBudget{expanded: maxArchiveWorkBytes}
	if _, err := readZipEntryBounded(zr.File[0], 1<<20, spent); !errors.Is(err, ErrMetadataLimitExceeded) {
		t.Fatalf("readZipEntryBounded with an exhausted expanded budget = %v, want ErrMetadataLimitExceeded", err)
	}
	if data, err := readZipEntryBounded(zr.File[0], 1<<20, &archiveWorkBudget{}); err != nil || string(data) != "0123456789" {
		t.Fatalf("readZipEntryBounded with budget left = (%q, %v)", data, err)
	}
}
