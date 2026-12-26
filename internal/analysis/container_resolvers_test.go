package analysis

import (
	"debug/macho"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/synthbin"
)

// OpenInput, find-libapp and the corpus inventory each walk a container to find
// the Dart AOT binary. They must agree on every layout OpenInput understands.
func TestContainerResolversAgree(t *testing.T) {
	arm32 := synthARM32ELF(t)
	dir := t.TempDir()

	apk := filepath.Join(dir, "arm32.apk")
	writeZipFiles(t, apk, map[string][]byte{"lib/armeabi-v7a/libapp.so": arm32})
	aab := filepath.Join(dir, "app.aab")
	writeZipFiles(t, aab, map[string][]byte{"base/lib/armeabi-v7a/libapp.so": arm32})
	xapk := filepath.Join(dir, "bundle.xapk")
	writeZipFiles(t, xapk, map[string][]byte{
		"base.apk":               buildTestZIPBytes(t, map[string][]byte{"AndroidManifest.xml": []byte("x")}),
		"config.armeabi_v7a.apk": buildTestZIPBytes(t, map[string][]byte{"lib/armeabi-v7a/libapp.so": arm32}),
	})

	for _, tc := range []struct {
		name, path, inner string
	}{
		{"apk", apk, "lib/armeabi-v7a/libapp.so"},
		{"aab", aab, "base/lib/armeabi-v7a/libapp.so"},
		{"xapk", xapk, "config.armeabi_v7a.apk!lib/armeabi-v7a/libapp.so"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opened, err := OpenInput(tc.path, OpenInputOptions{})
			if err != nil {
				t.Fatalf("OpenInput: %v", err)
			}
			defer func() { _ = opened.Close() }()
			if opened.Meta.InnerPath != tc.inner {
				t.Fatalf("OpenInput inner path = %q, want %q", opened.Meta.InnerPath, tc.inner)
			}

			found, err := FindLibappInZip(tc.path)
			if err != nil {
				t.Fatalf("FindLibappInZip: %v", err)
			}
			if !found.Found || found.Best == nil || found.Best.PathInAPK != tc.inner || !IsStandardLibappPath(tc.inner) {
				t.Fatalf("FindLibappInZip = %+v, want best %q at a standard libapp path", found, tc.inner)
			}

			libapp, abi, err := InventoryExtractLibapp(tc.path)
			if err != nil {
				t.Fatalf("InventoryExtractLibapp: %v", err)
			}
			defer func() { _ = RemoveTempFile(libapp) }()
			if abi != opened.Meta.ABI || abi != "armeabi-v7a" {
				t.Fatalf("InventoryExtractLibapp abi = %q, want %q", abi, opened.Meta.ABI)
			}
			hash, _, _, err := InventoryScanLibapp(libapp, abi)
			if err != nil || hash != synthbin.DartHash {
				t.Fatalf("InventoryScanLibapp = (%q, %v), want the snapshot hash", hash, err)
			}
		})
	}
}

func TestInventoryHandlesIPAAndNeverDeletesBareInputs(t *testing.T) {
	ipa := filepath.Join(t.TempDir(), "Runner.ipa")
	writeZipFiles(t, ipa, map[string][]byte{
		"Payload/Runner.app/Frameworks/App.framework/App": synthbin.MachO(macho.CpuArm64, 0),
	})
	libapp, abi, err := InventoryExtractLibapp(ipa)
	if err != nil {
		t.Fatalf("InventoryExtractLibapp(IPA): %v", err)
	}
	defer func() { _ = RemoveTempFile(libapp) }()
	if abi != "ios" {
		t.Fatalf("abi = %q, want ios", abi)
	}
	if !IsStandardLibappPath("Payload/Runner.app/Frameworks/App.framework/App") {
		t.Fatal("an IPA App.framework/App is the standard iOS libapp path")
	}

	// A bare binary named like an archive must be rejected, not handed back as
	// an "extraction" that the caller then deletes.
	bare := filepath.Join(t.TempDir(), "libapp.apk")
	if err := os.WriteFile(bare, synthARM32ELF(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InventoryExtractLibapp(bare); err == nil {
		t.Fatal("InventoryExtractLibapp accepted a bare binary")
	}
	if _, err := os.Stat(bare); err != nil {
		t.Fatalf("the bare input was touched: %v", err)
	}
}

func TestContainerArchiveBase(t *testing.T) {
	for name, want := range map[string]string{
		"a.apk": "a", "a.AAB": "a", "Runner.ipa": "Runner", "b.xapk": "b",
		"c.apks": "c", "d.apkm": "d", "e.zip": "e",
	} {
		if got, ok := ContainerArchiveBase(name); !ok || got != want {
			t.Errorf("ContainerArchiveBase(%q) = (%q, %v), want (%q, true)", name, got, ok, want)
		}
	}
	for _, name := range []string{"a.so", "a.tar", "apk", "a.apk.bak"} {
		if _, ok := ContainerArchiveBase(name); ok {
			t.Errorf("ContainerArchiveBase(%q) accepted a non-container", name)
		}
	}
}

// Packers and malware ship deliberately malformed third-party libraries next to
// the real one; one of them must not hide a valid libapp.so.
func TestFindLibappSurvivesMalformedThirdPartyLibrary(t *testing.T) {
	malformed := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, make([]byte, 32)...)
	apk := filepath.Join(t.TempDir(), "packed.apk")
	writeZipFiles(t, apk, map[string][]byte{
		"lib/armeabi-v7a/libapp.so":   synthARM32ELF(t),
		"lib/armeabi-v7a/libjiagu.so": malformed,
	})
	res, err := FindLibappInZip(apk)
	if err != nil {
		t.Fatalf("FindLibappInZip: %v", err)
	}
	if !res.Found || res.Best == nil || res.Best.PathInAPK != "lib/armeabi-v7a/libapp.so" {
		t.Fatalf("result = %+v, want libapp.so found", res)
	}
	var recorded bool
	for _, c := range res.Candidates {
		if c.PathInAPK == "lib/armeabi-v7a/libjiagu.so" && c.Hit == "none" && c.Error != "" {
			recorded = true
		}
	}
	if !recorded {
		t.Fatalf("the malformed library is not reported on its candidate: %+v", res.Candidates)
	}

	onlyMalformed := filepath.Join(t.TempDir(), "only.apk")
	writeZipFiles(t, onlyMalformed, map[string][]byte{"lib/armeabi-v7a/libjiagu.so": malformed})
	if _, err := FindLibappInZip(onlyMalformed); err == nil || !strings.Contains(err.Error(), "libjiagu.so") {
		t.Fatalf("FindLibappInZip with nothing usable = %v, want an error naming the malformed library", err)
	}
	if errors.Is(err, ErrInventoryNoLibapp) {
		t.Fatal("a malformed library is not a clean absence")
	}
}
