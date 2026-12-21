package analysis

import (
	"debug/elf"
	"debug/macho"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/synthbin"
)

func TestParseABI(t *testing.T) {
	for in, want := range map[string]string{
		"":            "",
		"arm64-v8a":   "arm64-v8a",
		"ARMEABI-V7A": "armeabi-v7a",
		" x86_64 ":    "x86_64",
		"ios":         "ios",
		"macos":       "macos",
	} {
		got, err := ParseABI(in)
		if err != nil || got != want {
			t.Errorf("ParseABI(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	if _, err := ParseABI("arm64"); err == nil || !strings.Contains(err.Error(), "arm64-v8a") {
		t.Errorf("ParseABI(arm64) = %v, want an error listing the valid values", err)
	}
}

func TestPreferABISelectsAmongMultiABIContainers(t *testing.T) {
	const feat = "product arm64 android no-compressed-pointers"
	apk := filepath.Join(t.TempDir(), "multi.apk")
	writeZipFiles(t, apk, map[string][]byte{
		"lib/arm64-v8a/libapp.so":   synthbin.ELF64(elf.EM_AARCH64, feat),
		"lib/armeabi-v7a/libapp.so": synthARM32ELF(t),
		"lib/x86_64/libapp.so":      synthbin.ELF64(elf.EM_X86_64, "product x64 android no-compressed-pointers"),
	})
	for _, tc := range []struct{ prefer, wantABI string }{
		{"", "arm64-v8a"},
		{"armeabi-v7a", "armeabi-v7a"},
		{"x86_64", "x86_64"},
		{"arm64-v8a", "arm64-v8a"},
	} {
		t.Run("prefer="+tc.prefer, func(t *testing.T) {
			bin, meta, err := openSnapshotBinary(apk, OpenInputOptions{PreferABI: tc.prefer})
			if err != nil {
				t.Fatalf("openSnapshotBinary: %v", err)
			}
			defer func() { _ = bin.Close() }()
			if meta.ABI != tc.wantABI || meta.InnerPath != "lib/"+tc.wantABI+"/libapp.so" {
				t.Fatalf("selected %q (%s), want ABI %s", meta.InnerPath, meta.ABI, tc.wantABI)
			}
		})
	}

	armOnly := filepath.Join(t.TempDir(), "arm32.apk")
	writeZipFiles(t, armOnly, map[string][]byte{"lib/armeabi-v7a/libapp.so": synthARM32ELF(t)})
	_, err := OpenInput(armOnly, OpenInputOptions{PreferABI: "arm64-v8a"})
	if !errors.Is(err, ErrNoAOTBinary) || !strings.Contains(err.Error(), "armeabi-v7a") {
		t.Fatalf("OpenInput(arm32-only, prefer arm64) = %v, want ErrNoAOTBinary listing the available ABI", err)
	}
}

// An output directory produced from the armeabi-v7a entry of a multi-ABI APK
// must verify against that same entry, not against the default arm64 one.
func TestProvenanceRecordsAndReopensChosenABI(t *testing.T) {
	apk := filepath.Join(t.TempDir(), "multi.apk")
	writeZipFiles(t, apk, map[string][]byte{
		"lib/arm64-v8a/libapp.so":   synthbin.ELF64(elf.EM_AARCH64, "product arm64 android no-compressed-pointers"),
		"lib/armeabi-v7a/libapp.so": synthARM32ELF(t),
	})
	bin, meta, err := openSnapshotBinary(apk, OpenInputOptions{PreferABI: "armeabi-v7a"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bin.Close() }()
	outDir := t.TempDir()
	prov, err := WriteProvenance(outDir, apk, bin, meta, "3.12.2", false, false, BuildMode{})
	if err != nil {
		t.Fatalf("WriteProvenance: %v", err)
	}
	if prov.Container != "apk" || prov.ABI != "armeabi-v7a" || prov.InnerPath != "lib/armeabi-v7a/libapp.so" {
		t.Fatalf("provenance does not record the container entry: %+v", prov)
	}
	if _, err := VerifyProvenanceBinary(outDir, apk); err != nil {
		t.Fatalf("VerifyProvenanceBinary must reopen the recorded ABI: %v", err)
	}
}

// The container ABI label of a universal macOS app ("macos", or "" for a bare
// binary) does not say which slice was analysed. Verification must reopen that
// slice, not fall back to arm64-first.
func TestProvenanceReopensTheAnalysedMachOSlice(t *testing.T) {
	fat := synthbin.Fat(
		synthbin.FatEntry{CPU: macho.CpuArm64, Subtype: 0, Data: synthbin.MachO(macho.CpuArm64, 0)},
		synthbin.FatEntry{CPU: macho.CpuAmd64, Subtype: 3, Data: synthbin.MachO(macho.CpuAmd64, 3)},
	)
	app := t.TempDir()
	writeTree(t, app, map[string][]byte{"Contents/Frameworks/App.framework/Versions/A/App": fat})
	bare := filepath.Join(t.TempDir(), "App")
	if err := os.WriteFile(bare, fat, 0o600); err != nil {
		t.Fatal(err)
	}

	for name, input := range map[string]string{"macOS app directory": app, "bare universal binary": bare} {
		t.Run(name, func(t *testing.T) {
			bin, meta, err := openSnapshotBinary(input, OpenInputOptions{PreferABI: "x86_64"})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = bin.Close() }()
			outDir := t.TempDir()
			prov, err := WriteProvenance(outDir, input, bin, meta, "3.12.2", false, false, BuildMode{})
			if err != nil {
				t.Fatal(err)
			}
			if prov.Arch != "x64" {
				t.Fatalf("provenance arch = %q, want x64", prov.Arch)
			}
			if _, err := VerifyProvenanceBinary(outDir, input); err != nil {
				t.Fatalf("VerifyProvenanceBinary must reopen the x86_64 slice that was analysed: %v", err)
			}
			if got := prov.OpenOptions().PreferABI; PreferredArch(got) != binfmt.ArchX86_64 {
				t.Fatalf("OpenOptions().PreferABI = %q does not select the x86_64 slice", got)
			}
		})
	}
}

func TestPreferABIPicksMachOSliceInUniversalMacApp(t *testing.T) {
	fat := synthbin.Fat(
		synthbin.FatEntry{CPU: macho.CpuArm64, Subtype: 0, Data: synthbin.MachO(macho.CpuArm64, 0)},
		synthbin.FatEntry{CPU: macho.CpuAmd64, Subtype: 3, Data: synthbin.MachO(macho.CpuAmd64, 3)},
	)
	root := t.TempDir()
	writeTree(t, root, map[string][]byte{"Contents/Frameworks/App.framework/Versions/A/App": fat})

	for _, tc := range []struct {
		prefer string
		want   binfmt.Arch
	}{
		{"", binfmt.ArchARM64},
		{"macos", binfmt.ArchARM64},
		{"x86_64", binfmt.ArchX86_64},
	} {
		t.Run("prefer="+tc.prefer, func(t *testing.T) {
			bin, meta, err := openSnapshotBinary(root, OpenInputOptions{PreferABI: tc.prefer})
			if err != nil {
				t.Fatalf("openSnapshotBinary: %v", err)
			}
			defer func() { _ = bin.Close() }()
			if bin.Arch() != tc.want || meta.ABI != "macos" {
				t.Fatalf("arch=%v abi=%q, want arch %v abi macos", bin.Arch(), meta.ABI, tc.want)
			}
		})
	}
}
