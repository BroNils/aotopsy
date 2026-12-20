package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"aotopsy/internal/strutil"
)

func TestAABLibappPathRecognition(t *testing.T) {
	rawTests := []struct {
		path    string
		wantABI string
		wantOK  bool
		wantStd bool
	}{
		{"lib/arm64-v8a/libapp.so", "arm64-v8a", true, true},
		{"lib/armeabi-v7a/libapp.so", "armeabi-v7a", true, true},
		{"lib/x86_64/libapp.so", "x86_64", true, true},
		{"base/lib/arm64-v8a/libapp.so", "arm64-v8a", true, true},
		{"base/lib/armeabi-v7a/libapp.so", "armeabi-v7a", true, true},
		{"base/lib/x86_64/libapp.so", "x86_64", true, true},
		{"base/lib/arm64-v8a/libother.so", "arm64-v8a", true, false},
		{"base/lib/arm64-v8a/../libapp.so", "", false, false},
		{"base/lib/x86/libapp.so", "", false, false},
		{"assets/libapp.so", "", false, false},
		// Raw zip entries containing '!' must be rejected by nativeLibraryABI to prevent spoofing.
		{"split_config.arm64_v8a.apk!lib/arm64-v8a/libapp.so", "", false, true},
		{"evil!lib/arm64-v8a/libapp.so", "", false, false},
	}
	for _, tc := range rawTests {
		gotABI, gotOK := nativeLibraryABI(tc.path)
		if gotABI != tc.wantABI || gotOK != tc.wantOK {
			t.Errorf("nativeLibraryABI(%q) = (%q, %v), want (%q, %v)", tc.path, gotABI, gotOK, tc.wantABI, tc.wantOK)
		}
		if gotStd := IsStandardLibappPath(tc.path); gotStd != tc.wantStd {
			t.Errorf("IsStandardLibappPath(%q) = %v, want %v", tc.path, gotStd, tc.wantStd)
		}
	}

	// Composite nested-archive labels are resolved via probeBinaryABI.
	nestedTests := []struct {
		label   string
		wantABI string
		wantOK  bool
	}{
		{"split_config.arm64_v8a.apk!lib/arm64-v8a/libapp.so", "arm64-v8a", true},
		{"split_config.armeabi_v7a.apk!lib/armeabi-v7a/libapp.so", "armeabi-v7a", true},
		{"bundle.aab!base/lib/x86_64/libapp.so", "x86_64", true},
	}
	for _, tc := range nestedTests {
		gotABI, gotOK := probeBinaryABI(tc.label)
		if gotABI != tc.wantABI || gotOK != tc.wantOK {
			t.Errorf("probeBinaryABI(%q) = (%q, %v), want (%q, %v)", tc.label, gotABI, gotOK, tc.wantABI, tc.wantOK)
		}
	}
}

func TestExportDartIncludeUnnamed(t *testing.T) {
	samplePath := sample312ARM64(t)

	outDir := t.TempDir()
	res, err := RunExportDart(ExportDartOptions{
		LibPath:        samplePath,
		OutDir:         outDir,
		Fast:           true,
		IncludeUnnamed: true,
		FilterSubstr:   "Stub_",
		MaxFuncs:       5,
		Workers:        1,
	})
	if err != nil {
		t.Fatalf("RunExportDart(IncludeUnnamed=true): %v", err)
	}
	if res.Methods == 0 {
		t.Fatalf("expected >= 1 stub/unnamed method exported with IncludeUnnamed=true, got 0")
	}
	stubsPath := filepath.Join(outDir, strutil.SanitizeLibraryPath("package:_ranges/stubs.dart"))
	info, err := os.Stat(stubsPath)
	if err != nil {
		t.Fatalf("expected %s to exist: %v", stubsPath, err)
	}
	if info.Size() == 0 {
		t.Fatalf("expected %s to be non-empty", stubsPath)
	}
}
