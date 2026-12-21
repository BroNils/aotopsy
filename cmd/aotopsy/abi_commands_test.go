package main

import (
	"debug/elf"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/funcdiff"
	"aotopsy/internal/synthbin"
)

// Every command that opens a build must hand --abi to the loader. The APK holds
// only arm64, so asking for x86_64 must fail at container selection with the
// available ABIs listed, which is only possible if the flag reached OpenInput.
func TestABIFlagReachesEveryBuildLoader(t *testing.T) {
	apk := writeAPK(t, "app.apk", map[string][]byte{
		"lib/arm64-v8a/libapp.so": synthbin.ELF64(elf.EM_AARCH64, "product arm64 android no-compressed-pointers"),
	})
	dir := t.TempDir()
	sigs := filepath.Join(dir, "sigs.json")
	if err := funcdiff.SaveSignatureDB(sigs, funcdiff.ExtractSignaturesFromContext(nil)); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"diff":          func() error { return cmdDiff([]string{apk, apk, "--abi", "x86_64"}) },
		"diff --stages": func() error { return cmdDiff([]string{apk, apk, "--stages", "--abi", "x86_64"}) },
		"signatures extract": func() error {
			return cmdSignaturesExtract([]string{apk, "--out", filepath.Join(dir, "o.json"), "--abi", "x86_64"})
		},
		"signatures match": func() error { return cmdSignaturesMatch([]string{apk, "--sigs", sigs, "--abi", "x86_64"}) },
		"_debug funcdiff":  func() error { return cmdFuncDiff([]string{"--old", apk, "--new", apk, "--abi", "x86_64"}) },
		"_debug graph": func() error {
			return cmdGraph([]string{"--lib", apk, "--out", filepath.Join(dir, "g"), "--abi", "x86_64"})
		},
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "requested ABI") {
			t.Errorf("%s --abi x86_64 = %v, want a \"requested ABI\" selection error", name, err)
		}
	}
}
