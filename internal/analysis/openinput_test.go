package analysis

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"debug/macho"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/elfx"
	"aotopsy/internal/machox"
	"aotopsy/internal/snapshot"
)

func writeZipArchive(t *testing.T, zipPath string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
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

func buildTestZIPBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// buildSyntheticMachOFromUnifiedELF wraps a real Dart 3.13+ unified ELF
// snapshot into a minimal valid 64-bit ARM64 Mach-O binary with OS feature
// patched from "android" to "ios" (exact same byte length) for end-to-end IPA
// and Mach-O pipeline tests.
func buildSyntheticMachOFromUnifiedELF(t *testing.T, elfPath string) []byte {
	t.Helper()
	ef, err := elfx.Open(elfPath)
	if err != nil {
		t.Fatalf("elfx.Open: %v", err)
	}
	defer func() { _ = ef.Close() }()
	info, err := snapshot.Extract(ef, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
	if err != nil || !info.UnifiedSnapshot {
		t.Fatalf("expected unified snapshot from %s: err=%v unified=%v", elfPath, err, info != nil && info.UnifiedSnapshot)
	}

	isoData := append([]byte(nil), info.IsolateData.Data...)
	hdrEnd := 0x34 + 1024
	if hdrEnd > len(isoData) {
		hdrEnd = len(isoData)
	}
	if nul := bytes.IndexByte(isoData[0x34:hdrEnd], 0); nul >= 0 {
		hdr := isoData[0x34 : 0x34+nul]
		if idx := bytes.Index(hdr, []byte(" android ")); idx >= 0 {
			copy(isoData[0x34+idx:], []byte(" ios     "))
		}
	}
	textData := info.IsolateInstructions.Data

	type segSpec struct {
		name, sectName    string
		vaddr             uint64
		initProt, maxProt uint32
		data              []byte
	}
	segs := []segSpec{
		{name: "__TEXT", sectName: "__text", vaddr: 0x4000, initProt: 5, maxProt: 5, data: textData},
		{name: "__DATA_CONST", sectName: "__const", vaddr: 0x10000000, initProt: 1, maxProt: 1, data: isoData},
	}
	type symSpec struct {
		name  string
		sect  uint8
		value uint64
	}
	syms := []symSpec{
		{name: snapshot.SymUnifiedSnapshotText, sect: 1, value: 0x4000},
		{name: snapshot.SymUnifiedSnapshotData, sect: 2, value: 0x10000000},
	}

	const headerSize = 32
	const segCmdSize = 72 + 80
	const symtabCmdSize = 24
	sizeofcmds := uint32(len(segs)*segCmdSize + symtabCmdSize)
	dataStart := uint64((headerSize + int(sizeofcmds) + 15) &^ 15)
	segOffsets := make([]uint64, len(segs))
	cur := dataStart
	for i, s := range segs {
		segOffsets[i] = cur
		cur += uint64((len(s.data) + 15) &^ 15)
	}
	symoff := cur
	stroff := symoff + uint64(len(syms)*16)
	var strtab bytes.Buffer
	strtab.WriteByte(0)
	strIdx := make([]uint32, len(syms))
	for i, sy := range syms {
		strIdx[i] = uint32(strtab.Len())
		strtab.WriteString(sy.name)
		strtab.WriteByte(0)
	}

	var out bytes.Buffer
	w32 := func(v uint32) { _ = binary.Write(&out, binary.LittleEndian, v) }
	w64 := func(v uint64) { _ = binary.Write(&out, binary.LittleEndian, v) }
	wFixed := func(s string, n int) {
		b := make([]byte, n)
		copy(b, s)
		out.Write(b)
	}

	// mach_header_64
	w32(0xfeedfacf)
	w32(uint32(macho.CpuArm64))
	w32(0)
	w32(uint32(macho.TypeDylib))
	w32(uint32(len(segs) + 1))
	w32(sizeofcmds)
	w32(0)
	w32(0)

	for i, s := range segs {
		w32(uint32(macho.LoadCmdSegment64))
		w32(segCmdSize)
		wFixed(s.name, 16)
		w64(s.vaddr)
		w64(uint64(len(s.data)))
		w64(segOffsets[i])
		w64(uint64(len(s.data)))
		w32(s.maxProt)
		w32(s.initProt)
		w32(1)
		w32(0)

		wFixed(s.sectName, 16)
		wFixed(s.name, 16)
		w64(s.vaddr)
		w64(uint64(len(s.data)))
		w32(uint32(segOffsets[i]))
		w32(4)
		w32(0)
		w32(0)
		w32(0)
		w32(0)
		w32(0)
		w32(0)
	}

	w32(uint32(macho.LoadCmdSymtab))
	w32(symtabCmdSize)
	w32(uint32(symoff))
	w32(uint32(len(syms)))
	w32(uint32(stroff))
	w32(uint32(strtab.Len()))

	for i, s := range segs {
		if uint64(out.Len()) < segOffsets[i] {
			out.Write(make([]byte, int(segOffsets[i])-out.Len()))
		}
		out.Write(s.data)
	}
	if uint64(out.Len()) < symoff {
		out.Write(make([]byte, int(symoff)-out.Len()))
	}
	for i, sy := range syms {
		w32(strIdx[i])
		out.WriteByte(0x0f) // N_SECT | N_EXT
		out.WriteByte(sy.sect)
		_ = binary.Write(&out, binary.LittleEndian, uint16(0))
		w64(sy.value)
	}
	out.Write(strtab.Bytes())
	return out.Bytes()
}

func TestOpenInputDebugKernelBlobRefusal(t *testing.T) {
	apkPath := filepath.Join(t.TempDir(), "debug.apk")
	writeZipArchive(t, apkPath, map[string][]byte{
		"assets/flutter_assets/kernel_blob.bin": []byte("fake-kernel-blob"),
	})
	if _, err := OpenInput(apkPath, OpenInputOptions{}); !errors.Is(err, ErrFlutterDebugBuild) {
		t.Fatalf("OpenInput(debug APK) = %v, want ErrFlutterDebugBuild", err)
	}

	dir := t.TempDir()
	fa := filepath.Join(dir, "assets", "flutter_assets")
	if err := os.MkdirAll(fa, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fa, "kernel_blob.bin"), []byte("jit"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenInput(dir, OpenInputOptions{}); !errors.Is(err, ErrFlutterDebugBuild) {
		t.Fatalf("OpenInput(debug dir) = %v, want ErrFlutterDebugBuild", err)
	}
}

func TestOpenInputContainersAndExportDartMetadata(t *testing.T) {
	samplePath := corpusSample(t, "dart-3.13.0-arm64.so")
	elfBytes, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatal(err)
	}
	machoBytes := buildSyntheticMachOFromUnifiedELF(t, samplePath)

	noticesZ := zlibCompress(t, []byte("dio\nhttp\n\nMIT License\n--------------------------------------------------------------------------------\nflutter\n\nBSD License\n"))
	var manifestBuf bytes.Buffer
	encodeTestStandardMessage(&manifestBuf, map[string]any{
		"assets/icon.png": []any{map[string]any{"asset": "assets/icon.png"}},
	})
	manifestBin := manifestBuf.Bytes()
	manifestJSON := []byte(`{"assets/legacy.json":["assets/legacy.json"]}`)

	t.Run("APK_ExportDart_and_TempCleanup", func(t *testing.T) {
		apkPath := filepath.Join(t.TempDir(), "app.apk")
		writeZipArchive(t, apkPath, map[string][]byte{
			"lib/arm64-v8a/libapp.so":                 elfBytes,
			"assets/flutter_assets/NOTICES.Z":         noticesZ,
			"assets/flutter_assets/AssetManifest.bin": manifestBin,
		})
		opened, err := OpenInput(apkPath, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput(APK): %v", err)
		}
		tmpFile := opened.BinaryPath
		if opened.Meta.Kind != "apk" || opened.Meta.ABI != "arm64-v8a" || len(opened.Meta.Dependencies) != 3 || len(opened.Meta.Assets) != 1 {
			t.Fatalf("unexpected APK metadata: %+v", opened.Meta)
		}
		if err := opened.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := os.Stat(tmpFile); !os.IsNotExist(err) {
			t.Fatalf("expected temp extracted binary %s to be deleted on Close", tmpFile)
		}

		outDir := filepath.Join(t.TempDir(), "dart_out")
		res, err := RunExportDart(ExportDartOptions{
			LibPath:  apkPath,
			OutDir:   outDir,
			Fast:     true,
			MaxFuncs: 25,
		})
		if err != nil {
			t.Fatalf("RunExportDart(APK): %v", err)
		}
		if res.Methods == 0 {
			t.Fatal("expected exported methods from APK")
		}
		for _, fname := range []string{"container.txt", "dependencies.txt", "assets.txt"} {
			b, err := os.ReadFile(filepath.Join(outDir, fname))
			if err != nil {
				t.Fatalf("missing %s in export-dart output: %v", fname, err)
			}
			if len(strings.TrimSpace(string(b))) == 0 {
				t.Fatalf("%s is empty", fname)
			}
		}
	})

	t.Run("AAB_with_AssetManifestJSON", func(t *testing.T) {
		aabPath := filepath.Join(t.TempDir(), "app.aab")
		writeZipArchive(t, aabPath, map[string][]byte{
			"base/lib/arm64-v8a/libapp.so":                  elfBytes,
			"base/assets/flutter_assets/NOTICES.Z":          noticesZ,
			"base/assets/flutter_assets/AssetManifest.json": manifestJSON,
		})
		opened, err := OpenInput(aabPath, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput(AAB): %v", err)
		}
		defer func() { _ = opened.Close() }()
		if opened.Meta.Kind != "aab" || len(opened.Meta.Assets) != 1 || opened.Meta.Assets[0] != "assets/legacy.json" {
			t.Fatalf("unexpected AAB metadata: %+v", opened.Meta)
		}
	})

	t.Run("XAPK_NestedSplitAPKs", func(t *testing.T) {
		baseAPK := buildTestZIPBytes(t, map[string][]byte{
			"assets/flutter_assets/NOTICES.Z":         noticesZ,
			"assets/flutter_assets/AssetManifest.bin": manifestBin,
		})
		splitAPK := buildTestZIPBytes(t, map[string][]byte{
			"lib/arm64-v8a/libapp.so": elfBytes,
		})
		xapkPath := filepath.Join(t.TempDir(), "bundle.xapk")
		writeZipArchive(t, xapkPath, map[string][]byte{
			"base.apk":             baseAPK,
			"config.arm64_v8a.apk": splitAPK,
		})
		opened, err := OpenInput(xapkPath, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput(XAPK): %v", err)
		}
		defer func() { _ = opened.Close() }()
		if opened.Meta.Kind != "xapk" || len(opened.Meta.Dependencies) != 3 || len(opened.Meta.Assets) != 1 {
			t.Fatalf("unexpected XAPK metadata: %+v", opened.Meta)
		}
	})

	t.Run("IPA_MachO64_FindLibapp_LoadContext_FridaIdentity", func(t *testing.T) {
		ipaPath := filepath.Join(t.TempDir(), "Runner.ipa")
		writeZipArchive(t, ipaPath, map[string][]byte{
			"Payload/Runner.app/Frameworks/App.framework/App":                              machoBytes,
			"Payload/Runner.app/Frameworks/App.framework/flutter_assets/NOTICES.Z":         noticesZ,
			"Payload/Runner.app/Frameworks/App.framework/flutter_assets/AssetManifest.bin": manifestBin,
		})

		found, err := FindLibappInZip(ipaPath)
		if err != nil {
			t.Fatalf("FindLibappInZip(IPA): %v", err)
		}
		if !found.Found || found.Best == nil || found.Best.DartVersion != "3.13.0" {
			t.Fatalf("unexpected FindLibappInZip(IPA) result: %+v", found)
		}

		ctx, err := LoadContext(ipaPath)
		if err != nil {
			t.Fatalf("LoadContext(IPA): %v", err)
		}
		defer func() { _ = ctx.Close() }()
		if ctx.Bin.Format() != binfmt.FormatMachO || ctx.DartVersion != "3.13.0" {
			t.Fatalf("unexpected IPA context: format=%v version=%s", ctx.Bin.Format(), ctx.DartVersion)
		}
		if ctx.Container == nil || ctx.Container.Kind != "ipa" || len(ctx.Container.Dependencies) != 3 {
			t.Fatalf("unexpected IPA container metadata: %+v", ctx.Container)
		}
		if _, ok := unwrapBinary(ctx.Bin).(*machox.File); !ok {
			t.Fatalf("unwrapBinary did not yield *machox.File: %T", unwrapBinary(ctx.Bin))
		}
		regions, err := fridaRuntimeIdentityRegions(ctx.Bin)
		if err != nil || len(regions) < 2 {
			t.Fatalf("fridaRuntimeIdentityRegions(Mach-O) = (%+v, %v), want >=2 immutable segments", regions, err)
		}
	})

	t.Run("Directory_UnpackedApp", func(t *testing.T) {
		root := t.TempDir()
		libDir := filepath.Join(root, "lib", "arm64-v8a")
		faDir := filepath.Join(root, "assets", "flutter_assets")
		if err := os.MkdirAll(libDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(faDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(libDir, "libapp.so"), elfBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(faDir, "NOTICES.Z"), noticesZ, 0o600); err != nil {
			t.Fatal(err)
		}
		opened, err := OpenInput(root, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput(dir): %v", err)
		}
		defer func() { _ = opened.Close() }()
		if opened.Meta.Kind != "dir" || len(opened.Meta.Dependencies) != 3 {
			t.Fatalf("unexpected dir metadata: %+v", opened.Meta)
		}
	})

	t.Run("NOTICES_Z_Bomb_WarnsButKeepsBinary", func(t *testing.T) {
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
		apkPath := filepath.Join(t.TempDir(), "bomb.apk")
		writeZipArchive(t, apkPath, map[string][]byte{
			"lib/arm64-v8a/libapp.so":         elfBytes,
			"assets/flutter_assets/NOTICES.Z": bomb.Bytes(),
		})
		// Owner ruling (D-B-03): metadata is best-effort once the binary is
		// selected, so a bomb is a warning that names the entry, not a failure.
		opened, err := OpenInput(apkPath, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput(NOTICES.Z bomb) = %v, want success with a warning", err)
		}
		defer func() { _ = opened.Close() }()
		if !hasWarning(opened.Meta, "assets/flutter_assets/NOTICES.Z", "exceeds") {
			t.Fatalf("want a warning naming NOTICES.Z and its limit, got %q", opened.Meta.MetadataWarnings)
		}
	})

	t.Run("XAPK_PrefersArm64EvenWhenX64ListedFirst", func(t *testing.T) {
		x64Path := corpusSample(t, "dart-3.13.0-x64.so")
		x64Bytes, err := os.ReadFile(x64Path)
		if err != nil {
			t.Fatal(err)
		}
		x64APK := buildTestZIPBytes(t, map[string][]byte{
			"lib/x86_64/libapp.so": x64Bytes,
		})
		armAPK := buildTestZIPBytes(t, map[string][]byte{
			"lib/arm64-v8a/libapp.so": elfBytes,
		})
		xapkPath := filepath.Join(t.TempDir(), "order.xapk")
		// Name x86_64 APK lexicographically before arm64 APK.
		writeZipArchive(t, xapkPath, map[string][]byte{
			"a_config_x86_64.apk":    x64APK,
			"z_config_arm64_v8a.apk": armAPK,
		})
		opened, err := OpenInput(xapkPath, OpenInputOptions{})
		if err != nil {
			t.Fatalf("OpenInput(order.xapk): %v", err)
		}
		defer func() { _ = opened.Close() }()
		if opened.Meta.ABI != "arm64-v8a" {
			t.Fatalf("OpenInput(order.xapk) picked ABI %q, want arm64-v8a", opened.Meta.ABI)
		}
	})
}

func TestNativeLibraryABIRejectsBangSpoofing(t *testing.T) {
	for _, bad := range []string{
		"assets/decoy!lib/arm64-v8a/libapp.so",
		"../evil!lib/arm64-v8a/libapp.so",
		"lib/arm64-v8a/../x86_64/libapp.so",
	} {
		if abi, ok := nativeLibraryABI(bad); ok {
			t.Errorf("nativeLibraryABI(%q) = (%q, true), want false", bad, abi)
		}
		if IsStandardLibappPath(bad) {
			t.Errorf("IsStandardLibappPath(%q) = true, want false", bad)
		}
	}
	if !IsStandardLibappPath("split.apk!lib/arm64-v8a/libapp.so") {
		t.Error("IsStandardLibappPath(split.apk!lib/arm64-v8a/libapp.so) = false, want true")
	}
}
