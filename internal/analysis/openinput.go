package analysis

import (
	"archive/zip"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/snapshot"
)

var (
	// ErrFlutterDebugBuild is returned when a container or directory contains
	// Flutter's JIT/Debug kernel_blob.bin without an AOT libapp.so / App binary.
	ErrFlutterDebugBuild = errors.New("flutter debug/JIT build detected (kernel_blob.bin present, no AOT snapshot); AOTopsy analyzes release/profile AOT builds")
	// ErrNoAOTBinary is returned when a container or directory has no supported
	// Dart AOT binary (libapp.so or App.framework/App).
	ErrNoAOTBinary = errors.New("no supported Dart AOT binary found in input")
	// ErrMetadataLimitExceeded is returned when an untrusted container metadata
	// entry exceeds its decompression or size limit.
	ErrMetadataLimitExceeded = errors.New("container metadata exceeds expansion limit")
)

// OpenInputOptions configures unified binary/container resolution.
type OpenInputOptions struct {
	// PreferABI optionally selects a specific ABI ("arm64-v8a", "armeabi-v7a", "x86_64", "ios", "macos").
	// When empty, arm64 is preferred over x86_64 deterministically.
	PreferABI string
}

// ContainerMetadata describes the input container and any Flutter metadata
// recovered alongside the AOT binary.
type ContainerMetadata struct {
	Kind             string              `json:"kind"` // "binary", "apk", "aab", "ipa", "xapk", "dir"
	InputPath        string              `json:"input_path"`
	InnerPath        string              `json:"inner_path,omitempty"`
	ABI              string              `json:"abi,omitempty"`
	Format           binfmt.Format       `json:"format"`
	BinarySHA256     string              `json:"binary_sha256,omitempty"`
	Dependencies     []FlutterDependency `json:"dependencies,omitempty"`
	Assets           []string            `json:"assets,omitempty"`
	MetadataWarnings []string            `json:"metadata_warnings,omitempty"`
}

// OpenedInput represents a resolved AOT binary ready for OpenBinary, plus
// container metadata and temp-file cleanup. Callers must call Close().
type OpenedInput struct {
	BinaryPath string
	Meta       ContainerMetadata
	cleanup    func() error
}

// Close deletes any temporary extracted binary created by OpenInput.
func (o *OpenedInput) Close() error {
	if o == nil || o.cleanup == nil {
		return nil
	}
	fn := o.cleanup
	o.cleanup = nil
	return fn()
}

// OpenInput resolves any supported AOTopsy input — bare ELF/Mach-O binary,
// APK, AAB, IPA, XAPK (nested split APKs), or unpacked app directory — into a
// validated binary path plus extracted Flutter asset/dependency metadata.
func OpenInput(path string, opts OpenInputOptions) (*OpenedInput, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("input path is empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve input path: %w", err)
	}
	magic, size, isDir, err := sniffBinaryMagic(absPath)
	if err != nil {
		return nil, err
	}
	if isDir {
		return openInputDir(absPath, opts)
	}
	if size < 4 {
		return nil, fmt.Errorf("%w: %s is too small (%d bytes)", binfmt.ErrNotSupportedFormat, absPath, size)
	}
	if isELFMagic(magic) {
		return &OpenedInput{
			BinaryPath: absPath,
			Meta: ContainerMetadata{
				Kind:      "binary",
				InputPath: absPath,
				Format:    binfmt.FormatELF,
			},
		}, nil
	}
	if isMachOMagic(magic) {
		return &OpenedInput{
			BinaryPath: absPath,
			Meta: ContainerMetadata{
				Kind:      "binary",
				InputPath: absPath,
				Format:    binfmt.FormatMachO,
			},
		}, nil
	}
	if isZIPMagic(magic) {
		return openInputZip(absPath, opts)
	}
	return nil, fmt.Errorf("%w: %s has unrecognized magic %x (expected ELF, Mach-O, ZIP/APK/AAB/IPA/XAPK, or directory)",
		binfmt.ErrNotSupportedFormat, absPath, magic)
}

func isSafeArchiveEntryName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// isIPAMachOAppPath matches iOS IPA Flutter AOT binaries:
// Payload/<App>.app/Frameworks/App.framework/App
func isIPAMachOAppPath(name string) bool {
	if !isSafeArchiveEntryName(name) {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) != 5 {
		return false
	}
	return parts[0] == "Payload" &&
		strings.HasSuffix(parts[1], ".app") && len(parts[1]) > len(".app") &&
		parts[2] == "Frameworks" &&
		parts[3] == "App.framework" &&
		parts[4] == "App"
}

// isFlutterAssetsEntry matches flutter_assets/<file> inside APK, AAB, or IPA.
func flutterAssetBaseName(name string) (string, bool) {
	if !isSafeArchiveEntryName(name) {
		return "", false
	}
	switch {
	case strings.HasPrefix(name, "assets/flutter_assets/"):
		return strings.TrimPrefix(name, "assets/flutter_assets/"), true
	case strings.HasPrefix(name, "base/assets/flutter_assets/"):
		return strings.TrimPrefix(name, "base/assets/flutter_assets/"), true
	case strings.HasPrefix(name, "Payload/"):
		parts := strings.Split(name, "/")
		if len(parts) >= 6 &&
			strings.HasSuffix(parts[1], ".app") &&
			parts[2] == "Frameworks" &&
			parts[3] == "App.framework" &&
			parts[4] == "flutter_assets" {
			return strings.Join(parts[5:], "/"), true
		}
	}
	return "", false
}

type zipBinaryCandidate struct {
	entry       *zip.File
	innerPath   string
	abi         string
	kind        string // "apk", "aab", "ipa", "xapk"
	isPreferred bool   // exact libapp.so / App.framework/App
}

func classifyZipCandidate(name string) (abi, kind string, isPreferred, ok bool) {
	if !isSafeArchiveEntryName(name) {
		return "", "", false, false
	}
	if isIPAMachOAppPath(name) {
		return "ios", "ipa", true, true
	}
	if a, okABI := nativeLibraryABI(name); okABI && strings.HasSuffix(name, ".so") {
		k := "apk"
		if strings.HasPrefix(name, "base/") {
			k = "aab"
		}
		return a, k, IsStandardLibappPath(name), true
	}
	return "", "", false, false
}

// SupportedABIs are the values accepted by --abi / OpenInputOptions.PreferABI.
var SupportedABIs = []string{"arm64-v8a", "armeabi-v7a", "x86_64", "ios", "macos"}

// ParseABI normalizes a user-supplied ABI name; "" means "no preference".
func ParseABI(raw string) (string, error) {
	abi := strings.ToLower(strings.TrimSpace(raw))
	if abi == "" {
		return "", nil
	}
	for _, s := range SupportedABIs {
		if abi == s {
			return abi, nil
		}
	}
	return "", fmt.Errorf("unsupported ABI %q (want one of %s)", raw, strings.Join(SupportedABIs, ", "))
}

// abiSatisfies reports whether a container candidate labelled abi is what the
// caller asked for. A macOS app is a universal binary, so "x86_64" also asks
// for its x86_64 slice (see PreferredArch).
func abiSatisfies(abi, want string) bool {
	return strings.EqualFold(abi, want) || (abi == "macos" && strings.EqualFold(want, "x86_64"))
}

// PreferredArch is the universal-binary slice that a requested ABI selects:
// only x86_64 departs from the default arm64-first order.
func PreferredArch(want string) binfmt.Arch {
	if strings.EqualFold(want, "x86_64") {
		return binfmt.ArchX86_64
	}
	return binfmt.ArchUnknown
}

func candidatePriority(abi string, preferred bool, preferABI string) int {
	score := 0
	if preferABI != "" && abiSatisfies(abi, preferABI) {
		score -= 100
	}
	if preferred {
		score -= 10
	}
	switch abi {
	case "arm64-v8a":
		score += 0
	case "ios", "macos":
		score += 1
	case "armeabi-v7a":
		score += 2
	case "x86_64":
		score += 3
	default:
		score += 5
	}
	return score
}

func openInputZip(zipPath string, opts OpenInputOptions) (*OpenedInput, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open container %s: %w", zipPath, err)
	}
	defer func() { _ = zr.Close() }()

	work := &archiveWorkBudget{}
	meta := ContainerMetadata{
		Kind:      inferZipContainerKind(zipPath),
		InputPath: zipPath,
	}

	var directCandidates []zipBinaryCandidate
	var nestedAPKs []*zip.File
	var hasKernelBlob bool
	var topAssets flutterAssetEntries

	for _, f := range zr.File {
		if !isSafeArchiveEntryName(f.Name) {
			continue
		}
		if abi, kind, preferred, ok := classifyZipCandidate(f.Name); ok {
			if len(directCandidates) >= maxArchiveCandidates {
				return nil, fmt.Errorf("container %s has more than %d native binary candidates", zipPath, maxArchiveCandidates)
			}
			directCandidates = append(directCandidates, zipBinaryCandidate{
				entry:       f,
				innerPath:   f.Name,
				abi:         abi,
				kind:        kind,
				isPreferred: preferred,
			})
		}
		if isNestedAPKPath(f.Name) {
			if len(nestedAPKs) >= maxNestedAPKCandidates {
				return nil, fmt.Errorf("container %s has more than %d nested APKs", zipPath, maxNestedAPKCandidates)
			}
			nestedAPKs = append(nestedAPKs, f)
		}
		if assetRel, ok := flutterAssetBaseName(f.Name); ok {
			if assetRel == "kernel_blob.bin" {
				hasKernelBlob = true
			} else if slot := topAssets.claim(assetRel); slot != nil {
				*slot = zipMetadataEntry(f, work)
			}
		}
	}

	// Sort direct candidates: preferred ABI, libapp.so / App.framework/App first, arm64 before x64.
	sort.Slice(directCandidates, func(i, j int) bool {
		pi := candidatePriority(directCandidates[i].abi, directCandidates[i].isPreferred, opts.PreferABI)
		pj := candidatePriority(directCandidates[j].abi, directCandidates[j].isPreferred, opts.PreferABI)
		if pi != pj {
			return pi < pj
		}
		return directCandidates[i].innerPath < directCandidates[j].innerPath
	})

	var selectedPath string
	var cleanup func() error
	var selected bool
	var availableABIs []string
	var retOK bool
	defer func() {
		if !retOK && cleanup != nil {
			_ = cleanup()
		}
	}()

	tryCandidate := func(f *zip.File, innerPath, abi, kind string) (bool, error) {
		if opts.PreferABI != "" && !abiSatisfies(abi, opts.PreferABI) {
			availableABIs = append(availableABIs, abi)
			return false, nil
		}
		tmpPath, _, sha, err := extractZipEntryToTemp(f, "aotopsy-input-*", maxLibappEntryBytes, work)
		if err != nil {
			return false, err
		}
		keep := false
		defer func() {
			if !keep {
				_ = RemoveTempFile(tmpPath)
			}
		}()
		bin, err := OpenBinaryPreferring(tmpPath, PreferredArch(opts.PreferABI))
		if err != nil {
			if isFatalBinaryError(err) {
				return false, fmt.Errorf("%s: %w", innerPath, err)
			}
			return false, nil
		}
		format := bin.Format()
		if err := validateNativeBinaryABI(bin, abi); err != nil {
			_ = bin.Close()
			return false, fmt.Errorf("%s: %w", innerPath, err)
		}
		_, snapErr := snapshot.ExtractIdentity(bin)
		_ = bin.Close()
		if snapErr != nil {
			if errors.Is(snapErr, snapshot.ErrNoSnapshotSymbols) {
				return false, nil
			}
			return false, fmt.Errorf("%s: %w", innerPath, snapErr)
		}
		keep = true
		if cleanup != nil {
			_ = cleanup()
		}
		selectedPath = tmpPath
		cleanup = func() error { return RemoveTempFile(tmpPath) }
		meta.Kind = kind
		meta.InnerPath = innerPath
		meta.ABI = abi
		meta.Format = format
		meta.BinarySHA256 = sha
		return true, nil
	}

	var bestNestedPri int
	for _, c := range directCandidates {
		ok, err := tryCandidate(c.entry, c.innerPath, c.abi, c.kind)
		if err != nil {
			return nil, err
		}
		if ok {
			selected = true
			break
		}
	}

	var metadata metadataLoader

	// XAPK / split APK bundle: inspect nested APKs in deterministic name order
	// for both libapp.so (selecting the highest-priority ABI across all nested
	// APKs) and flutter_assets metadata.
	if !selected && len(nestedAPKs) > 0 {
		sort.Slice(nestedAPKs, func(i, j int) bool {
			return nestedAPKs[i].Name < nestedAPKs[j].Name
		})
		scanNested := func(apkEntry *zip.File) error {
			nestedTmp, _, _, err := extractZipEntryToTemp(apkEntry, "aotopsy-nested-*.apk", maxNestedAPKBytes, work)
			if err != nil {
				return fmt.Errorf("extract nested APK %q: %w", apkEntry.Name, err)
			}
			defer func() { _ = RemoveTempFile(nestedTmp) }()
			innerZR, err := zip.OpenReader(nestedTmp)
			if err != nil {
				return fmt.Errorf("open nested APK %q: %w", apkEntry.Name, err)
			}
			defer func() { _ = innerZR.Close() }()
			var (
				innerCands  []zipBinaryCandidate
				innerAssets flutterAssetEntries
			)
			for _, inf := range innerZR.File {
				if !isSafeArchiveEntryName(inf.Name) {
					continue
				}
				if abi, _, preferred, ok := classifyZipCandidate(inf.Name); ok {
					if len(innerCands) >= maxArchiveCandidates {
						return fmt.Errorf("nested APK %q has more than %d native binary candidates", apkEntry.Name, maxArchiveCandidates)
					}
					innerCands = append(innerCands, zipBinaryCandidate{
						entry:       inf,
						innerPath:   apkEntry.Name + "!" + inf.Name,
						abi:         abi,
						kind:        "xapk",
						isPreferred: preferred,
					})
				}
				if assetRel, ok := flutterAssetBaseName(inf.Name); ok {
					if assetRel == "kernel_blob.bin" {
						hasKernelBlob = true
					} else if slot := innerAssets.claim(assetRel); slot != nil {
						*slot = zipMetadataEntry(inf, work)
					}
				}
			}

			// The nested archive is deleted on return, so its metadata is decoded now.
			metadata.load(innerAssets, &meta)

			sort.Slice(innerCands, func(i, j int) bool {
				pi := candidatePriority(innerCands[i].abi, innerCands[i].isPreferred, opts.PreferABI)
				pj := candidatePriority(innerCands[j].abi, innerCands[j].isPreferred, opts.PreferABI)
				if pi != pj {
					return pi < pj
				}
				return innerCands[i].innerPath < innerCands[j].innerPath
			})
			for _, c := range innerCands {
				pri := candidatePriority(c.abi, c.isPreferred, opts.PreferABI)
				if selected && pri >= bestNestedPri {
					break
				}
				ok, err := tryCandidate(c.entry, c.innerPath, c.abi, "xapk")
				if err != nil {
					return err
				}
				if ok {
					selected = true
					bestNestedPri = pri
					break
				}
			}
			return nil
		}

		// Each nested APK is copied to disk (up to 512 MiB) and counts against the
		// work budget, so stop once neither a better binary nor the preferred
		// metadata can still turn up.
		wantABI := cmp.Or(opts.PreferABI, "arm64-v8a")
		bestPossiblePri := candidatePriority(wantABI, true, opts.PreferABI)
		for _, apkEntry := range nestedAPKs {
			if selected && bestNestedPri <= bestPossiblePri && metadata.complete() {
				break
			}
			if err := scanNested(apkEntry); err != nil {
				return nil, err
			}
		}
	}

	if !selected {
		if hasKernelBlob {
			return nil, fmt.Errorf("%w: %s", ErrFlutterDebugBuild, zipPath)
		}
		if opts.PreferABI != "" && len(availableABIs) > 0 {
			sort.Strings(availableABIs)
			return nil, fmt.Errorf("%w: requested ABI %q not found (available: %s)", ErrNoAOTBinary, opts.PreferABI, strings.Join(dedupStrings(availableABIs), ", "))
		}
		return nil, fmt.Errorf("%w: %s", ErrNoAOTBinary, zipPath)
	}

	// Top-level Flutter assets fill whatever the nested APKs did not provide.
	metadata.load(topAssets, &meta)

	retOK = true
	return &OpenedInput{
		BinaryPath: selectedPath,
		Meta:       meta,
		cleanup:    cleanup,
	}, nil
}

func openInputDir(dirPath string, opts OpenInputOptions) (*OpenedInput, error) {
	cands := knownDirCandidates(dirPath)
	var scanNotes []string
	if len(cands) == 0 {
		cands, scanNotes = walkDirCandidates(dirPath)
	}

	// Stable: known-layout probes are already ordered (macOS Versions/Current first).
	sort.SliceStable(cands, func(i, j int) bool {
		return candidatePriority(cands[i].abi, cands[i].isPreferred, opts.PreferABI) <
			candidatePriority(cands[j].abi, cands[j].isPreferred, opts.PreferABI)
	})

	meta := ContainerMetadata{
		Kind:      "dir",
		InputPath: dirPath,
	}
	var chosen *dirCand
	for i := range cands {
		c := &cands[i]
		if opts.PreferABI != "" && c.abi != "" && !abiSatisfies(c.abi, opts.PreferABI) {
			continue
		}
		bin, err := OpenBinaryPreferring(c.absPath, PreferredArch(opts.PreferABI))
		if err != nil {
			if isFatalBinaryError(err) {
				return nil, fmt.Errorf("%s: %w", c.relPath, err)
			}
			continue
		}
		if c.abi != "" {
			if err := validateNativeBinaryABI(bin, c.abi); err != nil {
				_ = bin.Close()
				return nil, fmt.Errorf("%s: %w", c.relPath, err)
			}
		}
		_, snapErr := snapshot.ExtractIdentity(bin)
		if snapErr != nil {
			_ = bin.Close()
			if errors.Is(snapErr, snapshot.ErrNoSnapshotSymbols) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", c.relPath, snapErr)
		}
		format := bin.Format()
		sha, shaErr := bin.SHA256()
		_ = bin.Close()
		if shaErr != nil {
			return nil, fmt.Errorf("%s: hash binary: %w", c.relPath, shaErr)
		}
		chosen = c
		meta.InnerPath = c.relPath
		meta.ABI = c.abi
		meta.Format = format
		meta.BinarySHA256 = sha
		break
	}
	assets, hasKernelBlob := dirFlutterAssets(dirPath)
	if chosen == nil {
		if hasKernelBlob {
			return nil, fmt.Errorf("%w: %s", ErrFlutterDebugBuild, dirPath)
		}
		if len(scanNotes) > 0 {
			return nil, fmt.Errorf("%w: %s (%s)", ErrNoAOTBinary, dirPath, strings.Join(scanNotes, "; "))
		}
		return nil, fmt.Errorf("%w: %s", ErrNoAOTBinary, dirPath)
	}
	for _, n := range scanNotes {
		meta.MetadataWarnings = append(meta.MetadataWarnings, "directory scan: "+n)
	}
	var metadata metadataLoader
	metadata.load(assets, &meta)

	return &OpenedInput{
		BinaryPath: chosen.absPath,
		Meta:       meta,
	}, nil
}

// ContainerArchiveBase returns name without its extension when OpenInput
// treats that extension as a zip container, so batch commands select the same
// files OpenInput can open.
func ContainerArchiveBase(name string) (string, bool) {
	ext := filepath.Ext(name)
	switch strings.ToLower(ext) {
	case ".apk", ".aab", ".ipa", ".xapk", ".apks", ".apkm", ".zip":
		return strings.TrimSuffix(name, ext), true
	}
	return "", false
}

func inferZipContainerKind(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".aab":
		return "aab"
	case ".ipa":
		return "ipa"
	case ".xapk", ".apkm", ".apks":
		return "xapk"
	default:
		return "apk"
	}
}

func validateNativeBinaryABI(bin binfmt.Binary, abi string) error {
	if bin == nil {
		return fmt.Errorf("native ABI %s: nil binary", abi)
	}
	switch abi {
	case "arm64-v8a":
		if bin.Format() != binfmt.FormatELF || bin.Arch() != binfmt.ArchARM64 {
			return fmt.Errorf("native ABI path %s contradicts %s machine %s", abi, bin.Format(), bin.MachineName())
		}
	case "armeabi-v7a":
		if bin.Format() != binfmt.FormatELF || bin.Arch() != binfmt.ArchARM32 {
			return fmt.Errorf("native ABI path %s contradicts %s machine %s", abi, bin.Format(), bin.MachineName())
		}
	case "x86_64":
		if bin.Format() != binfmt.FormatELF || bin.Arch() != binfmt.ArchX86_64 {
			return fmt.Errorf("native ABI path %s contradicts %s machine %s", abi, bin.Format(), bin.MachineName())
		}
	case "ios", "macos":
		if bin.Format() != binfmt.FormatMachO {
			return fmt.Errorf("%s App.framework binary must be Mach-O, got %s", abi, bin.Format())
		}
	default:
		return fmt.Errorf("unsupported native ABI %q", abi)
	}
	return nil
}

func readZipEntryBounded(f *zip.File, maxBytes uint64, work *archiveWorkBudget) ([]byte, error) {
	if f.UncompressedSize64 > maxBytes {
		return nil, fmt.Errorf("%w: zip entry %q declares %d bytes (limit %d)", ErrMetadataLimitExceeded, f.Name, f.UncompressedSize64, maxBytes)
	}
	if err := work.reserveDeclared(f.Name, f.UncompressedSize64); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMetadataLimitExceeded, err)
	}
	copyLimit := maxBytes
	if rem := work.remainingExpanded(); rem < copyLimit {
		copyLimit = rem
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, int64(copyLimit)+1))
	if budgetErr := work.chargeExpanded(f.Name, uint64(len(data))); budgetErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrMetadataLimitExceeded, budgetErr)
	}
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: zip entry %q exceeded %d-byte limit", ErrMetadataLimitExceeded, f.Name, maxBytes)
	}
	return data, nil
}

func readRegularBounded(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes (limit %d)", ErrMetadataLimitExceeded, path, info.Size(), maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%s changed while being opened", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeded %d-byte limit", ErrMetadataLimitExceeded, path, maxBytes)
	}
	return data, nil
}

// isFatalBinaryError reports whether a candidate binary failed in a way that
// must abort the open instead of moving on to the next candidate: it is a real
// binary of a supported format that cannot be trusted or analysed.
func isFatalBinaryError(err error) bool {
	return errors.Is(err, binfmt.ErrMalformed) || errors.Is(err, binfmt.ErrChanged) ||
		errors.Is(err, binfmt.ErrFatMachO) || errors.Is(err, binfmt.ErrARM64E) ||
		errors.Is(err, binfmt.ErrEncrypted)
}

func dedupStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

// openSnapshotBinary resolves path through OpenInput + OpenBinary and binds
// any temporary archive extraction cleanup into the returned binfmt.Binary.
func openSnapshotBinary(path string, opts OpenInputOptions) (binfmt.Binary, *ContainerMetadata, error) {
	opened, err := OpenInput(path, opts)
	if err != nil {
		return nil, nil, err
	}
	bin, err := OpenBinaryPreferring(opened.BinaryPath, PreferredArch(opts.PreferABI))
	if err != nil {
		_ = opened.Close()
		return nil, nil, err
	}
	meta := opened.Meta
	// A temp file extracted by OpenInput is private to this process and was
	// hashed while it was written, so it is not hashed again. Every other path
	// (bare binary, directory) is user-owned and could change between selection
	// and open, so its digest is checked here.
	if opened.cleanup == nil || meta.BinarySHA256 == "" {
		sha, shaErr := bin.SHA256()
		if shaErr != nil {
			_ = bin.Close()
			_ = opened.Close()
			return nil, nil, fmt.Errorf("hash reopened binary: %w", shaErr)
		}
		if meta.BinarySHA256 != "" && !strings.EqualFold(sha, meta.BinarySHA256) {
			_ = bin.Close()
			_ = opened.Close()
			return nil, nil, fmt.Errorf("%w: binary digest changed between selection and open", binfmt.ErrChanged)
		}
		meta.BinarySHA256 = sha
	}
	if opened.cleanup != nil {
		return &closingBinary{Binary: bin, onClose: opened.Close}, &meta, nil
	}
	return bin, &meta, nil
}
