package analysis

import (
	"archive/zip"
	"errors"
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// FindResult is the output of find-libapp for one APK/zip.
type FindResult struct {
	APK        string          `json:"apk"`
	Found      bool            `json:"found"`
	Reason     string          `json:"reason"`
	Best       *FindCandidate  `json:"best,omitempty"`
	Candidates []FindCandidate `json:"candidates,omitempty"`
}

// FindCandidate is one .so file probed for Dart AOT indicators.
type FindCandidate struct {
	PathInAPK   string `json:"path_in_apk"`
	Hit         string `json:"hit"` // "symbols" or "none"
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	SnapHash    string `json:"snapshot_hash,omitempty"`
	DartVersion string `json:"dart_version,omitempty"`
	// Error is why this library could not be inspected (a malformed or
	// deliberately corrupted third-party .so). It does not stop the search.
	Error    string `json:"error,omitempty"`
	probeErr error
}

// FindLibappInZip probes a zip/APK/AAB/IPA/XAPK for Dart AOT binaries
// (libapp.so or iOS App.framework/App).
func FindLibappInZip(zipPath string) (*FindResult, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	defer func() { _ = zr.Close() }()

	result := &FindResult{APK: zipPath}
	work := &archiveWorkBudget{}

	// Collect all native libraries for architectures the analyser supports.
	var soFiles []*zip.File
	var hasNestedAPK bool
	var soBudget uint64
	nestedCount := 0
	for _, f := range zr.File {
		if !isSafeArchiveEntryName(f.Name) {
			continue
		}
		if isSupportedNativeLibraryPath(f.Name) {
			if len(soFiles) >= maxArchiveCandidates {
				return nil, fmt.Errorf("archive has more than %d supported native-library candidates", maxArchiveCandidates)
			}
			if err := checkedArchiveBudget(&soBudget, f, maxLibappEntryBytes, maxArchiveProbeBytes); err != nil {
				return nil, err
			}
			soFiles = append(soFiles, f)
		}
		if isNestedAPKPath(f.Name) {
			hasNestedAPK = true
			nestedCount++
			if nestedCount > maxNestedAPKCandidates {
				return nil, fmt.Errorf("archive has more than %d nested APK candidates", maxNestedAPKCandidates)
			}
		}
	}

	// Probe direct native binaries, enforcing aggregate actual expanded bytes so
	// forged UncompressedSize64=0 headers cannot bypass maxArchiveProbeBytes.
	var soExpanded uint64
	for _, f := range soFiles {
		c, err := probeSOFile(f, f.Name, work)
		if c == nil {
			return nil, fmt.Errorf("probe %q: %w", f.Name, err)
		}
		if err != nil {
			c.Error, c.probeErr = err.Error(), err
		}
		if err := checkedExpandedBudget(&soExpanded, c.Size, maxArchiveProbeBytes); err != nil {
			return nil, fmt.Errorf("probe %q: %w", f.Name, err)
		}
		result.Candidates = append(result.Candidates, *c)
	}

	// If no direct hits and nested APKs exist, probe those.
	if !hasAnyHit(result.Candidates) && hasNestedAPK {
		for _, f := range zr.File {
			if !isNestedAPKPath(f.Name) {
				continue
			}
			nested, err := probeNestedAPK(f, work)
			if err != nil {
				return nil, fmt.Errorf("probe nested APK %q: %w", f.Name, err)
			}
			result.Candidates = append(result.Candidates, nested...)
		}
	}

	// Classify.
	classifyFindResult(result)
	if !result.Found {
		// A library that could not be inspected may have been the real one, so
		// "nothing found" is only a clean answer when every candidate was readable.
		var failures []error
		for _, c := range result.Candidates {
			if c.probeErr != nil {
				failures = append(failures, fmt.Errorf("probe %q: %w", c.PathInAPK, c.probeErr))
			}
		}
		if len(failures) > 0 {
			return nil, errors.Join(failures...)
		}
	}
	return result, nil
}

func probeSOFile(f *zip.File, pathLabel string, work *archiveWorkBudget) (*FindCandidate, error) {
	tmpPath, n, sha, err := extractZipEntryToTemp(f, "probe-*", maxLibappEntryBytes, work)
	if err != nil {
		return nil, err
	}
	defer func() { _ = RemoveTempFile(tmpPath) }()

	c := &FindCandidate{
		PathInAPK: pathLabel,
		SHA256:    sha,
		Size:      n,
		Hit:       "none",
	}

	// Try ELF or Mach-O + snapshot extract (symbol-based detection).
	bin, err := OpenBinary(tmpPath)
	if err != nil {
		if isFatalBinaryError(err) {
			return c, fmt.Errorf("inspect binary: %w", err)
		}
		// A real supported AOT binary is a valid 64-bit ELF or Mach-O.
		// Raw magic in an arbitrary non-binary file is not enough to claim a
		// Dart binary; doing so let four attacker-controlled bytes become Found=true.
		return c, nil
	}
	defer func() { _ = bin.Close() }()
	if abi, ok := probeBinaryABI(pathLabel); ok {
		if err := validateNativeBinaryABI(bin, abi); err != nil {
			return c, err
		}
	}

	opts := dartfmt.Options{Mode: dartfmt.ModeBestEffort}
	info, err := snapshot.Extract(bin, opts)
	if err != nil {
		if errors.Is(err, snapshot.ErrNoSnapshotSymbols) {
			return c, nil
		}
		return c, fmt.Errorf("inspect snapshot: %w", err)
	}
	if err == nil && info.PrimaryHeader() != nil && info.SnapshotHash() != "" {
		c.Hit = "symbols"
		c.SnapHash = info.SnapshotHash()
		if info.Version != nil {
			c.DartVersion = info.Version.DartVersion
		}
		return c, nil
	}

	return c, nil
}

func probeNestedAPK(f *zip.File, work *archiveWorkBudget) ([]FindCandidate, error) {
	tmpPath, _, _, err := extractZipEntryToTemp(f, "nested-*.apk", maxNestedAPKBytes, work)
	if err != nil {
		return nil, err
	}
	defer func() { _ = RemoveTempFile(tmpPath) }()

	inner, err := zip.OpenReader(tmpPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = inner.Close() }()

	var results []FindCandidate
	var budget uint64
	var expanded uint64
	candidates := 0
	for _, inf := range inner.File {
		if !isSafeArchiveEntryName(inf.Name) {
			continue
		}
		if isSupportedNativeLibraryPath(inf.Name) {
			candidates++
			if candidates > maxArchiveCandidates {
				return nil, fmt.Errorf("nested APK %q has more than %d native-library candidates", f.Name, maxArchiveCandidates)
			}
			if err := checkedArchiveBudget(&budget, inf, maxLibappEntryBytes, maxArchiveProbeBytes); err != nil {
				return nil, fmt.Errorf("nested APK %q: %w", f.Name, err)
			}
			label := f.Name + "!" + inf.Name
			c, err := probeSOFile(inf, label, work)
			if c == nil {
				return nil, fmt.Errorf("nested APK %q probe %q: %w", f.Name, inf.Name, err)
			}
			if err != nil {
				c.Error, c.probeErr = err.Error(), err
			}
			if err := checkedExpandedBudget(&expanded, c.Size, maxArchiveProbeBytes); err != nil {
				return nil, fmt.Errorf("nested APK %q probe %q: %w", f.Name, inf.Name, err)
			}
			results = append(results, *c)
		}
	}
	return results, nil
}

func hasAnyHit(candidates []FindCandidate) bool {
	for _, c := range candidates {
		if c.Hit == "symbols" {
			return true
		}
	}
	return false
}

func classifyFindResult(r *FindResult) {
	// Sort verified symbol hits first, then non-matches. Stable secondary key on PathInAPK.
	sort.Slice(r.Candidates, func(i, j int) bool {
		pi := hitPriority(r.Candidates[i].Hit)
		pj := hitPriority(r.Candidates[j].Hit)
		if pi != pj {
			return pi < pj
		}
		return r.Candidates[i].PathInAPK < r.Candidates[j].PathInAPK
	})

	for i := range r.Candidates {
		if r.Candidates[i].Hit != "none" {
			r.Found = true
			r.Best = &r.Candidates[i]
			switch r.Candidates[i].Hit {
			case "symbols":
				r.Reason = "MATCHED_SYMBOLS"
			}
			return
		}
	}

	// No hits.
	r.Found = false
	if len(r.Candidates) == 0 {
		r.Reason = "NO_SUPPORTED_ABI"
	} else {
		r.Reason = "NOT_FLUTTER"
	}
}

func isNestedAPKPath(name string) bool {
	return isSafeArchiveEntryName(name) && strings.HasSuffix(strings.ToLower(name), ".apk")
}

func isSupportedNativeLibraryPath(name string) bool {
	if isIPAMachOAppPath(name) {
		return true
	}
	_, ok := nativeLibraryABI(name)
	return ok && strings.HasSuffix(name, ".so")
}

// probeBinaryABI resolves the expected ABI from either a raw archive entry path
// or a composite nested-archive label ("outer.apk!lib/arm64-v8a/libapp.so").
func probeBinaryABI(label string) (string, bool) {
	if bang := strings.LastIndex(label, "!"); bang >= 0 {
		label = label[bang+1:]
	}
	if isIPAMachOAppPath(label) {
		return "ios", true
	}
	return nativeLibraryABI(label)
}

// nativeLibraryABI validates a raw archive entry path (rejecting traversal and
// embedded '!' spoofing) and returns its Android ABI directory name.
func nativeLibraryABI(name string) (string, bool) {
	if !isSafeArchiveEntryName(name) || strings.ContainsRune(name, '!') {
		return "", false
	}
	name = strings.TrimPrefix(name, "base/")
	var abi, rest string
	switch {
	case strings.HasPrefix(name, "lib/arm64-v8a/"):
		abi, rest = "arm64-v8a", strings.TrimPrefix(name, "lib/arm64-v8a/")
	case strings.HasPrefix(name, "lib/armeabi-v7a/"):
		abi, rest = "armeabi-v7a", strings.TrimPrefix(name, "lib/armeabi-v7a/")
	case strings.HasPrefix(name, "lib/x86_64/"):
		abi, rest = "x86_64", strings.TrimPrefix(name, "lib/x86_64/")
	default:
		return "", false
	}
	// Reject traversal or nested subpaths under lib/<abi>/.
	if rest == "" || rest == "." || rest == ".." || strings.ContainsAny(rest, `/\`) {
		return "", false
	}
	return abi, true
}

func IsStandardLibappPath(name string) bool {
	if bang := strings.LastIndex(name, "!"); bang >= 0 {
		outer := name[:bang]
		if !isSafeArchiveEntryName(outer) || !strings.HasSuffix(strings.ToLower(outer), ".apk") {
			return false
		}
		name = name[bang+1:]
	}
	if !isSafeArchiveEntryName(name) || strings.ContainsRune(name, '!') {
		return false
	}
	if isIPAMachOAppPath(name) {
		return true
	}
	name = strings.TrimPrefix(name, "base/")
	return name == "lib/arm64-v8a/libapp.so" || name == "lib/armeabi-v7a/libapp.so" || name == "lib/x86_64/libapp.so"
}

func hitPriority(hit string) int {
	switch hit {
	case "symbols":
		return 0
	default:
		return 1
	}
}
