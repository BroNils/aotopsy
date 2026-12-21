package analysis

import (
	"errors"
	"fmt"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// ErrInventoryNoLibapp distinguishes a valid archive that simply contains no
// supported libapp.so from an archive that could not be inspected safely.
// Batch inventory callers use this to report "no libapp" separately from
// corrupt/oversized/unreadable archive errors.
var ErrInventoryNoLibapp = errors.New("no libapp.so found")

// InventoryRow is one row of the corpus inventory JSONL.
type InventoryRow struct {
	SampleID       string `json:"sample_id"`
	APKPath        string `json:"apk_path"`
	ABI            string `json:"abi"`
	DeclaredLibapp bool   `json:"declared_libapp"`
	SnapshotHash   string `json:"snapshot_hash,omitempty"`
	DartVersion    string `json:"dart_version,omitempty"`
	Features       string `json:"features,omitempty"`
	Error          string `json:"error,omitempty"`
}

// InventoryExtractLibapp finds the Dart AOT binary of a zip container (APK, AAB,
// IPA, XAPK) with the same resolution as OpenInput and extracts it to a
// temporary file. Returns (path, abi, error); the caller removes the file with
// RemoveTempFile.
func InventoryExtractLibapp(zipPath string) (string, string, error) {
	opened, err := OpenInput(zipPath, OpenInputOptions{})
	if err != nil {
		switch {
		case errors.Is(err, ErrNoAOTBinary), errors.Is(err, ErrFlutterDebugBuild):
			return "", "", fmt.Errorf("%w: %v", ErrInventoryNoLibapp, err)
		case errors.Is(err, binfmt.ErrNotSupportedFormat):
			// The inventory only feeds archives; anything else is a corrupt one.
			return "", "", fmt.Errorf("open zip: %w", err)
		}
		return "", "", err
	}
	if opened.cleanup == nil {
		// A bare binary or a directory: BinaryPath is the user's own file, which
		// the caller must never be asked to delete.
		_ = opened.Close()
		return "", "", fmt.Errorf("%s is a %s, not a zip archive", zipPath, opened.Meta.Kind)
	}
	// Ownership of the extraction passes to the caller.
	opened.cleanup = nil
	return opened.BinaryPath, opened.Meta.ABI, nil
}

// InventoryScanLibapp opens an extracted Dart AOT binary (ELF or Mach-O),
// verifies that its machine agrees with the ABI it came from, and extracts
// snapshot metadata.
func InventoryScanLibapp(path, expectedABI string) (hash, dartVer, features string, err error) {
	ef, err := OpenBinary(path)
	if err != nil {
		return "", "", "", fmt.Errorf("open binary: %w", err)
	}
	defer func() { _ = ef.Close() }()
	if err := validateNativeBinaryABI(ef, expectedABI); err != nil {
		return "", "", "", err
	}

	opts := dartfmt.Options{Mode: dartfmt.ModeBestEffort}
	info, err := snapshot.Extract(ef, opts)
	if err != nil {
		return "", "", "", fmt.Errorf("extract: %w", err)
	}

	if h := info.PrimaryHeader(); h != nil {
		hash = h.SnapshotHash
		features = h.Features
	}
	if info.Version != nil {
		dartVer = info.Version.DartVersion
	}
	return hash, dartVer, features, nil
}
