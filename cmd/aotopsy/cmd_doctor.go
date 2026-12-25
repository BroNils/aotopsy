package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// cmdDoctor handles "aotopsy doctor <input>" — diagnostic scan.
func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	maxSteps := fs.Int("max-steps", 0, "global loop cap")
	abi := bindABIFlag(fs)

	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("max-steps", *maxSteps); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: aotopsy doctor <libapp.so|App|apk|ipa|aab|xapk|dir>")
	}

	libPath := fs.Arg(0)
	if resolveInputPath(libPath) == "" {
		return fmt.Errorf("file not found: %s", libPath)
	}

	opts := dartfmt.Options{
		Mode:     dartfmt.ModeBestEffort,
		MaxSteps: *maxSteps,
	}

	opened, err := analysis.OpenInput(libPath, abi.openOptions())
	if err != nil {
		_, _ = fmt.Fprintf(os.Stdout, "Input:      FAIL (%v)\n", err)
		return fmt.Errorf("open input: %w", err)
	}
	defer func() { _ = opened.Close() }()
	if opened.Meta.Kind != "binary" {
		_, _ = fmt.Fprintf(os.Stdout, "Container:   %s (%s, abi %s)\n", opened.Meta.Kind, opened.Meta.InnerPath, opened.Meta.ABI)
	}

	ef, err := analysis.OpenBinaryPreferring(opened.BinaryPath, analysis.PreferredArch(abi.value))
	if err != nil {
		_, _ = fmt.Fprintf(os.Stdout, "Binary:     FAIL (%v)\n", err)
		return fmt.Errorf("binary: %w", err)
	}
	defer func() { _ = ef.Close() }()
	if ef.Format() == binfmt.FormatMachO {
		_, _ = fmt.Fprintf(os.Stdout, "Mach-O:     OK (%d bytes, %s)\n", ef.FileSize(), ef.MachineName())
	} else {
		_, _ = fmt.Fprintf(os.Stdout, "ELF:        OK (%d bytes)\n", ef.FileSize())
	}

	info, err := snapshot.Extract(ef, opts)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stdout, "Snapshot:    FAIL (%v)\n", err)
		return fmt.Errorf("snapshot: %w", err)
	}
	if _, err := doctorVersionProfile(info); err != nil {
		_, _ = fmt.Fprintf(os.Stdout, "Snapshot:    FAIL (%v)\n", err)
		return err
	}
	_, _ = fmt.Fprintf(os.Stdout, "Snapshot:    OK\n")
	return doctorReport(os.Stdout, info, opts)
}

// doctorReport prints the lines below "Snapshot: OK" for a snapshot whose
// version was resolved.
func doctorReport(w io.Writer, info *snapshot.Info, opts dartfmt.Options) error {
	profile := info.Version
	_, _ = fmt.Fprintf(w, "Dart:        %s\n", profile.DartVersion)
	switch {
	case profile.CompressedPointers:
		_, _ = fmt.Fprintf(w, "Pointers:    compressed (4 bytes)\n")
	case profile.Is32Bit:
		_, _ = fmt.Fprintf(w, "Pointers:    uncompressed (4 bytes)\n")
	default:
		_, _ = fmt.Fprintf(w, "Pointers:    uncompressed (8 bytes)\n")
	}
	// The remaining lines identify the build, which is what a report about an
	// unreadable one needs, so they follow a failure too.
	supportErr := doctorSupport(w, info, opts)

	if hash := info.SnapshotHash(); hash != "" {
		_, _ = fmt.Fprintf(w, "Hash:        %s\n", hash)
	}
	if info.IsolateHeader != nil && info.IsolateHeader.Features != "" {
		// Reveals build-time flags relevant to RE (e.g.
		// no-dwarf_stack_traces_mode -- confirmed to directly gate
		// whether Function Code objects get discarded from the
		// snapshot, see ARCHITECTURE.md's "Discarded-Code function
		// naming" section) without needing the separate `inventory`
		// command's JSONL output.
		_, _ = fmt.Fprintf(w, "Features:    %s\n", info.IsolateHeader.Features)
	}

	if len(info.Diags) > 0 {
		_, _ = fmt.Fprintf(w, "Diagnostics: %d\n", len(info.Diags))
		for _, d := range info.Diags {
			_, _ = fmt.Fprintf(w, "  %s\n", d)
		}
	}

	return supportErr
}

// doctorSupport prints the Support line. OK means the object clusters were
// read, not only that the snapshot hash maps to a profile: a profile can be
// wrong about a release nobody has opened yet.
func doctorSupport(w io.Writer, info *snapshot.Info, opts dartfmt.Options) error {
	if !info.Version.Supported {
		_, _ = fmt.Fprintf(w, "Support:     UNSUPPORTED\n")
		return fmt.Errorf("unsupported dart version: %s", info.Version.DartVersion)
	}
	_, err := analysis.ReadIsolateClusters(info, opts)
	if err != nil && opts.MaxSteps > 0 && opts.MaxSteps < dartfmt.DefaultMaxSteps {
		// Tell a limit that was hit from a snapshot that cannot be read: without
		// the limit only the second one fails.
		limit := opts.MaxSteps
		opts.MaxSteps = 0
		if _, err = analysis.ReadIsolateClusters(info, opts); err == nil {
			_, _ = fmt.Fprintf(w, "Support:     NOT CHECKED (--max-steps %d stopped the object cluster read)\n", limit)
			return fmt.Errorf("object clusters not checked: --max-steps %d is too low for this snapshot", limit)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(w, "Support:     FAIL (object clusters cannot be read: %v)\n", err)
		return fmt.Errorf("clusters: %w", err)
	}
	_, _ = fmt.Fprintf(w, "Support:     OK\n")
	return nil
}

func doctorVersionProfile(info *snapshot.Info) (*snapshot.VersionProfile, error) {
	if info == nil || info.Version == nil || info.Version.DartVersion == "" {
		return nil, fmt.Errorf("snapshot version/profile could not be resolved")
	}
	return info.Version, nil
}
