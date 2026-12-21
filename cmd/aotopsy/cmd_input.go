package main

import (
	"fmt"

	"aotopsy/internal/analysis"
)

// toolInput is the binary an external tool (Ghidra, IDA, fingerprint) is given.
// Those tools need a real file, so a container is unpacked to a temporary one
// that Close removes.
type toolInput struct {
	// Source is the absolute path the user named (a binary, container or directory).
	Source string
	// BinaryPath is the file to hand to the tool; it is Source for a bare binary.
	BinaryPath string
	// Temporary is true when BinaryPath is an extraction that Close deletes, so
	// it cannot be handed to a tool that outlives this process.
	Temporary bool
	ARM64     bool
	opened    *analysis.OpenedInput
}

func (t *toolInput) Close() error { return t.opened.Close() }

// openToolInput resolves libPath (bare ELF/Mach-O, APK, AAB, IPA, XAPK or
// directory) to the binary an external tool will import.
func openToolInput(libPath string, abi *abiFlag) (*toolInput, error) {
	source := resolveInputPath(libPath)
	if source == "" {
		return nil, fmt.Errorf("file not found: %s", libPath)
	}
	opened, err := analysis.OpenInput(source, abi.openOptions())
	if err != nil {
		return nil, fmt.Errorf("open input: %w", err)
	}
	bin, err := analysis.OpenBinaryPreferring(opened.BinaryPath, analysis.PreferredArch(abi.String()))
	if err != nil {
		_ = opened.Close()
		return nil, fmt.Errorf("open input: %w", err)
	}
	arm64 := bin.IsARM64()
	_ = bin.Close()
	reportContainer(&opened.Meta)
	temporary := opened.Meta.Kind != "binary" && opened.Meta.Kind != "dir"
	return &toolInput{Source: source, BinaryPath: opened.BinaryPath, Temporary: temporary, ARM64: arm64, opened: opened}, nil
}
