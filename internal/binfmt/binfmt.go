// Package binfmt defines the narrow validated binary-container contract shared
// by ELF (internal/elfx) and Mach-O 64-bit (internal/machox) loaders so
// snapshot extraction and analysis operate identically across Android/Linux
// ELF and iOS/macOS Mach-O binaries while preserving every container's bounded
// preflight and anti-OOM security invariants.
package binfmt

import "errors"

// Format identifies the binary container format.
type Format uint8

const (
	FormatUnknown Format = iota
	FormatELF
	FormatMachO
)

func (f Format) String() string {
	switch f {
	case FormatELF:
		return "elf"
	case FormatMachO:
		return "macho"
	default:
		return "unknown"
	}
}

// Shared sentinel errors across binary container loaders.
var (
	ErrNoSymbol           = errors.New("binfmt: symbol not found")
	ErrNotSupportedFormat = errors.New("binfmt: unsupported binary format")
	ErrMalformed          = errors.New("binfmt: malformed binary")
	ErrChanged            = errors.New("binfmt: backing file changed while open")
	ErrUnsupportedMachine = errors.New("binfmt: unsupported architecture")
	ErrNot64Bit           = errors.New("binfmt: not 64-bit binary")
	ErrNotLittleEndian    = errors.New("binfmt: not little-endian binary")
	ErrNoSegment          = errors.New("binfmt: no loadable segment covers address")
	ErrFatMachO           = errors.New("binfmt: universal/fat Mach-O binary")
	ErrARM64E             = errors.New("binfmt: arm64e (PAC) Mach-O slice is not supported")
)

// Binary is the validated, bounded container surface consumed by snapshot
// extraction and downstream analysis.
type Binary interface {
	Format() Format
	IsARM64() bool
	MachineName() string
	FileSize() int64
	SHA256() (string, error)
	DynamicSnapshotSymbol(name string) (va, size uint64, err error)
	FileBackedRemaining(va uint64) (uint64, error)
	ReadBytesAtVA(va uint64, n int) ([]byte, error)
	VAToFileOffset(va uint64) (uint64, error)
	Close() error
}
