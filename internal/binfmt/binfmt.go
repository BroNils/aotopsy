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

// Arch identifies the target CPU architecture.
type Arch uint8

const (
	ArchUnknown Arch = iota
	ArchARM64
	ArchX86_64
	ArchARM32
)

func (a Arch) String() string {
	switch a {
	case ArchARM64:
		return "arm64"
	case ArchX86_64:
		return "x64"
	case ArchARM32:
		return "arm32"
	default:
		return "unknown"
	}
}

// Is32Bit reports whether a uses 32-bit machine words (kWordSize == 4).
func (a Arch) Is32Bit() bool { return a == ArchARM32 }

// WordSize returns the target machine word size in bytes (4 or 8).
func (a Arch) WordSize() int {
	if a.Is32Bit() {
		return 4
	}
	return 8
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
	ErrEncrypted          = errors.New("binfmt: FairPlay-encrypted Mach-O; decrypt it on a device first")
)

// Binary is the validated, bounded container surface consumed by snapshot
// extraction and downstream analysis.
type Binary interface {
	Format() Format
	Arch() Arch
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
