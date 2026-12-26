package analysis

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/elfx"
	"aotopsy/internal/machox"
)

// sniffBinaryMagic reads the first 4 bytes of a regular file so callers can
// dispatch cleanly between ELF, Mach-O/Fat Mach-O, and ZIP containers without
// guessing from file extensions.
func sniffBinaryMagic(path string) (magic [4]byte, size int64, isDir bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return magic, 0, false, err
	}
	if info.IsDir() {
		return magic, 0, true, nil
	}
	if !info.Mode().IsRegular() {
		return magic, 0, false, fmt.Errorf("%s is not a regular file or directory", path)
	}
	size = info.Size()
	if size < 4 {
		return magic, size, false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return magic, size, false, err
	}
	defer func() { _ = f.Close() }()
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return magic, size, false, err
	}
	return magic, size, false, nil
}

func isELFMagic(m [4]byte) bool {
	return m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F'
}

func isMachOMagic(m [4]byte) bool {
	u := binary.LittleEndian.Uint32(m[:])
	switch u {
	case 0xfeedfacf, // MH_MAGIC_64 (LE)
		0xcffaedfe, // MH_CIGAM_64 (BE)
		0xfeedface, // MH_MAGIC (32-bit LE)
		0xcefaedfe, // MH_CIGAM (32-bit BE)
		0xcafebabe, // FAT_MAGIC (BE, stored as 0xbebafeca on LE)
		0xbebafeca, // FAT_CIGAM
		0xcafebabf, // FAT_MAGIC_64
		0xbfbafeca: // FAT_CIGAM_64
		return true
	}
	return false
}

func isZIPMagic(m [4]byte) bool {
	return m[0] == 'P' && m[1] == 'K' && (m[2] == 0x03 || m[2] == 0x05 || m[2] == 0x07) && (m[3] == 0x04 || m[3] == 0x06 || m[3] == 0x08)
}

// OpenBinary opens a validated ELF or Mach-O binary from path, dispatching
// strictly on the file's leading magic bytes. A universal Mach-O is opened
// through its arm64 slice, falling back to x86_64.
func OpenBinary(path string) (binfmt.Binary, error) {
	return OpenBinaryPreferring(path, binfmt.ArchUnknown)
}

// OpenBinaryPreferring is OpenBinary with a required slice for universal
// Mach-O binaries (binfmt.ArchARM64 or ArchX86_64; ArchUnknown keeps the
// default order). It has no effect on ELF files or thin Mach-O files.
func OpenBinaryPreferring(path string, prefer binfmt.Arch) (binfmt.Binary, error) {
	magic, size, isDir, err := sniffBinaryMagic(path)
	if err != nil {
		return nil, err
	}
	if isDir {
		return nil, fmt.Errorf("%w: %s is a directory", binfmt.ErrNotSupportedFormat, path)
	}
	if size < 4 {
		return nil, fmt.Errorf("%w: file too small (%d bytes)", binfmt.ErrNotSupportedFormat, size)
	}
	if isELFMagic(magic) {
		return elfx.Open(path)
	}
	if isMachOMagic(magic) {
		return machox.OpenPreferring(path, prefer)
	}
	return nil, fmt.Errorf("%w: unrecognized binary magic %x (expected ELF or Mach-O)", binfmt.ErrNotSupportedFormat, magic)
}

// closingBinary wraps a binfmt.Binary so Close() also runs an extra cleanup
// callback (such as removing a temporary archive extraction) without leaking
// temp files from LoadSnapshotRaw / LoadSnapshotIsolate callers.
type closingBinary struct {
	binfmt.Binary
	onClose func() error
}

func (c *closingBinary) Close() error {
	var firstErr error
	if c.Binary != nil {
		firstErr = c.Binary.Close()
	}
	if c.onClose != nil {
		fn := c.onClose
		c.onClose = nil
		if err := fn(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// unwrapBinary peels closingBinary wrappers so format-specific consumers
// (ELF FuncSymbols, entropy/crypto scans, Mach-O ImmutableSegments) see the
// concrete *elfx.File or *machox.File regardless of whether the input came
// from a bare binary or an archive container.
func unwrapBinary(b binfmt.Binary) binfmt.Binary {
	for {
		cb, ok := b.(*closingBinary)
		if !ok || cb == nil {
			return b
		}
		b = cb.Binary
	}
}
