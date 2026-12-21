package elfx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
)

// ELF32 (ARM32) is accepted, so an invalid EI_CLASS must not be reported as
// "not 64-bit".
func TestOpenInvalidELFClassIsNotReportedAsNot64Bit(t *testing.T) {
	ident := make([]byte, 64)
	copy(ident, []byte{0x7f, 'E', 'L', 'F', 3, 1, 1})
	path := filepath.Join(t.TempDir(), "badclass.so")
	if err := os.WriteFile(path, ident, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(path)
	if !errors.Is(err, ErrBadClass) || !errors.Is(err, binfmt.ErrNotSupportedFormat) {
		t.Fatalf("Open(invalid class) = %v, want ErrBadClass wrapping binfmt.ErrNotSupportedFormat", err)
	}
	if strings.Contains(err.Error(), "64-bit") {
		t.Fatalf("error %q still claims the ELF must be 64-bit", err)
	}
}
