//go:build unix

package funcdiff

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// os.Open on a FIFO with no writer blocks forever; the reader must refuse a
// non-regular file before opening it.
func TestLoadSignatureDBRefusesFIFOWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadSignatureDB(p)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted as a signature DB")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LoadSignatureDB blocked on a FIFO")
	}
}
