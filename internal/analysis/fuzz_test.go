package analysis

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzFindLibappInZip asserts APK/ZIP inspection never panics or exceeds memory
// bounds on arbitrary archive inputs.
func FuzzFindLibappInZip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("PK\x03\x04"))
	f.Add([]byte("PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 1<<20 {
			return
		}
		p := filepath.Join(t.TempDir(), "fuzz.apk")
		if err := os.WriteFile(p, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = FindLibappInZip(p)
	})
}
