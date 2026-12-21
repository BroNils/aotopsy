//go:build linux || darwin

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// minimalELF is the smallest file OpenInput accepts as a binary; it is not a
// Dart snapshot, so opening it as an Engine fails.
func minimalELF() []byte {
	h := make([]byte, 64)
	copy(h, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(h[16:], 3)   // ET_DYN
	binary.LittleEndian.PutUint16(h[18:], 183) // EM_AARCH64
	binary.LittleEndian.PutUint32(h[20:], 1)
	binary.LittleEndian.PutUint16(h[52:], 64)
	binary.LittleEndian.PutUint16(h[54:], 56)
	binary.LittleEndian.PutUint16(h[58:], 64)
	return h
}

// fakeDaemon answers /v1/meta with the digest and architecture of the input
// (arm64, like minimalELF) and every other endpoint with the given response line.
func fakeDaemon(t *testing.T, sock, sha, other string) {
	t.Helper()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					Endpoint string `json:"endpoint"`
				}
				if json.Unmarshal(line, &req) != nil {
					return
				}
				if req.Endpoint == "/v1/meta" {
					_, _ = c.Write([]byte(`{"code":0,"data":{"sha256":"` + sha + `","arch":"arm64"}}` + "\n"))
					return
				}
				_, _ = c.Write([]byte(other + "\n"))
			}()
		}
	}()
}

// D-A-07: a daemon that matched the input digest but cannot deliver (answer
// over its limit) must not turn into exit 1; the query runs locally. A query
// error the daemon itself reports is still returned as is.
func TestQueryFallsBackToLocalWhenDaemonCannotDeliver(t *testing.T) {
	short, err := os.MkdirTemp("/tmp", "ap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	dir := filepath.Join(short, "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	elf := minimalELF()
	input := filepath.Join(short, "app.so")
	if err := os.WriteFile(input, elf, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(elf)
	sha := hex.EncodeToString(sum[:])

	tooLarge := filepath.Join(dir, "big.sock")
	fakeDaemon(t, tooLarge, sha, `{"code":4,"error":"response is 99 bytes, over the 10 byte limit"}`)
	err = cmdClasses([]string{input, "--server", tooLarge, "-j"})
	if err == nil || strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("err = %v, want the local open failure (the fallback ran), not the daemon's size error", err)
	}

	failing := filepath.Join(dir, "fail.sock")
	fakeDaemon(t, failing, sha, `{"code":1,"error":"daemon says no"}`)
	err = cmdClasses([]string{input, "--server", failing, "-j"})
	if err == nil || !strings.Contains(err.Error(), "daemon says no") {
		t.Fatalf("err = %v, want the daemon's own query error returned without a local retry", err)
	}
}
