//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package query

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"aotopsy/internal/analysis"
)

type synthDaemon struct {
	sock   string
	cancel context.CancelFunc
	done   chan struct{} // closed when serveWith has returned
	err    error         // serveWith's result, valid once done is closed
}

// wait returns serveWith's result, failing the test if it has not returned in time.
func (d *synthDaemon) wait(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case <-d.done:
		return d.err
	case <-time.After(timeout):
		t.Fatalf("daemon did not return within %v", timeout)
		return nil
	}
}

func newSockDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(shortUnixTempDir(t), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// startSynthDaemon runs the real accept loop over the synthetic engine.
func startSynthDaemon(t *testing.T, sock string, idle time.Duration, prep func(*Engine)) *synthDaemon {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	d := &synthDaemon{sock: sock, cancel: cancel, done: make(chan struct{})}
	go func() {
		d.err = serveWith(ctx, ServeOptions{SocketPath: sock, IdleTimeout: idle, Ready: ready}, func() (*Engine, error) {
			e := newSynthEngine()
			if prep != nil {
				prep(e)
			}
			return e, nil
		})
		close(d.done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-d.done:
		case <-time.After(5 * time.Second):
		}
	})
	select {
	case <-ready:
	case <-d.done:
		t.Fatalf("daemon failed before ready: %v", d.err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for daemon")
	}
	return d
}

func (d *synthDaemon) stop(t *testing.T) error {
	t.Helper()
	d.cancel()
	return d.wait(t, 3*time.Second)
}

// D-A-06 / D-A-05: the daemon runs end to end without a corpus, and ctx
// cancellation wakes the accept loop without any client connecting.
func TestDaemonEndToEndSynthetic(t *testing.T) {
	sock := filepath.Join(newSockDir(t), "a.sock")
	d := startSynthDaemon(t, sock, time.Minute, nil)

	st, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %04o, want 0600", st.Mode().Perm())
	}

	c := NewUnixClient(sock)
	meta, err := c.Meta()
	if err != nil || meta.Functions != 7 || meta.Arch == "" {
		t.Fatalf("Meta = %+v, %v", meta, err)
	}
	var fns []FunctionSummary
	if err := c.Call("/v1/functions", FunctionsReq{Filter: "login"}, &fns); err != nil || len(fns) != 2 {
		t.Fatalf("functions over RPC: n=%d err=%v", len(fns), err)
	}
	var x XrefsResult
	if err := c.Call("/v1/xrefs", XrefsReq{Kind: "function", Pattern: "login"}, &x); err != nil || !x.Ambiguous {
		t.Fatalf("xrefs over RPC: %+v err=%v", x, err)
	}

	// Code 3 round-trips to ErrNotFound; other failures are plain errors.
	if err := c.Call("/v1/xrefs", XrefsReq{Kind: "function", Pattern: "__definitely_missing__"}, &x); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing function err = %v, want ErrNotFound", err)
	}
	var te *TransportError
	if err := c.Call("/v1/nope", nil, nil); err == nil || errors.As(err, &te) || !strings.Contains(err.Error(), "unknown RPC endpoint") {
		t.Fatalf("unknown endpoint err = %v, want a plain daemon error", err)
	}

	// An over-limit request surfaces the daemon's message, not a broken pipe.
	err = c.Call("/v1/strings", StringsReq{Filter: strings.Repeat("a", 2<<20)}, nil)
	if err == nil || !strings.Contains(err.Error(), "request exceeds 1 MiB") {
		t.Fatalf("oversize request err = %v, want the daemon's size message", err)
	}

	// Concurrent mixed queries (run under -race in CI).
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var xr XrefsResult
			var rows []FunctionSummary
			if i%2 == 0 {
				errs <- c.Call("/v1/xrefs", XrefsReq{Kind: "function", Pattern: "B.callee_8", Graph: true}, &xr)
			} else {
				errs <- c.Call("/v1/functions", FunctionsReq{WithGraph: true}, &rows)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent call: %v", err)
		}
	}

	// Cancel with no client connected: shutdown must not wait for a connection.
	start := time.Now()
	if err := d.stop(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("shutdown took %v", time.Since(start))
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still present after shutdown: %v", err)
	}
	if _, err := os.Lstat(sock + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file still present after shutdown: %v", err)
	}
}

// D-A-05: the idle timeout fires while no client is connected.
func TestDaemonIdleTimeoutWithoutTraffic(t *testing.T) {
	sock := filepath.Join(newSockDir(t), "a.sock")
	d := startSynthDaemon(t, sock, 300*time.Millisecond, nil)
	if err := d.wait(t, 5*time.Second); err != nil {
		t.Fatalf("idle shutdown err = %v, want nil", err)
	}
}

// D-A-08: a request that outlasts the idle timeout is not idleness.
func TestDaemonIdleTimeoutWaitsForInflightRequest(t *testing.T) {
	sock := filepath.Join(newSockDir(t), "a.sock")
	d := startSynthDaemon(t, sock, 300*time.Millisecond, func(e *Engine) {
		e.indirectCalls = func() ([]analysis.IndirectCallEdge, error) {
			time.Sleep(900 * time.Millisecond)
			return nil, nil
		}
	})
	c := NewUnixClient(sock)
	slow := make(chan error, 1)
	go func() {
		var x XrefsResult
		slow <- c.Call("/v1/xrefs", XrefsReq{Kind: "function", Pattern: "B.callee_8"}, &x)
	}()
	// Well past the idle timeout, while the slow request is still running, the
	// daemon must still be accepting connections.
	time.Sleep(600 * time.Millisecond)
	if _, err := c.Meta(); err != nil {
		t.Fatalf("daemon stopped accepting while a request was in flight: %v", err)
	}
	if err := <-slow; err != nil {
		t.Fatalf("slow request failed: %v", err)
	}
	if err := d.wait(t, 5*time.Second); err != nil {
		t.Fatalf("idle shutdown err = %v", err)
	}
}

// D-A-08: a second daemon never takes over a live socket, and a stale socket
// from a crashed daemon is replaced.
func TestDaemonSocketLifecycle(t *testing.T) {
	dir := newSockDir(t)
	sock := filepath.Join(dir, "a.sock")

	// Stale socket: bound, never listened on, left behind.
	fd, err := openUnixSocketFD()
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: sock}); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Close(fd)

	// A regular file at the socket path is never overwritten.
	reg := filepath.Join(dir, "regular")
	if err := os.WriteFile(reg, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = serveWith(context.Background(), ServeOptions{SocketPath: reg}, func() (*Engine, error) { return newSynthEngine(), nil })
	if err == nil || !strings.Contains(err.Error(), "non-socket") {
		t.Fatalf("serve over a regular file err = %v", err)
	}
	if b, _ := os.ReadFile(reg); string(b) != "keep" {
		t.Fatal("regular file was modified")
	}

	d := startSynthDaemon(t, sock, time.Minute, nil)
	if _, err := NewUnixClient(sock).Meta(); err != nil {
		t.Fatalf("daemon over a stale socket does not answer: %v", err)
	}

	// Second daemon on the same path fails without disturbing the first.
	err = serveWith(context.Background(), ServeOptions{SocketPath: sock}, func() (*Engine, error) { return newSynthEngine(), nil })
	if err == nil || !strings.Contains(err.Error(), "already served") {
		t.Fatalf("second daemon err = %v, want already served", err)
	}
	if _, err := NewUnixClient(sock).Meta(); err != nil {
		t.Fatalf("first daemon broken by the refused second one: %v", err)
	}

	// If the socket file was replaced meanwhile, shutdown must not delete it.
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	fd2, err := openUnixSocketFD()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd2) }()
	if err := syscall.Bind(fd2, &syscall.SockaddrUnix{Name: sock}); err != nil {
		t.Fatal(err)
	}
	if err := d.stop(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown err = %v", err)
	}
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("shutdown removed a socket it did not bind: %v", err)
	}
}

// D-A-07: an answer over the limit is a transport error, so the CLI can run
// the query locally instead of failing.
func TestDaemonResponseOverLimitIsTransportError(t *testing.T) {
	old := rpcResponseLimit
	rpcResponseLimit = 512
	t.Cleanup(func() { rpcResponseLimit = old })

	sock := filepath.Join(newSockDir(t), "a.sock")
	startSynthDaemon(t, sock, time.Minute, nil)
	var rows []FunctionSummary
	err := NewUnixClient(sock).Call("/v1/functions", FunctionsReq{WithGraph: true}, &rows)
	var te *TransportError
	if !errors.As(err, &te) || !strings.Contains(err.Error(), "512 byte limit") {
		t.Fatalf("oversize response err = %v, want a TransportError naming the limit", err)
	}
	// Small answers still work.
	if _, err := NewUnixClient(sock).Meta(); err != nil {
		t.Fatalf("Meta under the limit: %v", err)
	}
}

// D-A-09: the client does not talk to a socket in a directory others can use.
func TestClientRefusesSocketInSharedDirectory(t *testing.T) {
	dir := filepath.Join(shortUnixTempDir(t), "open")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "a.sock")
	fd, err := openUnixSocketFD()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: sock}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 1); err != nil {
		t.Fatal(err)
	}

	c := NewUnixClient(sock)
	var te *TransportError
	if _, err := c.Meta(); !errors.As(err, &te) || !strings.Contains(err.Error(), "non-private directory") {
		t.Fatalf("Meta against a socket in a 0755 dir err = %v, want a refusal", err)
	}
	if c.MatchesInput("") {
		t.Fatal("MatchesInput trusted a socket in a shared directory")
	}
}
