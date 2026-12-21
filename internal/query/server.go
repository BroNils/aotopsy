//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package query

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"aotopsy/internal/analysis"
)

const (
	maxRPCRequestBytes = 1 << 20 // 1 MiB
	maxConcurrentRPC   = 8
	acceptPollInterval = 200 * time.Millisecond
	rpcReadTimeoutNs   = int64(30 * time.Second)
	rpcWriteTimeoutNs  = int64(60 * time.Second)
	rpcClientTimeoutNs = int64(120 * time.Second)
)

// rpcResponseLimit caps one daemon response. The server refuses to send more
// (rpcCodeTooLarge) and the client refuses to read more, so the two agree; it
// is a variable only so tests can lower it.
var rpcResponseLimit = 64 << 20

func setSocketTimeouts(fd int, rcvNs, sndNs int64) {
	if rcvNs > 0 {
		tv := syscall.NsecToTimeval(rcvNs)
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	}
	if sndNs > 0 {
		tv := syscall.NsecToTimeval(sndNs)
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)
	}
}

// ValidateSocketDir verifies that the parent directory of socketPath is not a
// symlink, is owned by the current user, and denies all group/other access
// (strict 0700 max; refusing shared directories such as /tmp or 0755 dirs).
func ValidateSocketDir(socketPath string) error {
	if strings.TrimSpace(socketPath) == "" {
		return fmt.Errorf("socket path is empty")
	}
	absSock, err := filepath.Abs(socketPath)
	if err != nil {
		return fmt.Errorf("resolve socket path: %w", err)
	}
	if len(absSock) >= 104 {
		return fmt.Errorf("socket path %q exceeds Unix sockaddr_un limit (103 bytes)", absSock)
	}
	parent := filepath.Dir(absSock)
	fi, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("stat socket directory %s: %w", parent, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("socket parent %s must be a real directory, not a symlink", parent)
	}
	perm := fi.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf("refusing socket in non-private directory %s (mode %04o); use a private 0700 directory", parent, perm)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("refusing socket in directory %s owned by uid %d (want current uid %d)", parent, st.Uid, os.Getuid())
		}
	}
	return nil
}

func openUnixSocketFD() (int, error) {
	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return -1, err
	}
	return fd, nil
}

func dialUnixFD(socketPath string) (int, error) {
	fd, err := openUnixSocketFD()
	if err != nil {
		return -1, err
	}
	sa := &syscall.SockaddrUnix{Name: socketPath}
	for {
		err = syscall.Connect(fd, sa)
		if err == nil || errors.Is(err, syscall.EISCONN) {
			return fd, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EALREADY) {
			// Interrupted connect still in flight; poll SO_ERROR briefly.
			time.Sleep(5 * time.Millisecond)
			if soErr, gErr := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR); gErr == nil && soErr == 0 {
				return fd, nil
			}
			continue
		}
		_ = syscall.Close(fd)
		return -1, err
	}
}

// acceptUnixFD accepts one pending connection on a non-blocking listener. The
// accepted socket is switched back to blocking mode: BSD kernels (macOS)
// inherit O_NONBLOCK from the listener, Linux does not.
func acceptUnixFD(listenFD int) (int, error) {
	syscall.ForkLock.RLock()
	nfd, _, err := syscall.Accept(listenFD)
	if err == nil {
		syscall.CloseOnExec(nfd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return -1, err
	}
	if err := syscall.SetNonblock(nfd, false); err != nil {
		_ = syscall.Close(nfd)
		return -1, err
	}
	return nfd, nil
}

func shortDigest(sha string) string {
	if len(sha) <= 12 {
		return sha
	}
	return sha[:12]
}

// lockSocket takes an exclusive advisory lock on <socket>.lock for the daemon's
// lifetime. The lock, not the socket file, decides whether a daemon is active:
// a socket that refuses connections can still belong to a daemon that is
// between bind and listen. The returned function releases the lock.
func lockSocket(absSock string) (func(), error) {
	lockPath := absSock + ".lock"
	for {
		f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open lock %s: %w", lockPath, err)
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, fmt.Errorf("socket %s is already served by an active daemon", absSock)
			}
			return nil, fmt.Errorf("lock %s: %w", lockPath, err)
		}
		// The previous holder removes the file on exit; if it did so between our
		// open and our flock we hold a lock on an unlinked inode and must retry.
		held, err1 := f.Stat()
		onDisk, err2 := os.Stat(lockPath)
		if err1 != nil || err2 != nil || !os.SameFile(held, onDisk) {
			_ = f.Close()
			continue
		}
		return func() {
			_ = os.Remove(lockPath)
			_ = f.Close()
		}, nil
	}
}

// ServeUnix loads opts.InputPath once into memory and serves concurrent JSON
// query requests over a pure-syscall 0600 AF_UNIX socket (zero net / zero cgo)
// until ctx is canceled, SIGINT/SIGTERM arrives (returning context.Canceled for
// CLI exit code 130), or opts.IdleTimeout elapses (returning nil).
func ServeUnix(ctx context.Context, opts ServeOptions) error {
	return serveWith(ctx, opts, func() (*Engine, error) { return OpenEngineWith(opts.InputPath, opts.OpenInput) })
}

// serveWith is ServeUnix with the engine source injected, so the daemon can be
// exercised without a snapshot. open runs after the socket path has been
// validated and locked, and before it is bound.
func serveWith(ctx context.Context, opts ServeOptions, open func() (*Engine, error)) error {
	if err := ValidateSocketDir(opts.SocketPath); err != nil {
		return err
	}
	absSock, err := filepath.Abs(opts.SocketPath)
	if err != nil {
		return err
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = DefaultIdleTimeout
	}

	unlock, err := lockSocket(absSock)
	if err != nil {
		return err
	}
	defer unlock()

	// Fast-fail before the expensive binary load. With the lock held, a socket
	// that still answers belongs to a daemon that does not take the lock (an
	// older build); one that does not answer is stale.
	staleSock := false
	if existing, err := os.Lstat(absSock); err == nil {
		if existing.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to overwrite non-socket path %s", absSock)
		}
		if probeFD, dialErr := dialUnixFD(absSock); dialErr == nil {
			_ = syscall.Close(probeFD)
			return fmt.Errorf("socket %s is already served by an active daemon", absSock)
		}
		staleSock = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat socket %s: %w", absSock, err)
	}

	eng, err := open()
	if err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()

	if staleSock {
		if err := os.Remove(absSock); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale socket %s: %w", absSock, err)
		}
	}

	listenFD, err := openUnixSocketFD()
	if err != nil {
		return fmt.Errorf("socket AF_UNIX: %w", err)
	}
	defer func() { _ = syscall.Close(listenFD) }()

	if err := syscall.Bind(listenFD, &syscall.SockaddrUnix{Name: absSock}); err != nil {
		return fmt.Errorf("bind unix %s: %w", absSock, err)
	}
	// Remove the socket at shutdown only if it is still the one bound here.
	boundInfo, statErr := os.Lstat(absSock)
	defer func() {
		if statErr != nil {
			return
		}
		if cur, err := os.Lstat(absSock); err == nil && os.SameFile(boundInfo, cur) {
			_ = os.Remove(absSock)
		}
	}()
	if err := os.Chmod(absSock, 0o600); err != nil {
		return fmt.Errorf("chmod socket 0600: %w", err)
	}
	// Non-blocking so a readiness wait (waitReadable) decides when to accept;
	// whether a blocking accept honours a timeout is kernel-specific.
	if err := syscall.SetNonblock(listenFD, true); err != nil {
		return fmt.Errorf("set listener non-blocking: %w", err)
	}
	if err := syscall.Listen(listenFD, 32); err != nil {
		return fmt.Errorf("listen unix %s: %w", absSock, err)
	}

	var lastActive atomic.Int64
	var inflight atomic.Int32
	lastActive.Store(time.Now().UnixNano())
	touch := func() { lastActive.Store(time.Now().UnixNano()) }

	runCtx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	if opts.Log != nil {
		m := eng.Meta()
		_, _ = fmt.Fprintf(opts.Log, "aotopsy serve: listening on %s (Dart %s, %s, sha256=%s, %d funcs, idle=%s)\n",
			absSock, m.DartVersion, m.Arch, shortDigest(m.SHA256), m.Functions, opts.IdleTimeout)
	}
	if opts.Ready != nil {
		close(opts.Ready)
	}

	sem := make(chan struct{}, maxConcurrentRPC)
	var wg sync.WaitGroup
	var acceptErr error

	for {
		if runCtx.Err() != nil {
			break
		}
		// A request that outlives the idle timeout is activity, not idleness.
		if inflight.Load() == 0 && time.Since(time.Unix(0, lastActive.Load())) >= opts.IdleTimeout {
			if opts.Log != nil {
				_, _ = fmt.Fprintf(opts.Log, "aotopsy serve: idle timeout (%s) reached, shutting down\n", opts.IdleTimeout)
			}
			break
		}
		ready, err := waitReadable(listenFD, acceptPollInterval)
		if err != nil {
			acceptErr = fmt.Errorf("wait for connection: %w", err)
			break
		}
		if !ready {
			continue
		}
		nfd, err := acceptUnixFD(listenFD)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.ECONNABORTED) {
				continue
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			acceptErr = fmt.Errorf("accept unix: %w", err)
			break
		}
		touch()
		inflight.Add(1)
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func(fd int) {
				defer func() {
					touch()
					inflight.Add(-1)
					<-sem
					wg.Done()
				}()
				handleUnixConn(fd, eng, touch)
			}(nfd)
		case <-runCtx.Done():
			inflight.Add(-1)
			_ = syscall.Close(nfd)
		}
	}

	wg.Wait()
	if acceptErr != nil {
		return acceptErr
	}
	if err := runCtx.Err(); err != nil {
		return err
	}
	return nil
}

func handleUnixConn(fd int, eng *Engine, touch func()) {
	setSocketTimeouts(fd, rpcReadTimeoutNs, rpcWriteTimeoutNs)
	f := os.NewFile(uintptr(fd), "aotopsy-rpc-conn")
	defer func() { _ = f.Close() }()

	// Bounded single-line JSON request per connection.
	r := bufio.NewReaderSize(io.LimitReader(f, maxRPCRequestBytes+1), 8192)
	line, err := r.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		writeUnixResp(f, rpcResponse{Code: rpcCodeUsage, Error: err.Error()})
		return
	}
	if len(line) > maxRPCRequestBytes {
		writeUnixResp(f, rpcResponse{Code: rpcCodeUsage, Error: "request exceeds 1 MiB limit"})
		// Unread request bytes would turn the close into a reset that can
		// swallow the answer above; the client is mid-write, so let it finish.
		_, _ = io.Copy(io.Discard, io.LimitReader(f, 32<<20))
		return
	}
	touch()
	var req rpcRequest
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		writeUnixResp(f, rpcResponse{Code: rpcCodeUsage, Error: fmt.Sprintf("invalid JSON request: %v", err)})
		return
	}

	data, callErr := dispatchEngineRPC(eng, req.Endpoint, req.Body)
	if callErr != nil {
		code := rpcCodeFailed
		if errors.Is(callErr, ErrNotFound) {
			code = rpcCodeNotFound
		}
		writeUnixResp(f, rpcResponse{Code: code, Error: callErr.Error()})
		return
	}
	raw, mErr := json.Marshal(data)
	if mErr != nil {
		writeUnixResp(f, rpcResponse{Code: rpcCodeFailed, Error: mErr.Error()})
		return
	}
	if len(raw) > rpcResponseLimit {
		writeUnixResp(f, rpcResponse{Code: rpcCodeTooLarge, Error: fmt.Sprintf("response is %d bytes, over the %d byte limit; narrow the query (--limit, --filter) or run without --server", len(raw), rpcResponseLimit)})
		return
	}
	writeUnixResp(f, rpcResponse{Code: rpcCodeOK, Data: raw})
}

func writeUnixResp(w io.Writer, resp rpcResponse) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(resp)
}

func dispatchEngineRPC(eng *Engine, endpoint string, body []byte) (any, error) {
	switch endpoint {
	case "/v1/meta":
		return eng.Meta(), nil
	case "/v1/classes":
		var req ClassesReq
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
		}
		return eng.Classes(req), nil
	case "/v1/functions":
		var req FunctionsReq
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
		}
		return eng.Functions(req), nil
	case "/v1/strings":
		var req StringsReq
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
		}
		return eng.Strings(req), nil
	case "/v1/constants":
		var req ConstantsReq
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
		}
		return eng.Constants(req), nil
	case "/v1/xrefs":
		var req XrefsReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		return eng.Xrefs(req)
	case "/v1/behavior":
		var req BehaviorReq
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
		}
		return eng.Behavior(req)
	case "/v1/inspect":
		var req InspectReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		return eng.Inspect(req)
	case "/v1/symbols":
		return eng.Symbols(), nil
	default:
		return nil, fmt.Errorf("unknown RPC endpoint %q", endpoint)
	}
}

// Meta fetches the served binary's identity summary.
func (c *Client) Meta() (*BinarySummary, error) {
	var out BinarySummary
	if err := c.Call("/v1/meta", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MatchesInput reports whether the daemon is reachable and serves the exact
// same binary bytes (verified by SHA-256) as inputPath. Returns false on any
// error or digest mismatch so callers automatically fall back to local open.
func (c *Client) MatchesInput(inputPath string) bool {
	return c.MatchesInputWith(inputPath, analysis.OpenInputOptions{})
}

// MatchesInputWith is MatchesInput for an input resolved with explicit options:
// the daemon only matches if it was started on the same ABI of the container.
func (c *Client) MatchesInputWith(inputPath string, in analysis.OpenInputOptions) bool {
	if c == nil || c.SocketPath == "" {
		return false
	}
	meta, err := c.Meta()
	if err != nil || meta.SHA256 == "" {
		return false
	}
	if inputPath == "" {
		return true
	}
	return matchesDaemonInput(meta, inputPath, in, openDigestOnly)
}

// Call executes one newline-delimited JSON RPC call against the Unix daemon.
// A failure of the channel itself is a *TransportError; an error the daemon
// reports about the query is a plain error (ErrNotFound for code 3).
func (c *Client) Call(endpoint string, req any, resp any) error {
	// The server enforces a private directory; a client that trusted any socket
	// would let whoever owns a path in a shared directory answer queries.
	if err := ValidateSocketDir(c.SocketPath); err != nil {
		return &TransportError{Err: err}
	}
	fd, err := dialUnixFD(c.SocketPath)
	if err != nil {
		return &TransportError{Err: err}
	}
	if err := checkPeerUID(fd); err != nil {
		_ = syscall.Close(fd)
		return &TransportError{Err: err}
	}
	setSocketTimeouts(fd, rpcClientTimeoutNs, rpcWriteTimeoutNs)
	f := os.NewFile(uintptr(fd), "aotopsy-rpc-client")
	defer func() { _ = f.Close() }()

	var rawBody json.RawMessage
	if req != nil {
		b, err := json.Marshal(req)
		if err != nil {
			return err
		}
		rawBody = b
	}
	payload, err := json.Marshal(rpcRequest{Endpoint: endpoint, Body: rawBody})
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	// A write failure is not final: the daemon may already have answered (an
	// oversized request is refused before it is fully read) and that answer is
	// more useful than "broken pipe".
	_, writeErr := f.Write(payload)
	if writeErr == nil {
		_ = syscall.Shutdown(fd, syscall.SHUT_WR)
	}

	rawResp, err := io.ReadAll(io.LimitReader(f, int64(rpcResponseLimit)+1))
	if err != nil {
		if writeErr != nil {
			return &TransportError{Err: writeErr}
		}
		return &TransportError{Err: err}
	}
	if len(rawResp) > rpcResponseLimit {
		return &TransportError{Err: fmt.Errorf("response exceeded %d bytes", rpcResponseLimit)}
	}
	var env rpcResponse
	if err := json.Unmarshal(bytes.TrimSpace(rawResp), &env); err != nil {
		if writeErr != nil {
			return &TransportError{Err: writeErr}
		}
		return &TransportError{Err: fmt.Errorf("decode response: %w", err)}
	}
	switch env.Code {
	case rpcCodeOK:
	case rpcCodeNotFound:
		msg := strings.TrimPrefix(env.Error, ErrNotFound.Error()+": ")
		if msg == ErrNotFound.Error() || msg == "" {
			return ErrNotFound
		}
		return fmt.Errorf("%w: %s", ErrNotFound, msg)
	case rpcCodeTooLarge:
		return &TransportError{Err: errors.New(env.Error)}
	default:
		return errors.New(env.Error)
	}
	if resp == nil || len(env.Data) == 0 {
		return nil
	}
	return json.Unmarshal(env.Data, resp)
}
