package query

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"aotopsy/internal/samplecorpus"
)

// shortUnixTempDir creates a short temporary directory under /tmp so socket
// paths stay well under macOS's 103-byte sockaddr_un.sun_path limit (whereas
// t.TempDir() on macOS expands to /var/folders/.../T/TestName.../001).
func shortUnixTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ap-")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestValidateSocketDirSecurity(t *testing.T) {
	if runtime.GOOS == "windows" {
		sockPath := filepath.Join(t.TempDir(), "aotopsy.sock")
		if err := ValidateSocketDir(sockPath); err == nil || !strings.Contains(err.Error(), "only supported on Unix") {
			t.Fatalf("ValidateSocketDir on Windows = %v, want Unix-only error", err)
		}
		c := NewUnixClient(sockPath)
		if c.MatchesInput(sockPath) {
			t.Fatal("Client.MatchesInput on Windows = true, want false")
		}
		if _, err := c.Meta(); err == nil || !strings.Contains(err.Error(), "only supported on Unix") {
			t.Fatalf("Client.Meta on Windows = %v, want Unix-only error", err)
		}
		if err := c.Call("/v1/meta", nil, nil); err == nil || !strings.Contains(err.Error(), "only supported on Unix") {
			t.Fatalf("Client.Call on Windows = %v, want Unix-only error", err)
		}
		return
	}

	// /tmp directly is world-writable (1777 on Linux) or a symlink (macOS) -> MUST be refused.
	if err := ValidateSocketDir("/tmp/aotopsy-insecure.sock"); err == nil {
		t.Fatal("expected ValidateSocketDir to refuse world-writable /tmp directly")
	}

	base := shortUnixTempDir(t)

	// Private 0700 dir owned by current user -> allowed.
	privDir := filepath.Join(base, "p")
	if err := os.Mkdir(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSocketDir(filepath.Join(privDir, "a.sock")); err != nil {
		t.Fatalf("private 0700 dir rejected: %v", err)
	}

	// Socket path >= 104 bytes -> MUST be refused (Unix sockaddr_un limit).
	longSock := filepath.Join(privDir, strings.Repeat("x", 104)+".sock")
	if err := ValidateSocketDir(longSock); err == nil || !strings.Contains(err.Error(), "sockaddr_un") {
		t.Fatalf("expected sockaddr_un limit error for long socket path, got: %v", err)
	}

	// 0755 dir -> MUST be refused (strict 0700 required).
	openDir := filepath.Join(base, "o")
	if err := os.Mkdir(openDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(openDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSocketDir(filepath.Join(openDir, "a.sock")); err == nil {
		t.Fatal("expected ValidateSocketDir to refuse 0755 directory")
	}

	// Symlink parent dir -> MUST be refused.
	linkDir := filepath.Join(base, "l")
	if err := os.Symlink(privDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSocketDir(filepath.Join(linkDir, "a.sock")); err == nil {
		t.Fatal("expected ValidateSocketDir to refuse symlink parent directory")
	}
}

func TestEngineAndUnixDaemonEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		if err := ServeUnix(context.Background(), ServeOptions{InputPath: "unused", SocketPath: filepath.Join(t.TempDir(), "a.sock")}); err == nil || !strings.Contains(err.Error(), "only supported on Unix") {
			t.Fatalf("ServeUnix on Windows = %v, want Unix-only error", err)
		}
		return
	}

	samplePath := samplecorpus.RequireSampleForTest(t, "dart-3.12.2-arm64.so")
	otherPath := samplecorpus.RequireSampleForTest(t, "dart-3.9.2-arm64.so")

	// Start Unix-socket daemon in private 0700 short temp directory.
	sockDir := filepath.Join(shortUnixTempDir(t), "s")
	if err := os.Mkdir(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "a.sock")

	// Pre-check: refusing to overwrite a regular file at socketPath.
	regFile := filepath.Join(sockDir, "not_a_socket")
	if err := os.WriteFile(regFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ServeUnix(context.Background(), ServeOptions{InputPath: samplePath, SocketPath: regFile}); err == nil {
		t.Fatal("expected ServeUnix to refuse overwriting a regular file")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeUnix(ctx, ServeOptions{
			InputPath:   samplePath,
			SocketPath:  sockPath,
			IdleTimeout: 30 * time.Second,
			Ready:       ready,
		})
	}()

	select {
	case <-ready:
	case err := <-errCh:
		t.Fatalf("ServeUnix failed before ready: %v", err)
	case <-time.After(60 * time.Second):
		t.Fatal("timed out waiting for ServeUnix ready")
	}

	// Verify 0600 socket permissions.
	st, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %04o, want 0600", st.Mode().Perm())
	}

	client := NewUnixClient(sockPath)
	if !client.MatchesInput(samplePath) {
		t.Fatal("client.MatchesInput(same binary) = false, want true")
	}
	if otherPath != "" && client.MatchesInput(otherPath) {
		t.Fatal("client.MatchesInput(different binary) = true, want false (SHA-256 mismatch)")
	}

	// Query /v1/meta
	meta, err := client.Meta()
	if err != nil {
		t.Fatalf("Meta: %v", err)
	}
	if meta.DartVersion != "3.12.2" || meta.Arch != "arm64" || meta.Functions == 0 {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	// Query /v1/classes
	var classes []ClassSummary
	if err := client.Call("/v1/classes", ClassesReq{Limit: 10}, &classes); err != nil {
		t.Fatalf("Classes: %v", err)
	}
	if len(classes) == 0 {
		t.Fatal("expected non-empty classes list")
	}

	// Query /v1/functions with callgraph
	var funcs []FunctionSummary
	if err := client.Call("/v1/functions", FunctionsReq{Filter: "main", WithGraph: true, Limit: 5}, &funcs); err != nil {
		t.Fatalf("Functions: %v", err)
	}
	if len(funcs) == 0 {
		t.Fatal("expected at least one function matching main")
	}

	// Query /v1/strings & /v1/constants
	var strs []StringSummary
	if err := client.Call("/v1/strings", StringsReq{Limit: 10}, &strs); err != nil {
		t.Fatalf("Strings: %v", err)
	}
	if len(strs) == 0 {
		t.Fatal("expected non-empty strings")
	}
	var consts []any
	if err := client.Call("/v1/constants", ConstantsReq{Limit: 10}, &consts); err != nil {
		t.Fatalf("Constants: %v", err)
	}

	// Query /v1/xrefs function with DOT graph
	var xrefRes XrefsResult
	if err := client.Call("/v1/xrefs", XrefsReq{Kind: "function", Pattern: funcs[0].Name, Graph: true, DOT: true, Depth: 1}, &xrefRes); err != nil {
		t.Fatalf("Xrefs function: %v", err)
	}
	if !strings.Contains(xrefRes.DOT, "digraph xrefs") {
		t.Fatalf("expected Graphviz DOT output, got %q", xrefRes.DOT)
	}

	// Query /v1/xrefs not found -> ErrNotFound (code 3)
	var miss XrefsResult
	if err := client.Call("/v1/xrefs", XrefsReq{Kind: "function", Pattern: "__definitely_missing_xyz_9999__"}, &miss); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing xrefs err = %v, want ErrNotFound", err)
	}

	// Query /v1/behavior
	var beh BehaviorResult
	if err := client.Call("/v1/behavior", BehaviorReq{Limit: 20}, &beh); err != nil {
		t.Fatalf("Behavior: %v", err)
	}

	// Query /v1/inspect with callers + decompile
	var insp InspectResult
	if err := client.Call("/v1/inspect", InspectReq{FuncVA: funcs[0].VA, Decompile: true, Xrefs: true}, &insp); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(insp.Items) != 1 || insp.Items[0].Decompiled == "" {
		t.Fatalf("unexpected inspect result: %+v", insp)
	}

	// Query /v1/symbols and format as r2/ghidra/ida/json
	var syms []SymbolEntry
	if err := client.Call("/v1/symbols", nil, &syms); err != nil {
		t.Fatalf("Symbols: %v", err)
	}
	if len(syms) == 0 {
		t.Fatal("expected non-empty symbols")
	}
	for _, f := range []string{"r2", "ghidra", "ida", "json"} {
		var buf bytes.Buffer
		if err := WriteSymbolEntries(f, syms[:5], &buf, false); err != nil {
			t.Fatalf("WriteSymbolEntries(%s): %v", f, err)
		}
		if buf.Len() == 0 {
			t.Fatalf("WriteSymbolEntries(%s) emitted empty output", f)
		}
	}

	// Starting a second daemon on the same active socket must fail WITHOUT unlinking it.
	if err := ServeUnix(context.Background(), ServeOptions{InputPath: samplePath, SocketPath: sockPath}); err == nil {
		t.Fatal("expected second ServeUnix on active socket to fail")
	}
	if _, err := client.Meta(); err != nil {
		t.Fatalf("active daemon broke after refused second ServeUnix: %v", err)
	}

	// Graceful shutdown on ctx cancel returns context.Canceled (mapped to exit 130)
	// and cleans up the socket file.
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("ServeUnix shutdown err = %v, want context.Canceled", err)
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket file still exists after shutdown: err=%v", err)
	}
}

func TestBehaviorWordBoundaryAvoidsFalsePositives(t *testing.T) {
	for _, benign := range []string{"UniversalRouter.navigate", "TreeTraversal.walk", "ConversationView.build", "parsableDate"} {
		if hasIdentifierToken(benign, "rsa") {
			t.Errorf("hasIdentifierToken(%q, \"rsa\") = true, want false", benign)
		}
	}
	for _, real := range []string{"RsaSigner.sign", "rsa_verify", "crypto.RSAKey", "AESGcmCipher.seal", "computeHmac"} {
		matched := hasIdentifierToken(real, "rsa") || hasIdentifierToken(real, "aes") || hasIdentifierToken(real, "hmac")
		if !matched {
			t.Errorf("expected crypto token match for %q", real)
		}
	}
}

func TestFormatStrictDart(t *testing.T) {
	t.Run("fake_dart_cli", func(t *testing.T) {
		installFakeDart(t, fakeDartFormat)
		formatted, err := FormatStrictDart("int add(int a,int b){return a+b;}")
		if err != nil {
			t.Fatalf("FormatStrictDart valid snippet failed: %v", err)
		}
		if !strings.Contains(formatted, "int add(int a, int b)") {
			t.Fatalf("unexpected formatted Dart: %q", formatted)
		}
		if _, err := FormatStrictDart("int broken( {"); err == nil {
			t.Fatal("expected FormatStrictDart to reject invalid Dart syntax")
		}
	})

	t.Run("oversize_output_rejected", func(t *testing.T) {
		installFakeDart(t, fakeDartOversize)
		if _, err := FormatStrictDart("void f() {}"); err == nil || !strings.Contains(err.Error(), "2 MiB") {
			t.Fatalf("expected 2 MiB truncation error, got: %v", err)
		}
	})

	// When a real Dart SDK CLI is installed on this host, verify against it too.
	if _, err := exec.LookPath("dart"); err == nil {
		t.Run("real_dart_cli", func(t *testing.T) {
			formatted, err := FormatStrictDart("int add(int a,int b){return a+b;}")
			if err != nil {
				t.Fatalf("FormatStrictDart valid snippet failed: %v", err)
			}
			if !strings.Contains(formatted, "int add(int a, int b)") {
				t.Fatalf("unexpected formatted Dart: %q", formatted)
			}
			if _, err := FormatStrictDart("int broken( {"); err == nil {
				t.Fatal("expected FormatStrictDart to reject invalid Dart syntax")
			}
		})
	} else if _, err := exec.LookPath("/opt/flutter/bin/dart"); err == nil {
		t.Run("real_flutter_dart_cli", func(t *testing.T) {
			formatted, err := FormatStrictDart("int add(int a,int b){return a+b;}")
			if err != nil {
				t.Fatalf("FormatStrictDart valid snippet failed: %v", err)
			}
			if !strings.Contains(formatted, "int add(int a, int b)") {
				t.Fatalf("unexpected formatted Dart: %q", formatted)
			}
			if _, err := FormatStrictDart("int broken( {"); err == nil {
				t.Fatal("expected FormatStrictDart to reject invalid Dart syntax")
			}
		})
	}
}
