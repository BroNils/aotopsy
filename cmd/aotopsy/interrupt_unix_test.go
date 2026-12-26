//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"aotopsy/internal/analysis"
)

// TestInterruptHelperProcess is the child side of TestInterruptHandler: it only
// does anything when the parent re-executes the test binary with the helper
// environment set.
func TestInterruptHelperProcess(t *testing.T) {
	mode := os.Getenv("AOTOPSY_INTERRUPT_HELPER")
	if mode == "" {
		return
	}
	installInterruptHandler()
	analysis.TrackTempFile(os.Getenv("AOTOPSY_INTERRUPT_TEMP"))
	if mode == "drain" {
		markSelfShutdown()
	}
	fmt.Println("ready")
	if mode != "drain" {
		select {}
	}
	<-interruptContext().Done()
	var interrupted *interruptedError
	if errors.As(interruptedExit(context.Canceled), &interrupted) {
		os.Exit(interrupted.code)
	}
	os.Exit(99)
}

func TestInterruptHandler(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        string
		sig         syscall.Signal
		wantStatus  int
		tempRemoved bool
	}{
		{"command is ended and its extraction removed on SIGINT", "plain", syscall.SIGINT, 130, true},
		{"command is ended and its extraction removed on SIGTERM", "plain", syscall.SIGTERM, 143, true},
		{"self-draining command (serve) exits 130 on SIGINT", "drain", syscall.SIGINT, 130, false},
		{"self-draining command (serve) exits 143 on SIGTERM", "drain", syscall.SIGTERM, 143, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir() + "/aotopsy-input-extracted"
			if err := os.WriteFile(temp, []byte("extracted libapp"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInterruptHelperProcess$")
			cmd.Env = append(os.Environ(), "AOTOPSY_INTERRUPT_HELPER="+tc.mode, "AOTOPSY_INTERRUPT_TEMP="+temp)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || strings.TrimSpace(line) != "ready" {
				_ = cmd.Process.Kill()
				t.Fatalf("helper did not become ready: %q, %v", line, err)
			}
			if err := cmd.Process.Signal(tc.sig); err != nil {
				t.Fatal(err)
			}
			var exitErr *exec.ExitError
			if err := cmd.Wait(); !errors.As(err, &exitErr) {
				t.Fatalf("helper ended without an exit status: %v", err)
			}
			if got := exitErr.ExitCode(); got != tc.wantStatus {
				t.Fatalf("exit status = %d (%v), want %d", got, exitErr, tc.wantStatus)
			}
			_, statErr := os.Stat(temp)
			if removed := os.IsNotExist(statErr); removed != tc.tempRemoved {
				t.Fatalf("extraction removed = %v, want %v", removed, tc.tempRemoved)
			}
		})
	}
}
