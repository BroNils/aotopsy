package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"

	"aotopsy/internal/analysis"
)

// SIGINT and SIGTERM are handled once, here, for every command. A command that
// does not shut itself down is ended immediately: the archive extractions it
// left in the temp directory are removed and the process exits with the
// conventional 128+signal status (130 for SIGINT, 143 for SIGTERM) instead of
// dying by the signal, so a parent process sees an exit code. A command that
// drains on interruptContext (serve) calls markSelfShutdown and returns
// normally; a second signal then forces the exit.
var (
	interruptCtx       = context.Background()
	interruptedBy      atomic.Int32
	interruptSelfDrain atomic.Bool
)

func installInterruptHandler() {
	ctx, cancel := context.WithCancel(context.Background())
	interruptCtx = ctx
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-ch
		interruptedBy.Store(int32(signalNumber(sig)))
		cancel()
		if interruptSelfDrain.Load() {
			sig = <-ch
		}
		analysis.RemoveLiveTempFiles()
		os.Exit(128 + signalNumber(sig))
	}()
}

func signalNumber(sig os.Signal) int {
	if s, ok := sig.(syscall.Signal); ok {
		return int(s)
	}
	return int(syscall.SIGINT)
}

// interruptContext is canceled by the first SIGINT/SIGTERM.
func interruptContext() context.Context { return interruptCtx }

// markSelfShutdown tells the handler that the running command exits on its
// own when interruptContext is canceled.
func markSelfShutdown() { interruptSelfDrain.Store(true) }

// interruptStatus is the exit status for a run ended by a signal, or 130 when
// a context was canceled for another reason.
func interruptStatus() int {
	if n := interruptedBy.Load(); n != 0 {
		return 128 + int(n)
	}
	return 130
}

// interruptedError ends the process with a signal's status without a message:
// Ctrl-C is not an error to report. main exits on it before printing.
type interruptedError struct{ code int }

func (e *interruptedError) Error() string { return "interrupted" }

// interruptedExit turns the cancellation a requested shutdown produced into an
// interruptedError carrying the signal's status.
func interruptedExit(err error) error {
	if errors.Is(err, context.Canceled) && interruptedBy.Load() != 0 {
		return &interruptedError{code: interruptStatus()}
	}
	return err
}
