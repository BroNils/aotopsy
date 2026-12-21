package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"aotopsy/internal/cli"
	"aotopsy/internal/query"
)

func main() {
	if len(os.Args) < 2 {
		printPrimaryUsage()
		os.Exit(1)
	}
	installInterruptHandler()

	cmd := os.Args[1]
	rest := os.Args[2:]
	jsonMode := hasJSONFlag(os.Args[1:])

	// Help flags.
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		if len(rest) != 0 {
			emitStructuredCLIError(usageErrorf("top-level help does not accept positional arguments: %q", rest), 2, jsonMode)
			os.Exit(2)
		}
		printPrimaryUsage()
		os.Exit(0)
	}

	// Version flags.
	if cmd == "version" || cmd == "--version" || cmd == "-V" {
		if len(rest) != 0 {
			emitStructuredCLIError(usageErrorf("version does not accept positional arguments: %q", rest), 2, jsonMode)
			os.Exit(2)
		}
		fmt.Printf("aotopsy %s (commit %s, built %s)\n",
			cli.SafeLine(cli.Version), cli.SafeLine(cli.Commit), cli.SafeLine(cli.Date))
		os.Exit(0)
	}

	// Look up in the primary command registry.
	if c := findCommand(primaryCommands, cmd); c != nil {
		err := c.Run(rest)
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if err != nil {
			var silentErr *silentExitError
			if errors.As(err, &silentErr) {
				os.Exit(silentErr.code)
			}
			code := commandErrorExitCode(err)
			emitStructuredCLIError(err, code, jsonMode)
			os.Exit(code)
		}
		return
	}

	// Default: if the first arg is a file on disk, treat as "aotopsy <libapp.so>".
	if resolvePositionalLib(cmd) != "" {
		err := cmdRun(os.Args[1:])
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if err != nil {
			code := commandErrorExitCode(err)
			emitStructuredCLIError(err, code, jsonMode)
			os.Exit(code)
		}
		return
	}

	// Flags before file path: pass all args to cmdRun which will reorder.
	if strings.HasPrefix(cmd, "-") {
		err := cmdRun(os.Args[1:])
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if err != nil {
			code := commandErrorExitCode(err)
			emitStructuredCLIError(err, code, jsonMode)
			os.Exit(code)
		}
		return
	}

	if jsonMode {
		emitStructuredCLIError(usageErrorf("unknown command: %s", cmd), 2, true)
		os.Exit(2)
	}
	cli.Errf("unknown command: %s\n", cmd)
	printPrimaryUsage()
	os.Exit(1)
}

// silentExitError signals a non-zero exit code when the command has already
// written its full structured output (e.g. `aotopsy verify -j` with failed gates).
type silentExitError struct {
	code int
	msg  string
}

func (e *silentExitError) Error() string { return e.msg }

func commandErrorExitCode(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var silentErr *silentExitError
	if errors.As(err, &silentErr) {
		return silentErr.code
	}
	if errors.Is(err, context.Canceled) {
		return interruptStatus()
	}
	var usageErr *cliUsageError
	if errors.As(err, &usageErr) {
		return 2
	}
	if errors.Is(err, query.ErrNotFound) {
		return 3
	}
	return 1
}
