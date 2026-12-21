package main

import (
	"flag"
	"strings"
	"testing"
)

func TestABIFlagValidatesAtParseTime(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	abi := bindABIFlag(fs)
	if err := parseCLIFlags(fs, []string{"--abi", "ARMEABI-V7A"}); err != nil {
		t.Fatalf("valid ABI rejected: %v", err)
	}
	if got := abi.openOptions().PreferABI; got != "armeabi-v7a" {
		t.Fatalf("PreferABI = %q, want armeabi-v7a", got)
	}

	bad := flag.NewFlagSet("x", flag.ContinueOnError)
	bindABIFlag(bad)
	err := parseCLIFlags(bad, []string{"--abi", "arm64"})
	if err == nil || commandErrorExitCode(err) != 2 {
		t.Fatalf("unknown ABI = %v (exit %d), want a usage error with exit code 2", err, commandErrorExitCode(err))
	}
	if !strings.Contains(err.Error(), "arm64-v8a") {
		t.Fatalf("error %q does not list the valid ABIs", err)
	}

	none := flag.NewFlagSet("x", flag.ContinueOnError)
	unset := bindABIFlag(none)
	if err := parseCLIFlags(none, nil); err != nil || unset.openOptions().PreferABI != "" {
		t.Fatalf("unset --abi must mean no preference, got %q (%v)", unset.openOptions().PreferABI, err)
	}
}
