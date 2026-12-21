package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"aotopsy/internal/analysis"
)

// abiFlag is the value of --abi. A bad value fails flag parsing, which
// parseCLIFlags reports as a usage error (exit code 2).
type abiFlag struct{ value string }

func (a *abiFlag) String() string {
	if a == nil {
		return ""
	}
	return a.value
}

func (a *abiFlag) Set(raw string) error {
	abi, err := analysis.ParseABI(raw)
	if err != nil {
		return err
	}
	a.value = abi
	return nil
}

// bindABIFlag registers --abi on fs for commands that open an input.
func bindABIFlag(fs *flag.FlagSet) *abiFlag {
	a := &abiFlag{}
	fs.Var(a, "abi", "ABI to analyse when the input holds several ("+strings.Join(analysis.SupportedABIs, ", ")+"); default arm64-v8a, then ios/macos, armeabi-v7a, x86_64")
	return a
}

func (a *abiFlag) openOptions() analysis.OpenInputOptions {
	if a == nil {
		return analysis.OpenInputOptions{}
	}
	return analysis.OpenInputOptions{PreferABI: a.value}
}

// reportContainer tells the user which entry of a container was analysed. It
// goes to stderr so -j output stays machine-readable.
func reportContainer(c *analysis.ContainerMetadata) {
	if c == nil || c.Kind == "binary" {
		return
	}
	_, _ = fmt.Fprintf(os.Stderr, "container: %s %s (abi %s)\n", c.Kind, c.InnerPath, c.ABI)
}
