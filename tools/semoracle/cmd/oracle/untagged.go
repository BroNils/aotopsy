//go:build !semoracle

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "oracle: built without the execution oracle, which needs -tags semoracle and libunicorn-dev; use scripts/oracle.sh")
	os.Exit(2)
}
