// Package semoracle provides an opt-in Unicorn-backed differential CPU
// semantic oracle for verifying AOTopsy's ARM64 and x86_64 decompiler output
// against real machine-code execution.
//
// The oracle is gated behind the `semoracle` build tag so the main `aotopsy`
// binary and default CI suite stay 100% pure-Go and cgo-free without requiring
// libunicorn-dev. Run with:
//
//	go test -tags semoracle -v ./tools/semoracle/...
package semoracle
