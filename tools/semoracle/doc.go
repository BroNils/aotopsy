// Package semoracle provides an opt-in Unicorn-backed differential CPU
// semantic oracle for verifying AOTopsy's ARM64 and x86_64 decompiler output
// against real machine-code execution.
//
// Only the Unicorn binding (unicorn.go) and the differential tests are gated
// behind the `semoracle` build tag, so the main `aotopsy` binary and default CI
// suite stay pure-Go and cgo-free without requiring libunicorn-dev. The Dart
// evaluator (eval.go) is plain Go and its tests run in the default suite. Run
// the full oracle with:
//
//	go test -tags semoracle -v ./tools/semoracle/...
package semoracle
