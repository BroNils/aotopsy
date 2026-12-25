# `tools/semoracle` — Opt-In Differential CPU Semantic Oracle

`tools/semoracle` differentially verifies AOTopsy's ARM64 and x86_64 decompiler
output against concrete machine-code execution in [Unicorn 2.x](https://www.unicorn-engine.org/).

## Why opt-in (`-tags semoracle`)?

`aotopsy` itself is strictly pure-Go and zero-CGo (`TestCommandDoesNotLinkNetOrCgo`).
Gating this oracle behind `//go:build semoracle` keeps `go build`, `go test`,
`staticcheck`, and cross-compiled release binaries completely free of native C
dependencies while letting developers and researchers run concrete CPU
equivalence checks whenever `libunicorn-dev` is installed.

The Dart evaluator (`eval.go`) has no cgo and no build tag: its tests run in
the default `go test` suite. CI also runs a dedicated `semoracle` job that
installs Ubuntu's `libunicorn-dev` (Unicorn 2.0.1 on ubuntu-24.04) and runs the
tagged suite; the corpus tests skip there because CI has no `samples/`.

## Prerequisites

Ubuntu / Debian:
```bash
sudo apt-get install -y libunicorn-dev
```

## Running

```bash
go test -tags semoracle -v ./tools/semoracle/...
```

## What the gate does not see

`scripts/oracle.sh check` compares the verdict and the reason of every function with
the baseline. A function that already is `differs` fails when it gets another reason.
Another fault with the same reason goes unnoticed: a text that returned one wrong
result and now returns another is `differs result` both times, because the baseline
holds no line, address or value of the difference.

## What it checks

1. **ARM64 & x86_64 Dart AOT patterns:** Smi arithmetic, unboxed 64-bit
   arithmetic, `if/else` branching (`max`, `abs`), `while` loops (summation),
   and Dart tagged-pointer (`kHeapObjectTag = 1`) heap object field reads,
   truncating division (`sdiv`/`idiv` must render as `~/`), register shifts
   with counts below 64, and ARM64 compressed-pointer decompression (the
   emulated heap sits above 4 GiB so `HEAP_BITS` is non-zero).
3. **Dart int semantics in the evaluator:** `/` on ints is rejected (it yields
   a double in Dart), shifts by 64 or more follow Dart rather than the CPU's
   mod-64 count, and a negative shift count is an error, as in the Dart VM.
2. **Real corpus leaf functions:** Extracts real `ImplicitGetter` machine code
   from `samples/dart-3.12.2-arm64.so` and `samples/dart-3.12.2-x64.so`,
   populates a concrete receiver object in Unicorn's heap, and asserts exact
   equality between Unicorn CPU execution and AOTopsy's decompiled Dart AST
   evaluator.
