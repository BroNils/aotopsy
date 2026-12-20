# `tools/semoracle` — Opt-In Differential CPU Semantic Oracle

`tools/semoracle` differentially verifies AOTopsy's ARM64 and x86_64 decompiler
output against concrete machine-code execution in [Unicorn 2.x](https://www.unicorn-engine.org/).

## Why opt-in (`-tags semoracle`)?

`aotopsy` itself is strictly pure-Go and zero-CGo (`TestCommandDoesNotLinkNetOrCgo`).
Gating this oracle behind `//go:build semoracle` keeps `go build`, `go test`,
`staticcheck`, and cross-compiled release binaries completely free of native C
dependencies while letting developers and researchers run concrete CPU
equivalence checks whenever `libunicorn-dev` is installed.

## Prerequisites

Ubuntu / Debian:
```bash
sudo apt-get install -y libunicorn-dev
```

## Running

```bash
go test -tags semoracle -v ./tools/semoracle/...
```

## What it checks

1. **ARM64 & x86_64 Dart AOT patterns:** Smi arithmetic, unboxed 64-bit
   arithmetic, `if/else` branching (`max`, `abs`), `while` loops (summation),
   and Dart tagged-pointer (`kHeapObjectTag = 1`) heap object field reads.
2. **Real corpus leaf functions:** Extracts real `ImplicitGetter` machine code
   from `samples/dart-3.12.2-arm64.so` and `samples/dart-3.12.2-x64.so`,
   populates a concrete receiver object in Unicorn's heap, and asserts exact
   equality between Unicorn CPU execution and AOTopsy's decompiled Dart AST
   evaluator.
