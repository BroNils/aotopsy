# AOTopsy

[![CI](https://github.com/BroNils/aotopsy/actions/workflows/ci.yml/badge.svg)](https://github.com/BroNils/aotopsy/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/BroNils/aotopsy?sort=semver)](https://github.com/BroNils/aotopsy/releases)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

A Dart AOT snapshot analyzer. Turns `libapp.so` — the compiled Dart code inside a Flutter release APK — into function names, class layouts, call graphs, behavioral signals, and readable pseudocode. No Dart VM, no SDK compilation, no runtime fallback.

> **Fork notice:** AOTopsy is a fork of **unflutter**, originally by **Anthony Zboralski**. The original `zboralski/unflutter` repository is no longer available (removed by the author); a community continuation exists at [`KristijanZic/unflutter`](https://github.com/KristijanZic/unflutter). All credit for the original snapshot parser, cluster deserializer, ARM64 disassembly pipeline, and Ghidra/IDA integration belongs to the original author. AOTopsy extends it with x86_64 support, a native decompiler, whole-program type inference, Frida script generation, and comprehensive documentation.

## Intended Use

AOTopsy is a static analysis tool for defensive and educational work:

- security research and vulnerability analysis of apps you own, or are authorized to test (for example under a bug bounty program or a vulnerability disclosure policy);
- malware and threat analysis, where the sample is the subject of the investigation;
- privacy and compliance audits of your own Flutter apps, and recovering the source of your own app when it is lost;
- interoperability work, teaching, and research on the Dart AOT snapshot format.

It reads a binary offline and writes reports. It does not patch, repackage, or attack anything.

It is not intended for, and the maintainers do not support: analyzing software you have no right to analyze, circumventing licensing, DRM, or anti-cheat, extracting credentials or secrets from other people's apps, or any other unauthorized access. Whether a given analysis is lawful depends on your jurisdiction and on the license terms of the software you analyze; that responsibility is yours. See [SECURITY.md](SECURITY.md#responsible-use).

## What It Recovers

| Output | What it is |
|--------|-----------|
| Function names | The original Dart name for each compiled function |
| Class structures | Field names, byte offsets, inheritance chains |
| Call graph | Direct (BL) and indirect (BLR/dispatch) call edges with provenance |
| String references | Which functions load which string literals from the object pool |
| Behavioral signals | Crypto, network, gambling, SIM, location, WebView, blockchain keyword classification |
| Pseudocode | Architecture-neutral decompiled output from ARM64 or x86_64 machine code |
| Dart Source Export | Whole-project modular `.dart` files reconstructed with classes, fields, and methods |

Supports **ARM64**, **x86_64** (full Tier-3 native decompilation), and **Android ARM32 (`armeabi-v7a`)** (Tier 0–2 ELF32, 32-bit snapshot/cluster, A32 disassembly/CFG/call-edges/strxref/funcdiff, with honest refusal on ARM32 decompilation). Reads **ELF** (`.so`), **Mach-O 64** (iOS/macOS `App.framework/App` incl. fat universal slices), and **containers** (`.apk`, `.aab`, `.ipa`, `.xapk`, or extracted directories, including `flutter_assets` metadata). Covers **Dart 2.10 through 3.14** (`3.14.0`–`3.14.4` SDK-verified) — every modeled version parses cleanly, see [COVERAGE.md](COVERAGE.md).

## Accuracy & Honesty

AOTopsy is measured against ground truth, not asserted. Two properties are enforced by
the test suite on every change:

| Metric | Value | What it means |
|--------|-------|---------------|
| **Name-recovery agreement** | **96.2%** overall (95.0% worst band, ≥ 0.81 gate floor) across 40 ground-truth builds | Recovered function names compared against each build's own ELF `.symtab`, the external ground truth — `TestSymtabDifferential`. Full per-build scoreboard: [BENCHMARK.md](BENCHMARK.md) (`make bench`). |
| **Decompiler syntax validity** | **100%** valid Dart | Every emitted pseudocode function parses as Dart — `TestDecompileQualityCorpus`. |
| **Fabrication rate** | **0%** | The §2 rule: never emit a guessed name, type, or call target as fact. Unknowns render honestly (`indirectCall`, `<unknown>`, `dynamic`). |

The ground-truth twins are real production builds we cannot redistribute, so those
differential gates run **locally**; public CI validates build, vet, `gofmt`,
`staticcheck`, unit tests (shuffled) and a coverage floor across the platform
matrix. `samples/` is not redistributable and is gitignored, so sample-dependent
tests skip there — but only when the corpus is absent entirely; a corpus that is
present and missing a registered sample fails, because those mean opposite
things. How every number here is measured (ground truth, metric definitions, reproduction): [METHODOLOGY.md](METHODOLOGY.md). See
[SECURITY.md](SECURITY.md) for release-binary verification and the honest scope below.

## Quick Start

```bash
make build
./aotopsy libapp.so                    # full pipeline
./aotopsy doctor libapp.so             # quick diagnostic
./aotopsy export-dart --lib libapp.so --out ./lib  # reconstruct entire Dart source project
./aotopsy inspect libapp.so --find MyClass --disasm --decompile --xrefs  # unified per-function view
```

See [DEMO.md](DEMO.md) for a five-minute walkthrough on a real snapshot, or `WORKFLOW.md` for the step-by-step methodology when you have a raw APK and don't know where to start.

## How It Works

AOTopsy treats the Dart AOT snapshot as a deterministic binary grammar. Every byte has exactly one correct interpretation given the right constraints (ELF structure, snapshot magic, version hash, CID table, cluster encoding). The parser applies constraints until only one interpretation survives — no heuristics, no guessing.

The pipeline runs in stages, each a pure function from bytes to structured data:

```mermaid
flowchart TD
    A[libapp.so] --> B[ELF parse]
    B --> C[snapshot region extraction]
    C --> D[version detection]
    D --> E[cluster alloc<br/>object census]
    E --> F[cluster fill<br/>field values, names, strings]
    F --> G[instructions table<br/>code ranges, stub boundaries]
    G --> H{architecture?}
    H -->|ARM64| I[ARM64 disassembly]
    H -->|x86_64| J[x86_64 disassembly]
    I --> K[CFG + call edges<br/>register provenance]
    J --> K
    K --> L[type inference<br/>BLR receiver type resolution]
    L --> M[signal classification<br/>behavioral keyword matching]
    M --> N[JSONL + HTML + DOT<br/>pseudocode output]
```

Two independent backends share the same front half (ELF through cluster fill), then split by architecture: `internal/disasm` for ARM64, `internal/disasm/x86.go` for x86_64. The decompiler (`internal/decompiler`) handles both architectures through a unified IR.

```mermaid
flowchart LR
    subgraph "Shared front half"
        A[elfx] --> B[snapshot]
        B --> C[cluster]
    end
    subgraph "ARM64 backend"
        C --> D1[disasm ARM64]
        D1 --> E1[callgraph]
        E1 --> F1[signal]
    end
    subgraph "x86_64 backend"
        C --> D2[disasm x86_64]
        D2 --> E2[callgraph]
        E2 --> F2[signal]
    end
    subgraph "Decompiler (both archs)"
        C --> G[decompiler IR]
        G --> H[pseudocode]
    end
```

## Comparison With Blutter

```mermaid
flowchart LR
    subgraph Blutter
        direction TB
        B1[libapp.so] --> B2[Compile matching<br/>Dart SDK]
        B2 --> B3[Embed Dart VM]
        B3 --> B4[Deserialize via<br/>VM internal APIs]
        B4 --> B5[Perfect fidelity]
    end
    subgraph AOTopsy
        direction TB
        A1[libapp.so] --> A2[Parse binary format<br/>directly]
        A2 --> A3[No VM, no SDK]
        A3 --> A4[Version-specific<br/>format modeling]
        A4 --> A5[Portability + speed]
    end
```

[Blutter](https://github.com/worawit/blutter) embeds the Dart VM to deserialize the snapshot through its own code paths. Perfect fidelity, but requires compiling a matching Dart SDK for every target version — and it is ARM64-only, with no static x86_64 support. AOTopsy is the only static, version-independent analyzer with a native pseudocode decompiler and published ground-truth accuracy.

AOTopsy parses the binary format directly. No VM, no SDK. The tradeoff: every format change across Dart versions must be modeled explicitly. There is no runtime to handle it automatically.

## Commands

### Full pipeline

```bash
aotopsy libapp.so              # disasm + call edges + signal + metadata (ARM64: + Ghidra/IDA)
aotopsy signal libapp.so       # same, skip metadata
aotopsy libapp.so --graph      # also build call graph DOT files
```

Flags: `--out <dir>` (default: `<basename>.aotopsy/`), `--quiet`, `--strict`, `--max-steps <n>`, `--k <n>` (signal context depth, default 2), `--decompile`.

`--decompile` writes per-function Dart pseudocode to `<out>/dart/`. It is off by
default because it roughly triples the output directory; every run without it
says so, so the capability is discoverable rather than merely present.

### Diagnostic

```bash
aotopsy doctor libapp.so       # Dart version, pointer size, support status, build features
aotopsy find-libapp --apk app.apk  # locate libapp.so inside an APK
```

### Whole-Project Dart Source Export

Reconstructs classes (with inheritance and field byte offsets), methods, getters, setters, constructors, async/generator modifiers, and `@va` annotations into modular `.dart` files mapped by original library URIs:

```bash
aotopsy export-dart --lib libapp.so --out ./reconstructed_lib/             # full project export (parallel across CPUs)
aotopsy export-dart --lib libapp.so --out ./lib/ --app-only              # filter out core/flutter framework
aotopsy export-dart --lib libapp.so --out ./lib/ --filter Auth           # targeted export by name
aotopsy export-dart --lib libapp.so --out ./lib/ --workers 4 --fast      # tune worker pool or skip call-site evidence
```

Flags: `--out <dir>`, `--app-only`, `--filter <substr>`, `--max <n>`, `--workers <n>` (default `GOMAXPROCS`, output is byte-identical regardless of worker count), `--fast` (skip whole-binary call-site arity/pair-return scan).

### High-Level Native Decompiler (ARM64 + x86_64)

Produces clean, idiomatic Dart code directly from binary machine instructions via a typed SSA expression IR (`internal/decompiler/ir`) and post-dominator/natural-loop CFG structurer:
- **Structural Control Flow**: Post-dominator `if`/`else`/`else if`, short-circuit `&&`/`||`, ternary `?:`, `while`/`do-while`/labeled loops, `switch`, `for-in`, and `try-catch-finally` bounded by `ExceptionHandlerTable` and `PcDescriptors`.
- **Inverse-Compiler Semantics**: Resolves `AssertAssignable` / `TypeTestingStub` (`x as T`), `ObjectPool` code targets, closure `.call`, `FfiCallInstr`, Thread-cached stubs, SDK drift-gated core VM object layouts (`Untagged*`, obfuscate-safe), x64 `SuspendInstr` resume epilogues, and FP/SIMD (`fminnm`/`fmaxnm`, `Float32x4`/`Float64x2`/`Int32x4`).
- **Async/Await Linearization**: Rewrites `_SuspendState._await` helper calls, x64 `SuspendInstr` fallthrough edges, `ReturnAsync*` tail-jumps, and `_StreamIterator` loops into `await` / `await for`.
- **Lambda Inlining & Dart Idioms**: Arrow callbacks, null-aware (`?.`, `??`, `??=`), cascades (`..`), Set/List/Map literals, and string interpolation (`"${a}${b}"`).
- **Typed Value Lattice**: Propagates concrete Dart types, VM object kinds, and class IDs across SSA values without running a live VM, while staying honest about hard AOT floors (`Precompiler::DropFields` / `DropFunctions`).

```bash
aotopsy inspect libapp.so --find MyClass                                 # locate by name/alias
aotopsy inspect libapp.so --func 0x1a92728 --disasm --decompile --xrefs  # unified ARM64/x64 view
aotopsy inspect libapp.so --func 0x1a92728 --gen-frida --gen-frida-out hooks.js
aotopsy _debug decompile-native --lib libapp.so --from-main --out out/   # reachability from app entry
aotopsy _debug decompile-native --lib libapp.so --all --filter MyClass   # bulk, filtered
```

Warning: `--all` without a small `--max` can require ~64GB RAM on a real app. Prefer `inspect` or `--from-main`.

### Agent-First Query & Persistent Daemon

Direct single-shot query commands with deterministic JSON (`-j`/`--json`) and exit-code contracts (`0` OK, `1` error, `2` usage, `3` not found, `130` interrupted). All commands accept bare ELF/Mach-O binaries or containers (`.apk`, `.aab`, `.ipa`, `.xapk`, directory):

```bash
aotopsy classes app.apk --filter Auth -j               # classes, superclasses, fields, offsets
aotopsy functions app.apk --filter verifyToken -j      # functions, VAs, sizes, owners
aotopsy strings app.apk --filter "https://" --xref -j  # pool strings + referencing functions
aotopsy constants app.apk --filter aes -j              # typed constants (TypedData, Mint, Double, List/Map)
aotopsy xrefs app.apk 0x1a92728 -j                     # callers, callees, and string references
aotopsy symbols app.apk -j                             # full symbol table (incl. SymbolAliases)
aotopsy behavior app.apk -j                            # security/behavioral signals & findings
aotopsy inspect app.apk --func 0x1a92728 --dart        # strict compilable-style Dart output
aotopsy serve app.apk                                  # pure-syscall AF_UNIX warm-cache daemon
```

AI coding agents can load the bundled skill at [`skills/aotopsy/SKILL.md`](skills/aotopsy/SKILL.md).

### Runtime Self-Verification & Differential Semantic Oracle

```bash
aotopsy verify libapp.so --strict -j                   # gates G3..G17 (metadata, CFG, rendered AST,
                                                       #   and byte-exact ARM64/x64 ImplicitGetter/Setter checks)
```

For machine-code-vs-pseudocode equivalence testing, an opt-in Unicorn 2.x differential CPU semantic oracle lives under [`tools/semoracle/`](tools/semoracle/README.md) (`go test -tags semoracle ./tools/semoracle/...`). The `aotopsy` binary itself remains 100% pure Go with zero CGo dependencies (`CGO_ENABLED=0`).

### Signatures & 6-Stage Obfuscation-Resilient Diff

```bash
aotopsy signatures extract unstripped.so --out sigs.json            # portable address-independent DB
aotopsy signatures match obfuscated.so --db sigs.json -j            # 4-stage recovery (exact, norm, strings, CG)
aotopsy diff old.so new.so --stages --body --body-limit 20          # 6-stage matching + unified Dart diffs
```

### Ghidra / IDA (ARM64 only)

```bash
aotopsy ghidra libapp.so        # headless Ghidra with metadata injection (supports --scripts <dir>)
aotopsy ida libapp.so           # headless IDA via idalib (supports --scripts <dir>)
```

Both reject x86_64 and ARM32 input. Use `inspect` / `export-dart` for x86_64 pseudocode and disassembly.

### Frida script generation

```bash
aotopsy inspect libapp.so --func 0x1a92728 --gen-frida --gen-frida-out hooks.js
aotopsy frida-export --lib libapp.so --gen-script --module-name libapp.so
frida -U -f com.example.app -l hooks.js
```

Generated scripts verify prologue guard bytes before attaching, use `Process.attachModuleObserver` when available, and include an SDK-verified live Dart value decoder (`decodeDartVal` for compressed/uncompressed Smis, `null`/`true`/`false`, `OneByteString`, `Mint`, and `Double`). See `FRIDA.md` for the full guide.

### Cross-referencing and tracing

```bash
aotopsy _debug strings --lib libapp.so --find "X-Signature" --xref   # which function loads this string?
aotopsy _debug ffi-trace --lib libapp.so --filter MyClass            # dart:ffi call sites
aotopsy _debug dispatch-table --lib libapp.so --filter MyClass       # dispatch table entries
aotopsy _debug fingerprint --lib libapp.so                           # ELF/snapshot identity + Dart version evidence
aotopsy _debug funcdiff --old old.so --new new.so                    # function identity + instruction-byte diff
aotopsy _debug symbolmap --stripped lib.so --unstripped debug.so     # resolve stripped targets
```

### Corpus tools

```bash
aotopsy inventory --dir samples/                    # catalog APKs
aotopsy parity --samples samples/ --out out/        # cross-version parse report
aotopsy _debug thr-audit -lib libapp.so -out thr.jsonl  # THR access scan
```

## Output Artifacts

| File | Contents |
|------|----------|
| `functions.jsonl` | Name, address, size, owner, param count per function |
| `call_edges.jsonl` | BL/BLR edges with resolved targets and provenance |
| `classes.jsonl` | Field names, offsets, instance sizes per class |
| `string_refs.jsonl` | String references from object pool loads |
| `dispatch_table.jsonl`| Inferred dispatch table receiver types and target mapping |
| `signal.html` | Behavioral signal report with context graph |
| `dart_meta.json` | Snapshot metadata, compressed pointers flag, THR layout |
| `flutter_meta.json` | Unified metadata for Ghidra/IDA (ARM64 only) |
| `aotopsy.sarif` | SARIF 2.1.0 security finding report (for GitHub Code Scanning) |
| `evidence.jsonl` | Unified evidence model with confidence and provenance per call site |
| `asm/*.txt` | Annotated disassembly per function |
| `asm/*.bin` | Raw instruction bytes per function (both architectures) |
| `dart/*.dart` | Per-function decompiled pseudocode (with `--decompile`) |
| `cfg/*.dot` | Per-function CFGs (with `--graph`) |

## Package Layout

```
cmd/aotopsy/          CLI entry point and command handlers
internal/
  analysis/           Pipeline orchestration, snapshot loader, and analysis engines
  sdk/                Dart VM ground-truth facts, register mappings, and predicates
  vmtables/           Versioned THR field offsets, stub names, and stub orders
  thraudit/           Thread-relative memory access audit and classification
  arch/arm64/         Centralized ARM64 bitmask instruction decoders
  arch/x86/           Centralized x86_64 decode primitives and register helpers
  naming/             Central pool lookups, name resolution, and stub builders
  elfx/               ELF64 + ELF32 (ARM32) validation and symbol extraction
  machox/             Hardened Mach-O 64-bit / universal slice loader (iOS/macOS)
  binfmt/             Unified container & binary opener (APK/AAB/IPA/XAPK/Dir/ELF/Mach-O + flutter_assets)
  snapshot/           Snapshot region extraction, version profiles (Dart 2.10–3.14)
  dartfmt/            Dart VM variable-length integer encoding
  cluster/            Two-phase snapshot deserialization (alloc + fill) + TypedData constants
  disasm/             ARM64 + x86_64 + ARM32 (A32) decode, CFG, call-edge provenance
  callgraph/          Call graph construction and DOT rendering
  signal/             Behavioral string and malware signal classification
  render/             HTML/DOT/SVG visualization
  output/             JSONL and SARIF 2.1.0 serialization
  decompiler/         Dart-AOT pseudocode decompiler (ARM64 + x86_64) & rendered-AST CFG verifier
  typetrack/          Whole-program type inference and receiver recovery
  fingerprint/        ELF/snapshot identity and bounded version evidence
  funcdiff/           Signature DB, 6-stage obfuscation-resilient diffing, and unified Dart body diffs
  query/              Agent-First query services and pure-syscall AF_UNIX warm-cache daemon
  verify/             Runtime self-verification gates (G3..G17) incl. ImplicitGetter/Setter cross-checks
  symbolmap/          Stripped-vs-unstripped symbol resolution
  ffitrace/           Static dart:ffi call-site tracing
  strxref/            String-to-function cross-referencing
  strutil/            Dart syntax sanitization and metadata serialization
  jsonutil/           Generic JSONL stream readers and writers
  evidence/           Unified evidence model with confidence and provenance
  frida/              Frida runtime hooks, live Dart value decoder, guard bytes, and indirect probes
  cli/                ANSI color helpers for CLI output
skills/aotopsy/       Agent skill definition for autonomous RE workflows
tools/                Standalone utilities (extract_thr, tagwatch, opt-in Unicorn semoracle)
ghidra_scripts/       Ghidra integration (Python)
ida_scripts/          IDA integration (Python)
```

See `ARCHITECTURE.md` for the deep dive into each package.

## Build

Requires Go 1.25+.

```bash
make build      # build ./aotopsy
make install    # install to ~/.aotopsy/bin, plus the Ghidra/IDA integration
                # assets into ~/.aotopsy/ghidra_scripts and ~/.aotopsy/ida_scripts
make test       # run tests
make bench      # regenerate BENCHMARK.md (needs local ground-truth twins)
make coverage   # regenerate COVERAGE.md (needs local corpus samples)
make analyze    # cross-check export-dart output against `dart analyze`
```

Integration tests resolve their input from `internal/samplecorpus`, which looks for a `samples/` directory; there is nothing to set. `samples/` is gitignored, so a checkout without one skips those tests — but a checkout that *has* a corpus and is missing a registered sample fails, because a drifted corpus and an absent one mean different things.

Public CI runs `gofmt`, `staticcheck`, build, vet and shuffled unit tests across linux/amd64, darwin/arm64 and windows/amd64, plus a race+coverage job with a coverage floor.

## Releases & Branches

AOTopsy uses a two-branch model:

| Branch | Role |
|--------|------|
| `main` | **Stable.** Every commit is a squash-merged, gate-verified release candidate. Tagged releases (with prebuilt cross-platform binaries) are cut from here. |
| `develop` | **Rolling / nightly.** Where day-to-day small commits, features, and research land first. May be unstable between merges. Batched into `main` via a squash-merge PR once the gates are green. |

Contribute against `develop`; open a PR into `main` only when a batch of work is gate-verified.

Prebuilt binaries for Linux, macOS, and Windows (amd64/arm64) are attached to each
[GitHub release](../../releases). AOTopsy is pure Go, so `make build` cross-compiles cleanly for any target.
Each release archive also carries `ghidra_scripts/` and `ida_scripts/` next to the
binary, which is the layout `aotopsy ghidra` and `aotopsy ida` discover — so those
commands work straight from an unpacked download, with no checkout needed.

## Limitations & Scope

AOTopsy states plainly what it does and does not recover. Some limits are engineering
scope; others are **hard AOT-format floors** — information the Dart compiler removes in
release (PRODUCT) builds, verified against the SDK source. We document floors rather than
fabricating over them.

**Hard AOT floors (verified — do not expect these to improve):**
- **Instance field names are ~97–99% absent.** `Precompiler::DropFields` keeps field
  names only under `#if !defined(PRODUCT)`; a real app has ~233 named `Field` objects vs
  ~16k synthetic. Accessor-based recovery (`get:`/`set:` still carry the name) pierces
  this partially (−11–22%, deterministic, never guessed); the rest is genuinely gone.
- **Function parameter and return types are dropped from Dart 2.14.0 onward.**
  `Precompiler::DropFunctions` (`precompiler.cc`) replaces a function's serialized
  signature with a `WeakSerializationReference` to `null_function_type` unless it is
  a closure, FFI trampoline, native, has required named parameters, is called
  dynamically, or carries an entry-point pragma. Affected functions render `dynamic`
  in their signature (pre-2.14 snapshots retain declared types).
- **Local and captured variable names are gone.** Rendered as `local_*` / `tN`.
- **Truly polymorphic dispatch targets are not statically resolvable.** BLR through a
  dispatch table / dynamic `Closure` object is an AOT limit, not an analysis gap; these
  render honestly as `indirectCall` / `dynamicCall`. See [METHODOLOGY.md](METHODOLOGY.md#limits-of-this-method-honestly).

**Engineering scope:**
- **AOT only.** No JIT support.
- **ARM32 (`armeabi-v7a`) is Tier 0–2.** ELF32, 32-bit snapshot/cluster, A32 disassembly, CFG, call edges, strings, signatures, and staged diff work cleanly; native pseudocode decompilation returns an honest unsupported error (`ErrARM32DecompileUnsupported`).
- **Ghidra/IDA decompilation is ARM64-only.** x86_64 and ARM32 are rejected with a clear error — use `inspect` / `export-dart` for x86_64 pseudocode.
- **`--all` decompilation can crash the host.** A real full-size app needs ~64GB RAM for unbounded `--all`. Use targeted modes (`--find`, `--func`, `--from-main`) or cap with `--max`.
- **Virtual dispatch is invisible to `--from-main` reachability.** Widget lifecycle callbacks go through Flutter's framework dispatch, not direct call instructions. A class-touch heuristic recovers some, but it's an over-approximation. Use Frida for the rest.
- **Every Dart version change must be modeled.** There is no VM to handle format changes automatically. The snapshot carries a git-derived hash, not a version number, so support is structure-based. Currently modeled: Dart 2.10 → 3.14.
- **Ground-truth twins are not redistributable** (real production builds), so the
  name-recovery differential runs locally, not in public CI.

## License

BSD-3-Clause. CID tables, THR field offsets, and stub names are derived from the [Dart SDK](https://github.com/dart-lang/sdk) (also BSD-3-Clause). See `LICENSE` and `NOTICE`.
