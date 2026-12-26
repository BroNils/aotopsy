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

Supports **ARM64** and **x86_64** (full Tier-3 native decompilation), and **Android ARM32 (`armeabi-v7a`)** at Tier 0–2 only (ELF32, 32-bit snapshot/cluster, A32 disassembly and CFG, call edges whose indirect calls carry a `via` only where the source is proven, string refs, signatures; no type inference, no decompiler — see [Limitations](#limitations--scope)). Reads **ELF** (`.so`), **Mach-O 64** (iOS/macOS `App.framework/App`, including the arm64 or x86_64 slice of a universal binary), and **containers** (`.apk`, `.aab`, `.ipa`, `.xapk`, an unpacked app directory, or a macOS `.app` directory, with `flutter_assets` metadata). A container that holds several ABIs is resolved deterministically; `--abi` picks one. Covers **Dart 2.10 through 3.14** (`3.14.0` checked on real builds; `3.14.1`–`3.14.5` from the SDK sources, which carry the same snapshot hash). [COVERAGE.md](COVERAGE.md) lists which versions parsed cleanly on the local corpus.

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
aotopsy libapp.so              # disasm + call edges + signal + metadata (flutter_meta.json for Ghidra/IDA is ARM64 only)
aotopsy app.apk --abi arm64-v8a  # the input may be a container or an unpacked app directory
aotopsy signal libapp.so       # same, skip metadata
aotopsy libapp.so --graph      # also build call graph DOT files
```

Flags: `--out <dir>` (default: `<basename>.aotopsy/`; the directory is replaced as a whole, so an existing one must be empty or a previous aotopsy output), `--abi <abi>`, `--quiet`, `--strict`, `--max-steps <n>`, `--k <n>` (signal context depth, default 2), `--decompile`.

`--decompile` writes per-function Dart pseudocode to `<out>/dart/`. It is off by
default because it roughly triples the output directory; every run without it
says so, so the capability is discoverable rather than merely present. On ARM32
`--decompile` is skipped with a warning (the Tier 0–2 output is kept and the run
exits 0). The run summary ends with `diagnostics: N` and the `warning:` lines
the stages collected, when there are any.

A registered command name always wins over a file or directory of the same name; pass `./name` to analyse the file.

### Diagnostic

```bash
aotopsy doctor libapp.so       # Dart version, pointer size, support status, build features
aotopsy find-libapp --apk app.apk  # list the Dart AOT candidates inside an APK/zip
```

`find-libapp` probes `lib/arm64-v8a`, `lib/armeabi-v7a` and `lib/x86_64` (and an IPA's `App.framework/App`), including nested split APKs. Its JSON lists every candidate; a library that could not be inspected carries an `error` and does not hide `libapp.so`.

### Whole-Project Dart Source Export

Reconstructs classes (with inheritance and field byte offsets), methods, getters, setters, constructors, async/generator modifiers, and `@va` annotations into modular `.dart` files mapped by original library URIs:

```bash
aotopsy export-dart --lib libapp.so --out ./reconstructed_lib/             # full project export (parallel across CPUs)
aotopsy export-dart --lib libapp.so --out ./lib/ --app-only              # app code only (see below)
aotopsy export-dart --lib libapp.so --out ./lib/ --filter Auth           # targeted export by name
aotopsy export-dart --lib libapp.so --out ./lib/ --workers 4 --fast      # tune worker pool or skip call-site evidence
aotopsy export-dart app.apk ./lib/ --abi arm64-v8a                       # container input, positional form
```

Flags: `--out <dir>`, `--abi <abi>`, `--app-only`, `--filter <substr>`, `--max <n>`, `--workers <n>` (default `GOMAXPROCS`, output is byte-identical regardless of worker count), `--fast` (skip whole-binary call-site arity/pair-return scan), `--include-unnamed` (also export unnamed or discarded code ranges and stubs into `_ranges/`), `--strict` (abort on the first function that cannot be decompiled; by default it is skipped and listed in `decompile_failures.jsonl`).

`--app-only` keeps everything except `dart:*`, the Flutter SDK packages (`flutter`, `flutter_test`, `flutter_localizations`, `flutter_driver`, `flutter_web_plugins`, `sky_engine`) and the packages bundled with them (`vector_math`, `collection`, `meta`, `typed_data`, `characters`, `material_color_utilities`). The package that owns `main()` always counts as app code. `classes --app-only` and `functions --origin` use the same rule. Async, `async*` and `sync*` modifiers are recovered from the suspend-stub calls in the machine code. For a container input the export tree also gets `container.txt` (the input's file name, not its path), `dependencies.txt` and `assets.txt`. ARM32 input is refused.

### High-Level Native Decompiler (ARM64 + x86_64)

Produces clean, idiomatic Dart code directly from binary machine instructions via a typed SSA expression IR (`internal/decompiler/ir`) and post-dominator/natural-loop CFG structurer:
- **Structural Control Flow**: Post-dominator `if`/`else`/`else if`, short-circuit `&&`/`||`, ternary `?:`, `while`/`do-while`/labeled loops, `switch`, `for-in`, and `try-catch-finally` bounded by `ExceptionHandlerTable` and `PcDescriptors`.
- **Inverse-Compiler Semantics**: Resolves `AssertAssignable` / `TypeTestingStub` (`x as T`), `ObjectPool` code targets, closure `.call`, `FfiCallInstr`, Thread-cached stubs, SDK drift-gated core VM object layouts (`Untagged*`, obfuscate-safe), x64 `SuspendInstr` resume epilogues, and FP/SIMD (`fminnm`/`fmaxnm`, `Float32x4`/`Float64x2`/`Int32x4`).
- **Async/Await Linearization**: Rewrites `_SuspendState._await` helper calls, x64 `SuspendInstr` fallthrough edges, `ReturnAsync*` tail-jumps, and `_StreamIterator` loops into `await` / `await for`.
- **Lambda Inlining & Dart Idioms**: Arrow callbacks, null-aware (`?.`, `??`, `??=`), cascades (`..`), Set/List/Map literals, and string interpolation (`"${a}${b}"`).
- **Typed Value Lattice**: Propagates concrete Dart types, VM object kinds, and class IDs across SSA values without running a live VM, while staying honest about hard AOT floors (`Precompiler::DropFields` / `DropFunctions`).
- **Machine semantics kept in the output**: Register shifts render as the CPU applies them, `a << (b & 63)` (`& 31` for 32-bit operands), and drop the mask only behind the SDK's own `cmp count, #63; b.hi` / `ja` guard. Dispatch operator calls are parenthesised by Dart precedence, and `final _tN = ...` pins are kept around allocations that escape.

```bash
aotopsy inspect libapp.so --find MyClass                                 # locate by name/alias
aotopsy inspect libapp.so --func 0x1a92728 --disasm --decompile --xrefs  # unified ARM64/x64 view
aotopsy inspect libapp.so --func 0x1a92728 --gen-frida --gen-frida-out hooks.js
aotopsy _debug decompile-native --lib libapp.so --from-main --out out/   # reachability from app entry
aotopsy _debug decompile-native --lib libapp.so --all --filter MyClass   # bulk, filtered
```

Warning: `--all` without a small `--max` can require ~64GB RAM on a real app. Prefer `inspect` or `--from-main`.

### Agent-First Query & Persistent Daemon

Direct single-shot query commands with deterministic JSON (`-j`/`--json`, also `--json=1`, `-j=true`) and an exit-code contract. All commands accept bare ELF/Mach-O binaries or containers (`.apk`, `.aab`, `.ipa`, `.xapk`, unpacked app directory); `--abi` picks the entry of a multi-ABI container, and the entry that was analysed is reported on stderr as `container: <kind> <inner path> (abi <abi>)`:

```bash
aotopsy classes app.apk --filter Auth -j               # classes, superclasses, fields, offsets
aotopsy functions app.apk --filter verifyToken -j      # functions, VAs, sizes, owners
aotopsy strings app.apk --filter "https://" -j         # pool strings and their ObjectPool indices
aotopsy xrefs app.apk string "https://" -j             # functions whose code loads a matching pool string
aotopsy constants app.apk --filter aes -j              # typed constants (TypedData, Mint, Double, List/Map)
aotopsy xrefs app.apk function 0x1a92728 -j            # callers, callees, virtual callers/callees
aotopsy symbols app.apk -j                             # full symbol table (incl. SymbolAliases)
aotopsy behavior app.apk -j                            # security/behavioral signals & findings
aotopsy inspect app.apk --func 0x1a92728 --dart        # strict compilable-style Dart output
aotopsy serve app.apk --socket "$AOTOPSY_SERVER"       # pure-syscall AF_UNIX warm-cache daemon
```

Exit codes, the same for every command:

| Code | Meaning |
|---:|---|
| `0` | success |
| `1` | runtime, I/O or format error (including a failed `verify`) |
| `2` | usage error: unknown command or flag, bad flag value (an unknown `--abi`, `behavior --category`, `functions --origin`), a missing argument; also bare `aotopsy` |
| `3` | a query with an explicit filter matched nothing: `classes --filter/--app-only`, `functions --filter/--class/--origin`, `strings --filter`, `constants --pool/--ref/--kind/--filter`, `behavior --category`, `xrefs`, `inspect --find/--func`, `diff --filter` |
| `130` / `143` | SIGINT / SIGTERM; temporary extractions are removed first |

With `-j`, errors are `{"error":"...","code":N}` on stderr. An unfiltered query with no rows is an empty success (`[]`). The older pipeline commands (`doctor`, `meta`, `signal`, `ghidra`, `ida`, the default run) report a missing input as exit 1, not 2.

Notes on what the query commands return:

- `functions` has one row per function start VA; the owner and library come from the Code object that supplied the name, `--class` matches any owner of a shared payload. `--origin` is `app`, `pkg` (Flutter SDK packages and the packages bundled with them), `sdk` (`dart:*`) or `unknown`; the package that owns `main()` is always `app`.
- Direct callers and callees (`callers`, `callees`) are decoded from call instructions. `virtual_callers` and `virtual_callees` (`functions --graph`, `xrefs function`; `inspect -j --xrefs` has `virtual_callers` only) are inferred by whole-program type inference: a polymorphic call site lists every candidate, closures are not covered, and ARM32 has none (the result carries `virtual_note`). Two callers that share a display name are told apart by an `@0x<va>` suffix.
- `xrefs function <pat>` with a pattern that matches several functions reports `ambiguous`, `candidate_count` and up to 50 `candidates`, and answers for the lowest VA; pass a VA to choose. `--graph`/`--dot` are capped at 250 edges and set `truncated` when the cap dropped one; graph edges carry `virtual` when inferred.
- `behavior` findings carry `function_va`; `caller_virtual` marks a caller found only through an inferred edge, and `caller_va` is empty when no caller was found. `inspect -j` reports `matches` (the total before the `--max` cap) and `truncated`.
- `constants` shows TypedData above the capture cap with its `byte_len` and the note `over the capture cap, not decoded`.
- `inspect --dart` runs `dart format` on the output and exits 1, printing nothing, if the Dart SDK is missing or rejects it.
- Text output of query commands and `verify` is sanitised for terminals (terminal escape sequences, control and bidirectional characters in names from the binary are removed).

`serve` loads the input once and answers query commands over a Unix socket. The socket must sit in a directory that is private to you (mode 0700, owned by you, not a symlink); the daemon holds `<socket>.lock` for its lifetime and removes it on exit, accepts with `select` so Ctrl-C and `--idle` work, and does not count a running request as idle time. The client refuses a socket in a non-private directory and, on Linux, a daemon running as another uid. Set `AOTOPSY_SERVER` (or `--server`) and the query commands use it when the input's path, size, modification time and ABI match what the daemon loaded (otherwise its SHA-256 is compared), and run locally when they do not. A response above 64 MiB makes the CLI warn and run locally. With no input path, stderr names the daemon that answered. `serve` is built for Linux, macOS, the BSDs and DragonFly; elsewhere (Windows, Solaris, AIX) it exits with an error and the query commands run locally. The select-based accept on macOS and the BSDs has not been tested there.

AI coding agents can load the bundled skill at [`skills/aotopsy/SKILL.md`](skills/aotopsy/SKILL.md).

### Runtime Self-Verification & Differential Semantic Oracle

```bash
aotopsy verify libapp.so --strict -j                   # gates G3..G17 (metadata, CFG, rendered AST,
                                                       #   and byte-exact ARM64/x64 ImplicitGetter/Setter checks)
aotopsy verify app.apk --max-decompile 200             # sample more functions in G16/G17
```

`verify` exits 1 when any gate fails. With `-j` the report is on stdout and stderr gets `{"error":"verification failed: N gate(s) failed","code":1}`; the report carries `container_kind`, `container_inner` and `container_abi` for a container input. `--max-decompile N` sets how many functions G16/G17 sample: 0 is the default (50), a negative value skips both gates, and more than 5000 is a usage error. `--strict` also fails G5 on any parser diagnostic and fails every gate that skipped for lack of data. Two kinds of skip are exempt and stay visible as SKIP: G16/G17 skipped by a negative `--max-decompile`, and the ARM32 unsupported-tier skips of G14–G17 (no accessor cross-check, no Tier-3 decompiler). G13 runs on ARM32 against the `ldr ip, [r10, #stack_limit]; cmp sp, ip` prologue check.

The IDs are stable and there is no G1/G2:

| ID | Name | What it checks |
|---|---|---|
| G3 | `binary_integrity` | Architecture known, file and code image non-empty |
| G4 | `snapshot_profile` | Exact supported profile, no 32-bit compressed pointers, isolate header |
| G5 | `cluster_alloc_complete` | Alloc finished, cluster count equals the header (`--strict`: no parser diagnostics) |
| G6 | `rodata_strings_bounds` | String RefIDs in range and unique, no RO-data string outside the data image |
| G7 | `instructions_table_monotonic` | Table length and order, every CodeRange inside the instructions image |
| G8 | `class_layout_alignment` | Field offsets past the header, word-aligned, inside InstanceSize |
| G9 | `object_pool_ref_closure` | Pool indices dense, tagged entries name objects in range |
| G10 | `code_function_ref_integrity` | Every CodeRange names a parsed Code, Function refs in range |
| G11 | `dispatch_table_bounds` | Every dispatch entry names a code slot or stub inside the table |
| G12 | `symbol_alias_integrity` | No empty or duplicate alias per address |
| G13 | `thr_offset_table` | Prologue stack checks read the offset the THR table names `stack_limit` |
| G14 | `implicit_getter_disasm_crosscheck` | Getter machine code loads the snapshot's field offset |
| G15 | `implicit_setter_disasm_crosscheck` | Setter machine code stores to the snapshot's field offset |
| G16 | `cfg_soundness_and_determinism` | Sampled decompiles: exact CFG edges, coverage, well-formed source (also fails on statements after an unconditional `return`/`throw` and on labels no `goto` references, other than the labels of preserved orphan blocks), deterministic output |
| G17 | `zero_fabrication_honesty` | Every string literal in sampled decompiles is built from object-pool strings |

G14 and G15 report in their detail how every candidate accessor was accounted for (`candidates`, `no_code`, `unmapped`, `const_folded`, `undecoded`); none is dropped silently. A decompile that fails the CFG check carries a `// CFG verification:` note, and so does one whose rendered source has a defect. These gates check the snapshot and the decompiler against each other and against the SDK-derived tables; they are not a comparison with the original source.

To compare pseudocode with execution, an opt-in execution oracle lives under [`tools/semoracle/`](tools/semoracle/README.md). It runs an ARM64 or x86-64 function's machine code in Unicorn 2.x and compares its calls, stores, new objects and result with what `inspect --decompile` prints (`go test -tags semoracle ./tools/semoracle/...`; `scripts/oracle.sh check` judges reference binaries that are not in the repository). `differs` means that for some synthetic input the text did something else than the code: a reason to look at the disassembly, not a proof, since the oracle can be wrong too. `equal` means no difference on the inputs that were tried, not a proof for all inputs. `honest` (something is left open), `thin` (not all code was reached), `unmodelled` (no model for something in the code or the text, or no input that runs) and `unreadable` (no text, or text that the oracle cannot read) say what was not settled. The `aotopsy` binary itself remains 100% pure Go with zero CGo dependencies (`CGO_ENABLED=0`). The tests that need Unicorn run in a dedicated CI job (`semoracle`, Ubuntu 24.04 with `libunicorn-dev` 2.0.1); CI has no binaries, so there only code that the tests bring themselves is executed.

### Signatures & 6-Stage Obfuscation-Resilient Diff

```bash
aotopsy signatures extract unstripped.so --out sigs.json            # portable address-independent DB
aotopsy signatures match obfuscated.so --sigs sigs.json -j          # 4-stage recovery (exact, norm, strings, CG)
aotopsy diff old.so new.so --stages --body --body-limit 20          # 6-stage matching + unified Dart diffs
```

The signature DB is compact JSON with `schema_version` 2 (callees stored as entry indices); a version 1 DB is refused, as is a DB that is a FIFO or symlink, has unknown keys or a wrong `count`, or is larger than 128 MiB (also refused when writing). Matches are sorted by numeric VA. `--limit N` only shortens the text listing.

`diff` takes one `--abi` for both builds. Plain `diff` compares function identity and instruction bytes; `--stages`, `--body` or `--filter` switch to the staged matcher (`--body` and `--filter` imply `--stages`). `--body-limit N` requires `--body`: it caps how many function pairs get a Dart body diff (default 20, `0` = unlimited), and up to three times that many pairs are decompiled to fill it. Stage 1 matches the full descriptor (library URI, owner, name, kind, enclosing function); when either build is obfuscated it only matches names the obfuscator cannot have produced, and the plain diff applies the same rule. The JSON report adds `matches_total`, `truncated` (`--top` cut the list), `ambiguous_old_count`/`ambiguous_new_count`, `obfuscated_old`/`obfuscated_new` and `identity_unproven_old_total`/`identity_unproven_new_total`; text output prints the counts and an `obfuscated:` line. `unified_diff` uses 3-line-context hunks. `diff --filter` with no matching pair exits 3; `--stages` alone with no matches is an empty report.

### Ghidra / IDA (ARM64 only)

```bash
aotopsy ghidra libapp.so        # headless Ghidra with metadata injection (supports --scripts <dir>)
aotopsy ida libapp.so           # headless IDA via idalib (supports --scripts <dir>)
```

Both accept a container or an unpacked directory (a container is unpacked to a temporary file) and reject x86_64 and ARM32 input. `ghidra --gui` needs a binary on disk and refuses an extracted one: extract `libapp.so` first. Use `inspect` / `export-dart` for x86_64 pseudocode and disassembly.

### Frida script generation

```bash
aotopsy inspect libapp.so --func 0x1a92728 --gen-frida --gen-frida-out hooks.js
aotopsy frida-export --lib libapp.so --gen-script --module-name libapp.so
frida -U -f com.example.app -l hooks.js
```

Generated scripts verify prologue guard bytes before attaching, use `Process.attachModuleObserver` when available, and include a live Dart value decoder (`decodeDartVal` for compressed/uncompressed Smis, `null`/`true`/`false`, `OneByteString`, `Mint`, and `Double`). An even value is printed raw with the Smi reading marked as a guess, `0x6 (Smi? 3)`, because AOT can pass an unboxed integer in a register. The default module name is the file name of the binary that was opened (`libapp.so`, `App`); `--module-name` overrides it. `frida-export` refuses ARM32. See `FRIDA.md` for the full guide.

### Cross-referencing and tracing

```bash
aotopsy xrefs libapp.so string "X-Signature"                         # which function loads this string?
aotopsy _debug raw-strings --lib libapp.so --find "X-Signature" --xref  # same, from the raw snapshot strings
aotopsy _debug ffi-trace --lib libapp.so --filter MyClass            # dart:ffi call sites
aotopsy _debug dispatch-table --lib libapp.so --filter MyClass       # dispatch table entries
aotopsy _debug fingerprint --lib libapp.so                           # ELF/snapshot identity + Dart version evidence
aotopsy _debug funcdiff --old old.so --new new.so                    # function identity + instruction-byte diff
aotopsy _debug symbolmap --stripped lib.so --unstripped debug.so     # resolve stripped targets
```

### Corpus tools

```bash
aotopsy inventory --dir samples/                    # catalog .apk/.aab/.ipa/.xapk/.apks/.apkm/.zip files
aotopsy parity --samples samples/ --out out/        # cross-version parse report
aotopsy _debug thr-audit -lib libapp.so -out thr.jsonl  # THR access scan (ARM64 and x86_64; ARM32 is refused)
```

Every `_debug` command that opens a snapshot (`dump`, `clusters`, `refinfo`, `objects`, `raw-strings`, `thr-audit`, `x64refs`, `dispatch-table`, `ffi-trace`, `decompile-native`, `fingerprint`, `funcdiff`, `graph`) takes `--abi`; `fingerprint` also accepts containers. `_debug ffi-trace` refuses ARM32.

## Output Artifacts

| File | Contents |
|------|----------|
| `functions.jsonl` | Name, address, size, owner, param count per function |
| `call_edges.jsonl` | BL/BLR edges with resolved targets and provenance. ARM32 indirect calls have kind `blr` and a `via` of `THR.<field>` (`THR+0x<off>` if the table lacks the offset) or `dispatch_table`, set only where the source register is proven |
| `classes.jsonl` | Field names, offsets, instance sizes per class |
| `string_refs.jsonl` | String references from object pool loads |
| `dispatch_table.jsonl`| Inferred dispatch table receiver types and target mapping |
| `unresolved_thr.jsonl` | Thread-slot accesses the THR table cannot name (written for ARM64, x86_64 and ARM32) |
| `entropy_findings.jsonl` | Sections with entropy above 7.0, as observations only (Mach-O sections are named `__SEG,__sect`); always written, empty when there are none. The crypto-constant scan also covers the `__TEXT` instruction sections of Mach-O inputs |
| `signal.html` | Behavioral signal report with context graph |
| `dart_meta.json` | Snapshot metadata, compressed pointers flag, THR layout (populated for ARM32 too) |
| `provenance.json` | The binary the directory came from (path, SHA-256, arch, Dart version) and, for a container input, `container`, `inner_path` and `abi`, so `frida-export --from` and `reflutter-import` reopen the same ABI |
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
  vmtables/           Versioned THR field offsets (ARM64, x86_64, ARM32; generated by tools/extract_thr.go), stub names, and stub orders
  thraudit/           Thread-relative memory access audit and classification
  arch/arm64/         Centralized ARM64 bitmask instruction decoders
  arch/x86/           Centralized x86_64 decode primitives and register helpers
  naming/             Central pool lookups, name resolution, and stub builders
  elfx/               ELF64 + ELF32 (ARM32) validation and symbol extraction
  machox/             Hardened Mach-O 64-bit / universal (fat) slice loader (iOS/macOS)
  binfmt/             Shared binary contract (format, architecture, errors) of the ELF and Mach-O loaders
                      (the container opener, OpenInput, lives in analysis/openinput*.go)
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

Public CI runs `gofmt`, `staticcheck`, build, vet and shuffled unit tests across linux/amd64, darwin/arm64 and windows/amd64, plus a race+coverage job with a coverage floor, an SDK drift job that re-derives the version tables from `dart-lang/sdk`, and a `semoracle` job (Ubuntu 24.04, `libunicorn-dev` 2.0.1) for the Unicorn oracle.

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
- **ARM32 (`armeabi-v7a`) is Tier 0–2.** ELF32, 32-bit snapshot/cluster, A32 disassembly, CFG, call edges, string refs, signatures and plain/staged diff work. Indirect calls carry a `via` (`THR.<field>`, `dispatch_table`) only when the loading instruction sequence proves it, so many `blr` edges have none. There is no type inference, hence no virtual callers (`virtual_note` says so), no THR access classifier (every Thread access in `unresolved_thr.jsonl` is unclassified), and no pseudocode: `inspect --decompile`, `export-dart`, `diff --body`, `_debug ffi-trace` and `frida-export` refuse with an explicit unsupported error, `run --decompile` skips with a warning, and `verify` skips G14–G17 (exempt from `--strict`) while G13 runs. ARM32 `asm/*.txt` and `inspect` listings name Thread slots (`; THR.<field>`). ARM32 does not appear in [COVERAGE.md](COVERAGE.md) or [BENCHMARK.md](BENCHMARK.md): its behaviour is tested on synthetic instruction words and on two real Dart 3.14.0 builds, not on a corpus.
- **Ghidra/IDA decompilation is ARM64-only.** x86_64 and ARM32 are rejected with a clear error — use `inspect` / `export-dart` for x86_64 pseudocode.
- **`--all` decompilation can crash the host.** A real full-size app needs ~64GB RAM for unbounded `--all`. Use targeted modes (`--find`, `--func`, `--from-main`) or cap with `--max`.
- **Virtual dispatch is invisible to `--from-main` reachability.** Widget lifecycle callbacks go through Flutter's framework dispatch, not direct call instructions. A class-touch heuristic recovers some, but it's an over-approximation. Use Frida for the rest. The `virtual_callers` of the query commands are a separate, type-inference-based over-approximation (polymorphic sites list every candidate, closures are not covered).
- **Every Dart version change must be modeled.** There is no VM to handle format changes automatically. The snapshot carries a git-derived hash, not a version number, so support is structure-based. Currently modeled: Dart 2.10 → 3.14. `aotopsy doctor` says `Support: OK` only after it has read the snapshot's object clusters.
- **Ground-truth twins are not redistributable** (real production builds), so the
  name-recovery differential runs locally, not in public CI.

## License

BSD-3-Clause. CID tables, THR field offsets, and stub names are derived from the [Dart SDK](https://github.com/dart-lang/sdk) (also BSD-3-Clause). See `LICENSE` and `NOTICE`.
