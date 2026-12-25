# AOTopsy — Architecture

Deep dive into the codebase: package responsibilities, data flow, key data structures, and the non-obvious conventions a contributor needs to know.

## Overview

AOTopsy takes a `libapp.so` (a Flutter app's compiled Dart AOT snapshot inside an ELF `.so`) and produces function names, call graphs, class layouts, behavioral signals, and readable pseudocode — without running the Dart VM.

```mermaid
flowchart TD
    CLI[cmd/aotopsy<br/>CLI entry point] --> ANALYSIS[internal/analysis<br/>Pipeline orchestration & analysis engine]
    ANALYSIS --> ELFX[internal/elfx<br/>ELF validation & symbol extraction]
    ANALYSIS --> SNAP[internal/snapshot<br/>Version profiles & region offsets]
    ANALYSIS --> CLUST[internal/cluster<br/>Two-phase deserialization: alloc + fill]
    ANALYSIS --> NAMING[internal/naming<br/>Pool lookups & stub resolution]
    ANALYSIS --> DISASM[internal/disasm<br/>ARM64 & x86_64 disassembly]
    ANALYSIS --> TT[internal/typetrack<br/>Whole-program type inference & receiver recovery]
    ANALYSIS --> SIG[internal/signal<br/>Behavioral & malware classification]
    ANALYSIS --> OUT[internal/output<br/>JSONL & SARIF 2.1.0 generation]
    ANALYSIS --> DEC[internal/decompiler<br/>Native Dart-AOT pseudocode decompiler]
    
    DISASM --> ARCH_ARM[internal/arch/arm64<br/>Bitmask decoders]
    DISASM --> ARCH_X86[internal/arch/x86<br/>Decode primitives]
    DISASM --> SDK[internal/sdk<br/>VM facts, registers, predicates]
    DISASM --> VMT[internal/vmtables<br/>Versioned THR & stub tables]
    TT --> SDK
    TT --> ARCH_ARM
    TT --> ARCH_X86
    DEC --> SDK
    DEC --> ARCH_ARM
```

The system is organized into modular layers:
1. **Front half**: ELF parsing, snapshot region extraction, and cluster deserialization (`elfx`, `snapshot`, `dartfmt`, `cluster`).
2. **Analysis engine**: Pipeline orchestration, disassembly, type tracking, receiver recovery, and behavioral signals (`analysis`, `disasm`, `typetrack`, `signal`, `naming`, `arch/arm64`, `sdk`, `vmtables`, `thraudit`).
3. **Decompiler backend**: Multi-pass AST restructuring, SSA value-graph, async linearizer, and whole-project source synthesis (`decompiler`, `frida`, `strutil`).
4. **Outputs & Tools**: SARIF 2.1.0, JSONL, HTML/DOT graphs, Ghidra/IDA integration, and SDK verification tools (`output`, `render`, `jsonutil`, `tools`).

---

## Package Reference

### `internal/analysis`

Orchestrates the analysis pipeline and provides reusable analysis engines. `Run()` is the central pipeline entry point:

1. **`LoadSnapshot`** (`snapshot_loader.go`): The single source of truth for opening `libapp.so` and executing the full 10-step snapshot parse sequence (ELF → snapshot extract → isolate cluster scan+fill → instructions table → code ranges → code region → VM snapshot parse → pool lookups → pool display).
2. **`SnapshotContext`** & **`AnalysisContext`** (`context.go`): High-level structured wrappers bundling the snapshot results, symbol tables, and cached function IR representations.
3. **`RunDisasmStage` & `RunDisasmStageX86`** (`disasm_stage.go`, `disasm_stagex86.go`): Deterministic, chunk-based parallel disassembly producing `functions.jsonl`, `call_edges.jsonl`, `string_refs.jsonl`, and annotated assembly.
4. **`RunTypeInferenceStage`** (`typetrack_stage.go`): Whole-program type inference resolving BLR dispatch call sites and writing `dispatch_table.jsonl`.
5. **`RunSignalStage`** (`signal_stage.go`): Behavioral classification, entropy scanning, taint analysis, YARA-style matching, and behavioral call-graph evaluation.
6. **`RunMetaStage`** (`meta_stage.go`): Emits `dart_meta.json` and `flutter_meta.json` (ARM64 only) for Ghidra/IDA metadata injection.

### `internal/sdk`

The central source of truth for ground-truth Dart VM architecture facts, register conventions, and compiler predicates. Verified directly against upstream `dart-lang/sdk`:

- **`registers.go`**: Register roles and calling conventions:
  - ARM64: `PP=R27`, `THR=R26`, `DT=R21`, `HEAP_BITS=R28`, `CODE=R24`, `ARGS_DESC=R4`, `NULL_REG=R22`. Calling convention arguments: `[R1, R2, R3, R5, R6, R7]`.
  - x86_64: `PP=R15`, `THR=R14`, `CODE=R12`, `ARGS_DESC=R10`. Calling convention arguments: `[RDI, RSI, RDX, RBX, R8, R9]`.
- **`predicates.go`**: Recognition of compiler code idioms:
  - Write-barrier checks (`IsWriteBarrierCond`) and stack-overflow checks (`IsStackOverflowCond`).
  - Boolean vs null offset discrimination: `kTrueOffsetFromNull = 32`, `kFalseOffsetFromNull = 48`.
- **`stubclass.go`**: Stub classification (`IsMundaneStub`, `ClassifyStubRole`) ensuring compiler utility stubs are identified without suppressing runtime-critical entry points.
- **`x86_decode.go` & `x86_helpers.go`**: Unified x86 instruction wrapper (`X86Decoded`), relative branch resolution, and conditional jump classifiers.

### `internal/vmtables` & `internal/thraudit`

- **`internal/vmtables`**: Generated, versioned tables for Thread-relative offsets (`thrfields.go`, `thrfieldsx86.go`), stub names (`stubnames.go`), stub orderings (`stuborder.go`), and thread stubs (`threadstubs.go`) covering Dart 2.10 through 3.14. The Thread field tables are generated by `tools/extract_thr.go -write` into `thrfields.go` (ARM64), `thrfieldsx86.go` and `thrfieldsarm32.go`; ARM32 has one PRODUCT table per supported version (4-byte Thread slots, never compressed pointers), selected for `ArchitectureARM32` profiles. `go run tools/extract_thr.go -arch arm -tag <version>` extracts one; `-check` compares every committed PRODUCT table with the SDK.
- **`internal/thraudit`**: Audit and security classification (`thrclassify.go`) of thread field accesses.

**Every table has an SDK drift gate, and each one exists because its absence
cost something.** They re-derive the table from `dart-lang/sdk` at the pinned tag
(local `~/dev/dartsdk-research/<version>/` first, then the disk cache, and `gh api`
only as a fallback — see `internal/sdktest`) and diff it against what is committed:
`TestThreadStubOffsetsMatchSDK`, `TestStubNamesMatchSDK`,
`TestRuntimeEntriesMatchSDK`, `TestThreadFieldNamesMatchSDK`.

The failure these guard against is not a missing name — that renders as an
unnamed `THR.fNN` and says so. It is a *wrong* one. A version aliased to a
neighbour's table after the SDK inserted a field gets every subsequent offset
named after its neighbour, reported with exactly the confidence of a correct
name. Four tables were in that state (3.5.0 on both architectures, 3.0.5/3.1.0/
3.7.0 on ARM64) and the field gate did not exist until they were found.

When adding a table, check `mergeRuntimeEntries`' base offset too: it shifts with
the same insertions, and its own conflict warning is the only thing that makes a
wrong base loud rather than silent.

### `internal/arch/arm64`

Centralized bitmask instruction decoders (`decoders.go`): `LDR64UnsignedOffset`, `STR64UnsignedOffset`, `LDUR64`, `LDUR32`, `LDURH`, `DstRegOfInst`, `ADD64Immediate`, `SUB64Immediate`, `SUBS32Immediate` (one shared
`addSubImmediate`; they differ only in the opcode byte), `BL`, `BLR`, `B`, `B.cond`, `CBZ`, `CBNZ`, `TBZ`, `TBNZ`. Shared across `disasm`, `decompiler`, `typetrack`, and `symbolmap`.

### `internal/arch/x86`

Centralized x86_64 decode primitives (`helpers.go`, `decode.go`): `CanonReg` (register width folding), `RelTarget` (PC-relative branch resolution), `IsCondJump` (conditional branch classification), `EqualitySuccessor` (which edge proves equality), `Walk`/`Decode`/`DecodeUntilBad` (linear decode sweep with bad-byte recovery). Shared across `disasm`, `decompiler`, `typetrack`, `analysis`, `frida`, and `symbolmap`.

### `internal/naming`

Central name-resolution, pool lookup, and stub symbolization surface:

- **`pool.go`** (`PoolLookups`): Maps object references (`RefToStr`, `RefToNamed`, `RefCID`, and VM-isolate mirrors) to qualified Dart symbols.
- **`stubs.go`**:
  - `BuildVMStubSymbols`: Resolves VM isolate stub Code objects using creation-order `VM_STUB_CODE_LIST`.
  - `BuildDiscardedFunctionSymbols`: Recovers names for functions whose Code object was discarded in DWARF stack traces mode (`dwarf_stack_traces_mode`) via `Function.CodeIndex`.
  - `BuildTTSCallTargets` & `TtsCallTarget`: Resolves indirect type-testing stub call sites via object pool indexes.
- **`codeowner.go`**: Resolves code ownership and constructor name prefixing (`"new "`).

### `internal/elfx`, `internal/machox`, and `internal/binfmt`

- **`internal/elfx`**: Thin wrapper around `debug/elf`. Validates ELF64 (`EM_AARCH64`, `EM_X86_64`) and ELF32 (`EM_ARM` / `armeabi-v7a`). Extracts snapshot regions (`_kDartIsolateSnapshotData`, `_kDartVmSnapshotData`, `_kDartIsolateSnapshotInstructions`, `_kDartVmSnapshotInstructions`, plus Dart 3.13+ unified symbols).
- **`internal/machox`**: Hardened 64-bit Mach-O & universal fat binary loader for iOS/macOS `App.framework/App` slices with bounded header/load-command validation. `FAT_MAGIC` and `FAT_MAGIC_64` are read; the arm64 (non-arm64e) slice is chosen first, then x86_64 (`--abi x86_64` prefers it). A universal binary with only arm64e slices fails with `ErrARM64E`, and a FairPlay-encrypted binary is refused (`binfmt.ErrEncrypted`: decrypt it on a device first).
- **`internal/binfmt`**: The narrow contract the two loaders share (`Format`, `Arch`, the `Binary` interface, sentinel errors). It does not open inputs.
- **`OpenInput`** (`internal/analysis/openinput.go`, `openinput_dir.go`, `openinput_metadata.go`): resolves bare ELF/Mach-O binaries and containers (`.apk`, `.aab`, `.ipa`, `.xapk`, split-APK bundles, unpacked directories) to one binary plus `flutter_assets` metadata, with bounded zip extraction and a deterministic ABI order (arm64-v8a, ios/macos, armeabi-v7a, x86_64; `OpenInputOptions.PreferABI` / `--abi` overrides it). A directory is probed at the known layouts first (`lib/<abi>/libapp.so`, `Payload/*.app/Frameworks/App.framework/App`, a macOS `.app`'s `Contents/Frameworks/App.framework/Versions/*/App`, ...) and walked only as a fallback, never through symlinks; the walk is limited to depth 6 and 4096 entries and names the limit when it stops. A zipped `.app` is not recognised. Metadata from `NOTICES`, `NOTICES.Z` and `AssetManifest` is best effort: a problem is recorded in `ContainerMetadata.MetadataWarnings` and never fails the open, and a directory input reads metadata only from `flutter_assets` directories. Temporary extractions are tracked so the interrupt handler removes them.

### `internal/snapshot`

Parses snapshot headers (magic `0xf5f5dcdc`, 32-byte version hash, features string) and selects a `VersionProfile` covering **Dart 2.10 through 3.14** (`3.14.0` also stands for `3.14.1`–`3.14.5`, which have the same snapshot hash) — a struct of per-Dart-version format flags declaring how each object type is encoded. `DetectVersion` returns a copy to prevent concurrent data races.

Two SDK drift gates check the profile against the serializer. `TestClusterShapesMatchSDK` compares the `WriteAlloc`/`WriteFill` stream shape of the clusters `Serializer::NewClusterForClass` creates with the shape the profile declares; `TestWordLayoutsMatchSDK` does the same for the bit positions inside the packed words. They were added because Dart 3.14.0 passed every earlier gate and could not be read: a bit of the Code cluster's state word had moved and nothing derived it.

The gates do not run the hand-written handlers (`Class`, `Code`, `Instance` and the other clusters that are not a plain list of refs and scalars): for those they compare the SDK with a description of what the handler reads. The handlers are checked by hand-built streams (`code_statebits_test.go`, `alloc_stream_test.go`, `instancefill_test.go`, `format_regression_test.go`), which need no samples but cover only some of them, and by the sample corpus. Outside the shape gate are the fill of `ObjectPool` and `ContextScope` (separate gates), clusters whose payload lies in the read-only data image, and the 32-bit form of `Instance`.

### `internal/dartfmt`

Dart's variable-length integer wire encodings (`ReadUnsigned`, `ReadRefId`, etc.) via `dartfmt.Stream`.

### `internal/cluster`

Core two-phase snapshot deserializer (both 64-bit and 32-bit ARM32 snapshots):
1. **Alloc** (`ScanClusters`): Walks clusters in CID order, assigns sequential ref IDs.
2. **Fill** (`ReadFill`): Walks clusters again, reading field values, strings, scalars, and bounded `TypedData` byte payloads (`ExtractConstants`) via `fillspec.go` and `fill_scalar_handlers.go`.

Includes `dispatchtable.go` for parsing the snapshot's instance dispatch table (classifying entries into `DispatchCode`, `DispatchStub`, `DispatchNull`). The inverse selector table, `DispatchSelectorTable`, lives in `internal/analysis/dispatchtable.go`: it names a dispatch call's selector from the snapshot's class hierarchy and fails closed where several selectors share an offset.

### `internal/disasm`

ARM64, x86_64, and pure-Go ARM32 (A32) disassembly, CFG construction, and call-edge extraction. ARM32 is Tier 0–2: indirect `blx` calls are recorded as kind `blr` with a `via` of `THR.<field>` (from the ARM32 Thread table; `THR+0x<off>` for an offset the table lacks) or `dispatch_table`, only when the register's definition is proven along straight-line code; every immediate-offset access through the thread register is collected, and those the table cannot name go to `unresolved_thr.jsonl` (there is no ARM32 THR classifier, so none is classified). The ARM32 CFG ends blocks at conditional returns and tail jumps and wires switch jump tables. There is no ARM32 type inference or decompiler.
- **Register provenance**: CFG-wide forward dataflow tracking pool loads (`PP`), thread fields (`THR`), dispatch tables (`DT`), 4-form ARM64 `AddImmediate` dispatch-offset reconstruction, and code entry-point offsets (`IsCodeEntryPointDisp`).
- **Arity reconstruction**: Contiguous 12-instruction backward scan (`inferCallArgRegMaskLocal`) estimating parameter counts from argument register setups.

### `internal/typetrack`

Whole-program type inference and receiver recovery:
- **Receiver recovery** (`receiver_recovery.go`): Overcomes the pre-Dart-3.4.3 calling convention gap (where `this` was passed on the stack) by analyzing prologue frame loads and validating against declared class fields (`OwnerHasFieldAt`).
- **Lattice propagation** (`intraproc.go`, `interproc.go`): 5-level abstract interpretation lattice (`Top`, `KnownClass`, `KnownDispatchIndex`, `KnownStub`, `Bottom`) tracking receiver types across basic blocks and call boundaries.

### `internal/decompiler`

Inverse Dart AOT compiler / native pseudocode decompiler (ARM64 + x86_64, Dart `2.10`–`3.14`, compressed & uncompressed pointers, obfuscated & non-obfuscated; ARM32 returns honest `ErrARM32DecompileUnsupported`):

1. **Typed SSA Expression IR (`internal/decompiler/ir/`)**: Machine registers and expressions are represented as immutable typed AST nodes (`Const`, `Var`, `Field`, `Index`, `Unary`, `Binary`, `Ternary`, `Call`, `TypeOp`, `ClassID`, `Alloc`, `RecordField`, `BitField`, `Deref`, `Raw`) carrying a `ValType` provenance/type lattice (`Repr`, `VMKind`, `ClassID`, `PoolIndex`, `TTSTypeName`, `CodeTarget`, `IsCodeEntry`, `IsClosureEntry`, `NonNull`, `IsBool`, `IsClassID`) plus structured branch comparison state (`CmpState` / `CmpKind`). Algebraic simplification, Smi/Int64/Double folding, compressed-pointer unmasking, and precedence-aware Dart rendering operate directly on the typed AST rather than regex-rewriting strings.
2. **IR Lift & Inverse-Compiler Semantics (`lift.go`, `liftarm64.go`, `liftx86.go`, `lift_float.go`, `ssa.go`, `async_suspend.go`, `pool_operand.go`)**:
   - Unified ARM64/x86_64 lifting including FP/SIMD (`fminnm`/`fmaxnm`, `Float32x4`/`Float64x2`/`Int32x4`), `CmpAddOverflow` / `CmpZFSF` flag comparisons, and `OptimizedIdenticalWithNumberCheck`.
   - Indirect call resolution: `ObjectPool` Code targets (`ObjectPool::SnapshotBehavior`), `AssertAssignableInstr` / `TypeTestingStub` (`x as T` with `dst_name`), `ClosureCallInstr` (`.call`), allocation stub routing, Thread-cached stubs (`suspend_state_*_entry_point`, `*_stub`), and `FfiCallInstr` (`THR.exit_through_ffi`).
   - Core VM object layouts (`internal/sdk/corelayouts.go`, SDK drift-gated across all supported releases): CID-driven, obfuscate-safe field resolution for `Untagged*` VM/core objects (`_GrowableList`, `_OneByteString`, `_TwoByteString`, `_Closure`, `_Record`, `_SuspendState`, `_TypedDataView`, etc.) plus `TypeTestABI` and `ArgsDescReg` provenance.
   - Async/generator `SuspendState` recovery: x64 5-byte `SuspendInstr` resume-PC epilogues (`SuspendStubABI::kResumePcDistance == 5`) are rewired back into fallthrough CFG edges (`wireX64SuspendResumeEdges`), and `DartReturnInstr` tail-jumps to `ReturnAsync*` stubs are folded into `return`.
   - Register calling convention recovery (`DartCallingConvention::SimpleAllocator`): live-in parameter recovery and gap-aware call argument reconstruction, paired with `Precompiler::DropFunctions` honesty (never inventing dropped signatures).
   - Shift counts (`bitfield.go`, `cpuShiftCount`): LSLV/ASRV/LSRV and x86 SHL/SAR/SHR take the count modulo the operand width, while Dart's `<<` by 64 or more is 0 and a negative count throws. A register count therefore renders as `b & 63` (`& 31` for 32-bit operands); the mask is dropped only when the shift is reached through the fall-through edge of the SDK's own `cmp count, #limit; b.hi` / `ja` guard, or the count is already masked.
   - Dispatch operator calls are parenthesised by Dart precedence, the CPU/FPU interleave is applied only when the callee's code proves unboxed doubles, and a selector name is published only when the offset lands on the slot that names it.
3. **Post-Dominator & Natural-Loop CFG Structurer (`postdom.go`, `loops.go`, `structurer.go`, `taildup.go`, `emit.go`, `cfg_verify.go`)**:
   - Cooper–Harvey–Kennedy dominator/post-dominator trees and natural-loop detection replace bounded recursive-descent duplication (`maxVisitCount`), paired with post-idiom controlled short-tail duplication (`taildup.go`) and rendered-AST verification (`VerifySourceAST`).
   - Structured region emission handles `if`/`else`/`else if`, short-circuit `&&`/`||`, ternary `?:`, `while`/`do-while`/labeled multi-exit loops with `break`/`continue`, `switch` (jump-table and comparison chains), and `try`/`catch`/`on T`/`finally` bounded by `ExceptionHandlerTable` and `PcDescriptors`.
   - Every emission entry point enforces recursion depth, step, and region-ownership guards. Blocks unreachable from structured control flow are preserved after the function body (`emitOrphanBlocks`) rather than silently dropped.
4. **Statement-Tree Compaction (`internal/decompiler/stmt/`)**: Scope-aware copy propagation, CSE, single-use temp inlining, `for-in` / `await` / `await for` idioms, closure arrow inlining, null-aware (`?.`, `??`), cascades (`..`), collection literals, and string interpolation.
5. **Parallel Whole-Project Synthesizer & Unified Inspector (`project_synthesizer.go`, `internal/analysis/export_dart.go`, `internal/analysis/inspect.go`)**: Reconstructs modular `.dart` files mapped by library URIs with class inheritance (`extends`), field layouts (`+0xNN` offsets), recovered signatures, generic type parameters, async/generator modifiers, and `@va` annotations (`RunExportDart`, retaining only compact `MethodDecl` outputs per worker), alongside architecture-agnostic per-function inspection (`InspectRange` for `aotopsy inspect` incl. `--dart`). `AnalysisContext.EnsureDecompileMaps()` (`sync.Once`) and mutex-guarded `arm64.DecodeInst` enable deterministic, race-free parallel worker execution (`--workers N`). The `async` / `async*` / `sync*` modifiers a suspend-stub call proves during emission are copied back onto the caller's `FuncIR`, which is what `MethodDecl` reads.

### `internal/query` & `internal/verify`

- **`internal/query`**: Agent-First structured query services (`classes`, `functions`, `strings`, `constants`, `xrefs`, `symbols`, `behavior`, `inspect`) plus a pure-syscall `AF_UNIX` warm-cache daemon (`serve`) keeping `cmd/aotopsy` free of `net` and `cgo`. `functions` returns one row per function start VA. Direct callers/callees come from the decoded call instructions; virtual edges come from `AnalysisContext.ResolveIndirectCalls`, which reruns the pipeline's whole-program type inference lazily and once (ARM32 has none and reports `virtual_note`). The daemon (`server*.go`, `linux || darwin || *bsd || dragonfly` only) validates a private socket directory on both sides, takes `<socket>.lock`, accepts through `select`, checks the peer uid on Linux, caps a response at 64 MiB, and lets the client skip re-hashing an input whose path, size, mtime and ABI match the `input_stamp` in the daemon's meta. Otherwise the client requires both the file digest and the served architecture to match, because the slices of a universal Mach-O share one digest.
- **`internal/verify`**: Runtime self-verification gates `G3..G17` (`aotopsy verify`); the gate table and the `--strict` / `--max-decompile` rules are in the package documentation and the README. They cover snapshot/pool/symbol/CFG consistency, rendered-AST verification (`VerifySourceAST`), and byte-exact ARM64/x86_64 `ImplicitGetter`/`ImplicitSetter` machine-code cross-checks. G16 fails on dead code after `return`/`throw` and on unreferenced labels; G17 checks that every string literal comes from the object-pool strings. On ARM32, G13 checks the `ldr ip, [r10, #stack_limit]; cmp sp, ip` prologue against the generated ARM32 Thread table, and G14–G17 skip as an unsupported tier (exempt from `--strict`).

### `internal/funcdiff`

- **Signature DB (`signatures.go`)**: Portable address-independent function signature extraction and 4-stage obfuscation recovery (`exact_bytes`, `semantic_norm`, `string_anchors`, symmetric `callgraph_propagation`), including discarded-code functions and `EntryAliases`. The on-disk format is schema version 2 (compact JSON, callees as entry indices); `LoadSignatureDB` uses the strict JSON reader (regular files only, bounded to 128 MiB, unknown or missing keys rejected) and checks the entry count and callee indices.
- **6-Stage Staged Diff (`stages.go`)**: Single-load cross-version diffing (`exact_descriptor`, `exact_bytes`, `semantic_norm`, `string_anchors`, `callgraph_propagation`, same-ISA `cfg_shape`) with bounded `--body` unified Dart pseudocode diffs (3-line-context hunks). `exact_descriptor` keys on library URI, owner, name, kind and enclosing function; when either build is obfuscated it only keys names the obfuscator cannot have produced, and the plain (non-staged) diff applies the same rule.

### `internal/output`

Output artifact writers:
- **SARIF 2.1.0** (`sarif.go`): Emits schema-compliant security finding reports for GitHub Code Scanning with severity mappings for anti-tamper, SSL pinning, crypto, and behavioral signals.
- **JSONL**: Structured serialization for functions, call edges, classes, and string references.

### `internal/frida`

Ready-to-run Frida script generator (`generator.go`, `export.go`, `import.go`):
- Emits `Interceptor.attach()` hooks with prologue guard-byte verification, `Process.attachModuleObserver`, and an SDK-verified live Dart value decoder (`BuildDartLayout` + `decodeDartVal` for compressed/uncompressed Smis, `null`/`true`/`false`, `OneByteString`, `Mint`, and `Double`).
- Injects instruction-level probes at unresolved indirect call sites (`dynamicCall`) to log runtime target addresses. A probe header names the remedy for the crash hazard (a hardware breakpoint patches no code bytes), and on Frida versions without a module observer the script polls, logs once, and backs off to 2 s.
- Even values print raw with the Smi reading marked as a guess (`0x6 (Smi? 3)`): AOT can pass an unboxed integer in a register. `DART_LAYOUT` carries the heap, null and thread register names. `frida-export` metadata gains `hook_sites` and `dart_layout`; the script attaches at each function's entry with guard bytes and decodes the return value. ARM32 is refused.

### `internal/signal`

Behavioral and security signal classification: crypto algorithms, network endpoints, authentication, SIM/SMS, location, device fingerprinting, and malware patterns.

### `internal/jsonutil`

Generic JSONL stream readers (`ReadJSONL[T]`) and writers (`WriteJSONLFile`), extracted from the pipeline package so every consumer shares one implementation instead of copy-pasting bufio.Scanner loops.

### `internal/cli`

ANSI color constants and logging helpers (`MakeLogf`, `MakeStagef`) for CLI stage output, extracted from the pipeline package.

### `tools/`

- `tools/extract_thr.go`: SDK THR & ObjectStore table extractor and drift checker.
- `tools/tagwatch/`: Dart SDK snapshot-hash release watcher.
- `tools/semoracle/`: the execution oracle, which compares the machine code of a function, run in Unicorn 2.x, with the pseudocode printed for it. What runs machine code is behind `//go:build semoracle`, and the pure-Go `aotopsy` binary does not link any of it. `tools/semoracle/README.md` says what it reports and how to run it, `RULES.md` there gives its rules, and each package is described in its package comment.

### `cmd/aotopsy`

Thin pure-Go CLI entry point (zero `net` / zero `cgo`, enforced by `TestCommandDoesNotLinkNetOrCgo`). Dispatches primary user commands, Agent-First query commands, `verify`, `signatures`, `serve`, and `_debug` diagnostic subcommands to `internal/`.

CLI contract, shared by every command: `--abi` (`abi_flag.go`) is registered on every command that opens an input and a bad value is a usage error; the exit codes are 0 ok, 1 error, 2 usage, 3 a filtered query with no rows (`requireMatches`), and 128+signal (130 SIGINT, 143 SIGTERM) from one handler in `interrupt.go` that first removes temporary extractions. The registry in `commands.go` is searched before the filesystem, so a command name beats a same-named directory. With `-j`, errors are `{"error","code"}` JSON on stderr.

---

## Key Data Flow

```mermaid
flowchart TD
    A[libapp.so] --> B[analysis.LoadSnapshot]
    B --> C[SnapshotContext:<br/>ELF + Snapshot + Cluster + Pool]
    C --> D{Architecture}
    D -->|ARM64| E[RunDisasmStage]
    D -->|x86_64| F[RunDisasmStageX86]
    E --> G[functions.jsonl<br/>call_edges.jsonl<br/>string_refs.jsonl<br/>asm/*.txt]
    F --> G
    G --> H[RunTypeInferenceStage]
    H --> I[AnalyzeFunction & ReceiverRecovery<br/>Interprocedural propagation]
    I --> J["dispatch_table.jsonl<br/>updated call_edges with resolved targets"]
    J --> K[RunSignalStage]
    K --> L[signal.html<br/>signals.jsonl<br/>aotopsy.sarif]
    L --> M{ARM64?}
    M -->|Yes| N[RunMetaStage<br/>flutter_meta.json]
    M -->|No| O[skip metadata]
```

---

## Version Handling

| Dart Version Range | Object Tagging | Pointer Mode | Key Architecture Characteristics |
|---|---|---|---|
| **2.10 – 2.13** | CID-Int32 | Uncompressed | 4–5 header fields, per-subclass / shared String ROData, receiver on stack frame |
| **2.14 – 2.17** | CID-Shift1 | Either (Flutter mobile builds compressed from 2.15) | CID shifted into uint64 tag, 1-based `code_index` (0=LazyCompile) |
| **2.18 – 3.3** | CID-Shift1 | Compressed | Signed refs, 32-bit compressed pointers, prologue receiver recovery active |
| **3.4 – 3.14** | ObjectHeader | Compressed | New tag encoding, record types, register-based DartCallingConvention |

Snapshot version detection matches the 32-byte git snapshot hash against version profiles derived from the Dart SDK source.

Pointer mode is a property of the build, not of the version: it is read from the snapshot's feature string, and the Thread offset tables (`internal/vmtables`) exist per (version, architecture, pointer mode). `runtime_offsets_extracted.h` carries a compressed variant from 2.13.0; desktop 3.x AOT builds are uncompressed.
