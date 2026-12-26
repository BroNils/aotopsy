# AOTopsy — Analysis Workflow

A step-by-step guide for analyzing a Flutter app from a raw APK to decompiled pseudocode. Every command below has been verified against real binaries.

## Prerequisites

- A Flutter app's `libapp.so` (usually inside the APK at `lib/arm64-v8a/`)
- The `aotopsy` binary (`make build`)
- Optional: [Ghidra](https://ghidra-sre.org/) 11.x or [IDA Pro](https://hex-rays.com/) with idalib (ARM64 only)
- Optional: [Frida](https://frida.re/) for runtime hooks

## Decision Tree

```mermaid
flowchart TD
    APK[raw APK / AAB] --> Q1{"Know which .so<br/>is the Dart library?"}
    Q1 -->|No| FL[find-libapp]
    Q1 -->|Yes| LIB[libapp.so]
    FL --> LIB
    LIB --> DOC[doctor<br/>sanity check]
    DOC --> Q2{"What do you<br/>want to know?"}
    Q2 -->|"I want the whole project<br/>reconstructed in Dart"| EXP[export-dart --out lib/]
    Q2 -->|"What does this app DO?"| FULL[aotopsy libapp.so<br/>full pipeline]
    Q2 -->|"Pseudocode, no name known"| FM[decompile-native --from-main]
    Q2 -->|"I know a class name"| FIL[decompile-native --all --filter]
    Q2 -->|"I have one address"| FUNC[decompile-native --func]
    Q2 -->|"Locate by name first"| FIND[decompile-native --find]
    Q2 -->|"Which function loads<br/>this string?"| XREF[xrefs string]
    Q2 -->|"Does this app<br/>use dart:ffi?"| FFI[_debug ffi-trace]
    EXP --> DONE[Done]
    FULL --> WALL{Static analysis<br/>hit a wall?}
    FM --> WALL
    FIL --> WALL
    FUNC --> WALL
    WALL -->|Yes| FRIDA[--gen-frida<br/>run live]
    WALL -->|No| DONE
    FRIDA --> UI{Want full<br/>decompiler UI?}
    UI -->|Yes| GH[ghidra / ida<br/>ARM64 only]
    UI -->|No| DONE
```

## Step 0: Find the Dart library

```bash
aotopsy find-libapp --apk app-release.apk
```

Returns JSON with every candidate `.so` inside the APK (`path_in_apk`, SHA-256, snapshot hash, Dart version) and the best match. It probes `lib/arm64-v8a`, `lib/armeabi-v7a` and `lib/x86_64`, and nested split APKs when the base holds no Dart library. A library that cannot be read (for example a malformed third-party `.so`) is listed with an `error` and does not hide `libapp.so`.

You can also skip this step: every command accepts the APK, AAB, IPA, XAPK or an unpacked app directory directly and picks `libapp.so` itself (arm64-v8a first, then iOS/macOS, armeabi-v7a, x86_64). Add `--abi <abi>` to choose another entry; the choice is reported on stderr as `container: <kind> <inner path> (abi <abi>)`.

## Step 1: Sanity check

```bash
aotopsy doctor libapp.so
```

Output:

```
ELF:        OK (40371104 bytes)
Snapshot:    OK
Dart:        3.7.0
Pointers:    compressed (4 bytes)
Support:     OK
Hash:        d91c0e6f35f0eb2e44124e8f42aa44a7
Features:    product no-code_comments dwarf_stack_traces_mode dedup_instructions ...
```

The `Features:` line reveals build-time flags. `dwarf_stack_traces_mode` means the compiler discarded most `Code` objects to shrink the snapshot — AOTopsy still recovers their names, but `_debug refinfo` will show fewer Code entries than the real function count.

If `Support: UNSUPPORTED` appears, the Dart version isn't recognized. Check the version table in `ARCHITECTURE.md`. For a container input a `Container:` line names the entry that was opened. `Support: OK` means the version is recognized and the snapshot's object clusters were read; `Support: FAIL (...)`, with exit 1, means the version is recognized but they could not be. `Support: NOT CHECKED (...)`, also exit 1, means the `--max-steps` you gave is too low for the file. To check a whole analysis, `aotopsy verify libapp.so` runs the self-verification gates (see the README).

## Step 2: Broad pass — what does the app do?

```bash
aotopsy libapp.so          # full pipeline: disasm + call edges + signal + meta
# or:
aotopsy signal libapp.so   # skip metadata, just signal analysis
```

Produces `signal.html` (behavioral report), `functions.jsonl`, `call_edges.jsonl`, `classes.jsonl`. This is orientation — "where are the interesting strings and what do they connect to" — not readable code yet.

## Step 2.5: Whole-project source reconstruction

Export reconstructed, modular `.dart` files organizing classes, constructors, methods, and getters/setters mapped by original library URIs:

```bash
# Reconstruct entire application source code:
aotopsy export-dart --lib libapp.so --out ./reconstructed_lib/

# Reconstruct only application-specific code (skip Flutter framework & Dart SDK):
aotopsy export-dart --lib libapp.so --out ./lib/ --app-only

# Filter specific module/feature:
aotopsy export-dart --lib libapp.so --out ./lib/ --filter Auth
```

## Step 3: Targeted decompilation

Pick the right mode based on what you know:

| You know... | Use |
|---|---|
| Nothing, no name | `--from-main` (walks the call graph from the app's entry point) |
| A class/package name | `--all --filter <substring>` (cap with `--max`) |
| A function name | `--find <substring>` to get its VA, then `--func <hex VA>` |
| One specific address | `--func <hex VA>` |

```bash
aotopsy inspect libapp.so --find MathTools
# 0x1b7e54  size=96  MathTools.factorial

aotopsy inspect libapp.so --func 0x1b7e54 --disasm --decompile --xrefs
# === MathTools.factorial @ 0x1b7e54 (size 96 bytes) ===
# // --- Cross-references (...) ---
# // --- Disassembly ---
# // --- Decompiled Dart ---
```

Warning: `_debug decompile-native --all` without a small `--max` can need ~64GB RAM and crash the host. Prefer `inspect` or targeted modes whenever possible.

### Decompiling everything in one pass

For a whole-binary sweep, the pipeline itself can now write the pseudocode:

```bash
aotopsy libapp.so --decompile      # adds <out>/dart/<owner>/<func>.dart
```

This is off by default because it roughly triples the output directory. It is
the right tool when you want to grep across every function rather than inspect a
few; `decompile-native` remains the way to look at one function closely, and
`export-dart` the way to get a modular project rather than one file per function.

## Step 3.5: Cross-referencing

**"Which function loads this string?"**

```bash
aotopsy xrefs libapp.so string "X-Signature"
aotopsy _debug raw-strings --lib libapp.so --find "X-Signature" --xref
```

`xrefs ... string` matches the pool strings containing the text and lists the instructions that load them; it exits 3 when no string or no reference matches. The `_debug raw-strings` form does the same scan over the raw snapshot strings. Both scans are capped by default (250000 functions, 100000 retained references). When a cap is hit, `xrefs` warns and marks the result `truncated` (`--limit` raises the reference cap), and `raw-strings` fails with an "incomplete result" error until you raise `--xref-max-scan` / `--xref-max-refs` or pass `--xref-unbounded`.

**"Does this app call native code via dart:ffi?"**

```bash
aotopsy _debug ffi-trace --lib libapp.so --filter MyClass
```

Finds `DynamicLibrary.open`/`.lookup` call sites and resolves literal library/symbol names. Bounded to 500 functions by default — use `--filter` to narrow scope.

**"What does the dispatch table contain?"**

```bash
aotopsy _debug dispatch-table --lib libapp.so --filter MyClass
```

Whole-table dump of the AOT snapshot's `DispatchTable`. Not a per-call-site resolver — recovering one specific call site's target without knowing the runtime receiver class is unsound (each resolves to hundreds-to-thousands of candidates). Works for Dart 3.1.0–3.12.2 only.

## Step 4: When static analysis hits a wall

Three situations where `decompile-native` alone can't answer the question:

1. **A specific argument value or code path reachability** → `--gen-frida`, run the script live
2. **Virtual dispatch `--from-main` couldn't reach** → hook the candidate function with Frida
3. **An entry-point argument supplied by the VM** → Frida is the only way past this boundary

```bash
aotopsy _debug decompile-native --lib libapp.so --func 0x1b7e54 --gen-frida --gen-frida-out hooks.js
frida -U -f com.example.app -l hooks.js
```

`--func`, `--all` and `--from-main` hook each function at its entry with guard bytes and decode the return value; a `--func` address inside a function hooks that function's entry. The default module name is the file name of the binary that was opened (`libapp.so`, `App` for iOS), so a container input needs no `--module-name`. Frida generation does not work on ARM32.

For hardened/anti-tamper targets, prefer attach over spawn. See `FRIDA.md` for safety details.

## Step 5: Full decompiler UI (ARM64 only)

```bash
aotopsy ghidra libapp.so
aotopsy ida libapp.so
```

Both take a container or directory as well, and `ghidra --gui` needs a binary on disk (extract `libapp.so` from a container first). ARM32 is rejected too. x86_64 is not supported — Ghidra's `createFunction()` follows control flow past real function boundaries on x86_64 due to variable-length instruction encoding. Use `decompile-native` for x86_64.

## Corpus tools

For maintaining AOTopsy itself (adding Dart versions, auditing coverage):

```bash
aotopsy inventory --dir samples/                          # catalog APKs
aotopsy parity --samples samples/ --out out/              # cross-version report
aotopsy _debug find-libapp-batch --dir samples/ --out out/ # batch find-libapp
aotopsy _debug thr-audit -lib libapp.so -out thr.jsonl     # THR access scan
```

`_debug thr-cluster` and `_debug thr-classify` group unresolved THR offsets into bands and categories — the workflow used to extend AOTopsy's Thread field table to new Dart versions.

## Memory safety

- Never run `--all` unbounded, or with `--max` set to the full function count. ~64GB RAM needed. Two confirmed host crashes on a 5.8GB-RAM machine.
- Never run multiple heavy operations in parallel on a memory-constrained machine.
- Prefer `--find`/`--func` over `--all`. If you must sweep, use bounded shards (`--max`/`--skip`).
