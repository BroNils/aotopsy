---
name: aotopsy
description: Static reverse engineering, decompilation, and security auditing of Flutter/Dart AOT binaries (libapp.so, APK, AAB, IPA, XAPK, Mach-O, ELF64 ARM64/x86_64, ELF32 ARM32) using aotopsy.
---

# AOTopsy Reverse Engineering Skill

Use `aotopsy` to statically inspect, decompile, diff, and audit Dart/Flutter AOT applications without running them.

## 1. Anti-Hallucination & Honesty Rules (MANDATORY)

Dart PRODUCT AOT snapshots permanently destroy certain metadata at compile time. **Never fabricate, guess, or silently rename missing metadata**:

- **Dropped field names (`f_0xNN` / `.fNN`):** `Precompiler::DropFields` removes `Field` metadata for application instance fields that have no surviving reflection/accessor metadata. Report the exact byte offset (`f_0x10`) and infer semantics only from observed call sites/constants, explicitly marking inferences as hypotheses.
- **Dropped local variable names (`v0`, `v1`, `arg0`, `p0`):** `LocalVarDescriptors` are stripped in PRODUCT builds (`NOT_IN_PRODUCT`). Never claim a variable had a specific original Dart source name.
- **Obfuscated symbols (`--obfuscate` / `--split-debug-info`):** When `dwarf_stack_traces` is true, identifiers are shortened or omitted (`sub_<va>`). Anchor analysis on ClassIDs, SDK core types, string literals, native FFI symbols, platform channel names, and call-graph topology.
- **ARM32 (`armeabi-v7a`) is Tier 0–2 only:** ELF32, snapshot/clusters, symbols, A32 disassembly, CFG, string refs, and call edges. An indirect call's `via` (`THR.<field>`, `dispatch_table`) is set only where the loading code proves it, so many have none. There is no type inference (no `virtual_callers`, the result says so in `virtual_note`), no THR classifier, and no pseudocode: `--decompile`, `export-dart`, `diff --body`, `_debug ffi-trace` and `frida-export` refuse with an explicit error, and `verify` skips G14–G17 (not counted as failures under `--strict`) while G13 runs. Inspect with `--disasm` and `--xrefs`, and treat ARM32 results as unverified against real apps.
- **Placeholders glossary:**
  - `sub_<hex>` — unnamed or stripped function at virtual address `0x<hex>`.
  - `f_0x<hex>` / `.f<hex>` — instance field at byte offset `0x<hex>` from object start (untagged).
  - `dispatchCall(receiver, selector_0x<off>, ...)` — polymorphic/megamorphic virtual dispatch where the exact runtime class could not be narrowed statically.
  - `TypeTestingStub_<Type>` — Dart AOT runtime `as` / `is` type check stub.
  - `PP[N]` — ObjectPool slot `N`.
  - `THR.<field>` — Dart VM `Thread` struct field access.

## 2. Fast Agent Workflow (`serve` + `-j`)

Loading and analysing a large Flutter binary is the expensive part of every command. For multi-step investigations, start a private Unix-socket daemon once and let the query commands reuse it (the saving was not measured):

```bash
mkdir -m 0700 -p "${XDG_RUNTIME_DIR:-$HOME/.cache}/aotopsy"
export AOTOPSY_SERVER="${XDG_RUNTIME_DIR:-$HOME/.cache}/aotopsy/session.sock"
aotopsy serve app.apk --socket "$AOTOPSY_SERVER" --idle 15m &
```

`serve` needs `--socket`, and the socket's directory must be mode 0700 and yours. A query command uses the daemon when the input's path, size, mtime and ABI match what it loaded (otherwise it compares the SHA-256), and runs locally if the daemon is absent, serves a different binary, or its answer would exceed 64 MiB. With no input path the command asks the daemon and stderr says which one answered. `serve` runs on Linux, macOS and the BSDs only.

Always pass **`-j` / `--json`** when parsing output programmatically (compact single-line JSON on pipes, indented on TTY; structured JSON errors `{"error":"...","code":N}` on stderr).

## 3. Exit Code Contract

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Runtime, I/O, malformed binary, or unsupported format error; also a failed `verify` and an `inspect --dart` that `dart format` rejects |
| `2` | CLI usage / flag syntax error, an unknown `--abi`, an unknown command, bare `aotopsy` |
| `3` | A query with an explicit filter or target matched nothing (`classes`, `functions`, `strings`, `constants`, `xrefs`, `behavior --category`, `inspect`, `diff --filter`) |
| `130` / `143` | Interrupted by `SIGINT` / `SIGTERM` (any command; temporary extractions are removed) |

An unfiltered query with no rows is an empty `[]`, exit 0. `--abi <arm64-v8a|armeabi-v7a|x86_64|ios|macos>` picks the entry of a multi-ABI container (default order arm64-v8a, ios/macos, armeabi-v7a, x86_64); `container: <kind> <inner> (abi <abi>)` on stderr says which one was analysed. The input may also be an unpacked app directory.

Origins in `classes`/`functions` output: `sdk` is `dart:*`, `pkg` is a Flutter SDK package or a package bundled with it (`flutter`, `flutter_test`, `vector_math`, `collection`, `meta`, ...), `app` is everything else including the package that owns `main()`. `virtual_callers` / `virtual_callees` are inferred edges: a polymorphic site lists every candidate and closures are not covered, so treat them as leads.

## 4. Command Routing Table

| Goal | Command |
|---|---|
| List recovered app classes & layouts | `aotopsy classes <input> --app-only -j` |
| Search functions + callers/callees | `aotopsy functions <input> --filter <pat> --origin app --graph -j` |
| Decompile / disassemble one function + callers | `aotopsy inspect <input> --func 0x<va> --decompile --xrefs -j` |
| Strict `dart format`-verified decompile | `aotopsy inspect <input> --func 0x<va> --decompile --dart` |
| Search snapshot strings | `aotopsy strings <input> --filter <pat> -j` |
| Inspect embedded TypedData / const tables / enums | `aotopsy constants <input> --kind typed_data -j` |
| Find all callers of a string, pool slot, or function | `aotopsy xrefs <input> string <pat> -j` / `aotopsy xrefs <input> function <name> --graph --dot --depth 2` |
| Security & API behavioral surface (FFI, TLS, channels, crypto) | `aotopsy behavior <input> -j` |
| Export full Dart project tree (plus `container.txt`, `dependencies.txt`, `assets.txt` for a container input) | `aotopsy export-dart <input> <out-dir> --app-only` |
| Export symbols for radare2 / Ghidra / IDA / JSON | `aotopsy symbols <input> --format r2|ghidra|ida|json` |
| Generate ready-to-run Frida hook script (with guard bytes & Dart value decoder) | `aotopsy inspect <input> --func 0x<va> --gen-frida` |
| Diff two builds (6-stage obfuscation-resilient matching & `--body` Dart diff) | `aotopsy diff <old> <new> --stages --body -j` |
| Extract / match obfuscation-resilient function signature DB | `aotopsy signatures extract <ref> --out sigs.json` / `aotopsy signatures match <obf> --sigs sigs.json -j` |
| Self-verify snapshot, field-accessor machine code, & CFG (G3–G17; gate table in the README) | `aotopsy verify <input> -j` (exit 1 when a gate fails; `--strict` also fails skipped gates) |
| Full artifact pipeline (JSONL, ASM, CFG, SARIF, HTML) | `aotopsy <input> --out <dir> --graph` |
