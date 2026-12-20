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
- **ARM32 (`armeabi-v7a`):** Supports ELF32, snapshot/clusters, symbols, A32 disassembly, CFG, call edges, string refs, and signals. Tier-3 Dart pseudocode decompilation returns an honest error (`ErrARM32DecompileUnsupported`) — inspect via `--disasm` and `--xrefs`.
- **Placeholders glossary:**
  - `sub_<hex>` — unnamed or stripped function at virtual address `0x<hex>`.
  - `f_0x<hex>` / `.f<hex>` — instance field at byte offset `0x<hex>` from object start (untagged).
  - `dispatchCall(receiver, selector_0x<off>, ...)` — polymorphic/megamorphic virtual dispatch where the exact runtime class could not be narrowed statically.
  - `TypeTestingStub_<Type>` — Dart AOT runtime `as` / `is` type check stub.
  - `PP[N]` — ObjectPool slot `N`.
  - `THR.<field>` — Dart VM `Thread` struct field access.

## 2. Fast Agent Workflow (`serve` + `-j`)

Parsing a large Flutter binary takes 0.5–3s once. For multi-step investigations, start a private Unix-socket daemon once and query it in <10ms per command:

```bash
mkdir -m 0700 -p "${XDG_RUNTIME_DIR:-$HOME/.cache}/aotopsy"
export AOTOPSY_SERVER="${XDG_RUNTIME_DIR:-$HOME/.cache}/aotopsy/session.sock"
aotopsy serve app.apk --socket "$AOTOPSY_SERVER" --idle 15m &
```

Every query command automatically verifies the served binary's SHA-256 and falls back to local execution if the daemon is absent or serves a different binary.

Always pass **`-j` / `--json`** when parsing output programmatically (compact single-line JSON on pipes, indented on TTY; structured JSON errors `{"error":"...","code":N}` on stderr).

## 3. Exit Code Contract

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Runtime, I/O, malformed binary, or unsupported format error |
| `2` | CLI usage / flag syntax error |
| `3` | Explicit query target not found (`classes`, `functions`, `strings`, `constants`, `xrefs`, `behavior`, `inspect`) |
| `130` | Interrupted (`SIGINT` / `SIGTERM`) |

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
| Export full Dart project tree (`flutter_assets`, `dependencies.txt`, `assets.txt`) | `aotopsy export-dart <input> <out-dir> --app-only` |
| Export symbols for radare2 / Ghidra / IDA / JSON | `aotopsy symbols <input> --format r2|ghidra|ida|json` |
| Generate ready-to-run Frida hook script (with guard bytes & Dart value decoder) | `aotopsy inspect <input> --func 0x<va> --gen-frida` |
| Diff two builds (6-stage obfuscation-resilient matching & `--body` Dart diff) | `aotopsy diff <old> <new> --stages --body -j` |
| Extract / match obfuscation-resilient function signature DB | `aotopsy signatures extract <ref> --out sigs.json` / `aotopsy signatures match <obf> --sigs sigs.json -j` |
| Self-verify snapshot, field-accessor machine code, & CFG (G3–G17) | `aotopsy verify <input> -j` |
| Full artifact pipeline (JSONL, ASM, CFG, SARIF, HTML) | `aotopsy <input> --out <dir> --graph` |
