# Frida Script Generation

AOTopsy generates ready-to-run [Frida](https://frida.re) scripts that hook functions resolved during static analysis. This bridges the gap between what static analysis can determine (function names, call graphs, pseudocode) and what only runtime observation can reveal (argument values, virtual dispatch targets, code path reachability).

> **Authorized use only.** Attach generated scripts only to apps you own or are
> authorized to test (see [SECURITY.md](SECURITY.md#responsible-use)). The scripts are
> read-only observers: they log calls and arguments, they do not modify the target.

```mermaid
sequenceDiagram
    participant User
    participant AOTopsy
    participant Frida
    participant Target App

    User->>AOTopsy: decompile-native --func 0xVA --gen-frida
    AOTopsy->>AOTopsy: Parse snapshot, resolve names
    AOTopsy->>AOTopsy: Lift IR, classify calls
    AOTopsy-->>User: hooks.js (function hooks + indirect-call probes)
    User->>Frida: frida -U -f com.example.app -l hooks.js
    Frida->>Target App: Attach (spawn or attach)
    Target App->>Target App: App runs, hits hooked function
    Target App->>Frida: Interceptor.attach fires
    Frida-->>User: [aotopsy] -> MyClass.myMethod args={"x1":"0x..."}
    Frida-->>User: [aotopsy] <- MyClass.myMethod retval=0x...
    User->>AOTopsy: --func 0x1a2b3c (from probe offset)
    AOTopsy-->>User: Identified runtime dispatch target
```

## Generating a Script

```bash
# One function (unified inspector, ARM64 or x86_64)
aotopsy inspect libapp.so --func 0x2bb4c4 --gen-frida

# Write to file (optionally overriding runtime module name if renamed on device)
aotopsy inspect libapp.so --func 0x2bb4c4 \
  --gen-frida --gen-frida-out hooks.js --module-name libapp.so

# Bulk mode -> <out>/hooks.js
aotopsy _debug decompile-native --lib libapp.so --all --filter MyClass \
  --gen-frida --out out/

aotopsy _debug decompile-native --lib libapp.so --from-main \
  --gen-frida --out out/

# Pipeline export / import commands. frida-export has no --out: it runs the
# analysis into <basename>.aotopsy/ (or reuses the --from directory) and writes
# frida_metadata.json and frida_binding.json there; --gen-script adds the matching
# frida_hooks.js in the same generation. ARM32 is refused.
aotopsy frida-export --lib libapp.so --gen-script
# Reuse an existing static generation (with optional --module-name override):
aotopsy frida-export --from libapp.aotopsy --gen-script

# Run the generated script and capture stdout/events:
frida -U -f com.example.app -l libapp.aotopsy/frida_hooks.js > frida_log.txt

# Merge only into the exact static generation that produced the script:
aotopsy frida-import --static libapp.aotopsy --in frida_log.txt --out libapp.aotopsy_merged
```

The script hooks by module-relative offset (`Process.getModuleByName(...).base.add(offset)`), so it works regardless of ASLR slide. The offset numbering matches `decompile-native`'s VA numbering — no manual math needed.

The module name defaults to the file name of the binary that was actually opened (`libapp.so`, or `App` for an iOS app), also when the input is a container; `--module-name` overrides it. `decompile-native --func`, `--all` and `--from-main` hook each function at its entry with prologue guard bytes and the same value decoder as `inspect --gen-frida`; a `--func` address inside a function hooks that function's entry. A multi-ABI container is resolved with `--abi`; `frida-export --from <dir>` reopens the ABI recorded in the directory's `provenance.json` unless `--abi` is given.

## Running It

```bash
frida -U -f <package.name> -l hooks.js    # spawn fresh
frida -U <package.name> -l hooks.js       # attach to running
```

Multiple scripts compose: `frida -U -f <pkg> -l hooks.js -l my_other_script.js`

`frida-export` writes `frida_binding.json`, which hashes the static artifacts
consumed by the script/import path and records the exact capped hook/probe set.
Before installing any hook, the generated script SHA-256 checks immutable
file-backed regions of the module that is actually loaded in memory (including
executable/read-only ELF loads) and verifies the runtime architecture. Every
machine-readable event then carries that generation ID plus the verified source
identity. `frida-import` rejects stale/mixed artifact generations and events from
sites outside the recorded installed subset.

Function-entry events are function coverage only. They do not mark every outgoing
callsite in that function as observed. An indirect edge is runtime-confirmed only
when its exact instrumented callsite emitted a dispatch event.

## What It Hooks

**Function entry/exit**: attaches at each function's exact `EntryVA`, verifies the leading prologue guard bytes before calling `Interceptor.attach()` (refusing to hook mismatched builds), uses `Process.attachModuleObserver` when supported by Frida, and logs argument registers (only the real declared arity when confidently resolved) and return values decoded by a live Dart value decoder (`decodeDartVal` — `null`/`true`/`false` via the null register or `THR.object_null`, Latin-1 `OneByteString`, `Mint`, and `Double`, falling back honestly to `Obj(cid=N)@0x...` or raw hex). An even value is printed raw with the Smi reading marked as a guess, for example `0x54 (Smi? 42)`, because AOT can pass and return a non-nullable `int` unboxed in a CPU register and the snapshot does not say which functions do. The decoder's layout (`DART_LAYOUT`) records the heap, null and thread register names for the target.

```
[aotopsy] -> MyClass.myMethod @ 0x7f8a2bb4c4 args={"x1":"\"Bearer ...\"","x2":"0x54 (Smi? 42)"}
[aotopsy] <- MyClass.myMethod retval=true
```

**Indirect-call probes**: at every unresolved `dynamicCall(indirectTarget_xN, ...)` site, attaches directly at the instruction and reads the target register from live CPU context. Logs the real runtime target as a module-relative offset — paste it into `--func`/`--find` to identify what actually got called.

```
[aotopsy] probe ListBase._filter @ 0x7f8a2c137ee6: rcx=0x7f8a2c... (module+0x1a2b3c)
```

Probes are capped at 300 per script, and the exact selected subset is
recorded in the generation binding. Each generated script's header repeats the
crash hazard below and its remedy: drop the probe and observe the site with a
hardware breakpoint instead (it patches no code bytes). On a Frida version without
`Process.attachModuleObserver` the script polls for the module, logs that once, and
backs off to a 2 s interval. ARM64/register-indirect targets
read the live target register. x86_64 memory-indirect targets are also supported:
`[base+index*scale±disp]` is evaluated with pointer-width arithmetic and then
dereferenced safely. Class IDs are recorded only for probes statically proven to
be dispatch-table calls. ARM64 Dart versions before 2.13 do not record a class ID
because those SDKs reuse/mutate the CID register while forming the dispatch-table
index; generic/object-field indirect calls likewise do not fabricate one.

## Safety for Hardened Targets

For apps with anti-tamper defenses:

1. **Prefer attach over spawn.** Some apps watch for spawn+immediate-attach patterns. Wait a few seconds after launch before attaching.

2. **Interceptor.attach near indirect calls can crash the target.** The probes attach directly at BLR/CALL instructions in hot AOT-compiled code. A reproducible SIGSEGV was confirmed on a real app, even on a plain MOV several instructions before the risky CALL. If the target dies right as a probe would fire, that's likely this hazard, not a fluke.

3. **Don't run standalone against a hardened target.** If you already have a proven attach pipeline (anti-detection bypass, TLS bypass, spawn-timing fixes), concatenate the generated script into that existing bundle instead of running it alone. The generated script inherits the working attach mechanism rather than re-deriving it.

## Relationship to reFlutter

```mermaid
flowchart TD
    subgraph "AOTopsy (static, no modification)"
        A1[Parse libapp.so] --> A2[Resolve names, classes, addresses]
        A2 --> A3["--gen-frida: targeted hooks<br/>at specific addresses"]
    end
    subgraph "reFlutter (runtime, modifies APK)"
        B1[Patch libflutter.so] --> B2[Rebuild + reinstall APK]
        B2 --> B3["Broad engine-wide<br/>activity logging"]
    end
    subgraph "Target App"
        C1[Running Flutter app]
    end
    A3 -->|"Frida attach (no modification)"| C1
    B3 -->|"Patched engine logs"| C1
```

[reFlutter](https://github.com/Impact-I/reFlutter) patches `libflutter.so` (the Flutter engine) to dump Dart-level activity at runtime, then rebuilds and reinstalls the APK. AOTopsy's `--gen-frida` attaches to an already-installed, unmodified app — no engine patch, no rebuild, no reinstall.

They're complementary:
- **AOTopsy first** — resolve names, classes, call graph, and addresses statically
- **`--gen-frida` next** — hook specific addresses when static analysis hits a wall
- **reFlutter** — for broad engine-wide activity logging, not targeted hooks at specific addresses
