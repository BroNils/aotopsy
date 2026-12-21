package frida

import (
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"aotopsy/internal/cli"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/output"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

// FridaHook is one function to generate an Interceptor.attach() block for.
type FridaHook struct {
	VA   uint64
	Name string
	// ArgRegs, if non-empty, is this function's REAL declared arity in
	// calling-convention order (from FuncIR.ArgRegIndices -- the
	// call-site-aggregation-inferred arity, see ARCHITECTURE.md's "Real
	// declared arity" section), so the generated hook dumps exactly
	// arg0..argN-1 matching the decompiled pseudocode signature instead
	// of a guessed architecture-wide register set. Empty means the argument
	// register locations are not proven (including stack-called functions),
	// so the generated hook deliberately dumps no parameter registers.
	ArgRegs []string
	// GuardBytes, if non-empty, are the expected first instruction bytes at VA
	// (4 bytes on ARM64, up to 8 bytes on x86_64). When present, the generated
	// script verifies those bytes before calling Interceptor.attach() so a
	// hook cannot silently patch the wrong build.
	GuardBytes []byte
}

// FridaDartLayout carries SDK-verified runtime layout constants for live Dart
// value decoding inside generated Frida hooks (Smi, null/true/false,
// compressed-pointer heap base, object header CID, OneByteString, Mint, Double).
//
// SDK ground truth:
//   - pointer_tagging.h @2.12.0..3.14.0: kSmiTag=0, kHeapObjectTag=1,
//     kTrueOffsetFromNull=0x20, kFalseOffsetFromNull=0x30 (64-bit).
//   - CoreVMObjectLayout (internal/sdk/corelayouts.go, SDK-drift-gated).
type FridaDartLayout struct {
	DartVersion        string `json:"dart_version"`
	CompressedPointers bool   `json:"compressed_pointers"`
	HeapBaseMode       string `json:"heap_base_mode"` // "heap_bits" (ARM64 >=2.14), "heap_base_reg" (ARM64 2.13), "thr_heap_base" (x64 compressed), or "none"
	HeapReg            string `json:"heap_reg"`       // ARM64 register named by HeapBaseMode ("" otherwise)
	NullReg            string `json:"null_reg"`       // ARM64 NULL_REG; "" on x86_64, which reads THR.object_null
	THRReg             string `json:"thr_reg"`        // x86_64 THR register; "" on ARM64
	HeaderBitOffset    int    `json:"header_bit_offset"`
	HeaderBitWidth     int    `json:"header_bit_width"`
	StringLengthOff    int64  `json:"string_length_off"`
	OneByteStringData  int64  `json:"one_byte_string_data"`
	TwoByteStringData  int64  `json:"two_byte_string_data"`
	MintValueOff       int64  `json:"mint_value_off"`
	DoubleValueOff     int64  `json:"double_value_off"`
	THRObjectNullOff   int    `json:"thr_object_null_off"` // -1 if unavailable
	THRHeapBaseOff     int    `json:"thr_heap_base_off"`   // -1 if unavailable
	OneByteStringCID   int    `json:"one_byte_string_cid"`
	TwoByteStringCID   int    `json:"two_byte_string_cid"`
	MintCID            int    `json:"mint_cid"`
	DoubleCID          int    `json:"double_cid"`
}

// BuildDartLayout constructs a FridaDartLayout from a parsed VersionProfile.
// Every fact comes from the repository's single, drift-gated source for it:
// object offsets from sdk.CoreVMObjectLayout, the class-id tag field from
// snapshot.ClassIdTagLayout, the ARM64 pointer-decompression register from
// sdk.ARM64PointerDecompressionSpec, register names from sdk, THR offsets
// from vmtables.THRFields. Returns nil if profile is nil or unsupported.
func BuildDartLayout(profile *snapshot.VersionProfile, isARM64 bool) *FridaDartLayout {
	if profile == nil || profile.DartVersion == "" {
		return nil
	}
	core, ok := sdk.CoreVMObjectLayout(profile.DartVersion, profile.CompressedPointers)
	if !ok {
		return nil
	}
	bitOff, bitWidth, ok := snapshot.ClassIdTagLayout(profile.DartVersion)
	if !ok {
		return nil
	}
	thrNullOff := -1
	thrHeapBaseOff := -1
	if target, okT := vmtables.TargetProfileFromVersion(profile, isARM64); okT {
		for off, name := range vmtables.THRFields(target) {
			switch name {
			case "object_null", "null_object":
				thrNullOff = off
			case "heap_base":
				thrHeapBaseOff = off
			}
		}
	}
	heapMode, heapReg, nullReg, thrReg := "none", "", "", ""
	if isARM64 {
		nullReg = sdk.ARM64RegName(sdk.ARM64NullReg)
	} else {
		thrReg = sdk.X86ThreadRegStr
	}
	if profile.CompressedPointers {
		if isARM64 {
			if reg, shift, okD := sdk.ARM64PointerDecompressionSpec(profile.DartVersion); okD {
				heapReg = sdk.ARM64RegName(reg)
				heapMode = "heap_base_reg"
				if shift == 32 {
					heapMode = "heap_bits"
				}
			}
		} else if thrHeapBaseOff >= 0 {
			heapMode = "thr_heap_base"
		}
	}
	l := &FridaDartLayout{
		DartVersion:        profile.DartVersion,
		CompressedPointers: profile.CompressedPointers,
		HeapBaseMode:       heapMode,
		HeapReg:            heapReg,
		NullReg:            nullReg,
		THRReg:             thrReg,
		HeaderBitOffset:    bitOff,
		HeaderBitWidth:     bitWidth,
		StringLengthOff:    core.StringLengthOff,
		OneByteStringData:  core.OneByteStringData,
		TwoByteStringData:  core.TwoByteStringData,
		MintValueOff:       core.MintValueOff,
		DoubleValueOff:     core.DoubleValueOff,
		THRObjectNullOff:   thrNullOff,
		THRHeapBaseOff:     thrHeapBaseOff,
	}
	if profile.CIDs != nil {
		l.OneByteStringCID = profile.CIDs.OneByteString
		l.TwoByteStringCID = profile.CIDs.TwoByteString
		l.MintCID = profile.CIDs.Mint
		l.DoubleCID = profile.CIDs.Double
	}
	return l
}

// FridaProbe is a single instruction address to instrument directly
// (not a function entry) -- specifically, an unresolved indirect call
// site (`dynamicCall(indirectTarget_xN, ...)` in the decompiled
// pseudocode: a BLR/CALL reg whose target static analysis could not
// name). Frida CAN resolve what static analysis couldn't: attaching at
// the exact call instruction's address and reading the target register
// out of this.context reveals the real runtime target, which the user
// can then cross-reference against aotopsy's own VA numbering (the
// script computes and logs the module-relative offset for exactly this
// purpose -- paste it into `--func`/`--find` to identify it).
//
// This does NOT distinguish "genuinely unresolved in the pseudocode"
// from "resolved via a runtime-tracked sentinel elsewhere in this same
// call chain" (e.g. a THR-cached stub call) -- see ir.go's collection
// site for why that distinction isn't cheaply available here. Probing
// an already-named call site is harmless (it just confirms the
// resolution dynamically) so this deliberately errs toward including
// too much rather than silently missing a real gap.
type FridaProbe struct {
	VA       uint64
	Reg      string
	FuncName string
}

// FridaOptions carries the opt-in extras a caller can request on top of the
// hooks/probes. They are OFF by default because each one costs real runtime
// overhead on the target.
type FridaOptions struct {
	// Stalker emits Stalker.follow() for every non-VM-internal thread,
	// reporting a per-target call summary. Enabled by --gen-frida-stalker.
	Stalker bool
	// StalkerMinCalls suppresses targets seen fewer than this many times in
	// one summary window (0 = report everything).
	StalkerMinCalls int
	// ModuleName overrides the runtime module name (default: filepath.Base(libPath)).
	// Useful when analyzing a renamed local sample such as dart-3.9.2-arm64.so
	// that loads at runtime as "libapp.so".
	ModuleName string
	// DartLayout, when non-nil, embeds a live Dart value decoder (`decodeDartVal`)
	// using SDK-verified offsets for Smi, null/true/false, OneByteString, Mint,
	// Double, and object header ClassID.
	DartLayout *FridaDartLayout
}

func GenerateFridaScriptWithOptions(libPath string, isARM64 bool, hooks []FridaHook, probes []FridaProbe, opts FridaOptions) string {
	moduleName := strings.TrimSpace(opts.ModuleName)
	if moduleName == "" {
		moduleName = filepath.Base(libPath)
	}

	// Deduplicate hooks and probes by VA: attaching two Interceptor trampolines
	// to the same address crashes or double-counts on Frida.
	dedupHooks := make([]FridaHook, 0, len(hooks))
	seenHookVA := make(map[uint64]bool, len(hooks))
	for _, h := range hooks {
		if seenHookVA[h.VA] {
			continue
		}
		seenHookVA[h.VA] = true
		dedupHooks = append(dedupHooks, h)
	}
	hooks = dedupHooks

	dedupProbes := make([]FridaProbe, 0, len(probes))
	seenProbeVA := make(map[uint64]bool, len(probes))
	for _, p := range probes {
		if seenProbeVA[p.VA] {
			continue
		}
		seenProbeVA[p.VA] = true
		dedupProbes = append(dedupProbes, p)
	}
	probes = dedupProbes

	var b strings.Builder
	fmt.Fprintf(&b, "// Auto-generated by aotopsy decompile-native --gen-frida\n")
	fmt.Fprintf(&b, "// Target module: %s (%s)\n", jsString(moduleName), archLabel(isARM64))
	fmt.Fprintf(&b, "// %d function hook(s), %d indirect-call probe(s).\n", len(hooks), len(probes))
	fmt.Fprintf(&b, "// Attach with: frida -U -f <package> -l <this file> --no-pause\n")
	fmt.Fprintf(&b, "// or: frida -U <package> -l <this file>\n")
	fmt.Fprintf(&b, "//\n")
	fmt.Fprintf(&b, "// SAFETY (read before running against a hardened/anti-tamper target):\n")
	fmt.Fprintf(&b, "// - Prefer attaching to an already-running process over spawning (-f) it --\n")
	fmt.Fprintf(&b, "//   some apps specifically watch for a spawn+immediate-attach pattern.\n")
	if len(probes) > 0 {
		fmt.Fprintf(&b, "// - This script includes %d indirect-call-site PROBE(s) below. Interceptor.attach\n", len(probes))
		fmt.Fprintf(&b, "//   near a tight indirect-call site in hot compiled code has caused a confirmed,\n")
		fmt.Fprintf(&b, "//   reproducible crash on at least one real hardened app -- test cautiously\n")
		fmt.Fprintf(&b, "//   (non-critical build/account first), and if the target dies right as a\n")
		fmt.Fprintf(&b, "//   probe would fire, don't just retry: that's very likely this exact hazard,\n")
		fmt.Fprintf(&b, "//   not a fluke. Remedy: drop that probe and observe the site with a hardware\n")
		fmt.Fprintf(&b, "//   breakpoint instead (Thread#setHardwareBreakpoint patches no code bytes).\n")
		fmt.Fprintf(&b, "//   Handle its hits in Process.setExceptionHandler, which is process-wide (one\n")
		fmt.Fprintf(&b, "//   handler per process, so it must dispatch every breakpoint), and arm it on\n")
		fmt.Fprintf(&b, "//   each thread that can reach the site.\n")
	}
	fmt.Fprintf(&b, "\n")
	fmt.Fprintf(&b, "const MODULE_NAME = %s;\n", jsString(moduleName))
	fmt.Fprintf(&b, "const IS_ARM64 = %v;\n", isARM64)
	writeDartDecoderJS(&b, opts.DartLayout)
	b.WriteString(`
function dumpArgs(ctx, regs) {
  const out = {};
  for (const r of regs) {
    if (ctx[r] !== undefined) out[r] = decodeDartVal(ctx[r], ctx);
  }
  return out;
}

`)
	b.WriteString("let base = null;\nlet installed = false;\nlet pollDelayMs = 0;\n\n")
	b.WriteString("const hooks = [\n")
	for _, h := range hooks {
		if len(h.GuardBytes) > 0 {
			fmt.Fprintf(&b, "  { va: 0x%x, name: %s, regs: %s, guard: %s },\n",
				h.VA, jsString(h.Name), jsStringArray(h.ArgRegs), jsString(hex.EncodeToString(h.GuardBytes)))
		} else {
			fmt.Fprintf(&b, "  { va: 0x%x, name: %s, regs: %s },\n", h.VA, jsString(h.Name), jsStringArray(h.ArgRegs))
		}
	}
	b.WriteString("];\n\n")
	b.WriteString(`function attachOnModule(module) {
  if (installed) return;
  installed = true;
  base = module.base;

let installedHooks = 0;
let skippedHooks = 0;
hooks.forEach(function (h) {
  const target = base.add(h.va);
  const regs = h.regs;
  if (h.guard && !verifyGuardBytes(target, h.guard)) {
    skippedHooks++;
    console.warn("[aotopsy] GUARD MISMATCH for " + h.name + " @ " + hex(target) + " (expected " + h.guard + "); refusing to attach on mismatched build");
    return;
  }
  try {
    Interceptor.attach(target, {
      onEnter(args) {
        console.info("[aotopsy] -> " + h.name + " @ " + hex(target) + " args=" + JSON.stringify(dumpArgs(this.context, regs)));
      },
      onLeave(retval) {
        console.info("[aotopsy] <- " + h.name + " retval=" + decodeDartVal(retval, this.context));
      },
    });
    installedHooks++;
  } catch (e) {
    skippedHooks++;
    console.warn("[aotopsy] failed to hook " + h.name + " @ " + hex(target) + ": " + e);
  }
});

console.info("[aotopsy] " + installedHooks + "/" + hooks.length + " function hook(s) installed on " + MODULE_NAME + (skippedHooks > 0 ? " (" + skippedHooks + " skipped/failed)" : ""));
`)

	if len(probes) > 0 {
		b.WriteString("\n// Indirect-call-site probes: reads the target register at the exact\n")
		b.WriteString("// BLR/CALL instruction static analysis couldn't resolve, logging the\n")
		b.WriteString("// runtime target's module-relative offset -- paste that hex offset into\n")
		b.WriteString("// `aotopsy _debug decompile-native --func <offset>`/`--find` to identify it.\n")
		b.WriteString("const probes = [\n")
		for _, p := range probes {
			fmt.Fprintf(&b, "  { va: 0x%x, reg: %s, func: %s },\n", p.VA, jsString(p.Reg), jsString(p.FuncName))
		}
		b.WriteString("];\n\n")
		b.WriteString(`let installedProbes = 0;
let failedProbes = 0;
probes.forEach(function (p) {
  const target = base.add(p.va);
  try {
    Interceptor.attach(target, {
      onEnter() {
        const val = this.context[p.reg];
        if (val === undefined) {
          console.warn("[aotopsy] probe " + p.func + " @ " + hex(target) + ": register " + p.reg + " not available in this.context");
          return;
        }
        const owner = Process.findModuleByAddress(val);
        if (owner === null) {
          console.info("[aotopsy] probe " + p.func + " @ " + hex(target) + ": " + p.reg + "=" + hex(val) + " (no owning module)");
          return;
        }
        const resolved = val.sub(owner.base);
        console.info("[aotopsy] probe " + p.func + " @ " + hex(target) + ": " + p.reg + "=" + hex(val) + " (" + owner.name + "+0x" + resolved.toString(16) + ")");
      },
    });
    installedProbes++;
  } catch (e) {
    failedProbes++;
    console.warn("[aotopsy] failed to install probe for " + p.func + " @ " + hex(target) + ": " + e);
  }
});

console.info("[aotopsy] " + installedProbes + "/" + probes.length + " indirect-call probe(s) installed on " + MODULE_NAME + (failedProbes > 0 ? " (" + failedProbes + " failed)" : ""));
`)
	}
	b.WriteString(`}

function installHooksAndProbes() {
  const existing = Process.findModuleByName(MODULE_NAME);
  if (existing !== null) {
    attachOnModule(existing);
    return;
  }
  if (typeof Process.attachModuleObserver === "function") {
    console.info("[aotopsy] waiting for " + MODULE_NAME + " via Process.attachModuleObserver...");
    let observer = null;
    observer = Process.attachModuleObserver({
      onAdded(mod) {
        if (mod.name === MODULE_NAME) {
          attachOnModule(mod);
          if (observer !== null) {
            observer.detach();
            observer = null;
          }
        }
      },
    });
    if (installed && observer !== null) {
      observer.detach();
      observer = null;
    }
    return;
  }
  // Frida < 17 has no module observer: poll, saying so once and backing off
  // to 2 s so a module that never loads does not flood the console.
  if (pollDelayMs === 0) {
    console.info("[aotopsy] waiting for " + MODULE_NAME + " to load (polling)...");
    pollDelayMs = 250;
  } else {
    pollDelayMs = Math.min(pollDelayMs * 2, 2000);
  }
  setTimeout(installHooksAndProbes, pollDelayMs);
}

installHooksAndProbes();
`)

	// Stalker call tracing. Emitted only when the caller asked for it
	// (--gen-frida-stalker): Stalker rewrites and re-executes every basic
	// block of every followed thread, which is far too invasive to ship
	// switched on next to the ordinary hooks.
	//
	// An earlier revision emitted this unconditionally behind a
	// `var ENABLE_STALKER = false;` that nothing could flip, together with a
	// `MemoryAccessMonitor.enable([0, 0x1000], ...)` block. That second block
	// was removed rather than wired up: MemoryAccessMonitor takes an array of
	// {base, size} ranges (so `[0, 0x1000]` would throw), it is page-granular,
	// and the Thread structure it claimed to watch is touched by essentially
	// every generated instruction -- there is no useful signal to be had from
	// it, at any range.
	if opts.Stalker {
		fmt.Fprintf(&b, `
// === Stalker: per-thread call tracing (--gen-frida-stalker) ===
// Follows every thread whose name does not look like a Dart VM helper
// (GC sweeper / background compiler / Stalker's own worker), and prints a
// periodic summary of call targets. Overhead is significant -- this is a
// deliberate, opt-in trade.
var STALKER_MIN_CALLS = %d;

function stalkerSkipThread(name) {
  // Dart VM internal threads: "DartWorker", "Dart Profiler",
  // "dart:io EventHandler", plus generic GC/Compiler helpers.
  return /^(DartWorker|Dart Profiler|dart:io|gum-js-loop)/.test(name) ||
         name.indexOf("GC") >= 0 || name.indexOf("Compiler") >= 0;
}

Process.enumerateThreads().forEach(function (thread) {
  var name = thread.name || ("tid-" + thread.id);
  if (stalkerSkipThread(name)) {
    console.log("[aotopsy] stalker: skipping " + name + " (tid=" + thread.id + ")");
    return;
  }
  Stalker.follow(thread.id, {
    events: { call: true, ret: false, exec: false, block: false },
    onCallSummary: function (summary) {
      Object.keys(summary).forEach(function (target) {
        var count = summary[target];
        if (count < STALKER_MIN_CALLS) return;
        var addr = ptr(target);
        var mod = Process.findModuleByAddress(addr);
        var label = mod
          ? mod.name + "+0x" + addr.sub(mod.base).toString(16)
          : hex(addr);
        console.log("[aotopsy] stalker " + name + ": " + label + " x" + count);
      });
    }
  });
  console.log("[aotopsy] stalker: following " + name + " (tid=" + thread.id + ")");
});
`, opts.StalkerMinCalls)
	}
	return b.String()
}

// WriteFridaScript renders hooks/probes and writes them to outPath, or
// to <outDir>/hooks.js if outPath is empty. No-ops with a warning (not
// an error) if there's nothing to hook, since --gen-frida alongside
// --max 0 hits or a fully framework-excluded run is a legitimate, if
// uninteresting, result.
func WriteFridaScript(outPath, outDir, libPath string, isARM64 bool, hooks []FridaHook, probes []FridaProbe, opts FridaOptions) error {
	if len(hooks) == 0 && len(probes) == 0 {
		cli.Errf("--gen-frida: no functions were decompiled, nothing to hook -- skipping script generation\n")
		return nil
	}
	if outPath == "" {
		outPath = filepath.Join(outDir, "hooks.js")
	}
	if libPath != "" {
		same, err := output.SamePath(outPath, libPath)
		if err != nil {
			return fmt.Errorf("compare Frida script/source paths: %w", err)
		}
		if same {
			return fmt.Errorf("frida script output %s aliases source binary %s", outPath, libPath)
		}
	}
	if outDir != "" {
		combined := filepath.Join(outDir, "combined.dart")
		same, err := output.SamePath(outPath, combined)
		if err != nil {
			return fmt.Errorf("compare Frida script/decompile paths: %w", err)
		}
		if same {
			return fmt.Errorf("frida script output %s aliases combined decompile output %s", outPath, combined)
		}
	}
	script := GenerateFridaScriptWithOptions(libPath, isARM64, hooks, probes, opts)
	if err := output.WriteFileAtomic(outPath, []byte(script), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}
	cli.Errf("Frida script (%d function hooks, %d indirect-call probes) written to %s\n", len(hooks), len(probes), outPath)
	return nil
}

func archLabel(isARM64 bool) string {
	if isARM64 {
		return "arm64"
	}
	return "x86_64"
}

func jsStringArray(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = jsString(s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// MaxFridaProbes caps the number of indirect-call-site probes emitted in
// one script -- a large --all/--from-main run can have thousands of
// indirect call sites, and attaching that many Interceptor hooks is both
// slow to install and floods the console with output. Not a silent
// truncation: callers log how many were dropped.
const MaxFridaProbes = 300

// RealArgRegs returns fir's real declared arity (FuncIR.ArgRegIndices),
// mapped to register names in calling-convention order, or nil if arity
// wasn't confidently resolved -- callers fall back to the full
// architecture-default register set (see FridaHook.ArgRegs's doc
// comment) rather than guessing.
func RealArgRegs(fir *decompiler.FuncIR) []string {
	if len(fir.ArgRegIndices) == 0 {
		return nil
	}
	regs := make([]string, 0, len(fir.ArgRegIndices))
	for _, idx := range fir.ArgRegIndices {
		if idx < 0 || idx >= len(fir.ArgRegs) {
			return nil
		}
		regs = append(regs, fir.ArgRegs[idx])
	}
	return regs
}

// CollectIndirectCallProbes walks fir's blocks for OpCall instructions
// whose Target is a bare register (an unresolved indirect call site --
// see FridaProbe's doc comment), skipping memory-operand targets like
// x86_64's direct "[r14+off]" THR-cached-call shape (already fully
// resolved by internal/vmtables.ThreadStubOffsets, nothing dynamic to
// learn) and any target that's already a resolved "0x..." VA.
func CollectIndirectCallProbes(fir *decompiler.FuncIR) []FridaProbe {
	var out []FridaProbe
	for _, blk := range fir.Blocks {
		for _, ins := range blk.Instrs {
			if ins.Op != decompiler.OpCall || ins.Target == "" {
				continue
			}
			// this.context is keyed by bare CPU register names. Memory operands
			// such as [rax] or [rax+rcx*8+disp] require an address evaluation and
			// dereference recipe; the generic FuncIR probe does not carry that
			// structure, so emitting one would create a dead/misleading probe.
			if !isContextRegister(ins.Target) {
				continue
			}
			out = append(out, FridaProbe{VA: ins.Addr, Reg: strings.ToLower(ins.Target), FuncName: fir.Name})
		}
	}
	return out
}

// writeDartDecoderJS emits DART_LAYOUT (null when dl is nil, so values print
// raw) and the shared helpers both script generators use: guard-byte check
// (verifyGuardBytes) and the live Dart value decoder (decodeDartVal).
func writeDartDecoderJS(b *strings.Builder, dl *FridaDartLayout) {
	if dl == nil {
		b.WriteString("const DART_LAYOUT = null;\n\n")
	} else {
		b.WriteString("const DART_LAYOUT = {\n")
		fmt.Fprintf(b, "  version: %s,\n", jsString(dl.DartVersion))
		fmt.Fprintf(b, "  compressed: %v,\n", dl.CompressedPointers)
		fmt.Fprintf(b, "  heapBaseMode: %s,\n", jsString(dl.HeapBaseMode))
		fmt.Fprintf(b, "  heapReg: %s,\n", jsString(dl.HeapReg))
		fmt.Fprintf(b, "  nullReg: %s,\n", jsString(dl.NullReg))
		fmt.Fprintf(b, "  thrReg: %s,\n", jsString(dl.THRReg))
		fmt.Fprintf(b, "  cidBitOffset: %d,\n", dl.HeaderBitOffset)
		fmt.Fprintf(b, "  cidBitWidth: %d,\n", dl.HeaderBitWidth)
		fmt.Fprintf(b, "  stringLenOff: %d,\n", dl.StringLengthOff)
		fmt.Fprintf(b, "  oneByteDataOff: %d,\n", dl.OneByteStringData)
		fmt.Fprintf(b, "  twoByteDataOff: %d,\n", dl.TwoByteStringData)
		fmt.Fprintf(b, "  mintValOff: %d,\n", dl.MintValueOff)
		fmt.Fprintf(b, "  doubleValOff: %d,\n", dl.DoubleValueOff)
		fmt.Fprintf(b, "  thrNullOff: %d,\n", dl.THRObjectNullOff)
		fmt.Fprintf(b, "  thrHeapBaseOff: %d,\n", dl.THRHeapBaseOff)
		fmt.Fprintf(b, "  oneByteStringCid: %d,\n", dl.OneByteStringCID)
		fmt.Fprintf(b, "  twoByteStringCid: %d,\n", dl.TwoByteStringCID)
		fmt.Fprintf(b, "  mintCid: %d,\n", dl.MintCID)
		fmt.Fprintf(b, "  doubleCid: %d,\n", dl.DoubleCID)
		b.WriteString("};\n\n")
	}
	b.WriteString(dartDecoderJS)
}

const dartDecoderJS = `function hex(np) {
  try { return np.toString(); } catch (e) { return String(np); }
}

function bytesToHex(buf) {
  const arr = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += (arr[i] < 16 ? "0" : "") + arr[i].toString(16);
  }
  return out;
}

function verifyGuardBytes(target, expectedHex) {
  if (!expectedHex) return true;
  try {
    const n = expectedHex.length / 2;
    const actual = bytesToHex(target.readByteArray(n));
    return actual === expectedHex;
  } catch (e) {
    return false;
  }
}

function decodeSigned64Smi(rawHex, u) {
  if (typeof BigInt === "function") {
    return (BigInt.asIntN(64, BigInt(rawHex)) >> 1n).toString();
  }
  if (u.shr(63).equals(0)) {
    return u.shr(1).toString();
  }
  // Two's complement magnitude for negative even 64-bit Smi.
  return "-" + u.not().add(1).shr(1).toString();
}

function readLatin1(addr, n) {
  const arr = new Uint8Array(addr.readByteArray(n));
  let s = "";
  for (let i = 0; i < arr.length; i++) {
    s += String.fromCharCode(arr[i]);
  }
  return s;
}

function resolveCompressedHeapHi(ctx) {
  if (!ctx || DART_LAYOUT === null || !DART_LAYOUT.compressed) return null;
  const heapVal = DART_LAYOUT.heapReg ? ctx[DART_LAYOUT.heapReg] : undefined;
  if (DART_LAYOUT.heapBaseMode === "heap_bits" && heapVal !== undefined) {
    return uint64(hex(heapVal)).and(uint64("0xffffffff")).shl(32);
  }
  if (DART_LAYOUT.heapBaseMode === "heap_base_reg" && heapVal !== undefined) {
    return uint64(hex(heapVal)).and(uint64("0xffffffff00000000"));
  }
  const thr = DART_LAYOUT.thrReg ? ctx[DART_LAYOUT.thrReg] : undefined;
  if (DART_LAYOUT.heapBaseMode === "thr_heap_base" && DART_LAYOUT.thrHeapBaseOff >= 0 && thr !== undefined) {
    const hb = ptr(hex(thr)).add(DART_LAYOUT.thrHeapBaseOff).readPointer();
    return uint64(hex(hb)).and(uint64("0xffffffff00000000"));
  }
  return null;
}

function decodeDartVal(val, ctx) {
  if (val === undefined || val === null) return "undefined";
  const rawHex = hex(val);
  if (DART_LAYOUT === null) return rawHex;
  try {
    const u = uint64(rawHex);
    // Smi: low bit == 0 (SDK pointer_tagging.h: kSmiTag=0, kSmiTagShift=1).
    // Under DART_COMPRESSED_POINTERS (SDK tagged_pointer.h:452-464), LoadCompressed
    // places heap_base>>32 in upper 32 bits even for Smis, so decode signed low 32 bits.
    // An even value is a Smi only if it is a tagged Dart value at all: AOT may
    // pass and return a non-nullable int unboxed in a CPU register (TFA
    // unboxing, pkg/vm unboxing_info.dart), and the snapshot does not say which
    // functions do. So the raw value leads and the Smi reading is marked "?".
    if (u.and(1).equals(0)) {
      if (DART_LAYOUT.compressed) {
        const smi32 = (u.and(0xffffffff).toNumber() | 0) >> 1;
        return rawHex + " (Smi? " + smi32 + ")";
      }
      return rawHex + " (Smi? " + decodeSigned64Smi(rawHex, u) + ")";
    }
    // Reconstruct full 64-bit pointer under compressed pointers when upper 32 bits are 0.
    let fullPtr = ptr(rawHex);
    if (DART_LAYOUT.compressed && u.shr(32).equals(0)) {
      const heapHi = resolveCompressedHeapHi(ctx);
      if (heapHi !== null) {
        fullPtr = ptr(heapHi.or(u).toString());
      }
    }
    // Check null / true / false sentinels (kTrueOffsetFromNull=0x20, kFalseOffsetFromNull=0x30).
    let nullObj = null;
    if (ctx && DART_LAYOUT.nullReg && ctx[DART_LAYOUT.nullReg] !== undefined) {
      nullObj = ptr(hex(ctx[DART_LAYOUT.nullReg]));
    } else if (ctx && DART_LAYOUT.thrReg && DART_LAYOUT.thrNullOff >= 0 && ctx[DART_LAYOUT.thrReg] !== undefined) {
      nullObj = ptr(hex(ctx[DART_LAYOUT.thrReg])).add(DART_LAYOUT.thrNullOff).readPointer();
    }
    if (nullObj !== null && !nullObj.isNull()) {
      if (fullPtr.equals(nullObj)) return "null";
      if (fullPtr.equals(nullObj.add(0x20))) return "true";
      if (fullPtr.equals(nullObj.add(0x30))) return "false";
    }
    // Untag heap object pointer (kHeapObjectTag=1) and extract ClassID from tags header.
    const obj = fullPtr.sub(1);
    const tags = obj.readU32();
    const cidMask = (1 << DART_LAYOUT.cidBitWidth) - 1;
    const cid = (tags >>> DART_LAYOUT.cidBitOffset) & cidMask;
    if (DART_LAYOUT.oneByteStringCid > 0 && cid === DART_LAYOUT.oneByteStringCid && DART_LAYOUT.stringLenOff >= 0 && DART_LAYOUT.oneByteDataOff >= 0) {
      let strLen = -1;
      if (DART_LAYOUT.compressed) {
        const smi32 = obj.add(DART_LAYOUT.stringLenOff).readS32();
        if ((smi32 & 1) === 0) strLen = smi32 >> 1;
      } else {
        const rawLen = obj.add(DART_LAYOUT.stringLenOff).readU64();
        if (rawLen.and(1).equals(0) && rawLen.compare(uint64(8192)) <= 0) {
          strLen = rawLen.shr(1).toNumber();
        }
      }
      if (strLen >= 0 && strLen <= 4096) {
        const take = Math.min(strLen, 128);
        const s = readLatin1(obj.add(DART_LAYOUT.oneByteDataOff), take);
        return JSON.stringify(take < strLen ? s + "..." : s);
      }
    }
    if (DART_LAYOUT.mintCid > 0 && cid === DART_LAYOUT.mintCid && DART_LAYOUT.mintValOff >= 0) {
      return "Mint(" + obj.add(DART_LAYOUT.mintValOff).readS64().toString() + ")";
    }
    if (DART_LAYOUT.doubleCid > 0 && cid === DART_LAYOUT.doubleCid && DART_LAYOUT.doubleValOff >= 0) {
      return "Double(" + obj.add(DART_LAYOUT.doubleValOff).readDouble() + ")";
    }
    return "Obj(cid=" + cid + ")@" + rawHex;
  } catch (e) {
    return rawHex;
  }
}
`
