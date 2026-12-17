# -*- coding: utf-8 -*-
# aotopsy_prescript.py - Ghidra headless preScript
#
# Configures analysis options before Ghidra auto-analysis runs.
# Dart AOT binaries have patterns that confuse standard analyzers:
#   - No standard ARM64 function prologues (Dart uses unchecked entry +0x18)
#   - BLR X21 dispatch table calls (not switch tables)
#   - Dense data sections interleaved with code
#
# Registers the __dartcall calling convention via SpecExtension and sets it
# as the program-wide default, so no modification of Ghidra installation
# files is needed.
#
# Usage:
#   analyzeHeadless ... -preScript aotopsy_prescript.py -postScript aotopsy_apply.py ...

import json
import os
from ghidra.program.database import SpecExtension


def _parse_version_tuple(version_str):
    if not version_str:
        return None
    parts = []
    for tok in str(version_str).split(".")[:3]:
        digits = ""
        for ch in tok:
            if ch.isdigit():
                digits += ch
            else:
                break
        if not digits:
            return None
        parts.append(int(digits))
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _load_meta_abi(args):
    """Read dart_version and pointer_size from flutter_meta.json if passed."""
    meta_path = None
    if args and len(args) >= 1 and args[0]:
        meta_path = args[0]
    else:
        sf = globals().get("sourceFile")
        if sf is not None:
            script_dir = os.path.dirname(os.path.abspath(sf.getAbsolutePath()))
            candidate = os.path.join(script_dir, "..", "flutter_meta.json")
            if os.path.exists(candidate):
                meta_path = candidate
    if not meta_path or not os.path.exists(meta_path):
        return "", 8
    try:
        with open(meta_path, "r") as f:
            meta = json.load(f)
        return str(meta.get("dart_version", "") or ""), int(meta.get("pointer_size", 8) or 8)
    except Exception as e:
        println("  WARN: could not read %s: %s" % (meta_path, str(e)[:120]))
        return "", 8


def build_dart_proto_xml(dart_version, pointer_size):
    """Build SDK-verified ARM64 __dartcall SpecExtension XML.

    SDK ground truth (runtime/vm/constants_arm64.h):
      - Dart >= 3.4.0: DartCallingConvention::kCpuRegistersForArgs = {R1, R2, R3, R5, R6, R7}
        (R0 is return/closure, R4 is ARGS_DESC_REG).
      - Dart <= 3.3.x: stack-only Dart calling convention (no register args).
      - Pinned VM registers (<unaffected>): x15 (SPREG), x21 (DT), x22 (NULL),
        x26 (THR), x27 (PP), x28 (HEAP_BITS / BARRIER_MASK), x29 (FP), x30 (LR), sp;
        x23 is pinned (HEAP_BASE) only on Dart 2.13 compressed-pointer builds.
      - Allocatable registers x19, x20, x23 (2.14+), x24, x25 are clobbered by Dart calls.
    """
    vt = _parse_version_tuple(dart_version)
    has_reg_cc = (vt is None) or (vt >= (3, 4, 0))
    pin_x23 = (vt is not None and vt == (2, 13, 0) and pointer_size == 4)

    inputs = []
    if has_reg_cc:
        for reg in ("x1", "x2", "x3", "x5", "x6", "x7"):
            inputs.append('    <pentry minsize="1" maxsize="8" extension="zero"><register name="%s"/></pentry>' % reg)
    inputs.append('    <pentry minsize="1" maxsize="500" align="8"><addr offset="0" space="stack"/></pentry>')

    unaffected = ["x15", "x21", "x22"]
    killed = ["x8", "x9", "x10", "x11", "x12", "x13", "x14", "x16", "x17", "x18", "x19", "x20"]
    if pin_x23:
        unaffected.append("x23")
    else:
        killed.append("x23")
    killed.extend(["x24", "x25"])
    unaffected.extend(["x26", "x27", "x28", "x29", "x30", "sp"])
    if not has_reg_cc:
        killed = ["x1", "x2", "x3", "x4", "x5", "x6", "x7"] + killed
    else:
        killed = ["x4"] + killed

    # SDK @3.13.0 runtime/vm/compiler/backend/linearscan.cc:1645-1654 and
    # runtime/vm/constants_arm64.h:568-572: Dart-to-Dart calls block all FPU
    # registers (kAllFpuRegistersList); d8..d15 are NOT callee-saved in Dart AOT.
    for i in range(0, 32):
        killed.append("d%d" % i)

    return (
        '<prototype name="__dartcall" extrapop="0" stackshift="0">\n'
        '  <input>\n' + "\n".join(inputs) + '\n  </input>\n'
        '  <output>\n'
        '    <pentry minsize="1" maxsize="8" extension="zero"><register name="x0"/></pentry>\n'
        '  </output>\n'
        '  <unaffected>\n'
        + "\n".join('    <register name="%s"/>' % r for r in unaffected) + '\n'
        '  </unaffected>\n'
        '  <killedbycall>\n'
        + "\n".join('    <register name="%s"/>' % r for r in killed) + '\n'
        '  </killedbycall>\n'
        '</prototype>\n'
    )


def main():
    println("aotopsy_prescript: configuring analysis for Dart AOT binary")
    try:
        args = getScriptArgs()
    except Exception:
        args = []
    dart_version, pointer_size = _load_meta_abi(args)
    proto_xml = build_dart_proto_xml(dart_version, pointer_size)

    # Step 1: Register __dartcall as a new calling convention via SpecExtension.
    try:
        spec_ext = SpecExtension(currentProgram)
        spec_ext.addReplaceCompilerSpecExtension(proto_xml, monitor)
        println("  registered __dartcall calling convention (dart=%s ptr=%d)" % (dart_version or "default", pointer_size))
    except Exception as e:
        println("  WARN: could not register __dartcall: %s" % str(e)[:120])

    # Step 2: Make __dartcall the program-wide default calling convention.
    # SpecExtension can't replace __cdecl (Ghidra blocks it), so we use
    # reflection to swap the defaultModel pointer. This ensures ALL call
    # targets (including unnamed stubs) use dart register classification,
    # eliminating extraout_x15 globally.
    try:
        cspec = currentProgram.getCompilerSpec()
        dartcall = cspec.getCallingConvention("__dartcall")
        if dartcall is not None:
            # BasicCompilerSpec has three prototype model fields that control
            # how the decompiler treats function calls:
            #   defaultModel     — default calling convention for new functions
            #   evalCurrentModel — prototype used to evaluate the current function
            #   evalCalledModel  — prototype used to evaluate CALLED functions
            # All three must point to __dartcall, otherwise the decompiler
            # will still use __cdecl (with X15 in killedbycall) for calls
            # to unknown targets, producing extraout_x15.
            base_class = cspec.getClass().getSuperclass()
            for field_name in ("defaultModel", "evalCurrentModel", "evalCalledModel"):
                f = base_class.getDeclaredField(field_name)
                f.setAccessible(True)
                f.set(cspec, dartcall)
            println("  set __dartcall as program default calling convention")
        else:
            println("  WARN: __dartcall not found after registration")
    except Exception as e:
        println("  WARN: could not set default CC: %s" % str(e)[:120])

    # Dart AOT doesn't use standard ARM64 prologues, so the aggressive
    # instruction finder creates false function starts in data regions.
    try:
        setAnalysisOption(currentProgram, "Aggressive Instruction Finder", "false")
        println("  disabled: Aggressive Instruction Finder")
    except Exception as e:
        println("  WARN: could not disable Aggressive Instruction Finder: %s" % str(e)[:60])

    # Dart functions don't follow standard non-return conventions.
    # The discovered non-returning analysis propagates incorrect assumptions.
    try:
        setAnalysisOption(currentProgram, "Non-Returning Functions - Discovered", "false")
        println("  disabled: Non-Returning Functions - Discovered")
    except Exception as e:
        println("  WARN: could not disable Non-Returning Functions - Discovered: %s" % str(e)[:60])

    # Decompiler Parameter ID performs heavy p-code varnode context analysis
    # during auto-analysis. On large Dart AOT binaries (36k+ functions), this
    # causes "VarnodeContext: out of address spaces" errors. We apply our own
    # signatures in the postscript, so this analyzer is redundant.
    try:
        setAnalysisOption(currentProgram, "Decompiler Parameter ID", "false")
        println("  disabled: Decompiler Parameter ID")
    except Exception as e:
        println("  WARN: could not disable Decompiler Parameter ID: %s" % str(e)[:60])

    println("aotopsy_prescript: done")


main()
