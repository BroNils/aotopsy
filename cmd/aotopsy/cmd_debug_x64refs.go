package main

import (
	"flag"
	"fmt"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/frida"
	"aotopsy/internal/vmtables"
)

// requireX86_64 refuses every non-x86_64 input: the scans below decode x86
// only, so an ARM32 image would otherwise be decoded as garbage x86.
func requireX86_64(arch binfmt.Arch, path string) error {
	if arch != binfmt.ArchX86_64 {
		return fmt.Errorf("x64refs requires an x86_64 libapp.so; %s is %s", path, arch)
	}
	return nil
}

// cmdX64Refs implements "aotopsy _debug x64refs": x86_64 disasm/callers-of/hash-scan.
func cmdX64Refs(args []string) error {
	fs := flag.NewFlagSet("x64refs", flag.ContinueOnError)
	libapp := fs.String("lib", "", "path to libapp.so (x86_64)")
	abi := bindABIFlag(fs)
	find := fs.String("find", "", "substring to search for in resolved pool-entry display strings (case-sensitive); empty = dump all pool refs found")
	maxHits := fs.Int("max", 200, "stop after this many matches (0 = unlimited)")
	disasmFuncVA := fs.String("disasm-func", "", "hex VA of any address inside a function; dumps full disassembly with pool annotations")
	callersOfVA := fs.String("callers-of", "", "hex VA of a function's ENTRY point; scans binary for CALL rel32 instructions targeting it")
	indirectCalls := fs.Bool("indirect-calls", false, "scan binary for CALL sites with a Reg/Mem operand")
	indirectInFunc := fs.String("indirect-calls-in", "", "hex VA of any address inside a function; restrict --indirect-calls to just that one function")
	cidName := fs.Int("cid-name", -1, "resolve a class id to its Dart class name via class cluster")
	disasmByCodeIndex := fs.Int("disasm-by-code-index", -1, "Function.CodeIndex to disassemble")
	hashScan := fs.Bool("hash-scan", false, "scan every function for hash-op instruction density")
	hashScanMinOps := fs.Int("hash-scan-min-ops", 8, "minimum hash-op count for a function to be reported by --hash-scan")
	if err := parseNoPositionals(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("max", *maxHits); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("hash-scan-min-ops", *hashScanMinOps); err != nil {
		return err
	}
	if *cidName < -1 {
		return fmt.Errorf("--cid-name must be >= -1")
	}
	if *disasmByCodeIndex < -1 {
		return fmt.Errorf("--disasm-by-code-index must be >= -1")
	}
	actionCount := 0
	for _, active := range []bool{
		*disasmFuncVA != "",
		*callersOfVA != "",
		*disasmByCodeIndex >= 0,
		*cidName >= 0,
		*hashScan,
		*indirectCalls || *indirectInFunc != "",
	} {
		if active {
			actionCount++
		}
	}
	if actionCount > 1 {
		return fmt.Errorf("x64refs action flags are mutually exclusive")
	}
	if *find != "" && actionCount > 0 {
		return fmt.Errorf("--find only applies to the default pool-reference scan")
	}
	if flagWasSet(fs, "hash-scan-min-ops") && !*hashScan {
		return fmt.Errorf("--hash-scan-min-ops requires --hash-scan")
	}
	if flagWasSet(fs, "max") && (*disasmFuncVA != "" || *disasmByCodeIndex >= 0 || *cidName >= 0 || *hashScan) {
		return fmt.Errorf("--max does not apply to the selected x64refs action")
	}
	if *libapp == "" {
		return fmt.Errorf("--lib is required")
	}

	opts := dartfmt.Options{Mode: dartfmt.ModeBestEffort}

	sc, err := analysis.LoadSnapshotWith(*libapp, abi.openOptions(), opts)
	if err != nil {
		return err
	}
	defer func() { _ = sc.Close() }()
	if err := requireX86_64(sc.Arch, *libapp); err != nil {
		return err
	}

	info := sc.Info
	result := sc.Result
	ranges := sc.Ranges
	code := sc.Code
	codeOff := sc.CodeOff
	codeVA := sc.CodeVA
	pl := sc.Pool
	poolDisplay := sc.PoolDisplay

	cli.Errf("Dart SDK version: %s\n", info.Version.DartVersion)
	cli.Errf("ranges: %d, pool: %d entries (%d resolved)\n", len(ranges), len(result.Pool), len(poolDisplay))

	if *disasmFuncVA != "" {
		targetVA, err := parseHexAddress("disasm-func", *disasmFuncVA)
		if err != nil {
			return err
		}
		return analysis.DumpFuncDisasm(targetVA, ranges, code, codeOff, codeVA, pl, poolDisplay)
	}

	if *callersOfVA != "" {
		targetVA, err := parseHexAddress("callers-of", *callersOfVA)
		if err != nil {
			return err
		}
		return analysis.FindCallersOf(targetVA, ranges, code, codeOff, codeVA, pl, *maxHits)
	}

	if *disasmByCodeIndex >= 0 {
		targetIdx := *disasmByCodeIndex
		if info.Version.CodeIndexOneBased {
			if *disasmByCodeIndex == 0 {
				return fmt.Errorf("--disasm-by-code-index is one-based for Dart %s; index 0 is invalid", info.Version.DartVersion)
			}
			targetIdx = *disasmByCodeIndex - 1
		}
		for _, r := range ranges {
			if r.Index == targetIdx {
				var funcName string
				if r.RefID >= 0 {
					funcName = analysis.QualifiedCodeNameLocal(r.RefID, pl, r.PCOffset)
				} else {
					funcName = fmt.Sprintf("stub_%x", r.PCOffset)
				}
				funcVA, ok := cluster.CodeImage{CodeVA: codeVA, CodeOff: codeOff}.FuncVA(r)
				if !ok {
					return fmt.Errorf("CodeRange with Index==%d starts before the instructions image", targetIdx)
				}
				cli.Errf("resolved code index %d -> %s @ 0x%x\n", *disasmByCodeIndex, funcName, funcVA)
				return analysis.DumpFuncDisasm(funcVA, ranges, code, codeOff, codeVA, pl, poolDisplay)
			}
		}
		return fmt.Errorf("no CodeRange with Index==%d", targetIdx)
	}

	if *cidName >= 0 {
		found := false
		for _, ci := range result.Classes {
			if int(ci.ClassID) == *cidName {
				name := "<unnamed>"
				if s, ok := pl.RefToStr[ci.NameRefID]; ok {
					name = s
				}
				fmt.Printf("cid=%d -> %q (instanceSize=%d, nameRefID=%d)\n", *cidName, name, ci.InstanceSize, ci.NameRefID)
				found = true
			}
		}
		if !found {
			cli.Errf("cid=%d not found in class cluster (%d classes total) -- may be a predefined/VM cid, not an app class\n", *cidName, len(result.Classes))
		}
		return nil
	}

	if *hashScan {
		return analysis.ScanHashShapedFunctions(ranges, code, codeOff, codeVA, pl, *hashScanMinOps)
	}

	if *indirectCalls || *indirectInFunc != "" {
		scanRanges := ranges
		if *indirectInFunc != "" {
			targetVA, err := parseHexAddress("indirect-calls-in", *indirectInFunc)
			if err != nil {
				return err
			}
			scanRanges = nil
			found := cluster.FindRangeContainingVA(ranges, codeVA, codeOff, targetVA)
			if found != nil {
				scanRanges = append(scanRanges, *found)
			}
			if scanRanges == nil {
				return fmt.Errorf("no range contains VA 0x%x", targetVA)
			}
		}
		var thrFields map[int]string
		if target, ok := vmtables.TargetProfileFromVersion(info.Version, false); ok {
			thrFields = vmtables.THRFields(target)
		}
		calls, err := frida.ScanIndirectCalls(info.Version.DartVersion, thrFields, scanRanges, code, codeOff, codeVA, pl, poolDisplay, *maxHits)
		if err != nil {
			return err
		}
		for _, c := range calls {
			fmt.Printf("%s @ 0x%x  [%s]  %s  ; %s\n", c.FuncName, c.Addr, c.Kind, c.Text, c.Detail)
		}
		cli.Errf("total indirect call sites: %d\n", len(calls))
		return nil
	}

	return analysis.ScanPoolRefs(ranges, code, codeOff, codeVA, pl, poolDisplay, *find, *maxHits)
}
