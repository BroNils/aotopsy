package main

import (
	"flag"
	"fmt"
	"os"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/frida"
)

// cmdInspect implements "aotopsy inspect <libapp.so> [flags]" — unified,
// architecture-agnostic (ARM64 + x86_64) per-function inspection: annotated
// disassembly, Dart pseudocode, cross-references, and Frida hook generation.
func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	libapp := fs.String("lib", "", "path to libapp.so (ARM64 or x86_64; or first positional arg)")
	funcVAStr := fs.String("func", "", "hex VA of any address inside the target function")
	findSubstr := fs.String("find", "", "substring match against function names and aliases")
	showDisasm := fs.Bool("disasm", false, "show annotated disassembly (ARM64 or x86_64)")
	showDecomp := fs.Bool("decompile", false, "show reconstructed Dart pseudocode")
	showXrefs := fs.Bool("xrefs", false, "show direct/indirect callees and string references")
	genFrida := fs.Bool("gen-frida", false, "emit a ready-to-run Frida hook script for the inspected function")
	genFridaOut := fs.String("gen-frida-out", "", "write --gen-frida output to this path (default: stdout)")
	genFridaStalker := fs.Bool("gen-frida-stalker", false, "add Stalker call tracing to --gen-frida")
	genFridaStalkerMin := fs.Int("gen-frida-stalker-min", 10, "with --gen-frida-stalker, minimum call count to report")
	moduleName := fs.String("module-name", "", "with --gen-frida, override runtime module name")
	maxMatches := fs.Int("max", 5, "with --find + view flags, max matching functions to inspect")
	maxSteps := fs.Int("max-steps", 0, "override per-function decompiler step budget")

	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	for _, check := range []struct {
		name string
		val  int
	}{
		{"max", *maxMatches},
		{"max-steps", *maxSteps},
		{"gen-frida-stalker-min", *genFridaStalkerMin},
	} {
		if err := requireNonNegativeFlag(check.name, check.val); err != nil {
			return err
		}
	}

	posArgs := fs.Args()
	consumed := 0
	if *libapp == "" && consumed < len(posArgs) {
		*libapp = posArgs[consumed]
		consumed++
	}
	if consumed != len(posArgs) {
		return usageErrorf("unexpected positional arguments: %v", posArgs[consumed:])
	}
	if *libapp == "" {
		return usageErrorf("usage: aotopsy inspect <libapp.so> (--func <hex VA> | --find <substr>) [--disasm] [--decompile] [--xrefs] [--gen-frida]")
	}
	if (*funcVAStr == "") == (*findSubstr == "") {
		return usageErrorf("exactly one of --func <hex VA> or --find <substr> is required")
	}
	if !*genFrida && (*genFridaOut != "" || *genFridaStalker || flagWasSet(fs, "gen-frida-stalker-min") || *moduleName != "") {
		return usageErrorf("--gen-frida-out/--gen-frida-stalker/--module-name require --gen-frida")
	}
	if *genFrida && *genFridaOut == "" && (*showDisasm || *showDecomp || *showXrefs) {
		return usageErrorf("--gen-frida to stdout cannot be combined with --disasm/--decompile/--xrefs; pass --gen-frida-out <file>")
	}

	deps, err := analysis.BuildDecompileNativeDeps(*libapp)
	if err != nil {
		return err
	}
	defer func() { _ = deps.Ctx.Close() }()
	deps.MaxSteps = *maxSteps

	fridaOpts := frida.FridaOptions{
		Stalker:         *genFridaStalker,
		StalkerMinCalls: *genFridaStalkerMin,
		ModuleName:      *moduleName,
	}

	anyView := *showDisasm || *showDecomp || *showXrefs || *genFrida
	if *findSubstr != "" && !anyView {
		matched := analysis.MatchFunctionsByName(deps.SymbolNames, deps.SymbolAliases, *findSubstr)
		for _, va := range matched {
			name := deps.SymbolNames[va]
			if aliases := deps.SymbolAliases[va]; len(aliases) > 1 {
				name = fmt.Sprintf("%s  [+%d alias(es)]", name, len(aliases)-1)
			}
			fmt.Printf("0x%x  size=%d  %s\n", va, deps.SymbolSizes[va], name)
		}
		cli.Errf("%d match(es) for %q among %d functions\n", len(matched), *findSubstr, len(deps.SymbolNames))
		return nil
	}

	wantDisasm := *showDisasm
	wantDecomp := *showDecomp
	wantXrefs := *showXrefs
	if !wantDisasm && !wantDecomp && !wantXrefs && !*genFrida {
		wantDecomp = true
	}

	var targetVAs []uint64
	if *funcVAStr != "" {
		va, err := parseHexAddress("func", *funcVAStr)
		if err != nil {
			return err
		}
		targetVAs = []uint64{va}
	} else {
		matched := analysis.MatchFunctionsByName(deps.SymbolNames, deps.SymbolAliases, *findSubstr)
		if len(matched) == 0 {
			return fmt.Errorf("no functions matched %q", *findSubstr)
		}
		if *maxMatches > 0 && len(matched) > *maxMatches {
			cli.Errf("showing first %d of %d matches for %q (use --max to adjust)\n", *maxMatches, len(matched), *findSubstr)
			matched = matched[:*maxMatches]
		}
		targetVAs = matched
	}

	emitText := wantDisasm || wantDecomp || wantXrefs
	var fridaHooks []frida.FridaHook
	var fridaProbes []frida.FridaProbe
	probesDropped := 0
	for i, targetVA := range targetVAs {
		found := cluster.FindRangeContainingVA(deps.Ctx.Ranges, deps.Ctx.CodeVA, deps.Ctx.CodeOff, targetVA)
		if found == nil {
			return fmt.Errorf("no CodeRange contains VA 0x%x", targetVA)
		}
		res, err := analysis.InspectRange(deps, *found, wantDisasm, wantDecomp || *genFrida, wantXrefs)
		if err != nil {
			return err
		}
		if emitText {
			if i > 0 {
				fmt.Println()
			}
			analysis.WriteInspectOutput(os.Stdout, res, wantDisasm, wantDecomp, wantXrefs)
		}
		if *genFrida {
			fridaHooks = append(fridaHooks, frida.FridaHook{
				VA:      res.VA,
				Name:    res.Artifact.FunctionName,
				ArgRegs: frida.RealArgRegs(res.FIR),
			})
			for _, p := range frida.CollectIndirectCallProbes(res.FIR) {
				if len(fridaProbes) < frida.MaxFridaProbes {
					fridaProbes = append(fridaProbes, p)
				} else {
					probesDropped++
				}
			}
		}
	}
	if *genFrida {
		if probesDropped > 0 {
			cli.Errf("--gen-frida: %d indirect-call probe(s) dropped past the %d cap\n", probesDropped, frida.MaxFridaProbes)
		}
		if *genFridaOut == "" {
			fmt.Println(frida.GenerateFridaScriptWithOptions(*libapp, deps.IsARM64, fridaHooks, fridaProbes, fridaOpts))
		} else if err := frida.WriteFridaScript(*genFridaOut, "", *libapp, deps.IsARM64, fridaHooks, fridaProbes, fridaOpts); err != nil {
			return err
		}
	}
	return nil
}
