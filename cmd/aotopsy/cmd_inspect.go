package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/frida"
	"aotopsy/internal/query"
)

// cmdInspect implements "aotopsy inspect <input> [flags]" — unified,
// architecture-agnostic (ARM64 + x86_64 + ARM32 disasm/xrefs) per-function
// inspection: annotated disassembly, Dart pseudocode (--dart), incoming callers
// + callees + string refs, structured JSON (-j/--json), Unix-socket daemon
// routing (--server / $AOTOPSY_SERVER), and Frida hook generation.
func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	libapp := fs.String("lib", "", "path to binary/container (or first positional arg)")
	funcVAStr := fs.String("func", "", "hex VA of any address inside the target function")
	findSubstr := fs.String("find", "", "substring match against function names and aliases")
	showDisasm := fs.Bool("disasm", false, "show annotated disassembly")
	showDecomp := fs.Bool("decompile", false, "show reconstructed Dart pseudocode")
	strictDart := fs.Bool("dart", false, "verify and format decompiled output with strict dart format")
	showXrefs := fs.Bool("xrefs", false, "show incoming callers, outgoing callees, and string references")
	genFrida := fs.Bool("gen-frida", false, "emit a ready-to-run Frida hook script for the inspected function")
	genFridaOut := fs.String("gen-frida-out", "", "write --gen-frida output to this path (default: stdout)")
	genFridaStalker := fs.Bool("gen-frida-stalker", false, "add Stalker call tracing to --gen-frida")
	genFridaStalkerMin := fs.Int("gen-frida-stalker-min", 10, "with --gen-frida-stalker, minimum call count to report")
	moduleName := fs.String("module-name", "", "with --gen-frida, override runtime module name")
	maxMatches := fs.Int("max", 5, "with --find + view flags, max matching functions to inspect")
	maxSteps := fs.Int("max-steps", 0, "override per-function decompiler step budget")
	abi := bindABIFlag(fs)
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)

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
	if *libapp == "" && resolveServerSocket(*serverFlag) == "" {
		return usageErrorf("usage: aotopsy inspect <input> (--func <hex VA> | --find <substr>) [--disasm] [--decompile] [--dart] [--xrefs] [--gen-frida] [-j]")
	}
	if (*funcVAStr == "") == (*findSubstr == "") {
		return usageErrorf("exactly one of --func <hex VA> or --find <substr> is required")
	}
	if *genFrida && *libapp == "" {
		return usageErrorf("--gen-frida requires an explicit <input> binary/container path")
	}
	if !*genFrida && (*genFridaOut != "" || *genFridaStalker || flagWasSet(fs, "gen-frida-stalker-min") || *moduleName != "") {
		return usageErrorf("--gen-frida-out/--gen-frida-stalker/--module-name require --gen-frida")
	}
	if *genFrida && *genFridaOut == "" && (*showDisasm || *showDecomp || *strictDart || *showXrefs || *jsonMode) {
		return usageErrorf("--gen-frida to stdout cannot be combined with --disasm/--decompile/--dart/--xrefs/--json; pass --gen-frida-out <file>")
	}
	if *genFrida && (*strictDart || *jsonMode) {
		return usageErrorf("--gen-frida cannot be combined with --dart or --json")
	}

	if *funcVAStr != "" {
		if _, err := parseHexAddress("func", *funcVAStr); err != nil {
			return err
		}
	}

	// Unified query/daemon path for all non-Frida inspect invocations (text, -j, --dart, --server)
	// so incoming callers, aliases, --max-steps, and exit codes behave identically everywhere.
	anyView := *showDisasm || *showDecomp || *strictDart || *showXrefs || *genFrida
	if !*genFrida {
		if *findSubstr != "" && !anyView {
			matches := make([]query.FunctionSummary, 0)
			err := withQueryTarget(*libapp, *serverFlag, abi,
				func(c *query.Client) error {
					return c.Call("/v1/functions", query.FunctionsReq{Filter: *findSubstr}, &matches)
				},
				func(e *query.Engine) error {
					matches = e.Functions(query.FunctionsReq{Filter: *findSubstr})
					return nil
				},
			)
			if err != nil {
				return err
			}
			if len(matches) == 0 {
				return fmt.Errorf("%w: no functions matched %q", query.ErrNotFound, *findSubstr)
			}
			if *jsonMode {
				return query.WriteJSON(os.Stdout, matches, isStdoutTTY())
			}
			for _, m := range matches {
				name := m.Name
				if len(m.Aliases) > 1 {
					name = fmt.Sprintf("%s  [+%d alias(es)]", name, len(m.Aliases)-1)
				}
				fmt.Printf("%s  size=%d  %s\n", m.VA, m.Size, name)
			}
			return nil
		}

		req := query.InspectReq{
			FuncVA:     *funcVAStr,
			Find:       *findSubstr,
			Disasm:     *showDisasm,
			Decompile:  *showDecomp || *strictDart,
			Xrefs:      *showXrefs,
			StrictDart: *strictDart,
			MaxMatches: *maxMatches,
			MaxSteps:   *maxSteps,
		}
		var res query.InspectResult
		err := withQueryTarget(*libapp, *serverFlag, abi,
			func(c *query.Client) error { return c.Call("/v1/inspect", req, &res) },
			func(e *query.Engine) error {
				r, err := e.Inspect(req)
				if r != nil {
					res = *r
				}
				return err
			},
		)
		if err != nil {
			return err
		}
		if *jsonMode {
			return query.WriteJSON(os.Stdout, res, isStdoutTTY())
		}
		for i, item := range res.Items {
			if i > 0 {
				fmt.Println()
			}
			fmt.Printf("=== %s @ %s (size %d bytes) ===\n", item.Name, item.VA, item.Size)
			if item.LibraryURL != "" {
				fmt.Printf("// library: %s\n", item.LibraryURL)
			}
			if len(item.Aliases) > 1 {
				fmt.Printf("// aliases: %v\n", item.Aliases)
			}
			if *showXrefs {
				fmt.Printf("\n// --- Cross-references (%d callers, %d callees, %d strings) ---\n",
					len(item.Callers), len(item.Callees), len(item.StringRefs))
				for _, c := range item.Callers {
					fmt.Printf("//   caller <- %s\n", c)
				}
				for _, c := range item.Callees {
					fmt.Printf("//   calls -> %s\n", c)
				}
				for _, s := range item.StringRefs {
					fmt.Printf("//   string -> %s\n", s)
				}
			}
			if item.Disasm != "" {
				fmt.Println("\n// --- Disassembly ---")
				fmt.Print(item.Disasm)
			}
			if item.Decompiled != "" {
				fmt.Println("\n// --- Decompiled Dart ---")
				if item.DartFormatError != "" {
					cli.Errf("warning: --dart format failed for %s: %s\n", item.Name, item.DartFormatError)
				}
				fmt.Println(item.Decompiled)
			}
		}
		return nil
	}

	deps, err := analysis.BuildDecompileNativeDepsWith(*libapp, abi.openOptions())
	if err != nil {
		return err
	}
	defer func() { _ = deps.Ctx.Close() }()
	reportContainer(deps.Ctx.Container)
	deps.MaxSteps = *maxSteps

	var dartLayout *frida.FridaDartLayout
	if deps.Ctx != nil && deps.Ctx.Info != nil {
		dartLayout = frida.BuildDartLayout(deps.Ctx.Info.Version, deps.IsARM64)
	}
	effModule := strings.TrimSpace(*moduleName)
	if effModule == "" {
		low := strings.ToLower(*libapp)
		switch {
		case strings.HasSuffix(low, ".ipa"):
			effModule = "App"
		case strings.HasSuffix(low, ".apk") || strings.HasSuffix(low, ".aab") || strings.HasSuffix(low, ".xapk") || strings.HasSuffix(low, ".zip"):
			effModule = "libapp.so"
		default:
			if st, statErr := os.Stat(*libapp); statErr == nil && st.IsDir() {
				effModule = "libapp.so"
			}
		}
	}
	fridaOpts := frida.FridaOptions{
		Stalker:         *genFridaStalker,
		StalkerMinCalls: *genFridaStalkerMin,
		ModuleName:      effModule,
		DartLayout:      dartLayout,
	}

	wantDisasm := *showDisasm
	wantDecomp := *showDecomp
	wantXrefs := *showXrefs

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
			return fmt.Errorf("%w: no functions matched %q", query.ErrNotFound, *findSubstr)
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
			return fmt.Errorf("%w: no CodeRange contains VA 0x%x", query.ErrNotFound, targetVA)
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
			hookVA := res.VA
			var guardBytes []byte
			if fs, okS := deps.Ctx.Slice(*found); okS {
				entryOff := deps.Ctx.EntryOffsets[res.VA]
				if entryOff > 0 && int(entryOff) < len(fs.Code) {
					hookVA = res.VA + entryOff
				} else {
					entryOff = 0
				}
				rem := fs.Code[entryOff:]
				wantLen := 8
				if deps.IsARM64 {
					wantLen = 4
				}
				if len(rem) >= wantLen {
					guardBytes = append([]byte(nil), rem[:wantLen]...)
				} else if len(rem) > 0 {
					guardBytes = append([]byte(nil), rem...)
				}
			}
			fridaHooks = append(fridaHooks, frida.FridaHook{
				VA:         hookVA,
				Name:       res.Artifact.FunctionName,
				ArgRegs:    frida.RealArgRegs(res.FIR),
				GuardBytes: guardBytes,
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
