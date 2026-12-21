package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"aotopsy/internal/cli"
	"aotopsy/internal/funcdiff"
	"aotopsy/internal/naming"
	"aotopsy/internal/output"
	"aotopsy/internal/query"
)

func isStdoutTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func bindJSONFlags(fs *flag.FlagSet) *bool {
	jsonMode := new(bool)
	fs.BoolVar(jsonMode, "json", false, "emit structured JSON (compact 1-line when non-TTY, indented on TTY)")
	fs.BoolVar(jsonMode, "j", false, "shorthand for --json")
	return jsonMode
}

func resolveServerSocket(flagVal string) string {
	if s := strings.TrimSpace(flagVal); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("AOTOPSY_SERVER"))
}

// withQueryTarget executes rpcFn against a matching Unix-socket daemon when
// --server or AOTOPSY_SERVER is set and verified by SHA-256, otherwise falls
// back automatically to opening inputPath locally.
func withQueryTarget(inputPath, serverFlag string, rpcFn func(*query.Client) error, localFn func(*query.Engine) error) error {
	sock := resolveServerSocket(serverFlag)
	if sock != "" {
		c := query.NewUnixClient(sock)
		if inputPath == "" {
			if _, err := c.Meta(); err != nil {
				return fmt.Errorf("connect to daemon %s: %w", sock, err)
			}
			return rpcFn(c)
		}
		if c.MatchesInput(inputPath) {
			return rpcFn(c)
		}
	}
	if inputPath == "" {
		return usageErrorf("input binary/container path is required (or pass a reachable --server / AOTOPSY_SERVER)")
	}
	eng, err := query.OpenEngine(inputPath)
	if err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()
	return localFn(eng)
}

// cmdServe implements "aotopsy serve <input> --socket <path> [--idle 15m]".
func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/APK/AAB/IPA/XAPK/dir (or first positional arg)")
	socketPath := fs.String("socket", "", "Unix domain socket path inside a private 0700 directory")
	idle := fs.Duration("idle", query.DefaultIdleTimeout, "auto-shutdown after inactivity duration (e.g. 15m)")
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected positional arguments: %v", pos)
	}
	if *libPath == "" || *socketPath == "" {
		return usageErrorf("usage: aotopsy serve <input> --socket <path> [--idle 15m]")
	}
	return query.ServeUnix(context.Background(), query.ServeOptions{
		InputPath:   *libPath,
		SocketPath:  *socketPath,
		IdleTimeout: *idle,
		Log:         os.Stderr,
	})
}

// cmdClasses implements "aotopsy classes <input> [--filter <pat>] [--app-only] [--limit N] [-j]".
func cmdClasses(args []string) error {
	fs := flag.NewFlagSet("classes", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	filter := fs.String("filter", "", "case-insensitive substring filter on class name or library URI")
	appOnly := fs.Bool("app-only", false, "only show app-origin classes (exclude dart:* and Flutter SDK)")
	limit := fs.Int("limit", 0, "max classes to return (0 = all)")
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("limit", *limit); err != nil {
		return err
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected positional arguments: %v", pos)
	}
	req := query.ClassesReq{Filter: *filter, AppOnly: *appOnly, Limit: *limit}
	out := make([]query.ClassSummary, 0)
	err := withQueryTarget(*libPath, *serverFlag,
		func(c *query.Client) error { return c.Call("/v1/classes", req, &out) },
		func(e *query.Engine) error { out = e.Classes(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]query.ClassSummary, 0)
	}
	if *filter != "" && len(out) == 0 {
		return fmt.Errorf("%w: no classes matched %q", query.ErrNotFound, *filter)
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, out, isStdoutTTY())
	}
	for _, c := range out {
		fmt.Printf("cid=%-5d size=%-4d %-4s %-40s %s (%d fields)\n",
			c.ClassID, c.InstanceSize, c.Origin, c.Name, c.Library, len(c.Fields))
	}
	return nil
}

// cmdFunctions implements "aotopsy functions <input> [--filter <pat>] [--class <cls>] [--origin app|pkg|sdk] [--graph] [--limit N] [-j]".
func cmdFunctions(args []string) error {
	fs := flag.NewFlagSet("functions", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	filter := fs.String("filter", "", "case-insensitive substring filter on function name or aliases")
	classFilter := fs.String("class", "", "filter by owning class substring")
	origin := fs.String("origin", "", "filter by origin: app, pkg, sdk, or unknown")
	withGraph := fs.Bool("graph", false, "include incoming callers and outgoing callees")
	limit := fs.Int("limit", 0, "max functions to return (0 = all)")
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("limit", *limit); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(*origin)) {
	case "", "app", "pkg", "sdk", "unknown":
	default:
		return usageErrorf("functions: invalid --origin %q (want app, pkg, sdk, or unknown)", *origin)
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected positional arguments: %v", pos)
	}
	req := query.FunctionsReq{
		Filter:    *filter,
		Class:     *classFilter,
		Origin:    *origin,
		WithGraph: *withGraph,
		Limit:     *limit,
	}
	out := make([]query.FunctionSummary, 0)
	err := withQueryTarget(*libPath, *serverFlag,
		func(c *query.Client) error { return c.Call("/v1/functions", req, &out) },
		func(e *query.Engine) error { out = e.Functions(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]query.FunctionSummary, 0)
	}
	if (*filter != "" || *classFilter != "") && len(out) == 0 {
		return fmt.Errorf("%w: no functions matched filter", query.ErrNotFound)
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, out, isStdoutTTY())
	}
	for _, fn := range out {
		line := fmt.Sprintf("%-12s size=%-5d %-4s %s", fn.VA, fn.Size, fn.Origin, fn.Name)
		if len(fn.Aliases) > 1 {
			line += fmt.Sprintf(" [+%d aliases]", len(fn.Aliases)-1)
		}
		if *withGraph {
			line += fmt.Sprintf(" (callers=%d callees=%d)", len(fn.Callers), len(fn.Callees))
		}
		fmt.Println(line)
	}
	return nil
}

// cmdQueryStrings implements "aotopsy strings <input> [--filter <pat>] [--limit N] [-j]".
func cmdQueryStrings(args []string) error {
	fs := flag.NewFlagSet("strings", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	filter := fs.String("filter", "", "case-insensitive substring filter")
	limit := fs.Int("limit", 0, "max strings to return (0 = all)")
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("limit", *limit); err != nil {
		return err
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected positional arguments: %v", pos)
	}
	req := query.StringsReq{Filter: *filter, Limit: *limit}
	out := make([]query.StringSummary, 0)
	err := withQueryTarget(*libPath, *serverFlag,
		func(c *query.Client) error { return c.Call("/v1/strings", req, &out) },
		func(e *query.Engine) error { out = e.Strings(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]query.StringSummary, 0)
	}
	if *filter != "" && len(out) == 0 {
		return fmt.Errorf("%w: no strings matched %q", query.ErrNotFound, *filter)
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, out, isStdoutTTY())
	}
	for _, s := range out {
		if s.PoolIndex >= 0 {
			fmt.Printf("ref=%-6d PP[%-5d] %q\n", s.RefID, s.PoolIndex, s.Value)
		} else {
			fmt.Printf("ref=%-6d PP[  -  ] %q\n", s.RefID, s.Value)
		}
	}
	return nil
}

// cmdConstants implements "aotopsy constants <input> [--pool N] [--kind K] [--filter <pat>] [--limit N] [-j]".
func cmdConstants(args []string) error {
	fs := flag.NewFlagSet("constants", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	poolIdx := fs.Int("pool", -1, "filter by ObjectPool index")
	refID := fs.Int("ref", -1, "filter by snapshot RefID")
	kind := fs.String("kind", "", "filter by kind: typed_data, immutable_array, instance, enum")
	filter := fs.String("filter", "", "case-insensitive substring filter on type or preview")
	limit := fs.Int("limit", 0, "max constants to return (0 = all)")
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("limit", *limit); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(*kind)) {
	case "", "typed_data", "immutable_array", "instance", "enum":
	default:
		return usageErrorf("constants: invalid --kind %q (want typed_data, immutable_array, instance, or enum)", *kind)
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected positional arguments: %v", pos)
	}
	req := query.ConstantsReq{Kind: *kind, Filter: *filter, Limit: *limit}
	if *poolIdx >= 0 {
		p := *poolIdx
		req.PoolIndex = &p
	}
	if *refID >= 0 {
		r := *refID
		req.RefID = &r
	}
	out := make([]naming.DecodedConstant, 0)
	err := withQueryTarget(*libPath, *serverFlag,
		func(c *query.Client) error { return c.Call("/v1/constants", req, &out) },
		func(e *query.Engine) error { out = e.Constants(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]naming.DecodedConstant, 0)
	}
	if (*poolIdx >= 0 || *refID >= 0 || *filter != "") && len(out) == 0 {
		return fmt.Errorf("%w: no constants matched filter", query.ErrNotFound)
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, out, isStdoutTTY())
	}
	for _, c := range out {
		fmt.Printf("ref=%-6d pp=%-5d %-15s %-24s %s\n", c.RefID, c.PoolIndex, c.Kind, c.TypeName, c.Preview)
	}
	return nil
}

// cmdXrefs implements "aotopsy xrefs <input> (string|pool|function) <pattern> [--graph] [--dot] [--depth N] [-j]".
func cmdXrefs(args []string) error {
	fs := flag.NewFlagSet("xrefs", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	graph := fs.Bool("graph", false, "for function xrefs, include bounded caller/callee subgraph")
	dot := fs.Bool("dot", false, "for function xrefs, emit Graphviz DOT subgraph")
	depth := fs.Int("depth", 2, "BFS hop depth for --graph/--dot (1..6)")
	limit := fs.Int("limit", 0, "max string/pool references to return (0 = default cap)")
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("limit", *limit); err != nil {
		return err
	}
	pos := fs.Args()
	var kind, pattern string
	if *libPath == "" {
		if len(pos) == 2 && resolveServerSocket(*serverFlag) != "" {
			kind, pattern = pos[0], pos[1]
		} else if len(pos) == 3 {
			*libPath, kind, pattern = pos[0], pos[1], pos[2]
		} else {
			return usageErrorf("usage: aotopsy xrefs <input> (string|pool|function) <pattern> [--graph] [--dot] [--depth N] [-j]")
		}
	} else {
		if len(pos) != 2 {
			return usageErrorf("usage: aotopsy xrefs --lib <input> (string|pool|function) <pattern> [--graph] [--dot] [--depth N] [-j]")
		}
		kind, pattern = pos[0], pos[1]
	}
	lowKind := strings.ToLower(strings.TrimSpace(kind))
	switch lowKind {
	case "string", "function":
	case "pool":
		if n, err := parseNonNegInt(pattern); err != nil || n < 0 {
			return usageErrorf("xrefs pool: invalid non-negative pool index %q", pattern)
		}
	default:
		return usageErrorf("xrefs: unsupported kind %q (want string, pool, or function)", kind)
	}
	if strings.TrimSpace(pattern) == "" {
		return usageErrorf("xrefs: pattern is required")
	}
	req := query.XrefsReq{
		Kind:    lowKind,
		Pattern: pattern,
		Graph:   *graph,
		DOT:     *dot,
		Depth:   *depth,
		Limit:   *limit,
	}
	var res query.XrefsResult
	err := withQueryTarget(*libPath, *serverFlag,
		func(c *query.Client) error { return c.Call("/v1/xrefs", req, &res) },
		func(e *query.Engine) error {
			r, err := e.Xrefs(req)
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
	if *dot && res.DOT != "" {
		fmt.Print(res.DOT)
		return nil
	}
	switch res.Kind {
	case "string", "pool":
		for _, r := range res.PoolRefs {
			fmt.Printf("0x%x  %s (0x%x)  PP[%d]\n", r.InstrAddr, r.FuncName, r.FuncVA, r.PoolIndex)
		}
	case "function":
		fmt.Printf("target: %s @ %s\n", res.TargetName, res.TargetVA)
		fmt.Printf("callers (%d):\n", len(res.Callers))
		for _, c := range res.Callers {
			fmt.Printf("  <- %s\n", c)
		}
		fmt.Printf("callees (%d):\n", len(res.Callees))
		for _, c := range res.Callees {
			fmt.Printf("  -> %s\n", c)
		}
		if len(res.GraphEdges) > 0 {
			fmt.Printf("graph edges (%d):\n", len(res.GraphEdges))
			for _, ed := range res.GraphEdges {
				fmt.Printf("  %s -> %s\n", ed.From, ed.To)
			}
		}
	}
	return nil
}

// cmdDiff implements top-level "aotopsy diff <old> <new> [--stages] [--body] [--body-limit N] [--filter <pat>] [--top N] [--out <file>] [-j]".
func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	oldPath := fs.String("old", "", "path to OLD build binary/container")
	newPath := fs.String("new", "", "path to NEW build binary/container")
	topN := fs.Int("top", 200, "max entries per diff category (0 = unlimited)")
	stages := fs.Bool("stages", false, "run 6-stage obfuscation-resilient matching (descriptor, bytes, semantic norm, strings, callgraph, CFG shape)")
	body := fs.Bool("body", false, "emit unified decompiled Dart diffs for modified/matched functions (implies --stages)")
	bodyLimit := fs.Int("body-limit", 20, "with --body, max function pairs given a body diff (0 = unlimited); at most 3x this many pairs are decompiled")
	filter := fs.String("filter", "", "filter staged/body diff matches by function name or VA substring (implies --stages)")
	out := fs.String("out", "", "write JSON report to file instead of stdout")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("top", *topN); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("body-limit", *bodyLimit); err != nil {
		return err
	}
	pos := fs.Args()
	if *oldPath == "" && len(pos) > 0 {
		*oldPath = pos[0]
		pos = pos[1:]
	}
	if *newPath == "" && len(pos) > 0 {
		*newPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 || *oldPath == "" || *newPath == "" {
		return usageErrorf("usage: aotopsy diff <old> <new> [--stages] [--body [--body-limit N]] [--filter <pat>] [--top N] [--out <file>] [-j]")
	}
	if flagWasSet(fs, "body-limit") && !*body {
		return usageErrorf("--body-limit requires --body")
	}
	if *out != "" {
		for _, p := range []string{*oldPath, *newPath} {
			same, err := output.SamePath(p, *out)
			if err != nil {
				return err
			}
			if same {
				return fmt.Errorf("diff: --out must not overwrite input %s", p)
			}
		}
	}

	if *stages || *body || strings.TrimSpace(*filter) != "" {
		srep, err := funcdiff.DiffStaged(*oldPath, *newPath, funcdiff.StagedDiffOptions{
			TopN:        *topN,
			Filter:      *filter,
			IncludeBody: *body,
			BodyLimit:   *bodyLimit,
		})
		if err != nil {
			return err
		}
		// Same contract as the other query commands: a filter that selects
		// nothing is "not found" (exit 3), not an empty success.
		if strings.TrimSpace(*filter) != "" && srep.MatchesTotal == 0 {
			return fmt.Errorf("%w: no matched function pairs for --filter %q", query.ErrNotFound, *filter)
		}
		if *out != "" {
			if err := output.WriteAtomic(*out, 0o644, func(w io.Writer) error {
				return query.WriteJSON(w, srep, true)
			}); err != nil {
				return err
			}
			cli.Errf("wrote staged diff report to %s\n", *out)
			return nil
		}
		if *jsonMode {
			return query.WriteJSON(os.Stdout, srep, isStdoutTTY())
		}
		fmt.Printf("staged diff: matched=%d unmatched_old=%d unmatched_new=%d ambiguous_old=%d ambiguous_new=%d body_diffs=%d\n",
			srep.TotalMatched, srep.UnmatchedOldCount, srep.UnmatchedNewCount, srep.AmbiguousOldCount, srep.AmbiguousNewCount, srep.ModifiedWithDiff)
		if srep.ObfuscatedOld || srep.ObfuscatedNew {
			fmt.Printf("obfuscated: old=%v new=%v (exact_descriptor limited to names the obfuscator cannot produce)\n", srep.ObfuscatedOld, srep.ObfuscatedNew)
		}
		if srep.Truncated {
			fmt.Printf("showing %d of %d pairs (--top)\n", len(srep.Matches), srep.MatchesTotal)
		}
		for _, st := range srep.StagesUsed {
			if c := srep.ByStage[st]; c > 0 {
				fmt.Printf("  stage %-22s %d\n", st, c)
			}
		}
		for _, m := range srep.Matches {
			fmt.Printf("%-14s %-22s (%.2f) %s (%s) -> %s (%s)\n", m.Status, m.Stage, m.Confidence, m.OldName, m.OldVA, m.NewName, m.NewVA)
			if m.UnifiedDiff != "" {
				fmt.Print(m.UnifiedDiff)
			}
		}
		return nil
	}

	rep, err := funcdiff.Diff(*oldPath, *newPath, *topN)
	if err != nil {
		return err
	}
	if *out != "" {
		if err := output.WriteAtomic(*out, 0o644, func(w io.Writer) error {
			return query.WriteJSON(w, rep, true)
		}); err != nil {
			return err
		}
		cli.Errf("wrote diff report to %s\n", *out)
		return nil
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, rep, isStdoutTTY())
	}
	fmt.Printf("old: %s (%s, %s)  resolved=%d/%d\n", *oldPath, rep.OldVersion, rep.OldMachine, rep.OldIdentity.ResolvedFunctions, rep.OldIdentity.FunctionObjects)
	fmt.Printf("new: %s (%s, %s)  resolved=%d/%d\n", *newPath, rep.NewVersion, rep.NewMachine, rep.NewIdentity.ResolvedFunctions, rep.NewIdentity.FunctionObjects)
	fmt.Printf("identity: matched=%d added=%d removed=%d\n", rep.MatchedIdentityTotal, rep.IdentityAddedTotal, rep.IdentityRemovedTotal)
	fmt.Printf("code: equal=%d semantic_equal=%d different=%d indeterminate=%d\n",
		rep.InstructionBytesEqualTotal, rep.SemanticBytesEqualTotal, rep.InstructionBytesDifferentTotal, rep.InstructionBytesIndeterminateTotal)
	return nil
}

// cmdSymbols implements "aotopsy symbols <input> [--format r2|ghidra|ida|json] [--out <file>] [--server <sock>]".
func cmdSymbols(args []string) error {
	fs := flag.NewFlagSet("symbols", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	format := fs.String("format", "r2", "export format: r2, ghidra, ida, or json")
	outPath := fs.String("out", "", "write output to file instead of stdout")
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected positional arguments: %v", pos)
	}
	fmtChoice := strings.ToLower(strings.TrimSpace(*format))
	switch fmtChoice {
	case "r2", "ghidra", "ida", "json":
	default:
		return usageErrorf("symbols: unsupported --format %q (want r2, ghidra, ida, or json)", *format)
	}
	if *jsonMode {
		fmtChoice = "json"
	}
	syms := make([]query.SymbolEntry, 0)
	err := withQueryTarget(*libPath, *serverFlag,
		func(c *query.Client) error { return c.Call("/v1/symbols", nil, &syms) },
		func(e *query.Engine) error { syms = e.Symbols(); return nil },
	)
	if err != nil {
		return err
	}
	if syms == nil {
		syms = make([]query.SymbolEntry, 0)
	}
	if *outPath != "" {
		if *libPath != "" {
			same, err := output.SamePath(*libPath, *outPath)
			if err != nil {
				return err
			}
			if same {
				return fmt.Errorf("symbols: --out must not overwrite input binary")
			}
		}
		return output.WriteAtomic(*outPath, 0o644, func(w io.Writer) error {
			return query.WriteSymbolEntries(fmtChoice, syms, w, false)
		})
	}
	return query.WriteSymbolEntries(fmtChoice, syms, os.Stdout, isStdoutTTY())
}

// cmdBehavior implements "aotopsy behavior <input> [--category <cat>] [--limit N] [--server <sock>] [-j]".
func cmdBehavior(args []string) error {
	fs := flag.NewFlagSet("behavior", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	category := fs.String("category", "", "filter by category (ffi, tls_pinning, platform_channel, crypto, network, storage, process_exec, ...)")
	limit := fs.Int("limit", 0, "max findings to return (0 = all)")
	serverFlag := fs.String("server", "", "Unix socket path of running aotopsy serve daemon (default: $AOTOPSY_SERVER)")
	jsonMode := bindJSONFlags(fs)
	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("limit", *limit); err != nil {
		return err
	}
	pos := fs.Args()
	if *libPath == "" && len(pos) > 0 {
		*libPath = pos[0]
		pos = pos[1:]
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected positional arguments: %v", pos)
	}
	req := query.BehaviorReq{Category: *category, Limit: *limit}
	var res query.BehaviorResult
	err := withQueryTarget(*libPath, *serverFlag,
		func(c *query.Client) error { return c.Call("/v1/behavior", req, &res) },
		func(e *query.Engine) error {
			r, err := e.Behavior(req)
			if r != nil {
				res = *r
			}
			return err
		},
	)
	if err != nil {
		return err
	}
	if *category != "" && len(res.Findings) == 0 {
		return fmt.Errorf("%w: no behavioral findings in category %q", query.ErrNotFound, *category)
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, res, isStdoutTTY())
	}
	fmt.Printf("behavior findings: %d\n", res.Total)
	for _, f := range res.Findings {
		if f.CallerName != "" {
			fmt.Printf("[%-16s] %-12s %-36s (%s) -> %s\n", f.Category, f.CallerVA, f.CallerName, f.LibraryURL, f.Indicator)
		} else {
			fmt.Printf("[%-16s] %s\n", f.Category, f.Indicator)
		}
	}
	return nil
}

// hasJSONFlag scans raw CLI args for -j or --json so main() can emit structured
// JSON errors even when flag parsing itself fails.
func hasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-j" || a == "--json" || a == "-json" || a == "--json=true" || a == "-j=true" {
			return true
		}
	}
	return false
}

func emitStructuredCLIError(err error, code int, jsonMode bool) {
	if jsonMode {
		raw, mErr := json.Marshal(struct {
			Error string `json:"error"`
			Code  int    `json:"code"`
		}{Error: err.Error(), Code: code})
		if mErr == nil {
			_, _ = fmt.Fprintln(os.Stderr, string(raw))
			return
		}
	}
	cli.Errf("error: %s\n", err)
}

func parseNonNegInt(raw string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 0 {
		return -1, fmt.Errorf("expected non-negative integer, got %q", raw)
	}
	return v, nil
}
