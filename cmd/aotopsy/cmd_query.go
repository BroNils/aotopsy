package main

import (
	"errors"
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

// requireMatches is the single rule behind exit code 3 for query commands: a
// query that carries an explicit filter and yields no rows is "not found",
// while an unfiltered empty result is a valid empty answer.
func requireMatches(filtered bool, n int, format string, args ...any) error {
	if filtered && n == 0 {
		return fmt.Errorf("%w: %s", query.ErrNotFound, fmt.Sprintf(format, args...))
	}
	return nil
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
// back automatically to opening inputPath locally. A daemon that turns out to
// be unusable after the digest matched (the channel broke, or the answer was
// over its size limit) also falls back, since the same query works locally.
func withQueryTarget(inputPath, serverFlag string, abi *abiFlag, rpcFn func(*query.Client) error, localFn func(*query.Engine) error) error {
	sock := resolveServerSocket(serverFlag)
	if sock != "" {
		c := query.NewUnixClient(sock)
		if inputPath == "" {
			meta, err := c.Meta()
			if err != nil {
				return fmt.Errorf("connect to daemon %s: %w", sock, err)
			}
			// No input to compare against: say which binary answered.
			cli.Errf("note: answered by daemon %s serving %s (sha256 %s)\n", sock, meta.InputPath, meta.SHA256)
			return rpcFn(c)
		}
		if c.MatchesInputWith(inputPath, abi.openOptions()) {
			err := rpcFn(c)
			var transport *query.TransportError
			if !errors.As(err, &transport) {
				return err
			}
			cli.Errf("warning: %v; running locally\n", err)
		}
	}
	if inputPath == "" {
		return usageErrorf("input binary/container path is required (or pass a reachable --server / AOTOPSY_SERVER)")
	}
	eng, err := query.OpenEngineWith(inputPath, abi.openOptions())
	if err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()
	reportContainer(eng.Ctx.Container)
	return localFn(eng)
}

// cmdServe implements "aotopsy serve <input> --socket <path> [--idle 15m]".
func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/APK/AAB/IPA/XAPK/dir (or first positional arg)")
	socketPath := fs.String("socket", "", "Unix domain socket path inside a private 0700 directory")
	idle := fs.Duration("idle", query.DefaultIdleTimeout, "auto-shutdown after inactivity duration (e.g. 15m)")
	abi := bindABIFlag(fs)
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
	markSelfShutdown()
	return interruptedExit(query.ServeUnix(interruptContext(), query.ServeOptions{
		InputPath:   *libPath,
		OpenInput:   abi.openOptions(),
		SocketPath:  *socketPath,
		IdleTimeout: *idle,
		Log:         os.Stderr,
	}))
}

// cmdClasses implements "aotopsy classes <input> [--filter <pat>] [--app-only] [--limit N] [-j]".
func cmdClasses(args []string) error {
	fs := flag.NewFlagSet("classes", flag.ContinueOnError)
	libPath := fs.String("lib", "", "path to binary/container (or first positional arg)")
	filter := fs.String("filter", "", "case-insensitive substring filter on class name or library URI")
	appOnly := fs.Bool("app-only", false, "only show app-origin classes (exclude dart:* and Flutter SDK)")
	limit := fs.Int("limit", 0, "max classes to return (0 = all)")
	abi := bindABIFlag(fs)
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
	err := withQueryTarget(*libPath, *serverFlag, abi,
		func(c *query.Client) error { return c.Call("/v1/classes", req, &out) },
		func(e *query.Engine) error { out = e.Classes(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]query.ClassSummary, 0)
	}
	if err := requireMatches(*filter != "" || *appOnly, len(out), "no classes matched the filter"); err != nil {
		return err
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, out, isStdoutTTY())
	}
	for _, c := range out {
		fmt.Printf("cid=%-5d size=%-4d %-4s %-40s %s (%d fields)\n",
			c.ClassID, c.InstanceSize, c.Origin, cli.SafeLine(c.Name), cli.SafeLine(c.Library), len(c.Fields))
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
	abi := bindABIFlag(fs)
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
	err := withQueryTarget(*libPath, *serverFlag, abi,
		func(c *query.Client) error { return c.Call("/v1/functions", req, &out) },
		func(e *query.Engine) error { out = e.Functions(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]query.FunctionSummary, 0)
	}
	if err := requireMatches(*filter != "" || *classFilter != "" || *origin != "", len(out), "no functions matched the filter"); err != nil {
		return err
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, out, isStdoutTTY())
	}
	for _, fn := range out {
		line := fmt.Sprintf("%-12s size=%-5d %-4s %s", fn.VA, fn.Size, fn.Origin, cli.SafeLine(fn.Name))
		if len(fn.Aliases) > 1 {
			line += fmt.Sprintf(" [+%d aliases]", len(fn.Aliases)-1)
		}
		if *withGraph {
			line += fmt.Sprintf(" (callers=%d callees=%d virtual_callers=%d virtual_callees=%d)",
				len(fn.Callers), len(fn.Callees), len(fn.VirtualCallers), len(fn.VirtualCallees))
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
	abi := bindABIFlag(fs)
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
	err := withQueryTarget(*libPath, *serverFlag, abi,
		func(c *query.Client) error { return c.Call("/v1/strings", req, &out) },
		func(e *query.Engine) error { out = e.Strings(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]query.StringSummary, 0)
	}
	if err := requireMatches(*filter != "", len(out), "no strings matched the filter"); err != nil {
		return err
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
	abi := bindABIFlag(fs)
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
	err := withQueryTarget(*libPath, *serverFlag, abi,
		func(c *query.Client) error { return c.Call("/v1/constants", req, &out) },
		func(e *query.Engine) error { out = e.Constants(req); return nil },
	)
	if err != nil {
		return err
	}
	if out == nil {
		out = make([]naming.DecodedConstant, 0)
	}
	if err := requireMatches(*poolIdx >= 0 || *refID >= 0 || *kind != "" || *filter != "", len(out), "no constants matched the filter"); err != nil {
		return err
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, out, isStdoutTTY())
	}
	for _, c := range out {
		fmt.Printf("ref=%-6d pp=%-5d %-15s %-24s %s\n", c.RefID, c.PoolIndex, c.Kind, cli.SafeLine(c.TypeName), cli.SafeLine(c.Preview))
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
	abi := bindABIFlag(fs)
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
	err := withQueryTarget(*libPath, *serverFlag, abi,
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
		// stdout is pure DOT; caveats go to stderr.
		if res.Ambiguous {
			cli.Errf("warning: %q matched %d functions; the graph is for %s (%s)\n", res.Pattern, res.CandidateCount, res.TargetName, res.TargetVA)
		}
		if res.Truncated {
			cli.Errf("warning: the graph hit its edge cap; edges are missing\n")
		}
		return nil
	}
	switch res.Kind {
	case "string", "pool":
		for _, r := range res.PoolRefs {
			fmt.Printf("0x%x  %s (0x%x)  PP[%d]\n", r.InstrAddr, cli.SafeLine(r.FuncName), r.FuncVA, r.PoolIndex)
		}
		if res.Truncated {
			cli.Errf("warning: reference scan hit its cap; more references may exist (raise --limit)\n")
		}
	case "function":
		if res.Ambiguous {
			fmt.Printf("ambiguous: %q matched %d functions; showing the lowest VA (pass one of these VAs to choose):\n", cli.SafeLine(res.Pattern), res.CandidateCount)
			for _, c := range res.Candidates {
				fmt.Printf("  %s  %s\n", c.VA, cli.SafeLine(c.Name))
			}
			if res.CandidateCount > len(res.Candidates) {
				fmt.Printf("  ... and %d more\n", res.CandidateCount-len(res.Candidates))
			}
		}
		fmt.Printf("target: %s @ %s\n", cli.SafeLine(res.TargetName), res.TargetVA)
		printEdgeList("callers", "<-", res.Callers)
		printEdgeList("callees", "->", res.Callees)
		printEdgeList("virtual callers (inferred indirect calls)", "<-", res.VirtualCallers)
		printEdgeList("virtual callees (inferred indirect calls)", "->", res.VirtualCallees)
		if res.VirtualNote != "" {
			fmt.Printf("note: %s\n", cli.SafeLine(res.VirtualNote))
		}
		if len(res.GraphEdges) > 0 {
			fmt.Printf("graph edges (%d):\n", len(res.GraphEdges))
			for _, ed := range res.GraphEdges {
				mark := ""
				if ed.Virtual {
					mark = "  (virtual)"
				}
				fmt.Printf("  %s -> %s%s\n", cli.SafeLine(ed.From), cli.SafeLine(ed.To), mark)
			}
		}
		if res.Truncated {
			fmt.Println("truncated: the graph hit its edge cap; edges are missing")
		}
	}
	return nil
}

func printEdgeList(label, arrow string, names []string) {
	fmt.Printf("%s (%d):\n", label, len(names))
	for _, n := range names {
		fmt.Printf("  %s %s\n", arrow, cli.SafeLine(n))
	}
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
	abi := bindABIFlag(fs)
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
			OpenInput:   abi.openOptions(),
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

	rep, err := funcdiff.DiffWith(*oldPath, *newPath, *topN, abi.openOptions())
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
	if rep.ObfuscatedOld || rep.ObfuscatedNew {
		fmt.Printf("obfuscated: old=%v new=%v; obfuscator-shaped names not compared: old=%d new=%d (use --stages to pair them by code)\n",
			rep.ObfuscatedOld, rep.ObfuscatedNew, rep.IdentityUnprovenOldTotal, rep.IdentityUnprovenNewTotal)
	}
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
	abi := bindABIFlag(fs)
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
	err := withQueryTarget(*libPath, *serverFlag, abi,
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
	abi := bindABIFlag(fs)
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
	if *category != "" && !query.KnownBehaviorCategory(*category) {
		return usageErrorf("behavior: unknown --category %q (e.g. ffi, tls_pinning, platform_channel, process_exec, crypto, network, storage, url, location)", *category)
	}
	req := query.BehaviorReq{Category: *category, Limit: *limit}
	var res query.BehaviorResult
	err := withQueryTarget(*libPath, *serverFlag, abi,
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
	if err := requireMatches(*category != "", len(res.Findings), "no behavioral findings in category %q", *category); err != nil {
		return err
	}
	if *jsonMode {
		return query.WriteJSON(os.Stdout, res, isStdoutTTY())
	}
	fmt.Printf("behavior findings: %d\n", res.Total)
	for _, f := range res.Findings {
		indicator := cli.SafeLine(f.Indicator)
		switch {
		case f.CallerName != "":
			virtual := ""
			if f.CallerVirtual {
				virtual = " (virtual)"
			}
			fmt.Printf("[%-16s] %-12s %-36s (%s)%s -> %s\n", f.Category, f.CallerVA, cli.SafeLine(f.CallerName), cli.SafeLine(f.LibraryURL), virtual, indicator)
		case f.FunctionVA != "":
			fmt.Printf("[%-16s] %-12s no caller found -> %s (%s)\n", f.Category, f.FunctionVA, indicator, cli.SafeLine(f.LibraryURL))
		default:
			fmt.Printf("[%-16s] %s\n", f.Category, indicator)
		}
	}
	return nil
}

// hasJSONFlag scans raw CLI args for the json flag so main() can emit
// structured JSON errors even when flag parsing itself fails. It accepts every
// spelling the flag package does for a bool: -j, --json, -json and the =value
// forms (--json=1, -j=true; a value that parses false switches it off).
func hasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if name != "j" && name != "json" {
			continue
		}
		if !hasVal {
			return true
		}
		if on, err := strconv.ParseBool(val); err == nil && on {
			return true
		}
	}
	return false
}

func emitStructuredCLIError(err error, code int, jsonMode bool) {
	if jsonMode {
		var sb strings.Builder
		if wErr := query.WriteJSON(&sb, struct {
			Error string `json:"error"`
			Code  int    `json:"code"`
		}{Error: err.Error(), Code: code}, false); wErr == nil {
			_, _ = fmt.Fprint(os.Stderr, sb.String())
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
