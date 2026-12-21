package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"path/filepath"

	"aotopsy/internal/cli"
	"aotopsy/internal/funcdiff"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/output"
	"aotopsy/internal/symbolmap"
)

// cmdSymbolMap implements "aotopsy _debug symbolmap": resolves stripped binary direct call targets against unstripped build.
func cmdSymbolMap(args []string) error {
	fs := flag.NewFlagSet("symbolmap", flag.ContinueOnError)
	strippedPath := fs.String("stripped", "", "path to the stripped libapp.so")
	unstrippedPath := fs.String("unstripped", "", "path to an unstripped/debug build of the SAME libapp.so")
	outDir := fs.String("out", "", "output directory for symbolmap artifacts (default: stdout summary only)")
	nearestMaxDistance := fs.Uint64("nearest-max-distance", 64, "max byte distance for a nearest FUNC/IFUNC match within its proven executable extent (0 disables nearest matching)")
	includeBranches := fs.Bool("include-branches", false, "also scan unconditional direct branches/jumps, not just calls")
	importSymbols := fs.Bool("import-symbols", false, "import the full executable symbol table from the verified unstripped twin")
	if err := parseNoPositionals(fs, args); err != nil {
		return err
	}
	if *strippedPath == "" || *unstrippedPath == "" {
		return fmt.Errorf("--stripped and --unstripped are required")
	}
	if *outDir != "" {
		for _, input := range []struct {
			label string
			path  string
		}{{"stripped", *strippedPath}, {"unstripped", *unstrippedPath}} {
			contains, err := output.ContainsPath(*outDir, input.path)
			if err != nil {
				return fmt.Errorf("symbolmap: compare output/%s input paths: %w", input.label, err)
			}
			if contains {
				return fmt.Errorf("symbolmap output directory must not contain the %s input binary", input.label)
			}
		}
	}

	rep, err := symbolmap.Compare(*strippedPath, *unstrippedPath, symbolmap.Options{
		NearestMaxDistance: *nearestMaxDistance,
		IncludeBranches:    *includeBranches,
		ImportSymbols:      *importSymbols,
	})
	if err != nil {
		return err
	}

	cli.Errf("machine=%s build_id_match=%v build_id=%s exec_layout_match=%v exec_bytes_match=%v unstripped_symbols=%d\n",
		rep.Machine, rep.BuildIDMatch, rep.StrippedBuildID, rep.ExecLayoutMatch, rep.ExecBytesMatch, rep.UnstrippedSymCnt)
	cli.Errf("sites: %d (exact=%d nearest=%d unresolved=%d indirect=%d), unique direct targets=%d\n",
		len(rep.CallSites), rep.ExactCount, rep.NearestCount, rep.UnresolvedCount, rep.IndirectCount, len(rep.Targets))
	for _, n := range rep.Notes {
		cli.Errf("note: %s\n", n)
	}

	if *outDir == "" {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return fmt.Errorf("symbolmap: marshal: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	if err := symbolmap.WriteArtifacts(*outDir, rep); err != nil {
		return err
	}
	cli.Errf("wrote symbolmap artifacts under %s\n", filepath.Join(*outDir, "symbolmap"))
	return nil
}

// cmdFuncDiff implements "aotopsy _debug funcdiff": compares source-identity-
// shaped Function descriptors and, separately, raw instruction bytes.
func cmdFuncDiff(args []string) error {
	fs := flag.NewFlagSet("funcdiff", flag.ContinueOnError)
	oldPath := fs.String("old", "", "path to the OLD build's libapp.so")
	newPath := fs.String("new", "", "path to the NEW build's libapp.so")
	topN := fs.Int("top", 200, "max identity-added/removed and instruction-byte different/indeterminate entries to report each (0 = unlimited)")
	out := fs.String("out", "", "write JSON report to this path (default: stdout)")
	abi := bindABIFlag(fs)
	if err := parseNoPositionals(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("top", *topN); err != nil {
		return err
	}
	if *oldPath == "" || *newPath == "" {
		return fmt.Errorf("--old and --new are required")
	}
	if *out != "" {
		for _, input := range []struct {
			label string
			path  string
		}{{"old", *oldPath}, {"new", *newPath}} {
			same, err := output.SamePath(input.path, *out)
			if err != nil {
				return fmt.Errorf("funcdiff: compare %s input/output paths: %w", input.label, err)
			}
			if same {
				return fmt.Errorf("funcdiff output must not replace the %s input binary", input.label)
			}
		}
	}

	rep, err := funcdiff.DiffWith(*oldPath, *newPath, *topN, abi.openOptions())
	if err != nil {
		return err
	}

	cli.Errf("old: resolved=%d/%d descriptors=%d collisions=%d (%s, %s)\nnew: resolved=%d/%d descriptors=%d collisions=%d (%s, %s)\n",
		rep.OldIdentity.ResolvedFunctions, rep.OldIdentity.FunctionObjects, rep.OldIdentity.DescriptorBuckets, rep.OldIdentity.CollisionBuckets, rep.OldVersion, rep.OldMachine,
		rep.NewIdentity.ResolvedFunctions, rep.NewIdentity.FunctionObjects, rep.NewIdentity.DescriptorBuckets, rep.NewIdentity.CollisionBuckets, rep.NewVersion, rep.NewMachine)
	cli.Errf("identity: matched=%d added=%d removed=%d\ninstruction bytes: equal=%d semantic_equal=%d different=%d indeterminate=%d\n",
		rep.MatchedIdentityTotal, rep.IdentityAddedTotal, rep.IdentityRemovedTotal,
		rep.InstructionBytesEqualTotal, rep.SemanticBytesEqualTotal, rep.InstructionBytesDifferentTotal, rep.InstructionBytesIndeterminateTotal)
	if !rep.InstructionBytesComparable {
		cli.Errf("instruction-byte comparison disabled: %s\n", rep.InstructionBytesIncomparableReason)
	}
	cli.Errf("note: instruction-byte differences are not proof of Dart source-semantic changes; pool/layout/relocation/codegen drift can change bytes\n")

	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fmt.Errorf("funcdiff: marshal: %w", err)
	}
	if *out == "" {
		fmt.Println(string(data))
		return nil
	}
	if err := jsonutil.WriteJSONFile(*out, rep); err != nil {
		return fmt.Errorf("funcdiff: write %s: %w", *out, err)
	}
	cli.Errf("wrote %s\n", *out)
	return nil
}
