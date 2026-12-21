package main

import (
	"flag"
	"fmt"
	"strings"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/strxref"
)

// cmdStrings implements "aotopsy _debug raw-strings" for searching and xref'ing strings in snapshots.
func cmdStrings(args []string) error {
	fs := flag.NewFlagSet("raw-strings", flag.ContinueOnError)
	libapp := fs.String("lib", "", "path to libapp.so")
	abi := bindABIFlag(fs)
	maxSteps := fs.Int("max-steps", 0, "global loop cap")
	which := fs.String("which", "both", "which snapshot: vm, isolate, or both")
	maxLen := fs.Int("max-len", 200, "max display length per string (0 = unlimited)")
	names := fs.Bool("names", false, "extract and display named objects (Function, Class, Library, Script)")
	find := fs.String("find", "", "only show strings containing this substring (case-insensitive)")
	xref := fs.Bool("xref", false, "for each string matched by --find, also show which function(s) reference its object-pool slot")
	xrefMaxScan := fs.Int("xref-max-scan", 0, fmt.Sprintf("cap how many functions --xref scans (0 = safe default %d)", strxref.DefaultMaxScan))
	xrefMaxRefs := fs.Int("xref-max-refs", 0, fmt.Sprintf("cap retained --xref matches (0 = safe default %d)", strxref.DefaultMaxRefs))
	xrefUnbounded := fs.Bool("xref-unbounded", false, "allow --xref to scan an unbounded number of functions (retained matches remain capped)")

	if err := parseNoPositionals(fs, args); err != nil {
		return err
	}
	for _, check := range []struct {
		name  string
		value int
	}{
		{"max-steps", *maxSteps},
		{"max-len", *maxLen},
		{"xref-max-scan", *xrefMaxScan},
		{"xref-max-refs", *xrefMaxRefs},
	} {
		if err := requireNonNegativeFlag(check.name, check.value); err != nil {
			return err
		}
	}
	if *libapp == "" {
		return usageErrorf("--lib is required")
	}
	if *which != "vm" && *which != "isolate" && *which != "both" {
		return usageErrorf("invalid --which %q (want vm, isolate, or both)", *which)
	}
	if *xref && *find == "" {
		return usageErrorf("--xref requires --find")
	}
	if *xref && flagWasSet(fs, "max-steps") && *maxSteps > 0 {
		return usageErrorf("--max-steps cannot be combined with --xref (xref requires a complete strict snapshot parse)")
	}

	type parsedTarget struct {
		name   string
		result *cluster.Result
	}
	var (
		parsed  []parsedTarget
		info    *snapshot.Info
		xrefCtx *analysis.AnalysisContext
	)

	if *xref {
		ctx, err := analysis.LoadContextWith(*libapp, abi.openOptions())
		if err != nil {
			return fmt.Errorf("--xref: load context: %w", err)
		}
		defer func() { _ = ctx.Close() }()
		xrefCtx = ctx
		info = ctx.Info
		if info.Version != nil && info.Version.DartVersion != "" {
			cli.Errf("Dart SDK version: %s\n", info.Version.DartVersion)
		}
		if info.UnifiedSnapshot {
			if *which == "vm" {
				return fmt.Errorf("--which vm is unavailable: this Dart version has a unified snapshot")
			}
			parsed = append(parsed, parsedTarget{name: "Unified", result: ctx.Result})
		} else {
			if *names && flagWasSet(fs, "which") && *which != "both" {
				return fmt.Errorf("--names requires --which both on legacy split snapshots because owner/name resolution spans VM and isolate snapshots")
			}
			switch {
			case *names || *which == "both":
				if ctx.VMResult != nil {
					parsed = append(parsed, parsedTarget{name: "VM", result: ctx.VMResult})
				}
				parsed = append(parsed, parsedTarget{name: "Isolate", result: ctx.Result})
			case *which == "vm":
				if ctx.VMResult != nil {
					parsed = append(parsed, parsedTarget{name: "VM", result: ctx.VMResult})
				}
			case *which == "isolate":
				parsed = append(parsed, parsedTarget{name: "Isolate", result: ctx.Result})
			}
		}
	} else {
		opts := dartfmt.Options{
			Mode:     dartfmt.ModeBestEffort,
			MaxSteps: *maxSteps,
		}

		ef, rawInfo, err := analysis.LoadSnapshotRawWith(*libapp, abi.openOptions(), opts)
		if err != nil {
			return err
		}
		defer func() { _ = ef.Close() }()
		info = rawInfo

		if info.Version == nil {
			return fmt.Errorf("HALT_UNKNOWN_VERSION: snapshot hash %s has no verified parser profile", info.SnapshotHash())
		}
		if info.Version != nil && info.Version.DartVersion != "" {
			cli.Errf("Dart SDK version: %s\n", info.Version.DartVersion)
		}
		if !info.Version.Supported {
			return fmt.Errorf("HALT_UNSUPPORTED_VERSION: Dart %s (hash %s)", info.Version.DartVersion, info.SnapshotHash())
		}

		type target struct {
			name         string
			data         []byte
			snapshotSize int64
		}
		var targets []target
		if info.UnifiedSnapshot {
			if *which == "vm" {
				return fmt.Errorf("--which vm is unavailable: this Dart version has a unified snapshot")
			}
			h := info.PrimaryHeader()
			if h == nil {
				return fmt.Errorf("unified snapshot has no parsed header")
			}
			targets = []target{{"Unified", info.IsolateData.Data, h.TotalSize}}
		} else {
			if *names && flagWasSet(fs, "which") && *which != "both" {
				return fmt.Errorf("--names requires --which both on legacy split snapshots because owner/name resolution spans VM and isolate snapshots")
			}
			if info.VmHeader == nil || info.IsolateHeader == nil {
				return fmt.Errorf("legacy snapshot is missing VM or isolate header")
			}
			switch {
			case *names:
				targets = []target{
					{"VM", info.VmData.Data, info.VmHeader.TotalSize},
					{"Isolate", info.IsolateData.Data, info.IsolateHeader.TotalSize},
				}
			case *which == "vm":
				targets = []target{{"VM", info.VmData.Data, info.VmHeader.TotalSize}}
			case *which == "isolate":
				targets = []target{{"Isolate", info.IsolateData.Data, info.IsolateHeader.TotalSize}}
			case *which == "both":
				targets = []target{
					{"VM", info.VmData.Data, info.VmHeader.TotalSize},
					{"Isolate", info.IsolateData.Data, info.IsolateHeader.TotalSize},
				}
			}
		}

		for _, t := range targets {
			if len(t.data) < 64 {
				return fmt.Errorf("%s: data too short (%d bytes)", t.name, len(t.data))
			}

			clusterStart, err := snapshot.FindClusterDataStart(t.data)
			if err != nil {
				return fmt.Errorf("%s cluster start: %w", t.name, err)
			}

			isVM := t.name == "VM"
			result, err := cluster.ScanClusters(t.data, clusterStart, info.Version, isVM, opts)
			if err != nil {
				return fmt.Errorf("%s scan: %w", t.name, err)
			}

			if err := cluster.ReadFill(t.data, result, info.Version, isVM, t.snapshotSize, opts); err != nil {
				return fmt.Errorf("%s fill: %w", t.name, err)
			}

			parsed = append(parsed, parsedTarget{name: t.name, result: result})
		}
	}

	refToStr := make(map[int]string)
	if *names {
		for _, pt := range parsed {
			for _, ps := range pt.result.Strings {
				refToStr[ps.RefID] = ps.Value
			}
		}
		refToNamed := make(map[int]*cluster.NamedObject)
		for _, pt := range parsed {
			for i := range pt.result.Named {
				no := &pt.result.Named[i]
				refToNamed[no.RefID] = no
			}
		}
		for _, pt := range parsed {
			for i := range pt.result.Named {
				no := &pt.result.Named[i]
				if no.OwnerRefID >= 0 {
					if owner, ok := refToNamed[no.OwnerRefID]; ok && owner.NameRefID >= 0 {
						if _, ok := refToStr[no.OwnerRefID]; !ok {
							if ownerName, ok := refToStr[owner.NameRefID]; ok {
								refToStr[no.OwnerRefID] = ownerName
							}
						}
					}
				}
			}
		}
	}

	var matchedRefIDs []int
	findLower := strings.ToLower(*find)

	ct := info.Version.CIDs
	for _, pt := range parsed {
		shown := 0
		for _, ps := range pt.result.Strings {
			if *find != "" && !strings.Contains(strings.ToLower(ps.Value), findLower) {
				continue
			}
			shown++
		}
		if *find != "" {
			fmt.Printf("%s Strings (%d matching %q of %d total):\n", pt.name, shown, *find, len(pt.result.Strings))
		} else {
			fmt.Printf("%s Strings (%d):\n", pt.name, len(pt.result.Strings))
		}
		for _, ps := range pt.result.Strings {
			if *find != "" && !strings.Contains(strings.ToLower(ps.Value), findLower) {
				continue
			}
			if pt.name == "VM" && xrefCtx != nil && xrefCtx.Pool != nil {
				if ps.RefID < xrefCtx.Pool.BaseObjLimit {
					if _, shadowed := xrefCtx.Pool.RefToStr[ps.RefID]; !shadowed {
						matchedRefIDs = append(matchedRefIDs, ps.RefID)
					}
				}
			} else {
				matchedRefIDs = append(matchedRefIDs, ps.RefID)
			}
			display := ps.Value
			display = strings.ReplaceAll(display, "\n", "\\n")
			display = strings.ReplaceAll(display, "\r", "\\r")
			display = strings.ReplaceAll(display, "\t", "\\t")

			truncated := false
			if *maxLen > 0 && len(display) > *maxLen {
				display = display[:*maxLen]
				truncated = true
			}

			enc := "1b"
			if !ps.IsOneByte {
				enc = "2b"
			}

			suffix := ""
			if truncated {
				suffix = "..."
			}
			fmt.Printf("  [ref=%d] (%s) %q%s\n", ps.RefID, enc, display, suffix)
		}

		if *names && len(pt.result.Named) > 0 {
			fmt.Printf("\n%s Named Objects (%d):\n", pt.name, len(pt.result.Named))
			for _, no := range pt.result.Named {
				name := refToStr[no.NameRefID]
				if name == "" {
					name = fmt.Sprintf("<ref:%d>", no.NameRefID)
				}
				cidName := cluster.CidNameV(no.CID, ct)
				if cidName == "" {
					cidName = fmt.Sprintf("CID_%d", no.CID)
				}

				owner := ""
				if no.OwnerRefID >= 0 {
					if ownerName, ok := refToStr[no.OwnerRefID]; ok {
						owner = fmt.Sprintf(" owner=%q", ownerName)
					} else {
						owner = fmt.Sprintf(" owner=<ref:%d>", no.OwnerRefID)
					}
				}

				display := name
				if *maxLen > 0 && len(display) > *maxLen {
					display = display[:*maxLen] + "..."
				}
				fmt.Printf("  [ref=%d] %-20s %q%s\n", no.RefID, cidName, display, owner)
			}
		}
	}

	if *xref {
		if len(matchedRefIDs) == 0 {
			cli.Errf("\n--xref: no strings matched %q, nothing to cross-reference\n", *find)
			return nil
		}
		cli.Errf("\n--xref: cross-referencing %d matched string ref(s) against every function's object-pool references...\n", len(matchedRefIDs))

		ctx := xrefCtx

		refSet := make(map[int]bool, len(matchedRefIDs))
		for _, r := range matchedRefIDs {
			if provenPoolStringRef(ctx.Pool, r) {
				refSet[r] = true
			}
		}
		if len(refSet) == 0 {
			cli.Errf("--xref: matched text has no CID-proven String object in the app/VM pool; refusing numeric RefID collision\n")
			return nil
		}
		poolIndices := ctx.PoolIndicesForRefIDs(refSet)
		if len(poolIndices) == 0 {
			cli.Errf("--xref: matched string(s) aren't referenced by any object-pool slot in the app isolate (may only appear in the VM-isolate table, which functions can't directly index into the same way)\n")
			return nil
		}

		res, err := strxref.FindPoolReferences(ctx, poolIndices, strxref.Options{
			MaxScan:        *xrefMaxScan,
			AllowUnbounded: *xrefUnbounded,
			MaxRefs:        *xrefMaxRefs,
		})
		if err != nil {
			return fmt.Errorf("--xref: %w", err)
		}
		status := "complete"
		if !res.Complete() {
			status = "INCOMPLETE"
		}
		cli.Errf("--xref: attempted %d function(s), scanned %d, found %d reference(s), status=%s\n\n", res.Attempted, res.Scanned, len(res.References), status)
		for _, r := range res.References {
			fmt.Printf("  used in: %s @ 0x%x (pool reference @ 0x%x, pool[%d])\n", r.FuncName, r.FuncVA, r.InstrAddr, r.PoolIndex)
		}
		if res.ScanLimitReached {
			return fmt.Errorf("--xref: incomplete result: function scan cap reached; raise --xref-max-scan or use --xref-unbounded")
		}
		if res.ReferenceLimitReached {
			return fmt.Errorf("--xref: incomplete result: reference cap reached; raise --xref-max-refs")
		}
	}

	return nil
}

func provenPoolStringRef(pl *naming.PoolLookups, ref int) bool {
	if pl == nil || pl.CT == nil {
		return false
	}
	isStringCID := func(cid int) bool {
		return (pl.CT.OneByteString != 0 && cid == pl.CT.OneByteString) ||
			(pl.CT.TwoByteString != 0 && cid == pl.CT.TwoByteString) ||
			(pl.CT.String != 0 && cid == pl.CT.String)
	}
	if cid, ok := pl.CIDForRef(ref); ok {
		return isStringCID(cid)
	}
	return false
}
