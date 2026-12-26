package analysis

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/disasm"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/naming"
	"aotopsy/internal/output"
	"aotopsy/internal/render"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/strutil"
	"aotopsy/internal/thraudit"
	"aotopsy/internal/vmtables"
)

// RunDisasmStageARM32 is the Android ARM32 (armeabi-v7a) disassembly stage:
// same artifact contract as ARM64/x86_64 (functions.jsonl, call_edges.jsonl,
// string_refs.jsonl, index.jsonl, unresolved_thr.jsonl, asm/*.txt, asm/*.bin,
// and with --graph, cfg/*.dot + callgraph.dot), decoding A32 instructions in
// bounded parallel chunks and draining JSONL streams in deterministic order.
func RunDisasmStageARM32(
	opts *Opts,
	pl *naming.PoolLookups,
	poolDisplay map[int]string,
	clResult *cluster.Result,
	ranges []cluster.CodeRange,
	code []byte,
	codeOff uint64,
	codeVA uint64,
	info *snapshot.Info,
	table *cluster.InstructionsTable,
	fmtOpts dartfmt.Options,
	elfFuncSyms map[uint64]string,
) (*DisasmResult, error) {
	codeImage := NewCodeImage(code, codeVA, codeOff, pl, elfFuncSyms)
	symbolSet, err := BuildSymbolNames(ranges, codeImage.CodeImage, false, pl, clResult, info, table,
		fmtOpts, info.IsolateData.Data)
	if err != nil {
		return nil, err
	}
	symbols := symbolSet.Names
	lookup := disasm.PlaceholderLookup(symbols)
	var thrFields map[int]string
	if target, ok := vmtables.TargetProfileFromVersion(info.Version, false); ok {
		thrFields = vmtables.THRFields(target)
	}

	opts.stagef("disasm", "%s%d%s functions (arm32), pool %s%d%s entries (%d resolved)",
		cli.Gold, len(ranges), cli.Reset, cli.Gold, len(clResult.Pool), cli.Reset, len(poolDisplay))

	asmDir := filepath.Join(opts.OutDir, "asm")
	if err := os.MkdirAll(asmDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir asm: %w", err)
	}
	cfgDir := filepath.Join(opts.OutDir, "cfg")
	if opts.Graph {
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			return nil, fmt.Errorf("mkdir cfg: %w", err)
		}
	}

	// Switch jump tables (IndirectGotoInstr offsets_) by pool index, for
	// wiring case edges into cfg/*.dot. Read-only once the workers start.
	jumpTables := make(map[int][]byte)
	if opts.Graph {
		for _, pe := range clResult.Pool {
			if pe.Kind != cluster.PoolTagged {
				continue
			}
			if t, ok := clResult.Int32Arrays[pe.RefID]; ok {
				jumpTables[pe.Index] = t
			}
		}
	}

	n := len(ranges)
	if opts.Limit > 0 && opts.Limit < n {
		n = opts.Limit
	}

	indexWriter, err := jsonutil.NewJSONLWriterUnder[strutil.DisasmIndexEntry](opts.OutDir, "index.jsonl")
	if err != nil {
		return nil, fmt.Errorf("create index.jsonl: %w", err)
	}
	defer func() { _ = indexWriter.Abort() }()

	funcsWriter, err := jsonutil.NewJSONLWriterUnder[disasm.FuncRecord](opts.OutDir, "functions.jsonl")
	if err != nil {
		return nil, fmt.Errorf("create functions.jsonl: %w", err)
	}
	defer func() { _ = funcsWriter.Abort() }()

	edgesWriter, err := jsonutil.NewJSONLWriterUnder[disasm.CallEdgeRecord](opts.OutDir, "call_edges.jsonl")
	if err != nil {
		return nil, fmt.Errorf("create call_edges.jsonl: %w", err)
	}
	defer func() { _ = edgesWriter.Abort() }()

	unresTHRWriter, err := jsonutil.NewJSONLWriterUnder[disasm.UnresolvedTHRRecord](opts.OutDir, "unresolved_thr.jsonl")
	if err != nil {
		return nil, fmt.Errorf("create unresolved_thr.jsonl: %w", err)
	}
	defer func() { _ = unresTHRWriter.Abort() }()

	stringRefsWriter, err := jsonutil.NewJSONLWriterUnder[disasm.StringRefRecord](opts.OutDir, "string_refs.jsonl")
	if err != nil {
		return nil, fmt.Errorf("create string_refs.jsonl: %w", err)
	}
	defer func() { _ = stringRefsWriter.Abort() }()

	dr := &DisasmResult{FuncNames: make(map[funcKey]string, n)}
	var funcRecs []disasm.FuncRecord
	var edgeRecs []disasm.CallEdgeRecord

	var artifactMu sync.Mutex
	writtenArtifacts := make(map[string]struct{})
	claimArtifact := func(name string) bool {
		artifactMu.Lock()
		defer artifactMu.Unlock()
		if _, exists := writtenArtifacts[name]; exists {
			return false
		}
		writtenArtifacts[name] = struct{}{}
		return true
	}

	workers := runtime.NumCPU()
	if workers > 4 {
		workers = 4
	}
	if workers < 1 {
		workers = 1
	}
	const chunkPerWorker = 8
	chunkSize := workers * chunkPerWorker

	type funcOutput struct {
		skip       bool
		key        funcKey
		filename   string
		entry      strutil.DisasmIndexEntry
		funcRec    disasm.FuncRecord
		name       string
		edgeRecs   []disasm.CallEdgeRecord
		stringRefs []disasm.StringRefRecord
		thrRecs    []disasm.UnresolvedTHRRecord
		cfgDot     string
		cfgPath    string
		err        error
	}

	compute := func(r *cluster.CodeRange, out *funcOutput) {
		fs, ok := codeImage.Slice(*r)
		if !ok {
			out.skip = true
			return
		}
		funcCode := fs.Code
		funcVA := fs.VA

		name, funcName, ownerName := disasmFuncNames(pl, symbols, elfFuncSyms, r, funcVA)
		out.name = name
		out.key = funcKeyOf(*r)

		scan := disasm.ScanARM32Function(funcCode, funcVA, name, lookup, poolDisplay, thrFields)

		relName := naming.FuncRelPath(ownerName, funcName, r.PCOffset)
		out.filename = relName
		if claimArtifact(relName) {
			if err := writeARM32ASMDecoded(opts.OutDir, relName, scan.Insts, thrFields); err != nil {
				out.err = fmt.Errorf("write asm %s: %w", name, err)
				return
			}
			if err := output.WriteBin(opts.OutDir, relName, funcCode); err != nil {
				out.err = fmt.Errorf("write bin %s: %w", name, err)
				return
			}
		}

		out.entry = strutil.DisasmIndexEntry{
			Name:      funcName,
			OwnerName: ownerName,
			RefID:     r.RefID,
			OwnerRef:  r.OwnerRef,
			PCOffset:  r.PCOffset,
			Size:      r.Size,
			File:      filepath.ToSlash(filepath.Join("asm", relName+".txt")),
		}

		var paramCount int
		if r.RefID >= 0 {
			paramCount = pl.CodeNames[r.RefID].ParamCount
		}
		out.funcRec = disasm.FuncRecord{
			PC: fmt.Sprintf("0x%x", funcVA), PCOffset: r.PCOffset, RefID: r.RefID, Size: int(r.Size),
			Name: name, Owner: ownerName, ParamCount: paramCount,
		}

		for _, e := range scan.Edges {
			rec := disasm.CallEdgeRecord{
				FromFunc: name, FromPC: fmt.Sprintf("0x%x", e.FromPC),
				Kind: e.Kind, Reg: e.Reg, Via: e.Via,
			}
			if e.Kind == "bl" && e.TargetValid {
				rec.TargetAddress = fmt.Sprintf("0x%x", e.TargetPC)
				if e.TargetName != "" {
					rec.Target = e.TargetName
				}
			}
			out.edgeRecs = append(out.edgeRecs, rec)
		}
		out.stringRefs = scan.StringRefs

		// thraudit has no ARM32 context classifier, so an empty provenance
		// leaves every record honestly unclassified and unresolved.
		thrAccesses := disasm.ExtractARM32THRAccesses(scan.Insts, thrFields)
		for _, a := range disasm.BuildAuditRecords(thrAccesses, scan.Insts, thraudit.Provenance{}, name) {
			if !a.Resolved {
				out.thrRecs = append(out.thrRecs, disasm.UnresolvedRecordFromAudit(a))
			}
		}

		if opts.Graph {
			dcfg := disasm.BuildARM32CFG(name, scan.Insts)
			disasm.WireARM32JumpTables(&dcfg, scan.PoolLoads, func(poolIdx int) ([]byte, bool) {
				t, ok := jumpTables[poolIdx]
				return t, ok
			})
			if len(dcfg.Blocks) > 1 {
				out.cfgDot = render.CFGDOT(dcfg, out.edgeRecs, render.NASA)
				out.cfgPath = "cfg/" + relName + ".dot"
			}
		}
	}

	outputs := make([]funcOutput, chunkSize)
	for base := 0; base < n; base += chunkSize {
		end := base + chunkSize
		if end > n {
			end = n
		}
		for i := range outputs[:end-base] {
			outputs[i] = funcOutput{}
		}
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := base + w; i < end; i += workers {
					compute(&ranges[i], &outputs[i-base])
				}
			}(w)
		}
		wg.Wait()

		for i := base; i < end; i++ {
			o := &outputs[i-base]
			if o.err != nil {
				return nil, o.err
			}
			if o.skip {
				continue
			}
			dr.FuncNames[o.key] = o.name
			if err := indexWriter.Write(&o.entry); err != nil {
				return nil, fmt.Errorf("write index.jsonl: %w", err)
			}
			if err := funcsWriter.Write(&o.funcRec); err != nil {
				return nil, fmt.Errorf("write functions.jsonl: %w", err)
			}
			for _, rec := range o.edgeRecs {
				if err := edgesWriter.Write(&rec); err != nil {
					return nil, fmt.Errorf("write call_edges.jsonl: %w", err)
				}
				dr.TotalEdges++
				if rec.Kind == "blr" {
					dr.TotalBLR++
					if rec.Via != "" {
						dr.BLRAnnotated++
					} else {
						dr.BLRUnannotated++
					}
				}
			}
			if opts.Graph {
				if o.cfgPath != "" {
					if err := output.WriteArtifactFile(opts.OutDir, o.cfgPath, []byte(o.cfgDot), 0o644); err != nil {
						return nil, fmt.Errorf("write cfg dot %s: %w", o.filename, err)
					}
					dr.CFGCount++
				}
				funcRecs = append(funcRecs, o.funcRec)
				edgeRecs = append(edgeRecs, o.edgeRecs...)
			}
			for _, sr := range o.stringRefs {
				if err := stringRefsWriter.Write(&sr); err != nil {
					return nil, fmt.Errorf("write string_refs.jsonl: %w", err)
				}
				dr.TotalStringRefs++
			}
			for _, rec := range o.thrRecs {
				if err := unresTHRWriter.Write(&rec); err != nil {
					return nil, fmt.Errorf("write unresolved_thr.jsonl: %w", err)
				}
				dr.TotalUnresTHR++
			}
			dr.Written++
		}
	}

	if err := indexWriter.Close(); err != nil {
		return nil, fmt.Errorf("commit index.jsonl: %w", err)
	}
	if err := funcsWriter.Close(); err != nil {
		return nil, fmt.Errorf("commit functions.jsonl: %w", err)
	}
	if err := edgesWriter.Close(); err != nil {
		return nil, fmt.Errorf("commit call_edges.jsonl: %w", err)
	}
	if err := unresTHRWriter.Close(); err != nil {
		return nil, fmt.Errorf("commit unresolved_thr.jsonl: %w", err)
	}
	if err := stringRefsWriter.Close(); err != nil {
		return nil, fmt.Errorf("commit string_refs.jsonl: %w", err)
	}

	if opts.Graph && len(funcRecs) > 0 {
		cgDOT := render.CallgraphDOT(funcRecs, edgeRecs, "callgraph", render.NASA, 0)
		cgPath := filepath.Join(opts.OutDir, "callgraph.dot")
		if err := output.WriteFileAtomic(cgPath, []byte(cgDOT), 0o644); err != nil {
			return nil, fmt.Errorf("write callgraph.dot: %w", err)
		}
		opts.logf("  %scallgraph:%s %d funcs, %d edges -> %s%s%s\n",
			cli.Muted, cli.Reset, len(funcRecs), len(edgeRecs), cli.Blue, cgPath, cli.Reset)
		opts.logf("  %sCFG DOTs:%s %d -> %s%s%s\n", cli.Muted, cli.Reset, dr.CFGCount, cli.Blue, cfgDir, cli.Reset)
	}

	return dr, nil
}

// writeARM32Listing is the one ARM32 listing format, shared by the asm/*.txt
// files and the inspect view: address, raw word, text and, for Thread-relative
// accesses, a `; THR.<field>` comment.
func writeARM32Listing(w io.Writer, insts []disasm.Inst, thrFields map[int]string) error {
	thrAnn := disasm.ARM32THRAnnotator(insts, thrFields)
	for _, inst := range insts {
		if _, err := fmt.Fprintf(w, "0x%x %08x  %s", inst.Addr, inst.Raw, inst.Text); err != nil {
			return err
		}
		if s := thrAnn(inst); s != "" {
			if _, err := fmt.Fprintf(w, "  ; %s", s); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "\n"); err != nil {
			return err
		}
	}
	return nil
}

func writeARM32ASMDecoded(outDir, relName string, insts []disasm.Inst, thrFields map[int]string) error {
	return output.WriteStagedArtifact(outDir, "asm/"+relName+".txt", 0o644, func(w io.Writer) error {
		return writeARM32Listing(w, insts, thrFields)
	})
}
