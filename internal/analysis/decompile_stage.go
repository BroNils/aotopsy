package analysis

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
	"aotopsy/internal/output"
)

// RunDecompileStage writes one .dart pseudocode file per function under
// <out>/dart/, mirroring the asm/ layout.
//
// The pipeline wrote 8049 .txt disassembly listings and not one line of
// decompiled Dart: EmitPseudocode was reachable only from `export-dart`
// and `_debug decompile-native`, so the tool's most useful output was
// invisible to anyone running the tool the documented way.
//
// It is behind a flag rather than on by default because it is genuinely
// expensive, not because it is optional in spirit: a full run over a real
// app roughly triples the output directory (127 MB -> ~370 MB measured on
// dart-3.9.2-gt-arm64). Run() says so on every run that does not use it,
// so the capability is discoverable instead of merely present.
func RunDecompileStage(opts *Opts, ctx *AnalysisContext) (int, error) {
	if ctx == nil || ctx.Bin == nil {
		return 0, fmt.Errorf("decompile: missing analysis context")
	}
	if ctx.Arch == binfmt.ArchARM32 {
		return 0, ErrARM32DecompileUnsupported
	}

	// FuncIRFor only wires register-CC parameters and record returns after the
	// whole-binary call-site evidence is available. The standalone batch
	// decompiler builds it before entering its loop; the pipeline path must use
	// the same enrichment or the two surfaces produce different pseudocode.
	ctx.BuildCallSiteEvidence()
	if err := ctx.EnsureDecompileMaps(); err != nil {
		return 0, fmt.Errorf("decompile maps: %w", err)
	}
	dartDir := filepath.Join(opts.OutDir, "dart")
	if err := os.MkdirAll(dartDir, 0o755); err != nil {
		return 0, fmt.Errorf("mkdir dart: %w", err)
	}

	symLk := func(va uint64) (string, bool) {
		s, ok := ctx.SymbolLookup(va)
		return s, ok && s != ""
	}
	poolLk := func(i int) (string, bool) {
		s, ok := ctx.PoolDisplay[i]
		return s, ok
	}

	n := len(ctx.Ranges)
	if opts.Limit > 0 && opts.Limit < n {
		n = opts.Limit
	}

	type workResult struct {
		written      bool
		orphanBlocks int
		failVA       uint64
		failRefID    int
		failName     string
		failErr      error
		writeErr     error
	}

	results := make([]workResult, n)
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > 8 {
		workers = 8
	}
	if n < workers {
		workers = n
	}

	image := cluster.CodeImage{CodeVA: ctx.CodeVA, CodeOff: ctx.CodeOff}
	var nextIdx atomic.Int64
	var stopFlag atomic.Bool
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if stopFlag.Load() {
					return
				}
				i := int(nextIdx.Add(1) - 1)
				if i >= n {
					return
				}
				r := ctx.Ranges[i]
				if r.Size == 0 {
					continue
				}
				fir, err := func() (fir *decompiler.FuncIR, err error) {
					defer func() {
						if rec := recover(); rec != nil {
							err = fmt.Errorf("panic: %v", rec)
						}
					}()
					return ctx.FuncIRFor(r)
				}()
				if err == nil && fir == nil {
					err = fmt.Errorf("FuncIRFor returned nil IR without error")
				}
				if err != nil {
					funcVA, _ := image.FuncVA(r)
					results[i] = workResult{
						failVA:    funcVA,
						failRefID: r.RefID,
						failName:  ctx.SymbolNames[funcVA],
						failErr:   err,
					}
					if opts.Strict {
						stopFlag.Store(true)
						return
					}
					continue
				}
				if len(fir.Blocks) == 0 {
					continue
				}
				var art decompiler.Artifact
				emitErr := func() (err error) {
					defer func() {
						if rec := recover(); rec != nil {
							err = fmt.Errorf("panic: %v", rec)
						}
					}()
					art = decompiler.EmitPseudocode(fir, symLk, poolLk)
					return nil
				}()
				if emitErr != nil {
					funcVA, _ := image.FuncVA(r)
					results[i] = workResult{
						failVA:    funcVA,
						failRefID: r.RefID,
						failName:  ctx.SymbolNames[funcVA],
						failErr:   emitErr,
					}
					if opts.Strict {
						stopFlag.Store(true)
						return
					}
					continue
				}

				var ownerName, funcName string
				if r.RefID >= 0 && ctx.Pool != nil {
					ci := ctx.Pool.CodeNames[r.RefID]
					ownerName, funcName = ci.OwnerName, ci.FuncName
				}
				if funcName == "" {
					funcName = fmt.Sprintf("stub_%x", r.PCOffset)
				}
				rel := naming.FuncRelPath(ownerName, funcName, r.PCOffset)
				if err := writeDartFile(opts.OutDir, "dart/"+rel+".dart", art.Source); err != nil {
					results[i] = workResult{writeErr: err}
					stopFlag.Store(true)
					return
				}
				results[i] = workResult{
					written:      true,
					orphanBlocks: art.Stats.OrphanBlocks,
				}
			}
		}()
	}
	wg.Wait()

	written, orphanBlocks, orphanFuncs := 0, 0, 0
	failures := FailureLog{Strict: opts.Strict}
	for i := 0; i < n; i++ {
		res := results[i]
		if res.writeErr != nil {
			return written, res.writeErr
		}
		if res.failErr != nil {
			if ferr := failures.Record(res.failVA, res.failRefID, res.failName, res.failErr); ferr != nil {
				return written, ferr
			}
			continue
		}
		if res.written {
			written++
			if res.orphanBlocks > 0 {
				orphanFuncs++
				orphanBlocks += res.orphanBlocks
			}
		}
	}
	if err := failures.Finish(opts.OutDir, opts.log()); err != nil {
		return written, err
	}

	opts.stagef("decompile", "%s%d%s functions -> %s%s%s",
		cli.Gold, written, cli.Reset, cli.Blue, dartDir, cli.Reset)
	if orphanFuncs > 0 {
		opts.logf("  %sorphan blocks:%s %d across %d functions (code the structured walk would otherwise have dropped)\n",
			cli.Muted, cli.Reset, orphanBlocks, orphanFuncs)
	}
	return written, nil
}

func writeDartFile(root, rel, source string) error {
	return output.WriteArtifactAtomic(root, rel, 0o644, func(w io.Writer) error {
		_, err := io.WriteString(w, source)
		return err
	})
}
