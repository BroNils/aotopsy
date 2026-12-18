package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cli"
	"aotopsy/internal/elfx"
	"aotopsy/internal/output"
)

// cmdIDA handles "aotopsy ida <libapp.so>" — full pipeline + IDA decompilation.
func cmdIDA(args []string) error {
	fs := flag.NewFlagSet("ida", flag.ContinueOnError)
	outDir := fs.String("out", "", "output directory (default: <basename>.aotopsy/)")
	all := fs.Bool("all", false, "decompile ALL functions")
	pythonBin := fs.String("python", "", "python3 binary (default: auto-detect)")
	maxSteps := fs.Int("max-steps", 0, "global loop cap")
	var quiet bool
	fs.BoolVar(&quiet, "quiet", false, "suppress verbose output")
	fs.BoolVar(&quiet, "q", false, "suppress verbose output")
	scriptsPath := fs.String("scripts", "", "explicit ida_scripts directory or aotopsy_apply.py path (overrides ~/.aotopsy discovery)")
	from := fs.String("from", "", "reuse existing disasm output directory")

	if err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if err := requireNonNegativeFlag("max-steps", *maxSteps); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: aotopsy ida <libapp.so> [flags]")
	}
	if *from != "" && flagWasSet(fs, "max-steps") {
		return fmt.Errorf("--max-steps cannot be used with --from because snapshot parsing/disassembly is skipped")
	}

	libPath := fs.Arg(0)
	absLibPath := resolvePositionalLib(libPath)
	if absLibPath == "" {
		return fmt.Errorf("file not found: %s", libPath)
	}
	ef, err := elfx.Open(absLibPath)
	if err != nil {
		return fmt.Errorf("open input ELF: %w", err)
	}
	isARM64 := ef.IsARM64()
	_ = ef.Close()
	if !isARM64 {
		return fmt.Errorf("ida decompilation is ARM64-only for now (register retyping scripts aren't ported to x86_64 yet -- see ARCHITECTURE.md); use `aotopsy _debug decompile-native` for x86_64 pseudocode instead")
	}

	if *from != "" && *outDir == "" {
		*outDir = *from
	} else if *outDir == "" {
		*outDir = defaultOutDir(libPath)
	}
	if *from != "" {
		if _, err := analysis.VerifyProvenanceBinary(*from, absLibPath); err != nil {
			return fmt.Errorf("verify IDA --from provenance: %w", err)
		}
	}

	// Step 1: Run pipeline (disasm + signal + meta).
	var pipeResult *analysis.Result
	if *from != "" {
		var err error
		pipeResult, err = analysis.Run(analysis.Opts{
			FromDir:   *from,
			OutDir:    *outDir,
			Signal:    true,
			SignalK:   2,
			Meta:      analysis.MetaRequired,
			DecompAll: *all,
			Quiet:     quiet,
			Log:       os.Stderr,
		})
		if err != nil {
			return err
		}
	} else {
		var err error
		pipeResult, err = analysis.Run(analysis.Opts{
			LibPath:   libPath,
			OutDir:    *outDir,
			MaxSteps:  *maxSteps,
			Signal:    true,
			Meta:      analysis.MetaRequired,
			DecompAll: *all,
			Quiet:     quiet,
		})
		if err != nil {
			return err
		}
	}
	prov, err := analysis.VerifyProvenanceBinary(pipeResult.OutDir, absLibPath)
	if err != nil {
		return fmt.Errorf("verify IDA binary provenance: %w", err)
	}

	metaPath := pipeResult.MetaPath
	if metaPath == "" {
		metaPath = filepath.Join(pipeResult.OutDir, "flutter_meta.json")
	}

	// Step 2: Copy the script into the artifact directory and execute that
	// copy, so the artifact is self-contained. A copy failure means the script
	// is missing or unreadable, which is fatal.
	scriptPath, err := analysis.CopyIDAArtifacts(pipeResult.OutDir, *scriptsPath)
	if err != nil {
		return fmt.Errorf("ida script: %w", err)
	}
	cli.Errf("script: %s\n", scriptPath)

	// Step 3: Find python3 with idapro.
	python, err := analysis.FindPython(*pythonBin)
	if err != nil {
		return err
	}
	cli.Errf("python: %s\n", python)

	// Step 5: Run idalib.
	decompDir := filepath.Join(pipeResult.OutDir, "decompiled")
	decompTx, err := output.BeginDirTransaction(decompDir)
	if err != nil {
		return fmt.Errorf("begin IDA decompile generation: %w", err)
	}
	decompCommitted := false
	defer func() {
		if !decompCommitted {
			decompTx.Abort()
		}
	}()
	absMetaPath, _ := filepath.Abs(metaPath)
	absDecompStage, _ := filepath.Abs(decompTx.StageDir())
	workDir, workBinary, err := stageIDAWorkBinary(absDecompStage, absLibPath)
	if err != nil {
		return fmt.Errorf("stage private IDA work binary: %w", err)
	}
	if _, err := analysis.VerifyProvenanceBinary(pipeResult.OutDir, workBinary); err != nil {
		return fmt.Errorf("verify private IDA work binary provenance: %w", err)
	}

	if *all {
		cli.Errf("running IDA idalib analysis (decompiling ALL functions)...\n")
	} else {
		cli.Errf("running IDA idalib analysis (signal functions only, use --all for everything)...\n")
	}
	cli.Errf("  decompile output: %s\n", decompDir)

	cmd := exec.Command(python, scriptPath, workBinary, absMetaPath, absDecompStage)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ida script failed: %w", err)
	}
	applyResult, err := analysis.ReadApplyResult(decompTx.StageDir())
	if err != nil {
		return fmt.Errorf("IDA apply did not complete: %w", err)
	}
	if !strings.EqualFold(applyResult.BinarySHA256, prov.SHA256) {
		return fmt.Errorf("IDA apply completion sentinel does not match binary provenance")
	}
	if err := os.RemoveAll(workDir); err != nil {
		return fmt.Errorf("remove private IDA work directory: %w", err)
	}
	for _, name := range []string{analysis.ApplyOKFileName, analysis.ApplyFailedFileName} {
		if err := decompTx.RemoveStageFile(name); err != nil {
			return fmt.Errorf("remove IDA apply sentinel: %w", err)
		}
	}
	if err := decompTx.Commit(); err != nil {
		return fmt.Errorf("publish IDA decompile generation: %w", err)
	}
	decompCommitted = true

	cli.Errf("decompiled %d functions (%d failed) → %s\n", applyResult.Decompiled, applyResult.Failed, decompDir)

	return nil
}

func stageIDAWorkBinary(stageDir, sourcePath string) (string, string, error) {
	workDir := filepath.Join(stageDir, ".ida-work")
	if err := os.Mkdir(workDir, 0o700); err != nil {
		return "", "", err
	}
	workBinary := filepath.Join(workDir, "libapp.so")
	err := output.WriteAtomic(workBinary, 0o600, func(w io.Writer) error {
		src, err := os.Open(sourcePath)
		if err != nil {
			return err
		}
		defer func() { _ = src.Close() }()
		_, err = io.Copy(w, src)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return workDir, workBinary, nil
}
