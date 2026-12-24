package analysis

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/elfx"
)

// dart314Builds returns the unstripped Dart 3.14.0 builds in ~/dev/rsi_samples.
// They are not part of the sample corpus, so their absence is a skip.
func dart314Builds(t *testing.T) []string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home directory: %v", err)
	}
	dir := filepath.Join(home, "dev", "rsi_samples")
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		t.Skipf("%s is absent", dir)
	}
	var out []string
	for _, app := range []string{"bw", "cmp"} {
		for _, arch := range []string{"arm64", "x64", "arm32"} {
			out = append(out, filepath.Join(dir, "dart-3.14.0-"+app+"-"+arch+".so"))
		}
	}
	return out
}

// Dart 3.14.0 opens, and what is recovered agrees with each file's own .symtab:
// the VM stubs (named by position in the roots prefix) exactly, every other
// name at the rate the symbol-oracle gate demands of the corpus.
func TestDart314BuildsMatchTheirSymbolTable(t *testing.T) {
	for _, path := range dart314Builds(t) {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			runSymtabDifferential(t, path, name)

			ctx, err := LoadContext(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ctx.Close() }()
			ef, ok := unwrapBinary(ctx.Bin).(*elfx.File)
			if !ok {
				t.Fatalf("expected ELF binary, got %T", ctx.Bin)
			}
			syms, err := ef.FuncSymbols()
			if err != nil {
				t.Fatal(err)
			}
			stubs, wrong := 0, 0
			for va, sym := range syms {
				want, ok := strings.CutPrefix(sym, "stub ")
				if !ok || strings.HasPrefix(want, "_iso_stub_") {
					continue
				}
				stubs++
				if got := ctx.SymbolNames[va]; got != want {
					wrong++
					t.Errorf("%#x named %q, symbol table says %q", va, got, want)
				}
			}
			if stubs < 150 {
				t.Errorf("only %d VM stub symbols compared", stubs)
			}
			t.Logf("%d VM stubs, %d misnamed", stubs, wrong)
		})
	}
}

// The fill section and the roots that follow it are read to the last byte of
// the snapshot: a shape that is wrong anywhere leaves the end somewhere else.
func TestDart314BuildsParseWithoutLoss(t *testing.T) {
	for _, path := range dart314Builds(t) {
		t.Run(filepath.Base(path), func(t *testing.T) {
			sc, err := LoadSnapshot(path, dartfmt.Options{Mode: dartfmt.ModeStrict})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sc.Close() }()
			if sc.Info.Version.DartVersion != "3.14.0" {
				t.Fatalf("detected Dart %s", sc.Info.Version.DartVersion)
			}
			if len(sc.Result.Diags) != 0 {
				t.Errorf("parser diagnostics: %v", sc.Result.Diags)
			}
			for _, c := range sc.Result.Codes {
				if c.OwnerRef == 0 {
					t.Fatalf("Code ref %d has no owner ref: its fill record was not read", c.RefID)
				}
			}
			// The dispatch table is the last thing in the snapshot, so it must
			// decode from exactly TotalSize bytes and not from one byte less.
			end := sc.Info.IsolateHeader.TotalSize
			opts := dartfmt.Options{Mode: dartfmt.ModeStrict}
			entries, err := cluster.ParseDispatchTable(sc.Info.IsolateData.Data[:end], sc.Result, sc.Info.Version, sc.Table, opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) < 20000 {
				t.Errorf("dispatch table has %d entries", len(entries))
			}
			if _, err := cluster.ParseDispatchTable(sc.Info.IsolateData.Data[:end-1], sc.Result, sc.Info.Version, sc.Table, opts); err == nil {
				t.Error("the dispatch table ended before the last byte of the snapshot")
			}
		})
	}
}

// ARM32 is Tier 0 to 2: the whole default run completes, pseudocode is refused.
func TestDart314ARM32RunCompletes(t *testing.T) {
	for _, path := range dart314Builds(t) {
		if !strings.HasSuffix(path, "-arm32.so") {
			continue
		}
		t.Run(filepath.Base(path), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			if _, err := Run(Opts{LibPath: path, OutDir: out, Signal: true, Meta: MetaIfSupported, Quiet: true}); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"functions.jsonl", "call_edges.jsonl", "string_refs.jsonl", "signal_cfg.dot"} {
				if st, err := os.Stat(filepath.Join(out, name)); err != nil || st.Size() == 0 {
					t.Errorf("%s missing or empty: %v", name, err)
				}
			}
			_, err := RunExportDart(ExportDartOptions{LibPath: path, OutDir: filepath.Join(t.TempDir(), "dart")})
			if !errors.Is(err, ErrARM32DecompileUnsupported) {
				t.Errorf("export-dart error = %v, want ErrARM32DecompileUnsupported", err)
			}
		})
	}
}
