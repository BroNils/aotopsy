package analysis

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler"
)

// TestStaticFieldRecoveryF026 verifies that surviving static Field objects
// populate StaticFieldID across both <=2.17 (ReadUnsigned) and >=2.18 (Smi RefID)
// snapshot formats and resolve THR.field_table_values.fNNNN accesses to real
// Dart static field names (F-026).
func TestStaticFieldRecoveryF026(t *testing.T) {
	samples := []string{
		"dart-2.12.0-arm64.so",
		"dart-3.9.2-arm64.so",
		"dart-3.9.2-x64.so",
	}
	for _, name := range samples {
		name := name
		t.Run(name, func(t *testing.T) {
			ctx, err := LoadContext(corpusSample(t, name))
			if err != nil {
				t.Fatalf("LoadContext(%s): %v", name, err)
			}
			if err := ctx.ensureDecompileMaps(); err != nil {
				t.Fatalf("ensureDecompileMaps: %v", err)
			}
			if ctx.Enrichment == nil || ctx.Enrichment.StaticFieldResolver == nil {
				t.Fatalf("%s: StaticFieldResolver is nil", name)
			}
			staticCount := 0
			resolvedCount := 0
			for _, fi := range ctx.Result.Fields {
				if !fi.IsStatic() {
					continue
				}
				staticCount++
				if fi.StaticFieldID >= 0 && ctx.Enrichment.StaticFieldResolver(int(fi.StaticFieldID), fi.IsShared(ctx.DartVersion)) != "" {
					resolvedCount++
				}
			}
			if staticCount == 0 || resolvedCount == 0 {
				t.Fatalf("%s: staticFields=%d resolved=%d, want > 0", name, staticCount, resolvedCount)
			}
			// Spot-check that decompiling the first 100 functions with static-field
			// resolver enabled produces valid Dart and resolves at least one static
			// field name (instead of leaving every access as THR.field_table_values.fNN).
			symLk := func(va uint64) (string, bool) { s, ok := ctx.SymbolLookup(va); return s, ok && s != "" }
			poolLk := func(idx int) (string, bool) { s, ok := ctx.PoolDisplay[idx]; return s, ok }
			namedSeen := 0
			checked := 0
			for _, r := range ctx.Ranges {
				if r.Size == 0 || r.RefID < 0 {
					continue
				}
				fir, err := ctx.FuncIRFor(r)
				if err != nil || fir == nil {
					continue
				}
				art := decompiler.EmitPseudocode(fir, symLk, poolLk)
				if vs := decompiler.ValidateSource(art.Source); len(vs) > 0 {
					t.Errorf("%s %s: ValidateSource: %v", name, fir.Name, vs)
				}
				// Re-emit without resolver on functions whose IR touches field_table_values
				// to verify at least one static field got renamed.
				if strings.Contains(art.Source, "InitLate") || strings.Contains(art.Source, "InitStaticField") {
					fir.StaticFieldResolver = nil
					rawArt := decompiler.EmitPseudocode(fir, symLk, poolLk)
					if strings.Contains(rawArt.Source, "THR.field_table_values.f") &&
						strings.Count(art.Source, "THR.field_table_values.f") < strings.Count(rawArt.Source, "THR.field_table_values.f") {
						namedSeen++
					}
				}
				checked++
				if checked >= 150 && namedSeen > 0 {
					break
				}
			}
			if namedSeen == 0 {
				t.Errorf("%s: no lazy static field access was renamed in first %d functions", name, checked)
			}
			t.Logf("%s: staticFields=%d resolved=%d renamedFuncsSampled=%d", name, staticCount, resolvedCount, namedSeen)
		})
	}
}
