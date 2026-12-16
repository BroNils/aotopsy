package analysis

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler"
)

func TestStackParamRecoveryF005(t *testing.T) {
	requireCompleteCorpus(t)
	cases := []struct {
		sample      string
		funcSubstr  string
		wantSig     string
		wantInBody  []string
		forbidInSrc []string
	}{
		{
			sample:      "dart-2.12.0-prenn-arm64.so",
			funcSubstr:  "rangeGuardAccess",
			wantSig:     "(List arg0, int arg1)",
			wantInBody:  []string{"arg0", "arg1"},
			forbidInSrc: []string{"local_16", "local_24"},
		},
		{
			sample:      "dart-3.3.0-arm64.so",
			funcSubstr:  "rangeGuardAccess",
			wantSig:     "(dynamic arg0, dynamic arg1)",
			wantInBody:  []string{"arg0", "arg1"},
			forbidInSrc: []string{"local_16", "local_24"},
		},
		{
			sample:      "dart-3.3.0-x64.so",
			funcSubstr:  "rangeGuardAccess",
			wantSig:     "(dynamic arg0, dynamic arg1)",
			wantInBody:  []string{"arg0", "arg1"},
			forbidInSrc: []string{"local_16", "local_24"},
		},
		{
			sample:      "dart-3.3.0-arm64.so",
			funcSubstr:  "describeConfig",
			wantSig:     "(dynamic arg0)",
			wantInBody:  []string{"arg0"},
			forbidInSrc: []string{"local_16"},
		},
		{
			sample:      "dart-3.9.2-arm64.so",
			funcSubstr:  "makeMultiplier.<anonymous closure>",
			wantSig:     "(dynamic arg0, int arg1)",
			wantInBody:  []string{"arg0", "arg1"},
			forbidInSrc: []string{"stack_sp", "stack_p8"},
		},
		{
			sample:      "dart-3.9.2-x64.so",
			funcSubstr:  "makeMultiplier.<anonymous closure>",
			wantSig:     "(dynamic arg0, int arg1)",
			wantInBody:  []string{"arg0", "arg1"},
			forbidInSrc: []string{"stack_p8", "stack_p16"},
		},
		{
			sample:      "dart-3.13.0-arm64.so",
			funcSubstr:  "makeMultiplier.<anonymous closure>",
			wantSig:     "(dynamic arg0, int arg1)",
			wantInBody:  []string{"arg0", "arg1"},
			forbidInSrc: []string{"stack_sp", "stack_p8"},
		},
		{
			sample:      "dart-3.3.0-x64.so",
			funcSubstr:  "RenderOffstage.get:sizedByParent",
			wantSig:     "(dynamic arg0)",
			wantInBody:  []string{"arg0"},
			forbidInSrc: []string{"stack_p8"},
		},
		{
			sample:      "dart-3.13.0-arm64.so",
			funcSubstr:  "ImplicitlyAnimatedWidgetState.initState.<anonymous closure>",
			wantSig:     "(dynamic arg0, AnimationStatus arg1)",
			wantInBody:  []string{"arg0", "arg1"},
			forbidInSrc: []string{"arg0._animation", "stack_sp"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.sample+"/"+tc.funcSubstr, func(t *testing.T) {
			ctx, err := LoadContext(corpusSample(t, tc.sample))
			if err != nil {
				t.Fatalf("LoadContext: %v", err)
			}
			defer func() { _ = ctx.Close() }()

			symLk := func(va uint64) (string, bool) { s, ok := ctx.SymbolLookup(va); return s, ok && s != "" }
			poolLk := func(idx int) (string, bool) { s, ok := ctx.PoolDisplay[idx]; return s, ok }

			found := false
			for _, r := range ctx.Ranges {
				va, ok := ctx.Image().FuncVA(r)
				if !ok {
					continue
				}
				if !strings.Contains(ctx.SymbolNames[va], tc.funcSubstr) {
					continue
				}
				found = true
				fir, err := ctx.FuncIRFor(r)
				if err != nil {
					t.Fatalf("FuncIRFor(%s): %v", ctx.SymbolNames[va], err)
				}
				art := decompiler.EmitPseudocode(fir, symLk, poolLk)
				if !strings.Contains(art.Source, tc.wantSig) {
					t.Errorf("missing signature %q in:\n%s", tc.wantSig, art.Source)
				}
				for _, w := range tc.wantInBody {
					if !strings.Contains(art.Source, w) {
						t.Errorf("missing %q in:\n%s", w, art.Source)
					}
				}
				for _, bad := range tc.forbidInSrc {
					if strings.Contains(art.Source, bad) {
						t.Errorf("unexpected %q in:\n%s", bad, art.Source)
					}
				}
				break
			}
			if !found {
				t.Fatalf("function %q not found in %s", tc.funcSubstr, tc.sample)
			}
		})
	}
}
