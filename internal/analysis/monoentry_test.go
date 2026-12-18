package analysis

import (
	"strings"
	"testing"

	"aotopsy/internal/sdk"
)

// F-029. A function with a monomorphic entry is decompiled from its entry
// point, past the checked-entry prefix: the first instruction is not the
// switchable-call miss trampoline (`ldr x16, [THR, #miss]; br x16` /
// `jmp [THR+miss]`), and calls into it -- which land on the entry -- are named
// after it.
func TestMonomorphicEntryPrefixIsSkipped(t *testing.T) {
	for _, sample := range []string{"dart-3.9.2-arm64.so", "dart-3.9.2-x64.so"} {
		t.Run(sample, func(t *testing.T) {
			ctx, err := LoadContext(corpusSample(t, sample))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ctx.Close() }()
			payloadInfo := map[int]int64{}
			for _, ce := range ctx.Result.Codes {
				payloadInfo[ce.RefID] = ce.PayloadInfo
			}
			checked := 0
			for _, r := range ctx.Ranges {
				if r.RefID < 0 || payloadInfo[r.RefID]&1 == 0 {
					continue
				}
				start, ok := ctx.Image().FuncVA(r)
				if !ok {
					continue
				}
				fir, err := ctx.FuncIRFor(r)
				if err != nil || fir == nil || len(fir.Blocks) == 0 {
					continue
				}
				want := start + uint64(sdk.PolymorphicEntryOffsetAOT(ctx.DartVersion, ctx.IsARM64))
				if fir.EntryVA != want {
					t.Fatalf("%s: FuncIR starts at %#x, entry point is %#x", fir.Name, fir.EntryVA, want)
				}
				first := strings.ToLower(fir.Blocks[0].Instrs[0].Src)
				if strings.HasPrefix(first, "jmp [r14") || strings.Contains(first, "x16, [x26") {
					t.Fatalf("%s: decompilation still starts with the miss trampoline %q", fir.Name, first)
				}
				if name, ok := ctx.SymbolLookup(want); !ok || name != ctx.SymbolNames[start] {
					t.Fatalf("%s: entry %#x named %q, want %q", fir.Name, want, name, ctx.SymbolNames[start])
				}
				checked++
				if checked == 20 {
					break
				}
			}
			if checked == 0 {
				t.Fatal("no function with a monomorphic entry in the sample")
			}
		})
	}
}
