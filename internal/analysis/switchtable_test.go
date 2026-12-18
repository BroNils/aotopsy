package analysis

import (
	"encoding/binary"
	"strings"
	"testing"

	"aotopsy/internal/decompiler"
)

// TestSwitchJumpTableRecovery checks the one property that makes switch
// recovery trustworthy: every offset in a recovered jump table lands exactly on
// a block start.
//
// The predecessor of this code did not read the table at all -- it labelled the
// blocks following the indirect jump case 0, 1, 2, ... in address order, so the
// emitted `switch` was a fabrication (see finding 022). A test that only
// asserted "a switch was emitted" would have passed against that. This asserts
// the mapping instead.
//
// Runs over every function, not a prefix: a binary holds only a handful of jump
// tables (2 to 45 across the corpus) and they are not in the first 400
// functions.
func TestSwitchJumpTableRecovery(t *testing.T) {
	samples := []string{
		"dart-3.12.2-x64.so",
		"dart-3.9.2-arm64.so",
		"dart-2.12.0-arm64.so",
	}
	for _, name := range samples {
		path := corpusSample(t, name)
		t.Run(name, func(t *testing.T) {
			ctx, err := LoadContext(path)
			if err != nil {
				t.Fatalf("LoadContext: %v", err)
			}
			defer func() { _ = ctx.Close() }()

			if len(ctx.Result.Int32Arrays) == 0 {
				t.Fatalf("no Int32Array payloads captured; jump tables cannot be read")
			}

			var withTable, emittedSwitch int
			for _, r := range ctx.Ranges {
				if r.Size == 0 || r.RefID < 0 {
					continue
				}
				fir, err := ctx.FuncIRFor(r)
				if err != nil || fir == nil || len(fir.SwitchDispatches) == 0 {
					continue
				}
				withTable++

				blockByVA := map[uint64]int{}
				for i := range fir.Blocks {
					blockByVA[fir.Blocks[i].StartVA] = fir.Blocks[i].ID
				}

				// Cross-check against the raw table bytes independently of the
				// wiring code, so a bug in that loop cannot make this pass.
				var tables [][]byte
				for bi := range fir.Blocks {
					for _, ins := range fir.Blocks[bi].Instrs {
						if ins.Op != decompiler.OpLoadPool || ins.PoolIndex < 0 {
							continue
						}
						pe, ok := ctx.Enrichment.PoolByIndex[ins.PoolIndex]
						if !ok {
							continue
						}
						if b, ok := ctx.Result.Int32Arrays[pe.RefID]; ok {
							tables = append(tables, b)
						}
					}
				}
				if len(tables) == 0 {
					t.Errorf("%s: SwitchDispatches populated but no Int32Array found", fir.Name)
					continue
				}

				for dispID, sw := range fir.SwitchDispatches {
					if dispID != sw.BlockID || dispID < 0 || dispID >= len(fir.Blocks) {
						t.Errorf("%s: invalid SwitchDispatch block %d", fir.Name, dispID)
						continue
					}
					// Case i must map to the block at EntryVA + offsets[i], and the
					// indices must be a dense 0..n-1 run -- a renumbered or gapped
					// table would silently mislabel every case after the gap.
					for i, sc := range sw.Cases {
						if sc.Index != i {
							t.Errorf("%s: case %d has Index %d", fir.Name, i, sc.Index)
						}
						found := false
						for _, id := range blockByVA {
							if id == sc.BlockID {
								found = true
								break
							}
						}
						if !found {
							t.Errorf("%s: case %d maps to block %d, which is not a real block",
								fir.Name, i, sc.BlockID)
						}
						hasPred := false
						for _, p := range fir.Blocks[sc.BlockID].Preds {
							if p == dispID {
								hasPred = true
								break
							}
						}
						if !hasPred {
							t.Errorf("%s: case %d block %d missing dispatch block %d in Preds",
								fir.Name, sc.Index, sc.BlockID, dispID)
						}
					}
					matchedTable := false
					for _, table := range tables {
						if len(sw.Cases) != len(table)/4 {
							continue
						}
						okAll := true
						for i, sc := range sw.Cases {
							off := uint64(binary.LittleEndian.Uint32(table[i*4:]))
							want, ok := blockByVA[fir.EntryVA+off]
							if !ok || sc.BlockID != want {
								okAll = false
								break
							}
						}
						if okAll {
							matchedTable = true
							break
						}
					}
					if !matchedTable {
						t.Errorf("%s: SwitchDispatch at block %d did not match any raw Int32Array table",
							fir.Name, dispID)
					}
				}

				src := decompiler.EmitPseudocode(fir,
					func(va uint64) (string, bool) { s, ok := ctx.SymbolNames[va]; return s, ok && s != "" },
					func(i int) (string, bool) { s, ok := ctx.PoolDisplay[i]; return s, ok }).Source
				if strings.Contains(src, "switch (") {
					emittedSwitch++
				}
			}

			if withTable == 0 {
				t.Fatalf("no function recovered a jump table; every corpus sample has at least two")
			}
			if emittedSwitch == 0 {
				t.Errorf("%d functions recovered a table but none emitted a switch", withTable)
			}
			t.Logf("%d functions with a recovered jump table, %d emitted a switch",
				withTable, emittedSwitch)
		})
	}
}

// TestSwitchBigSwitchF017 verifies the F-017 regressions on bigSwitch:
// scrutinee is arg0 (not the branch target register), case bodies inherit clean
// dispatch state (case 2 does not leak case 1's t7, case 15 does not leak case
// 14's "fourteen"), and IndirectGoto's adr/leaq never leaks into pseudocode.
func TestSwitchBigSwitchF017(t *testing.T) {
	for _, name := range []string{"dart-3.9.2-arm64.so", "dart-3.9.2-x64.so"} {
		path := corpusSample(t, name)
		t.Run(name, func(t *testing.T) {
			ctx, err := LoadContext(path)
			if err != nil {
				t.Fatalf("LoadContext: %v", err)
			}
			defer func() { _ = ctx.Close() }()

			var src string
			for _, r := range ctx.Ranges {
				if r.Size == 0 || r.RefID < 0 {
					continue
				}
				va, ok := ctx.Image().FuncVA(r)
				if !ok || !strings.Contains(ctx.SymbolNames[va], "bigSwitch") {
					continue
				}
				fir, err := ctx.FuncIRFor(r)
				if err != nil {
					t.Fatalf("FuncIRFor(bigSwitch): %v", err)
				}
				src = decompiler.EmitPseudocode(fir,
					func(va uint64) (string, bool) { s, ok := ctx.SymbolNames[va]; return s, ok && s != "" },
					func(i int) (string, bool) { s, ok := ctx.PoolDisplay[i]; return s, ok }).Source
				break
			}
			if src == "" {
				t.Fatalf("bigSwitch not found in %s", name)
			}
			if !strings.Contains(src, "switch (arg0)") {
				t.Errorf("expected switch (arg0), got:\n%s", src)
			}
			if strings.Contains(src, ".+0x") {
				t.Errorf("IndirectGoto adr offset leaked into output:\n%s", src)
			}
			// Extract case 2 and case 15 slices.
			_, afterCase2, ok2 := strings.Cut(src, "case 2:")
			if !ok2 {
				t.Fatalf("missing case 2:\n%s", src)
			}
			case2Body, _, _ := strings.Cut(afterCase2, "case 3:")
			if !strings.Contains(case2Body, "arg0") || strings.Contains(case2Body, "t7") {
				t.Errorf("case 2 should reference arg0 (not stale t7), got:\n%s", case2Body)
			}
			_, afterCase15, ok15 := strings.Cut(src, "case 15:")
			if !ok15 {
				t.Fatalf("missing case 15:\n%s", src)
			}
			case15Body, _, _ := strings.Cut(afterCase15, "default:")
			if !strings.Contains(case15Body, "arg0 + 100") || strings.Contains(case15Body, `"fourteen"`) {
				t.Errorf("case 15 should reference arg0 + 100 (not stale \"fourteen\"), got:\n%s", case15Body)
			}
			if !strings.Contains(src, `"unknown"`) {
				t.Errorf("missing default return \"unknown\":\n%s", src)
			}
		})
	}
}
