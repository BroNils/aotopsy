package analysis

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Type inference names a function exactly as the disassembly does. It used to
// name it from the pool while functions.jsonl and call_edges.jsonl use the
// symbol names, which differ for every stub named outside the pool (VM,
// isolate and, from 3.13.0, root stubs): their resolutions matched no call
// edge, and evidence.jsonl reported them under a function that does not
// exist.
//
// The analyses of Codes that share one payload stay apart (2.12: Color's,
// Accumulator's and Priority's `dyn:get:value` are one payload, each read with
// its own receiver class): giving them the address's one name merged them and
// dropped field accesses.
//
// And a call through a Thread-cached entry point is named one way: the
// analysis's own resolution spelled it by the raw field
// (`X_entry_point`), the THR fallback by the callable (`X`).
func TestTypetrackAgreesWithTheDisassembly(t *testing.T) {
	for _, sample := range []string{"dart-3.13.0-arm64.so", "dart-3.9.2-arm64.so", "dart-2.12.0-arm64.so"} {
		t.Run(sample, func(t *testing.T) {
			outDir := t.TempDir()
			if _, err := Run(defaultCLIGoldenOpts(corpusSample(t, sample), outDir)); err != nil {
				t.Fatal(err)
			}
			// Codes sharing one payload are listed under the address's one
			// name; type inference analyses each under its own (owner and
			// member may both differ) until F-036 lists every one. Their names
			// end in the payload's `_<pc offset>`.
			names := map[string]bool{}
			codesAt := map[float64]int{}
			readJSONLines(t, filepath.Join(outDir, "functions.jsonl"), func(rec map[string]any) {
				if n, _ := rec["name"].(string); n != "" {
					names[n] = true
				}
				off, _ := rec["pc_offset"].(float64)
				codesAt[off]++
			})
			shared := map[string]bool{}
			for off, n := range codesAt {
				if n > 1 {
					shared[fmt.Sprintf("_%x", int64(off))] = true
				}
			}
			known := func(fn string) bool {
				if names[fn] {
					return true
				}
				i := strings.LastIndex(fn, "_")
				return i >= 0 && shared[fn[i:]]
			}
			rawField := 0
			readJSONLines(t, filepath.Join(outDir, "call_edges.jsonl"), func(rec map[string]any) {
				target, _ := rec["target"].(string)
				via, _ := rec["via"].(string)
				if strings.HasSuffix(target, "_entry_point") && via == "THR."+target {
					rawField++
					if rawField <= 5 {
						t.Errorf("call at %v named by its Thread field %q", rec["from_pc"], target)
					}
				}
			})
			checked, foreign := 0, 0
			readJSONLines(t, filepath.Join(outDir, "evidence.jsonl"), func(rec map[string]any) {
				fn, _ := rec["function"].(string)
				if rec["source"] != "typetrack" || fn == "" {
					return
				}
				if res, _ := rec["result"].(map[string]any); res != nil {
					if target, _ := res["target"].(string); strings.HasSuffix(target, "_entry_point") {
						rawField++
						if rawField <= 5 {
							t.Errorf("typetrack evidence at %v names its target by the Thread field %q", rec["pc"], target)
						}
					}
				}
				checked++
				if !known(fn) {
					foreign++
					if foreign <= 5 {
						t.Errorf("typetrack evidence for %q, which functions.jsonl does not name", fn)
					}
				}
			})
			if checked == 0 {
				t.Fatal("no typetrack evidence")
			}
			if foreign > 0 {
				t.Errorf("%d of %d typetrack records name a function the disassembly does not", foreign, checked)
			}
			if rawField > 0 {
				t.Errorf("%d Thread-entry calls named by the raw field", rawField)
			}
			if sample == "dart-2.12.0-arm64.so" {
				const reader = "Color.dyn:get:value_413b0" // shares its payload with Priority's
				found := false
				readJSONLines(t, filepath.Join(outDir, "field_accessor_xref.jsonl"), func(rec map[string]any) {
					if rec["class_name"] != "Color" || rec["field_name"] != "value" {
						return
					}
					readers, _ := rec["readers"].([]any)
					for _, r := range readers {
						found = found || r == reader
					}
				})
				if !found {
					t.Errorf("%s is no longer a reader of Color.value: the shared payload's analyses were merged", reader)
				}
			}
		})
	}
}

func readJSONLines(t *testing.T, path string, fn func(map[string]any)) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for sc.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		fn(rec)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}
