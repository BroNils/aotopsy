package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/disasm"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/output"
	"aotopsy/internal/strutil"
)

// D-C-06: `_debug render --cfg` on an ARM32 analysis (provenance arch
// "arm32") decodes A32 like the pipeline's own cfg/*.dot instead of refusing.
func TestRenderCFGOnARM32Analysis(t *testing.T) {
	dir := t.TempDir()
	const artifact = "asm/App/run_0.txt"
	// cmp r0, #0 ; bxne lr ; bx lr
	code := []byte{0x00, 0x00, 0x50, 0xe3, 0x1e, 0xff, 0x2f, 0x11, 0x1e, 0xff, 0x2f, 0xe1}
	funcs := []disasm.FuncRecord{{PC: "0x1000", RefID: 1, Size: len(code), Name: "App.run", Owner: "App"}}
	index := []strutil.DisasmIndexEntry{{Name: "run", OwnerName: "App", RefID: 1, Size: uint32(len(code)), File: artifact}}
	if _, err := jsonutil.WriteJSONLFile(filepath.Join(dir, "functions.jsonl"), funcs); err != nil {
		t.Fatal(err)
	}
	if _, err := jsonutil.WriteJSONLFile(filepath.Join(dir, "index.jsonl"), index); err != nil {
		t.Fatal(err)
	}
	if _, err := jsonutil.WriteJSONLFile(filepath.Join(dir, "call_edges.jsonl"), []disasm.CallEdgeRecord{}); err != nil {
		t.Fatal(err)
	}
	prov := analysis.Provenance{Source: filepath.Join(dir, "libapp.so"), SourceName: "libapp.so", SHA256: strings.Repeat("0", 64), Size: 1, Arch: "arm32", DartVersion: "3.12.2"}
	if err := output.WriteJSONFile(filepath.Join(dir, analysis.ProvenanceFileName), prov); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "asm", "App", "run_0.bin")
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, code, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := cmdRender([]string{"--in", dir, "--cfg", "--no-dot"}); err != nil {
		t.Fatalf("render --cfg on arm32: %v", err)
	}
	dot, err := os.ReadFile(filepath.Join(dir, "render", "cfg", "App", "run_0.dot"))
	if err != nil {
		t.Fatalf("arm32 CFG missing: %v", err)
	}
	// The conditional return ends the entry block: two blocks, one F edge.
	if !strings.Contains(string(dot), "bb0 -> bb1 ") || !strings.Contains(string(dot), "bx lr") {
		t.Fatalf("arm32 CFG is not the A32 decode:\n%s", dot)
	}
}

func TestRenderUsesCanonicalArtifactPathX64AndRemovesStaleCFG(t *testing.T) {
	dir := t.TempDir()
	const funcName = "ShortcutManager.handleKeypress.#action#initializer_1000"
	const artifact = "asm/ShortcutManager/#action#initializer_1000.txt"
	funcs := []disasm.FuncRecord{{PC: "0x1000", PCOffset: 0x1000, RefID: 1, Size: 1, Name: funcName, Owner: "ShortcutManager"}}
	index := []strutil.DisasmIndexEntry{{
		Name: "#action#initializer", OwnerName: "ShortcutManager", RefID: 1,
		PCOffset: 0x1000, Size: 1, File: artifact,
	}}
	if _, err := jsonutil.WriteJSONLFile(filepath.Join(dir, "functions.jsonl"), funcs); err != nil {
		t.Fatal(err)
	}
	if _, err := jsonutil.WriteJSONLFile(filepath.Join(dir, "index.jsonl"), index); err != nil {
		t.Fatal(err)
	}
	if _, err := jsonutil.WriteJSONLFile(filepath.Join(dir, "call_edges.jsonl"), []disasm.CallEdgeRecord{}); err != nil {
		t.Fatal(err)
	}
	prov := analysis.Provenance{Source: filepath.Join(dir, "libapp.so"), SourceName: "libapp.so", SHA256: strings.Repeat("0", 64), Size: 1, Arch: "x64", DartVersion: "3.12.2"}
	if err := output.WriteJSONFile(filepath.Join(dir, analysis.ProvenanceFileName), prov); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "asm", "ShortcutManager", "#action#initializer_1000.bin")
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte{0xc3}, 0o644); err != nil { // RET
		t.Fatal(err)
	}

	if err := cmdRender([]string{"--in", dir, "--cfg"}); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "render", "cfg", "ShortcutManager", "#action#initializer_1000.dot")
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("canonical nested x64 CFG missing: %v", err)
	}
	wrongDisplayPath := filepath.Join(dir, "render", "cfg", strutil.SanitizeFilename(funcName)+".dot")
	if _, err := os.Stat(wrongDisplayPath); !os.IsNotExist(err) {
		t.Fatalf("render reconstructed CFG path from display name: stat err=%v", err)
	}
	indexHTML, err := os.ReadFile(filepath.Join(dir, "render", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(indexHTML), "[cfg]") {
		t.Fatalf("render linked an SVG CFG even though --no-dot suppressed SVG generation: %s", indexHTML)
	}

	missingAsm := filepath.Join(dir, "missing-asm")
	if err := cmdRender([]string{"--in", dir, "--cfg", "--asm", missingAsm}); err == nil || !strings.Contains(err.Error(), "requires asm directory") {
		t.Fatalf("requested CFG stage silently skipped a missing asm directory: %v", err)
	}
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("failed CFG rerender damaged the previous render generation: %v", err)
	}

	if err := cmdRender([]string{"--in", dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "render", "cfg")); !os.IsNotExist(err) {
		t.Fatalf("stale CFG directory survived render generation without --cfg: %v", err)
	}
}
