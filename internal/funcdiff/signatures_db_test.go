package funcdiff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSigDB(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sigs.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadSignatureDBRejectsMalformedDB(t *testing.T) {
	const entry = `{"name":"A.f","code_size":8}`
	cases := map[string]string{
		"unknown key":          `{"schema_version":2,"dart_version":"3.9.2","arch":"arm64","count":1,"entries":[` + entry + `],"extra":1}`,
		"count mismatch":       `{"schema_version":2,"dart_version":"3.9.2","arch":"arm64","count":2,"entries":[` + entry + `]}`,
		"empty name":           `{"schema_version":2,"dart_version":"3.9.2","arch":"arm64","count":1,"entries":[{"name":"","code_size":8}]}`,
		"callee out of range":  `{"schema_version":2,"dart_version":"3.9.2","arch":"arm64","count":1,"entries":[{"name":"A.f","code_size":8,"callees":[1]}]}`,
		"missing required key": `{"schema_version":2,"dart_version":"3.9.2","count":1,"entries":[` + entry + `]}`,
		"old schema":           `{"schema_version":1,"dart_version":"3.9.2","arch":"arm64","count":1,"entries":[` + entry + `]}`,
	}
	for name, body := range cases {
		if _, err := LoadSignatureDB(writeSigDB(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := `{"schema_version":2,"dart_version":"3.9.2","arch":"arm64","count":2,"entries":[` + entry + `,{"name":"B.g","code_size":8,"callees":[0]}]}`
	if _, err := LoadSignatureDB(writeSigDB(t, ok)); err != nil {
		t.Fatalf("valid DB refused: %v", err)
	}
}

func TestSaveLoadSignatureDBRoundTrip(t *testing.T) {
	ctx := syntheticARM64Context(t, []synthFunc{
		{"A.f", []uint32{arm64MovzX0(1), arm64RET}},
		{"B.g", []uint32{arm64BL(0x08, 0x00), arm64RET}},
	})
	db := ExtractSignaturesFromContext(ctx)
	p := filepath.Join(t.TempDir(), "sigs.json")
	if err := SaveSignatureDB(p, db); err != nil {
		t.Fatalf("SaveSignatureDB: %v", err)
	}
	got, err := LoadSignatureDB(p)
	if err != nil {
		t.Fatalf("LoadSignatureDB: %v", err)
	}
	if got.Count != 2 || len(got.Entries[1].Callees) != 1 || got.Entries[1].Callees[0] != 0 {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if err := SaveSignatureDB(filepath.Join(t.TempDir(), "x.json"), nil); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Fatalf("nil DB: %v", err)
	}
}
