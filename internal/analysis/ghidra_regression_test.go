package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeGhidraHomeAcceptsWindowsBatchLaunchers(t *testing.T) {
	home := t.TempDir()
	support := filepath.Join(home, "support")
	if err := os.MkdirAll(support, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"analyzeHeadless.bat", "pyghidraRun.bat"} {
		if err := os.WriteFile(filepath.Join(support, name), []byte("@echo off\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "ghidraRun.bat"), []byte("@echo off\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	launcher, gotHome, ok := probeGhidraHome(home)
	if !ok || gotHome != home {
		t.Fatalf("probeGhidraHome = %+v, %q, %v", launcher, gotHome, ok)
	}
	if filepath.Base(launcher.Cmd) != "pyghidraRun.bat" || len(launcher.Prefix) != 1 || launcher.Prefix[0] != "-H" {
		t.Fatalf("Windows PyGhidra launcher = %+v", launcher)
	}
	gui, err := FindGhidraGUI(home)
	if err != nil || filepath.Base(gui) != "ghidraRun.bat" {
		t.Fatalf("FindGhidraGUI = %q, %v", gui, err)
	}
}

func TestGhidraProjectNameIsSourceIdentityBound(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	nameA, err := GhidraProjectName("libapp.so", a)
	if err != nil {
		t.Fatal(err)
	}
	nameB, err := GhidraProjectName("libapp.so", b)
	if err != nil {
		t.Fatal(err)
	}
	if nameA == nameB || !strings.Contains(nameA, a[:12]) || !strings.Contains(nameB, b[:12]) {
		t.Fatalf("project names are not source-identity-bound: %q %q", nameA, nameB)
	}
	if _, err := GhidraProjectName("libapp.so", "not-a-sha"); err == nil {
		t.Fatal("invalid source SHA accepted for project identity")
	}
}

func TestFindScriptPathIgnoresCWDAndHonorsExplicit(t *testing.T) {
	setHome(t, t.TempDir())
	cwd := t.TempDir()
	// Plant untrusted scripts in CWD.
	ghDir := filepath.Join(cwd, "ghidra_scripts")
	if err := os.MkdirAll(ghDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"aotopsy_apply.py", "aotopsy_prescript.py"} {
		if err := os.WriteFile(filepath.Join(ghDir, f), []byte("# untrusted\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	idaDir := filepath.Join(cwd, "ida_scripts")
	if err := os.MkdirAll(idaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(idaDir, "aotopsy_apply.py"), []byte("# untrusted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)

	if got, err := FindScriptPath(); err == nil {
		t.Fatalf("FindScriptPath loaded untrusted scripts from CWD: %s", got)
	}
	if got, err := FindIDAScript(); err == nil {
		t.Fatalf("FindIDAScript loaded untrusted script from CWD: %s", got)
	}

	gotGH, err := FindScriptPath(ghDir)
	if err != nil || gotGH != ghDir {
		t.Fatalf("FindScriptPath(explicit) = %q, %v; want %q", gotGH, err, ghDir)
	}
	gotIDA, err := FindIDAScript(idaDir)
	wantIDA := filepath.Join(idaDir, "aotopsy_apply.py")
	if err != nil || gotIDA != wantIDA {
		t.Fatalf("FindIDAScript(explicit) = %q, %v; want %q", gotIDA, err, wantIDA)
	}
}

func TestSanitizeProjectNameAndLauncherValidation(t *testing.T) {
	got := SanitizeProjectName("foo&calc.exe;rm -rf /")
	if strings.ContainsAny(got, "&; /") {
		t.Fatalf("SanitizeProjectName left unsafe characters: %q", got)
	}
	if SanitizeProjectName("...") != "aotopsy_decompile" {
		t.Fatalf("SanitizeProjectName('...') = %q, want aotopsy_decompile", SanitizeProjectName("..."))
	}

	for _, bad := range []string{"bad&calc", "a;b", "a,b", "a=b", "a(b)", "a)b"} {
		if err := ValidateGhidraLauncherArgs(`C:\ghidra\support\analyzeHeadless.bat`, []string{"ok", bad}); err == nil {
			t.Fatalf("ValidateGhidraLauncherArgs accepted %q for .bat launcher", bad)
		}
	}
	if err := ValidateGhidraLauncherArgs(`/opt/ghidra/support/analyzeHeadless`, []string{"ok", "dir&name"}); err != nil {
		t.Fatalf("ValidateGhidraLauncherArgs rejected non-batch launcher arg: %v", err)
	}

	home := t.TempDir()
	setHome(t, home)
	colonDir := filepath.Join(t.TempDir(), "a:b")
	sanitized, err := SanitizeGhidraPath(colonDir)
	if err != nil {
		t.Fatalf("SanitizeGhidraPath: %v", err)
	}
	wantReloc := filepath.Join(home, ".aotopsy", "ghidra-projects")
	if sanitized != wantReloc {
		t.Fatalf("SanitizeGhidraPath(%q) = %q, want %q", colonDir, sanitized, wantReloc)
	}
}
