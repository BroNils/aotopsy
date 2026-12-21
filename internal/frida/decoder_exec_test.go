package frida

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/snapshot"
)

type harnessResult struct {
	SmiNeg3HeapBits    string   `json:"smiNeg3HeapBits"`
	SmiNeg3            string   `json:"smiNeg3"`
	SmiBig             string   `json:"smiBig"`
	Nul                string   `json:"nul"`
	Tru                string   `json:"tru"`
	Fal                string   `json:"fal"`
	Str                string   `json:"str"`
	StrCompressedRef   string   `json:"strCompressedRef"`
	Mint               string   `json:"mint"`
	Dbl                string   `json:"dbl"`
	Unmapped           string   `json:"unmapped"`
	AttachedBeforeLoad int      `json:"attachedBeforeLoad"`
	Attached           []string `json:"attached"`
	Logs               []string `json:"logs"`
	WaitingLines       int      `json:"waitingLines"`
	PendingPolls       int      `json:"pendingPolls"`
	LastDelay          int      `json:"lastDelay"`
}

func runDecoderHarness(t *testing.T, nodeBin, script, mode string) harnessResult {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hooks.js")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(nodeBin, filepath.Join("testdata", "decoder_harness.cjs"), path, mode).CombinedOutput()
	if err != nil {
		t.Fatalf("harness (%s): %v\n%s", mode, err, out)
	}
	var res harnessResult
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("harness output (%s): %v\n%s", mode, err, out)
	}
	return res
}

// TestGeneratedDecoderExecutes runs the generated decodeDartVal and install
// flow under an emulation of the Frida API (testdata/decoder_harness.cjs), for
// compressed and uncompressed pointers on both 64-bit architectures. A syntax
// check alone let wrong offsets or a broken tag test ship.
func TestGeneratedDecoderExecutes(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	cases := []struct {
		name    string
		version string
		comp    bool
		arm64   bool
		regs    []string
		guard   []byte
	}{
		{"arm64_3.12.2_comp", "3.12.2", true, true, []string{"x1", "x2"}, []byte{0xfd, 0x7b, 0xbf, 0xa9}},
		{"x64_3.12.2_comp", "3.12.2", true, false, []string{"rdx", "rcx"}, []byte{0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10}},
		{"arm64_2.12.0_uncomp", "2.12.0", false, true, []string{"x1"}, []byte{0xfd, 0x7b, 0xbf, 0xa9}},
		{"x64_2.12.0_uncomp", "2.12.0", false, false, []string{"rdx"}, []byte{0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prof := snapshot.ProfileForVersion(tc.version)
			prof.BuildMode = snapshot.BuildProduct
			prof.CompressedPointers = tc.comp
			dl := BuildDartLayout(prof, tc.arm64)
			if dl == nil {
				t.Fatal("no layout")
			}
			hooks := []FridaHook{{VA: 0x1000, Name: "A.f", ArgRegs: tc.regs, GuardBytes: tc.guard}}
			script := GenerateFridaScriptWithOptions("libapp.so", tc.arm64, hooks, nil, FridaOptions{DartLayout: dl})

			res := runDecoderHarness(t, nodeBin, script, "observer")
			// An even register value is a Smi only if the value is tagged; AOT
			// can pass a non-nullable int unboxed, so the raw value leads.
			if !strings.HasPrefix(res.SmiNeg3, "0x") || !strings.HasSuffix(res.SmiNeg3, " (Smi? -3)") {
				t.Errorf("Smi -3 decoded as %q", res.SmiNeg3)
			}
			if tc.comp && !strings.HasSuffix(res.SmiNeg3HeapBits, " (Smi? -3)") {
				t.Errorf("compressed Smi with heap bits decoded as %q", res.SmiNeg3HeapBits)
			}
			if !tc.comp && res.SmiBig != "0x20000000000 (Smi? 1099511627776)" {
				t.Errorf("64-bit Smi decoded as %q", res.SmiBig)
			}
			want := map[string]string{
				"null": res.Nul, "true": res.Tru, "false": res.Fal,
				`"héllo"`: res.Str, "Mint(-123456789012345)": res.Mint, "Double(3.25)": res.Dbl,
				"0x7a00900001": res.Unmapped,
			}
			if tc.comp {
				want[`"héllo" `] = res.StrCompressedRef + " "
			}
			for w, got := range want {
				if got != w {
					t.Errorf("decoded %q, want %q", got, w)
				}
			}
			if res.AttachedBeforeLoad != 0 || !slices.Equal(res.Attached, []string{"0x10001000"}) {
				t.Errorf("observer install: before=%d attached=%v logs=%v", res.AttachedBeforeLoad, res.Attached, res.Logs)
			}

			if poll := runDecoderHarness(t, nodeBin, script, "poll"); !slices.Equal(poll.Attached, []string{"0x10001000"}) {
				t.Errorf("polling install attached %v (logs %v)", poll.Attached, poll.Logs)
			}
			mis := runDecoderHarness(t, nodeBin, script, "mismatch")
			if len(mis.Attached) != 0 || !strings.Contains(strings.Join(mis.Logs, "\n"), "GUARD MISMATCH") {
				t.Errorf("guard mismatch still attached: %v (logs %v)", mis.Attached, mis.Logs)
			}
		})
	}
}

// Without Process.attachModuleObserver (Frida < 17) and with a module that
// never loads, the script logged "waiting for ..." every 250 ms forever.
func TestGeneratedScriptPollsQuietly(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	script := GenerateFridaScriptWithOptions("libapp.so", true, []FridaHook{{VA: 0x1000, Name: "A.f"}}, nil, FridaOptions{})
	res := runDecoderHarness(t, nodeBin, script, "never")
	if res.WaitingLines != 1 || res.PendingPolls != 1 || res.LastDelay <= 250 {
		t.Fatalf("waiting lines=%d pending=%d last delay=%d, want 1 line, still polling, backed off", res.WaitingLines, res.PendingPolls, res.LastDelay)
	}
}
