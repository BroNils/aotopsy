package run

import (
	"slices"
	"strings"
	"testing"

	"aotopsy/tools/semoracle/judge"
)

func cause(population, sample, name string, va uint64, size int, v judge.Verdict, reason, detail string) Result {
	r := result(sample, name, va, v, reason)
	r.Population, r.Size, r.Finding.Detail = population, size, detail
	return r
}

// blocks are the parts of a text between empty lines.
func blocks(t *testing.T, results []Result) []string {
	t.Helper()
	var out strings.Builder
	Causes(&out, results)
	return strings.Split(strings.TrimSpace(out.String()), "\n\n")
}

func TestCauses(t *testing.T) {
	const lost = " is in a register that a caller, this one or another, has lost in a call and not set since"
	results := []Result{
		cause(Wide, "dart-3.4.3-gt-arm64", "A.b", 0x1000, 400, judge.Differs, "argument-extra", "argument 3 of RangeError.checkValidRange"+lost),
		cause(Wide, "dart-3.14.0-gt-arm64", "A.b", 0x1100, 300, judge.Differs, "argument-extra", "argument 1 of _Uint16ArrayView.[]="+lost),
		cause(Wide, "dart-3.10.7-gt-x64", "new C", 0x1200, 200, judge.Differs, "argument-extra", "argument 2 of new Map<K, V>.from"+lost),
		cause(BW, "dart-3.14.0-bw-x64", "bwD", 0x1300, 100, judge.Differs, "argument-extra", "argument 2 of runApp"+lost),
		cause(BW, "dart-3.5.0-x64", "bwE", 0x1400, 100, judge.Differs, "argument-extra", "argument 0 of <anonymous closure>"+lost),
		cause(Wide, "dart-2.12.0-prenn-x64", "F.g", 0x2000, 64, judge.Differs, "result", "13.1875, the machine has 0x10e000009"),
		cause(Wide, "dart-2.10.0-prenn-x64", "F.g", 0x2000, 32, judge.Differs, "result", "-7, the machine has 0x3e8"),
		cause(Wide, "dart-2.10.0-prenn-x64", "F.h", 0x2100, 32, judge.Differs, "result", `"the machine", the machine has "many"`),
		cause(Wide, "dart-2.10.0-prenn-x64", "H.i", 0x3000, 32, judge.Honest, "tainted-branch", "smi-notation"),
		cause(Wide, "dart-2.10.0-prenn-x64", "H.j", 0x3100, 32, judge.Equal, "", ""),
	}
	results[0].AfterCall, results[3].AfterCall = true, true

	got := blocks(t, results)
	n := slices.IndexFunc(got, func(b string) bool { return strings.Contains(b, "argument-extra") })
	if n < 0 {
		t.Fatalf("no argument-extra in %q", got)
	}
	largest := got[n]
	for _, want := range []string{
		"5  differs argument-extra: argument N of X" + lost,
		"arm64 2, x64 3", "3.4.3 to 3.14.0", "2 after a call",
		// The three smallest, and of two that are as small the first.
		"scripts/oracle.sh explain ~/dev/rsi_samples/dart-3.14.0-bw-x64.so 0x1300", "bwD",
		"scripts/oracle.sh explain ~/dev/backward_gt/out/dart-3.5.0-x64.so 0x1400",
		"scripts/oracle.sh explain samples/dart-3.10.7-gt-x64.so 0x1200",
	} {
		if !strings.Contains(largest, want) {
			t.Errorf("no %q in\n%s", want, largest)
		}
	}
	if strings.Contains(largest, "0x1000") || strings.Contains(largest, "0x1100") || strings.Count(largest, "explain") != 3 {
		t.Errorf("not the three smallest:\n%s", largest)
	}
	all := strings.Join(got, "\n\n")
	order := []string{"argument-extra", "2  differs result: N, the machine has N", "1  differs result: S, the machine has S", "1  honest tainted-branch: smi-notation"}
	at := 0
	for _, want := range order {
		n := strings.Index(all[at:], want)
		if n < 0 {
			t.Fatalf("no %q behind the ones before in\n%s", want, all)
		}
		at += n
	}
	if !strings.Contains(all, "2.10.0 to 2.12.0") || strings.Contains(all, "H.j") || strings.Contains(all, "checkValidRange") {
		t.Errorf("%s", all)
	}
	reversed := slices.Clone(results)
	slices.Reverse(reversed)
	if again := strings.Join(blocks(t, reversed), "\n\n"); again != all {
		t.Errorf("in another order\n%s\nwant\n%s", again, all)
	}

	// The real app counts and is not shown.
	app := append(results, secret(judge.Differs, "argument-extra"), secret(judge.Differs, "argument-extra"))
	text := strings.Join(blocks(t, app), "\n\n")
	noSecret(t, "the list of causes", text)
	if strings.Contains(text, secretKey) || !strings.Contains(text, "2  differs argument-extra") || !strings.Contains(text, "real app") {
		t.Errorf("%s", text)
	}
}

// A word of a name must not come through as one of the oracle's own.
func TestCausesKeepOnlyWhatTheOracleSays(t *testing.T) {
	for detail, want := range map[string]string{
		"the length of AllocateUint8Array":                                                 "the length of X",
		"argument 1 of describe: the class of paint":                                       "argument N of X: the class of X",
		"_Foo@123.bar_1a2b, the machine calls the stub AllocateArray":                      "X, the machine calls the stub X",
		"the text does not store 0x1f at 14 of _List":                                      "the text does not store N at N of X",
		"differs behind a parameter read as a raw word: result 2, the machine has 0x3":     "differs behind a parameter read as a raw word: result N, the machine has N",
		"neither null, the machine has 0x31 nor NaN, the machine has the double -1.2e+148": "neither null, the machine has N nor N, the machine has the double N",
		"[0x1762d4001] = 0x2":          "[N] = N",
		"unknown name local_m8":        "unknown name X",
		`"a \"quoted\" word" and more`: "S and more",
		"pool-placeholder":             "pool-placeholder",
		"":                             "",
	} {
		if got := generalize(detail); got != want {
			t.Errorf("%q: %q, want %q", detail, got, want)
		}
	}
}
