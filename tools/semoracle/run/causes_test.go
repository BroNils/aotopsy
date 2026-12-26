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
		"X is a function 5", "arm64 2, x64 3", "3.4.3 to 3.14.0", "2 after a call",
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
	order := []string{"argument-extra", "1  differs result: S, the machine has S", "1  differs result: a double, the machine has a new object", "1  differs result: an integer, the machine has an integer", "1  honest tainted-branch: smi-notation"}
	at := 0
	for _, want := range order {
		n := strings.Index(all[at:], want)
		if n < 0 {
			t.Fatalf("no %q behind the ones before in\n%s", want, all)
		}
		at += n
	}
	if strings.Contains(all, "H.j") || strings.Contains(all, "checkValidRange") {
		t.Errorf("%s", all)
	}
	// Who is called is no other cause.
	const since = " is in a register that the code has not set since the last call"
	for _, callee := range []string{"selector 412", "a closure", "Foo.bar", "selector 9", "AllocateArray"} {
		results = append(results, cause(Wide, "dart-3.0.5-gt-x64", "K.l", 0x4000+uint64(len(results)), 16, judge.Differs, "argument-extra", "argument 2 of "+callee+since))
	}
	got = blocks(t, results)
	n = slices.IndexFunc(got, func(b string) bool { return strings.Contains(b, "argument-extra: argument N of X"+since) })
	if n < 0 || !strings.Contains(got[n], "5  differs") || !strings.Contains(got[n], "X is a closure 1, a function 1, a selector 2, a stub 1") {
		t.Errorf("not one cause with four kinds:\n%s", strings.Join(got, "\n\n"))
	}
	all = strings.Join(got, "\n\n")

	reversed := slices.Clone(results)
	slices.Reverse(reversed)
	if again := strings.Join(blocks(t, reversed), "\n\n"); again != all {
		t.Errorf("in another order\n%s\nwant\n%s", again, all)
	}

	// The real app counts and is not shown.
	app := append(results, secret(judge.Differs, "argument-extra"), secret(judge.Differs, "argument-extra"))
	text := strings.Join(blocks(t, app), "\n\n")
	noSecret(t, "the list of causes", text)
	if strings.Contains(text, secretKey) || !strings.Contains(text, "2  differs argument-extra, of the real app\n") {
		t.Errorf("%s", text)
	}
}

// The detail without what is of one function: no name comes through, whatever it is, and values
// of another kind are another cause.
func TestCausesKeepOnlyWhatTheOracleSays(t *testing.T) {
	const has = ", the machine has "
	for _, c := range [][3]string{
		{"object-open", "the length of AllocateUint8Array", "the length of X"},
		{"argument-open", "argument 1 of describe: the class of paint", "argument N of X: the class of X"},
		{"callee", "_Foo@123.bar_1a2b, the machine calls the stub AllocateArray", "X, the machine calls the stub X"},
		{"callee", "a.b, the machine calls the one at 0x1234", "X, the machine calls the one at N"},
		{"object-slot", "the text does not store 0x1f at 14 of _List", "the text does not store an integer at N of X"},
		{"smi-notation", "differs behind a parameter read as a raw word: result 2, the machine has 0x3", "differs behind a parameter read as a raw word: result an integer, the machine has an integer"},
		{"smi-notation", "differs behind a parameter read as a raw word: argument argument 2 of f is 7, the machine has 0x3", "differs behind a parameter read as a raw word: argument argument N of X is an integer, the machine has an integer"},
		{"smi-notation", "differs behind a parameter read as a raw word: store-missing [0x1664e701c] = 0x24", "differs behind a parameter read as a raw word: store-missing [N] = an integer"},
		{"result", "neither null, the machine has 0x31 nor NaN, the machine has the double -1.2e+148", "neither null, the machine has an integer nor a double, the machine has a double"},
		{"store-missing", "[0x1762d4001] = 0x2", "[N] = an integer"},
		{"store-missing", "[0x1762d4001] = 0x100000001", "[N] = null"},
		{"store-extra", "[0x1762d4001]", "[N]"},
		// Names that are words of the oracle too.
		{"result-open", "unknown name local_m8", "unknown name X"}, {"result-open", "unknown name length", "unknown name X"},
		{"tainted-store", "field last", "field X"}, {"tainted-store", "field hashCode", "field X"},
		{"call-or-load", "double", "X"}, {"call-or-load", "==", "X"}, {"call-extra", "_List.length", "X"},
		{"args", "last may take more than is printed", "X may take more than is printed"},
		{"args", "nobody knows what double takes", "nobody knows what X takes"},
		{"args", "BwVec.plus takes 2 arguments, printed are 0", "X takes N arguments, printed are N"},
		{"type-test", "as Iterable, the machine calls assert type is ?", "X, the machine calls X"},
		{"callee-open", "_A & ….paint, the symbol table says Precompiled__A_12", "X, the symbol table says X"},
		{"object-class", "new A, the machine makes a B", "X, the machine makes a X"},
		{"object-length", "3, the machine makes one of 4", "N, the machine makes one of N"},
		// What the oracle does not say of a name.
		{"object-open", "the function and the context of a closure", "the function and the context of a closure"},
		{"smi-notation", "nothing says whether the result of a call is tagged", "nothing says whether the result of a call is tagged"},
		{"store-open", "a field of the Thread", "a field of the Thread"}, {"args", "the operand of a type test", "the operand of a type test"},
		{"tainted-branch", "address of a new object", "address of a new object"}, {"result-open", "pool-placeholder", "pool-placeholder"},
		// What the VM calls its own is no name of the program's.
		{"thr-content", "isolate_group", "isolate_group"}, {"thr-content", "isolate", "isolate"}, {"suspend", "InitAsync", "InitAsync"},
		{"stub AssertBoolean", "AssertBoolean", ""},
		{"indirect-jump", "indirect jump without a jump table at 0x214a9c", "indirect jump without a jump table at N"},
		{"syntax", `text: line 11: cannot read "="`, "text: line N: cannot read S"},
		{"string-content", `a "quoted" word`, "X"},
		// Values. The oracle's own addresses are no numbers.
		{"result", "0x100000021" + has + "0x100000031", "true, the machine has false"},
		{"result", "null" + has + "0x100000001", "null, the machine has null"},
		{"result", "13.1875" + has + "0x10e000009", "a double, the machine has a new object"},
		{"object-slot", "4294967295" + has + "0xe000069", "an integer, the machine has a new object"}, // compressed
		{"result", "7" + has + "0x17d4db001", "an integer, the machine has an object"},
		{"argument", "argument 0 of f is 0x1725bd001" + has + "0x100000271", "argument N of X is an object, the machine has a constant"},
		{"object", "argument 0 of assert type is int is a new object" + has + "0x100000006", "argument N of X is a new object, the machine has an integer"},
		{"object", "a new object, the machine has a double", "a new object, the machine has a double"},
		{"result", "-60.5625" + has + "a box with 79.6875", "a double, the machine has a box"},
		{"result", "4" + has + "a box with -123", "a double, the machine has a box"},
		{"result", "2.5" + has + "-2", "a double, the machine has a double"}, // a double without a fraction
		{"result", "15" + has + "the double 3", "an integer, the machine has a double"},
		{"result", "+Inf" + has + "0x7", "a double, the machine has an integer"},
		{"result", "3 or -5 or 7" + has + "0xffffffffffffffff", "an integer, the machine has an integer"},
		{"result", `"or, the machine has "` + has + `"many"`, "S, the machine has S"},
		{"result", `"a \"quoted\" word"` + has + "0x64", "S, the machine has an integer"},
		{"coverage", "", ""},
	} {
		if got := generalize(c[0], c[1]); got != c[2] {
			t.Errorf("%s: %q: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
