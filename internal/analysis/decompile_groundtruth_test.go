package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
)

// Decompiler fidelity gate (P0 of .tmp/review/MASTER-PLAN.md).
//
// TestDecompileCorpus only proves the emitter does not die and keeps CFG
// coverage. It cannot see a decompiler that is structurally complete and
// semantically wrong -- `a ~/ b` rendered as a runtime-stub call, a string
// literal masked with `& 0xffffffff`, a `<SubtypeTestCache>` argument -- which
// is what the pseudocode actually looks like today.
//
// This test measures two things on the compare_sample ground truth (the
// app's own lib/*.dart, which the binaries were built from):
//
//   - RECALL of facts the source states and the binary holds (docs/rsi/SPEC.md
//     1c). A function is the largest symbol of its name in the -gt twin of the
//     sample. Each direct call in its code that lands in the code of another app
//     function, which its source calls, is demanded of its text, and each string
//     literal of the sources that its code loads from the object pool, whichever
//     function the source wrote it in. Both are read by the facts of the
//     execution oracle, not by the decompiler. And every literal of the sources
//     that the program holds as a value, in the pool or in a constant object,
//     must be printed by some function whose code loads it or that object. A
//     literal is a string or a constant piece of an interpolating one.
//   - DEFECT counts: constructs that are never source, so they only go down.
//
// Not measured, so a loss of these goes unseen:
//   - a string that the compiler has folded together out of several, as
//     "analytics:user_email:email:user@example.com";
//   - which of two equal strings is printed: "prod" and "test" are fields of
//     const ConfigData objects that runGroundTruth loads and does not print,
//     and only the lack of "prod" shows, because another function prints a
//     "test" of its own. A function is not asked for what only a constant
//     object holds;
//   - a literal or piece with an escape or shorter than three characters;
//   - a call that is not direct (through a class or a closure), one of an
//     exception handler, one of a name that the sources declare twice (area(),
//     name(), process()), and the arguments of any call.
//
// The text is that of the stripped sample; the twin only says where its
// functions are. The facts of the sources are frozen in
// testdata/decompile_truth.json (extracted once by AOTOPSY_UPDATE_TRUTH=1) so
// the test needs the binaries but not the Dart project. The numbers of
// functions and facts and the list of the misses are exact. Take a miss off
// the list and lower a defect ceiling when the decompiler improves, never the
// reverse.

const truthFile = "testdata/decompile_truth.json"

type truthFunc struct {
	Class    string   `json:"class,omitempty"` // of a member
	Literals []string `json:"-"`               // only of what the meter demands, by factMeter.demanded
	Callees  []string `json:"callees,omitempty"`
}

type truthSet struct {
	Source   string   `json:"source"`
	Literals []string `json:"literals"` // all literals and pieces of the sources, sorted
	// Funcs are keyed by name, those of a name that is declared more than once by
	// class and name.
	Funcs map[string]truthFunc `json:"funcs"`
}

// symbol is the name that the function of the key name has in a symbol table.
func (ts truthSet) symbol(name string) string {
	if class := ts.Funcs[name].Class; class != "" {
		return class + "." + name
	}
	return name
}

// qualityFloors are the measured floors per sample (see the log line the test
// prints); the defects are ceilings.
type qualityFloor struct {
	// The numbers of what is measured, which must match, so that a meter that loses demands
	// does not pass.
	funcs, literals, callees, sourceLiterals int

	maxDefects map[string]int
}

// The facts that the text does not print, the same on both architectures. The lists are
// exact: a fact that is newly lost fails the test, and one that is printed again fails it
// until it is taken off.
var (
	// function "literal"
	lostLiterals = []string{
		`nestedTryCatch "inner-error: "`, // no catch body is printed
		`nestedTryCatch "outer-error: "`,
		`rangeGuardSubstring "hello"`, // the text is substring(6)
	}
	// function -> callee xN, of N calls that are not printed
	lostCalls []string
	// literals of the sources that no function prints which loads them
	lostSources = []string{
		`"Run again"`, // a field of a const Text
		`"inner-error: "`,
		`"outer-error: "`,
		`"prod"`, // a field of a const ConfigData
	}
)

// Measured (59 ground-truth functions each). History:
//
//	baseline (b031828):  arm64 lit 50.0 / x64 lit 45.2, masked_string 140/129, double_mask 6/58,
//	                     orphan 192/111, goto 362/384, local_mN 534/608
//	P4.1 (this file):    string/object literals no longer masked, redundant re-masks dropped,
//	                     x64 R8L..R15L (Go-syntax 32-bit view) aliased to their 64-bit register,
//	                     elided stack-overflow/write-barrier stub blocks no longer listed as orphans.
//
//	P4.2 (stmt_box.go):  BoxInt64 Smi-or-Mint diamonds collapsed after emission
//	                     (goto_block 277/285 -> 249/257, local_mN 534/544 -> 529/540,
//	                     x64 const_masked 29 -> 1). orphan_block is unchanged: orphans come
//	                     from the walk's depth budget, which runs BEFORE this text pass.
//	P4.4 (stmt_interp.go, + pure-goto diamond rule in stmt_box.go): string templates rebuilt from
//	                     the array element stores; `if (c) {L: X} else {goto L}` collapsed when c has
//	                     no call (what the array-store Smi/barrier check leaves behind): goto_block
//	                     249/257 -> 127/133, stack_sp_leak 144/146 -> 141/143, raw_register arm64
//	                     45 -> 41. interpolate_call (new counter) is 127 in these 59 functions
//	                     (call-valued and conditional pieces block the fold); across the first 3000
//	                     functions of the 3.9.2 sample the remaining `_interpolate(` calls went
//	                     253 -> 190 (arm64) and 255 -> 189 (x64), template strings 6/0 -> 54/56.
//
//	orphans (emit_walk.go): the barrier-check block can be emitted as a helper AFTER the
//	                     orphan scan, so its stub path was not yet marked elided and was
//	                     listed as lost code (with a `goto` to it left behind). An unreached
//	                     block that is only a call to a *WriteBarrier / StackOverflowStub
//	                     symbol is now accounted for, and same-indent continuations
//	                     (fallthrough, jump, elided branch) no longer consume nesting depth.
//	                     orphan_block 107/143 -> 11/47, goto_block 127/133 -> 32/38.
//
//	P7 (outargs.go, lift.go):
//	                     (3.0.5+) the SP-relative outgoing slots written since the previous call are
//	                     the call's stack arguments (MoveArgument); they are now printed as the
//	                     argument list and the slot stores are removed: stack_sp_leak 140/142 -> 0/2;
//	                     3000 functions: slot statements arm64 2679 -> 155, x64 3256 -> 699.
//	                     Two soundness fixes found on the way: (a) a mnemonic with no handler left its
//	                     destination register's OLD value in place (the SBFIZ that Smi-tags `version`
//	                     left `local_m8`, printing `"$name v$name"`); unhandled defs are now dropped,
//	                     and SBFX/SBFIZ #1 (SmiUntag/SmiTag) are modelled; raw_register arm64 42 -> 49;
//	                     (b) the pure-goto diamond rule is limited to Smi tests (`>> 0 & 1`): a bool bit
//	                     test is a real branch whose join value differs by path.
//
//	join variables (phi.go, smislow.go, lift.go isStableSlotValue):
//	                     a register defined differently on the paths into a block is a join
//	                     variable assigned on every edge (it printed the first walked path's
//	                     value: constant ternaries, loops returning 0). The Smi-or-Mint
//	                     box/unbox triangles are recognised on the CFG and their slow path
//	                     elided, replacing the text-level Mint rule of P4.2; a reload of a
//	                     spill slot reads the literal/join variable/temp its path stored.
//	                     Also undoes a regression of the bitfield lift (SmiTag as
//	                     `x.toSigned(31) << 1` was taken for a call by the Smi-rejoin rule;
//	                     `ubfx #0, #32` re-masked a 32-bit value): goto_block 60/47 -> 31/41,
//	                     local_mN 538/536 -> 392/388, const_masked 7/2 -> 1/1, double_mask
//	                     7/0 -> 0/0, orphan_block 11/10 -> 10/9, raw_register arm64 47 -> 42,
//	                     interpolate_call 127 -> 126.
//	LoadClassIdMayBeSmi (smislow.go): the Smi path's kSmiCid is classId(o) too:
//	                     goto_block x64 41 -> 39, local_mN 392/388 -> 391/387.
//	memory operands (lift.go addressExpr, stackmodel.go): x64 SIB operands lost their
//	                     index register and LEA was read as a field load, so
//	                     `local_m56.f15.f15 = v` was printed for the store to element
//	                     local_m16; it is now `*(local_m56.f15 + (local_m16 << 2) + 15)`.
//	                     The 4 x64 local_mN this adds are those index locals (387 had
//	                     been measured on the wrong address). x64 PushRegisters' XMM
//	                     saves through [rsp] are restores, not stack traffic:
//	                     stack_sp_leak x64 2 -> 0.
//	call arguments (call.go callArgs, context.go): bound by the callee's calling
//	                     convention; register-CC parameters named from the function's own
//	                     code: raw_register arm64 42 -> 34, local_mN 391/391 -> 390/390.
//	integer division (divpaths.go, magicdiv.go): the zero check, x64's -1 and 32-bit
//	                     paths and the Euclidean fix-up are the operator's own; a caught
//	                     division-by-zero throw keeps its try: goto_block x64 39 -> 31,
//	                     orphan_block arm64 10 -> 8.
//
// (History: x64 orphan_block had risen 111 -> 143 after the R8L aliasing fix, for the same
// reason: more barrier checks were recognised, so more stub blocks were left unmarked.)
//
//	bodies and held facts (docs/rsi/SPEC.md 1c): the numbers above are of a meter that took
//	                     the first function of a bare name, the tear-off for _runAll and a
//	                     framework initState, and demanded facts that the compiler had removed.
//	                     Recall was 73.8% of literals and 80.0% of callees; none of those is
//	                     comparable. The two bodies that it did not see add the goto_block,
//	                     interpolate_call, local_mN, orphan_block and raw_register counts over
//	                     what it measured. Missing: "hello", which rangeGuardSubstring passes
//	                     to substring; "inner-error: " and "outer-error: " of the two catch
//	                     bodies of nestedTryCatch; "prod", a field of a const ConfigData; and
//	                     "Run again", of a const Text. Both functions of a name are measured:
//	                     the local_mN count includes 11 of _CompareHomePageState.build.
var qualityFloors = map[string]qualityFloor{
	"dart-3.9.2-arm64.so": {
		funcs: 159, literals: 265, callees: 185, sourceLiterals: 251,
		maxDefects: map[string]int{
			"SubtypeTestCache_arg": 0, "const_masked": 0, "double_mask": 0, "dynamicCall_dispatchTarget": 0,
			"goto_block": 4, "interpolate_call": 8, "local_mN": 301, "masked_string_literal": 0, "orphan_block": 2,
			"raw_register": 3, "runtime_stub_call": 0, "stack_sp_leak": 0,
		},
	},
	"dart-3.9.2-x64.so": {
		funcs: 159, literals: 265, callees: 185, sourceLiterals: 251,
		maxDefects: map[string]int{
			"SubtypeTestCache_arg": 0, "const_masked": 0, "double_mask": 0, "dynamicCall_dispatchTarget": 0,
			"goto_block": 5, "interpolate_call": 7, "local_mN": 382, "masked_string_literal": 0, "orphan_block": 2,
			"raw_register": 0, "runtime_stub_call": 0, "stack_sp_leak": 0,
		},
	},
}

var defectPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"dynamicCall_dispatchTarget", regexp.MustCompile(`dynamicCall\(dispatchTarget`)},
	{"SubtypeTestCache_arg", regexp.MustCompile(`<SubtypeTestCache>`)},
	{"orphan_block", regexp.MustCompile(`orphan block`)},
	{"goto_block", regexp.MustCompile(`goto block_`)},
	{"local_mN", regexp.MustCompile(`\blocal_m\d+`)},
	{"masked_string_literal", regexp.MustCompile(`"\s*& 0xffffffff`)},
	{"double_mask", regexp.MustCompile(`& 0xffffffff & 0xffffffff`)},
	{"const_masked", regexp.MustCompile(`\((false|true|null|\d+) & 0x[0-9a-f]+\)`)},
	{"runtime_stub_call", regexp.MustCompile(`CallToRuntime\(`)},
	// A string interpolation still shown as the runtime call instead of a template.
	{"interpolate_call", regexp.MustCompile(`_StringBase\._interpolate(?:Single)?\(`)},
	{"stack_sp_leak", regexp.MustCompile(`\bstack_sp\b`)},
	{"raw_register", regexp.MustCompile(`\bx\d{1,2}\b`)},
}

var (
	reDartFnDecl    = regexp.MustCompile(`(?m)^[ \t]*(?:static[ \t]+)?(?:[\w<>?,.\[\]]+[ \t]+)+(\w+)[ \t]*\([^;{}]*\)[ \t]*(?:async\*?[ \t]*)?(?:\{|=>)`)
	reDartClass     = regexp.MustCompile(`(?m)^[ \t]*(?:abstract[ \t]+)?class[ \t]+(\w+)[^{;]*\{`)
	reDartDirective = regexp.MustCompile(`(?m)^[ \t]*(?:import|export|part)\b[^;]*;`)
	reDartCall      = regexp.MustCompile(`\b(\w+)[ \t]*\(`)
	// reHashSuffix is what the printer puts behind a name: "_b7a64", "@369406949".
	reHashSuffix = regexp.MustCompile(`(.)(?:_[0-9a-f]{3,}|@\d+)+$`)
	rePrinted    = regexp.MustCompile(`([A-Za-z_$][\w$@]*(?:\.[\w$@]+)*)\(`)
)

var dartNotFn = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true}

// stripDartComments removes // and /* */ comments (not those inside string
// literals, e.g. the `//` of 'https://...') and @pragma(...) annotation lines,
// so a stray apostrophe in a comment cannot desynchronise the string scan.
func stripDartComments(src string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return b.String()
			}
			i += end + 3
		case c == '\'' || c == '"':
			quote = c
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return rePragma.ReplaceAllString(b.String(), "")
}

var reHasAlnum = regexp.MustCompile(`[A-Za-z0-9]`)

var rePragma = regexp.MustCompile(`(?m)^[ \t]*@pragma\([^\n]*\)[ \t]*$`)

// matchBrace returns the index just past the brace block starting at src[open],
// skipping braces inside simple string literals.
func matchBrace(src string, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(src)
}

// matchArrow returns the index of the ; that ends the => body that starts at src[i],
// skipping brackets and simple string literals.
func matchArrow(src string, i int) int {
	depth := 0
	var quote byte
	for ; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ';':
			if depth == 0 {
				return i
			}
		}
	}
	return len(src)
}

// isNameByte says whether c can be in an identifier that follows a $ in a string.
func isNameByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// dartLiterals are the string literals of a source that are facts: three characters or
// more, a letter or digit among them, and nothing to unescape. Of an interpolating string
// these are the pieces between what it interpolates, and the literals inside its ${}.
func dartLiterals(src string) []string {
	var out []string
	var str func(i int) int
	// code reads from i to the end, or in an interpolation to the brace that closes it.
	code := func(i int, inside bool) int {
		for depth := 0; i < len(src); i++ {
			switch src[i] {
			case '\'', '"':
				i = str(i) - 1
			case '{':
				depth++
			case '}':
				if inside && depth == 0 {
					return i + 1
				}
				depth--
			}
		}
		return i
	}
	str = func(i int) int { // src[i] is the opening quote
		quote, start, j, plain := src[i], i+1, i+1, true
		piece := func(end int) {
			if s := src[start:end]; plain && len([]rune(s)) >= 3 && reHasAlnum.MatchString(s) {
				out = append(out, s)
			}
		}
		for j < len(src) && src[j] != quote && src[j] != '\n' {
			switch {
			case src[j] == '\\':
				plain, j = false, j+2
			case strings.HasPrefix(src[j:], "${"):
				piece(j)
				j = code(j+2, true)
				start, plain = j, true
			case src[j] == '$':
				piece(j)
				for j++; j < len(src) && isNameByte(src[j]); j++ {
				}
				start, plain = j, true
			default:
				j++
			}
		}
		piece(min(j, len(src)))
		return j + 1
	}
	code(0, false)
	return out
}

// extractTruth derives the facts of Dart sources: what each function calls, and the string
// literals of all the code. A function goes by its name, and by class and name when the
// sources declare the name more than once; a call of such a name is no fact, as it does not
// say which function is meant.
func extractTruth(srcs map[string]string) (map[string]truthFunc, []string) {
	type fn struct{ name, class, body string }
	var fns []fn
	names := map[string]int{}
	files := make([]string, 0, len(srcs))
	for f := range srcs {
		files = append(files, f)
	}
	sort.Strings(files)
	all := map[string]bool{}
	for _, f := range files {
		src := stripDartComments(srcs[f])
		for _, s := range dartLiterals(reDartDirective.ReplaceAllString(src, "")) {
			all[s] = true
		}
		classes := reDartClass.FindAllStringSubmatchIndex(src, -1)
		for _, m := range reDartFnDecl.FindAllStringSubmatchIndex(src, -1) {
			name := src[m[2]:m[3]]
			if dartNotFn[name] {
				continue
			}
			class := ""
			for _, c := range classes {
				if c[1] <= m[0] && m[0] < matchBrace(src, c[1]-1) {
					class = src[c[2]:c[3]]
				}
			}
			var body string
			if open := m[1] - 1; src[open] == '{' {
				body = src[open:matchBrace(src, open)]
			} else { // =>
				body = src[m[1]:matchArrow(src, m[1])]
			}
			fns = append(fns, fn{name, class, body})
			names[name]++
		}
	}
	out := map[string]truthFunc{}
	for _, f := range fns {
		callees := map[string]bool{}
		for _, m := range reDartCall.FindAllStringSubmatch(f.body, -1) {
			if m[1] != f.name && names[m[1]] == 1 && !dartNotFn[m[1]] {
				callees[m[1]] = true
			}
		}
		key, tf := f.name, truthFunc{Class: f.class, Callees: sortedKeys(callees)}
		if names[f.name] > 1 {
			if f.class == "" {
				continue // two top-level functions of one name have nothing to tell them apart
			}
			key, tf.Class = f.class+"."+f.name, "" // the key is the symbol
		}
		out[key] = tf
	}
	return out, sortedKeys(all)
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func loadOrBuildTruth(t *testing.T) truthSet {
	t.Helper()
	if os.Getenv("AOTOPSY_UPDATE_TRUTH") == "1" {
		home, _ := os.UserHomeDir()
		dir := filepath.Join(home, "dev", "compare_sample", "lib")
		srcs := map[string]string{}
		for _, f := range []string{"ground_truth.dart", "signal_ground_truth.dart", "main.dart"} {
			b, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				t.Fatalf("AOTOPSY_UPDATE_TRUTH=1 needs %s: %v", filepath.Join(dir, f), err)
			}
			srcs[f] = string(b)
		}
		funcs, lits := extractTruth(srcs)
		ts := truthSet{Source: "compare_sample/lib/{ground_truth,signal_ground_truth,main}.dart", Literals: lits, Funcs: funcs}
		b, err := json.MarshalIndent(ts, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(truthFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s: %d functions", truthFile, len(ts.Funcs))
		return ts
	}
	b, err := os.ReadFile(truthFile)
	if err != nil {
		t.Fatalf("%s missing: regenerate with AOTOPSY_UPDATE_TRUTH=1 (needs ~/dev/compare_sample): %v", truthFile, err)
	}
	var ts truthSet
	if err := json.Unmarshal(b, &ts); err != nil {
		t.Fatal(err)
	}
	return ts
}

// factMeter is what the meter knows of a sample: the text comes from the stripped binary,
// the addresses of its functions from the symbols of the -gt twin, and what the code of a
// function holds from the facts of the oracle.
type factMeter struct {
	t       *testing.T
	ctx     *AnalysisContext
	img     *facts.Image
	symbols map[string]facts.Func // the largest function of each name in the twin
	entries map[string][]int      // the entries of the pool that each string value is, or that lead to it
}

func openMeter(t *testing.T, sample string) *factMeter {
	t.Helper()
	path := corpusSample(t, sample)
	arch := strings.LastIndex(sample, "-")
	m := &factMeter{t: t, symbols: map[string]facts.Func{}}
	var err error
	if m.ctx, err = LoadContext(path); err != nil {
		t.Fatalf("%s: LoadContext: %v", sample, err)
	}
	t.Cleanup(func() { _ = m.ctx.Close() })
	if m.img, err = facts.Open(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.img.Close() })
	twin, err := facts.Open(corpusSample(t, sample[:arch]+"-gt"+sample[arch:]))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = twin.Close() }()

	for va, name := range twin.Symtab() {
		of, ok := twin.Func(va)
		fn, found := m.img.Func(va)
		if !ok || !found || of.VA != va || fn.VA != va || !bytes.Equal(fn.Code, of.Code) {
			t.Fatalf("%s: the code of %s at %#x is not that of the twin", sample, name, va)
		}
		if old, ok := m.symbols[name]; !ok || fn.Size > old.Size || fn.Size == old.Size && fn.VA < old.VA {
			m.symbols[name] = fn
		}
	}
	m.entries = heldStrings(m.img, m.ctx.VMResult, m.ctx.Result)
	return m
}

// heldStrings are the strings that an entry of the pool is, or that an array or a constant
// object holds which an entry leads to, with those entries. The names of classes, members and
// enum constants are String objects too, and no values. An arguments descriptor is an array
// of names.
func heldStrings(img *facts.Image, vm, iso *cluster.Result) map[string][]int {
	text := map[int]string{}
	for _, snap := range []*cluster.Result{vm, iso} {
		if snap == nil {
			continue
		}
		for _, s := range snap.Strings {
			text[s.RefID] = s.Value
		}
	}
	parts := map[int][]int{} // what an array or an object holds
	for _, a := range iso.Arrays {
		parts[a.RefID] = a.ElementRefIDs
	}
	for _, in := range iso.Instances {
		// The first String among the fields of an enum constant is _Enum._name, which the
		// constructor of _Enum declares behind the index (SDK @3.9.2 sdk/lib/core/enum.dart:104-111).
		unnamed := isEnum(img, int32(in.CID))
		for _, f := range in.Fields {
			if _, ok := text[f.Ref]; ok && unnamed {
				unnamed = false
				continue
			}
			parts[in.RefID] = append(parts[in.RefID], f.Ref)
		}
	}
	held := map[string][]int{}
	for n := 0; ; n++ {
		s, ok := img.Pool(n)
		if !ok {
			return held
		}
		if s.Ref <= 0 || s.ArgsDesc != nil {
			continue
		}
		seen := map[int]bool{}
		var walk func(ref int)
		walk = func(ref int) {
			if seen[ref] {
				return
			}
			seen[ref] = true
			if str, ok := text[ref]; ok {
				held[str] = append(held[str], n)
			}
			for _, part := range parts[ref] {
				walk(part)
			}
		}
		walk(s.Ref)
	}
}

// function is the code of that symbol, false when the binary has none.
func (m *factMeter) function(symbol string) (facts.Func, bool) {
	fn, ok := m.symbols[symbol]
	return fn, ok
}

// holds says whether the program holds that string as a value.
func (m *factMeter) holds(literal string) bool { return len(m.entries[literal]) > 0 }

func (m *factMeter) decode(t *testing.T, fn facts.Func) *machine.Decoded {
	t.Helper()
	d, err := machine.Decode(m.img, fn)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// loads are the strings that the code of fn reads from the object pool.
func (m *factMeter) loads(t *testing.T, fn facts.Func) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, idx := range m.decode(t, fn).PoolLoads() {
		if s, ok := m.img.Pool(idx); ok && s.IsStr {
			out[s.Str] = true
		}
	}
	return out
}

// demanded is what a text of the function name can be asked for: a callee of its source
// once for each direct call of its code that lands in that one, and each literal of the
// sources that its code loads. ok is false when the binary has no code of it.
func (m *factMeter) demanded(truth truthSet, name string) (out truthFunc, ok bool) {
	m.t.Helper()
	fn, ok := m.function(truth.symbol(name))
	if !ok {
		return out, false
	}
	calls := map[uint64]int{} // the direct calls that land in each function
	d := m.decode(m.t, fn)
	for _, va := range d.All() {
		if i, _ := d.At(va); i.Call && i.Target != 0 {
			if to, ok := m.img.Func(i.Target); ok {
				calls[to.VA]++
			}
		}
	}
	for _, c := range truth.Funcs[name].Callees {
		if to, ok := m.function(truth.symbol(c)); ok {
			for range calls[to.VA] {
				out.Callees = append(out.Callees, c)
			}
		}
	}
	loads := m.loads(m.t, fn)
	for _, lit := range truth.Literals {
		if loads[lit] {
			out.Literals = append(out.Literals, lit)
		}
	}
	return out, true
}

// loaders are, for each of the literals that the program holds, the functions whose code
// loads it, or loads an object that leads to it.
func (m *factMeter) loaders(literals []string) map[string][]uint64 {
	m.t.Helper()
	byEntry := map[int][]uint64{}
	for _, fn := range m.img.Funcs() {
		for _, idx := range m.decode(m.t, fn).PoolLoads() {
			byEntry[idx] = append(byEntry[idx], fn.VA)
		}
	}
	out := map[string][]uint64{}
	for _, lit := range literals {
		if !m.holds(lit) {
			continue
		}
		out[lit] = []uint64{}
		for _, idx := range m.entries[lit] {
			out[lit] = append(out[lit], byEntry[idx]...)
		}
	}
	return out
}

// texts is the pseudocode of the functions that the demands are about, by the address of
// their code: the measured ones, and those that load a literal of the sources.
func (m *factMeter) texts(t *testing.T, d demands) map[uint64]string {
	t.Helper()
	wanted := map[uint64]bool{}
	for _, f := range d.funcs {
		wanted[f.va] = true
	}
	for _, vas := range d.loaders {
		for _, va := range vas {
			wanted[va] = true
		}
	}
	sym := func(va uint64) (string, bool) {
		n, ok := m.ctx.SymbolNames[va]
		return n, ok && n != ""
	}
	poolLk := func(i int) (string, bool) { n, ok := m.ctx.PoolDisplay[i]; return n, ok }
	out := map[uint64]string{}
	for _, cr := range m.ctx.Ranges {
		if cr.Size == 0 || cr.RefID < 0 {
			continue
		}
		fs, ok := m.ctx.Slice(cr)
		if !ok || !wanted[fs.VA] {
			continue
		}
		fir, err := m.ctx.FuncIRFor(cr)
		if err != nil || fir == nil || len(fir.Blocks) == 0 {
			continue
		}
		out[fs.VA] = decompiler.EmitPseudocode(fir, sym, poolLk).Source
	}
	return out
}

// isEnum says whether the class extends _Enum, the base of every enum since Dart 2.17.
func isEnum(img *facts.Image, id int32) bool {
	for seen := map[int32]bool{}; !seen[id]; {
		seen[id] = true
		c, ok := img.Class(id)
		if !ok || c.Name == "_Enum" {
			return ok
		}
		id = c.Super
	}
	return false
}

// printed takes a text apart: the values of its string literals, which of a template are
// the constant pieces, and how often it calls each name, without the suffixes of the printer.
func printed(src string) (lits map[string]bool, calls map[string]int) {
	lits, calls = map[string]bool{}, map[string]int{}
	var code strings.Builder // the text without comments and strings
	var str func(i int) int
	// scan reads from i to the end, or in an interpolation to the brace that closes it.
	scan := func(i int, inside bool) int {
		depth := 0
		for i < len(src) {
			switch {
			case src[i] == '"':
				i = str(i + 1)
				continue
			case strings.HasPrefix(src[i:], "//"):
				n := strings.IndexByte(src[i:], '\n')
				if n < 0 {
					return len(src)
				}
				i += n
			case strings.HasPrefix(src[i:], "/*"):
				n := strings.Index(src[i+2:], "*/")
				if n < 0 {
					return len(src)
				}
				i += n + 4
				continue
			case src[i] == '{':
				depth++
			case src[i] == '}':
				if inside && depth == 0 {
					return i + 1
				}
				depth--
			}
			code.WriteByte(src[i])
			i++
		}
		return i
	}
	str = func(i int) int { // behind the opening quote
		var value []byte // of the whole string, or of the piece of a template
		template := false
		piece := func() {
			if len(value) > 0 {
				lits[string(value)] = true
			}
			value, template = value[:0], true
		}
		for i < len(src) && src[i] != '"' {
			switch {
			case strings.HasPrefix(src[i:], "${"):
				piece()
				code.WriteByte(' ')
				i = scan(i+2, true)
				code.WriteByte(' ')
			case src[i] == '$' && i+1 < len(src) && isNameByte(src[i+1]):
				piece()
				for i++; i < len(src) && isNameByte(src[i]); i++ {
				}
			case strings.HasPrefix(src[i:], `\$`):
				value, i = append(value, '$'), i+2
			default:
				r, multibyte, tail, err := strconv.UnquoteChar(src[i:], '"')
				if err != nil {
					value, i = append(value, src[i]), i+1
					continue
				}
				if multibyte || r < utf8.RuneSelf {
					value = utf8.AppendRune(value, r)
				} else {
					value = append(value, byte(r))
				}
				i = len(src) - len(tail)
			}
		}
		if !template || len(value) > 0 {
			lits[string(value)] = true
		}
		return i + 1
	}
	scan(0, false)
	for _, m := range rePrinted.FindAllStringSubmatch(code.String(), -1) {
		parts := strings.Split(m[1], ".")
		for n := range parts {
			parts[n] = reHashSuffix.ReplaceAllString(parts[n], "$1")
		}
		calls[strings.Join(parts, ".")]++
	}
	return lits, calls
}

type qualityResult struct {
	funcs                      int
	litHit, litTotal           int // demanded of one function
	calleeHit, calleeTotal     int
	sourceHit, sourceTotal     int // literals of the sources that the snapshot holds
	defects                    map[string]int
	missingLits, missingCallee []string
	missingSource              []string
	absent                     []string // functions of the sources that the binary has no code of
}

// measured is a function of the sources that the binary has code of.
type measured struct {
	name string
	va   uint64
	want truthFunc // the facts of its source that its code holds
}

// demands is what a sample holds of the facts of the sources, so what a text of it can be
// asked for.
type demands struct {
	funcs  []measured
	absent []string // functions of the sources that the binary has no code of
	// loaders has the literals of the sources that the binary holds, each with the
	// functions that load it.
	loaders map[string][]uint64
}

func (m *factMeter) demands(truth truthSet) demands {
	var d demands
	for _, name := range slices.Sorted(maps.Keys(truth.Funcs)) {
		want, ok := m.demanded(truth, name)
		if !ok {
			d.absent = append(d.absent, name)
			continue
		}
		fn, _ := m.function(truth.symbol(name))
		d.funcs = append(d.funcs, measured{name, fn.VA, want})
	}
	d.loaders = m.loaders(truth.Literals)
	return d
}

// score measures the texts, by the address of each function, against the demands.
func (d demands) score(t *testing.T, truth truthSet, texts map[uint64]string) qualityResult {
	t.Helper()
	res := qualityResult{defects: map[string]int{}, absent: d.absent}
	for _, f := range d.funcs {
		res.funcs++
		src, ok := texts[f.va]
		if !ok {
			t.Fatalf("no text for %s at %#x", f.name, f.va)
		}
		lits, calls := printed(src)
		for _, l := range f.want.Literals {
			res.litTotal++
			if lits[l] {
				res.litHit++
			} else {
				res.missingLits = append(res.missingLits, fmt.Sprintf("%s %q", f.name, l))
			}
		}
		lost := map[string]int{} // the calls that the text does not print, by callee
		for _, c := range f.want.Callees {
			res.calleeTotal++
			if sym := truth.symbol(c); calls[sym] > 0 {
				calls[sym]-- // one call of the text answers one of the code
				res.calleeHit++
			} else {
				lost[c]++
			}
		}
		for _, c := range slices.Sorted(maps.Keys(lost)) {
			res.missingCallee = append(res.missingCallee, fmt.Sprintf("%s -> %s x%d", f.name, c, lost[c]))
		}
		for _, p := range defectPatterns {
			res.defects[p.name] += len(p.re.FindAllString(src, -1))
		}
	}
	for _, lit := range slices.Sorted(maps.Keys(d.loaders)) {
		res.sourceTotal++
		if slices.ContainsFunc(d.loaders[lit], func(va uint64) bool {
			lits, _ := printed(texts[va])
			return lits[lit]
		}) {
			res.sourceHit++
		} else {
			res.missingSource = append(res.missingSource, fmt.Sprintf("%q", lit))
		}
	}
	return res
}

func measureQuality(t *testing.T, sampleName string, truth truthSet) qualityResult {
	t.Helper()
	m := openMeter(t, sampleName)
	d := m.demands(truth)
	return d.score(t, truth, m.texts(t, d))
}

// violations are the floors that r does not meet.
func (fl qualityFloor) violations(r qualityResult) []string {
	var out []string
	for _, total := range []struct {
		name      string
		got, want int
	}{
		{"measured functions", r.funcs, fl.funcs},
		{"demanded literals", r.litTotal, fl.literals},
		{"demanded calls", r.calleeTotal, fl.callees},
		{"literals of the sources in the binary", r.sourceTotal, fl.sourceLiterals},
	} {
		if total.got != total.want {
			out = append(out, fmt.Sprintf("%d %s, want %d", total.got, total.name, total.want))
		}
	}
	for _, list := range []struct {
		what      string
		got, want []string
	}{
		{"literal of a function", r.missingLits, lostLiterals},
		{"call", r.missingCallee, lostCalls},
		{"literal of the sources", r.missingSource, lostSources},
	} {
		for _, miss := range list.got {
			if !slices.Contains(list.want, miss) {
				out = append(out, fmt.Sprintf("newly lost %s: %s", list.what, miss))
			}
		}
		for _, miss := range list.want {
			if !slices.Contains(list.got, miss) {
				out = append(out, fmt.Sprintf("%s no longer lost, take it off the list: %s", list.what, miss))
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(fl.maxDefects)) {
		if r.defects[k] > fl.maxDefects[k] {
			out = append(out, fmt.Sprintf("defect %s = %d exceeds ceiling %d", k, r.defects[k], fl.maxDefects[k]))
		}
	}
	return out
}

func pct(a, b int) float64 {
	if b == 0 {
		return 100
	}
	return 100 * float64(a) / float64(b)
}

func TestDecompileFidelityGroundTruth(t *testing.T) {
	if testing.Short() {
		t.Skip("decompile fidelity measurement is slow; skipped under -short")
	}
	truth := loadOrBuildTruth(t)
	for _, sampleName := range []string{"dart-3.9.2-arm64.so", "dart-3.9.2-x64.so"} {
		t.Run(sampleName, func(t *testing.T) {
			r := measureQuality(t, sampleName, truth)
			litR, calR := pct(r.litHit, r.litTotal), pct(r.calleeHit, r.calleeTotal)
			keys := make([]string, 0, len(r.defects))
			for k := range r.defects {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var dl []string
			for _, k := range keys {
				dl = append(dl, k+"="+itoa(r.defects[k]))
			}
			t.Logf("%s: %d ground-truth functions; literal recall %d/%d (%.1f%%); callee recall %d/%d (%.1f%%); source literals %d/%d\n  defects: %s",
				sampleName, r.funcs, r.litHit, r.litTotal, litR, r.calleeHit, r.calleeTotal, calR, r.sourceHit, r.sourceTotal, strings.Join(dl, " "))
			if os.Getenv("AOTOPSY_QUALITY_VERBOSE") == "1" {
				t.Logf("missing literals: %v", r.missingLits)
				t.Logf("missing callees: %v", r.missingCallee)
				t.Logf("literals of the sources that no text prints: %v", r.missingSource)
				t.Logf("functions without code: %v", r.absent)
			}
			if r.funcs == 0 {
				t.Fatalf("%s: none of the ground-truth functions was found in the binary", sampleName)
			}
			fl, ok := qualityFloors[sampleName]
			if !ok {
				t.Fatalf("%s: no measured floor registered in qualityFloors; copy the numbers logged above", sampleName)
			}
			for _, v := range fl.violations(r) {
				t.Error(v)
			}
		})
	}
}

var meterSamples = []string{"dart-3.9.2-arm64.so", "dart-3.9.2-x64.so"}

// readelf -sW of the twins: _CompareHomePageState._runAll is there twice, the body (1720 bytes
// on arm64, 2030 on x86-64) and in front of it the tear-off (56 and 44 bytes), which the old
// meter took for the function.
func TestMeterFindsBodies(t *testing.T) {
	for sample, want := range map[string]uint64{"dart-3.9.2-arm64.so": 0x1e89a8, "dart-3.9.2-x64.so": 0x20d914} {
		t.Run(sample, func(t *testing.T) {
			m := openMeter(t, sample)
			if fn, ok := m.function("_CompareHomePageState._runAll"); !ok || fn.VA != want {
				t.Errorf("_runAll is measured at %#x (%v), want %#x", fn.VA, ok, want)
			}
			if fn, ok := m.function("MathTools.fibonacci"); ok {
				t.Errorf("fibonacci, which the twin has no symbol of, is measured at %#x", fn.VA)
			}
		})
	}
}

// The expected facts come from the sources in compare_sample/lib, the symbol table of the twin
// (which callees are code of their own) and the disassembly (who loads which pool entry):
//   - classify, dayName, fibonacci, findFirstPrime and isPrime have no symbol, so _runAll
//     cannot call them.
//   - "flutter" and "compare sample" are arguments that the compiler has moved into
//     StringTools.reverseString and countVowels; _runAll loads neither.
//   - sendEmailToAnalytics loads no pool entry at all (arm64 0x1ebf64 to 0x1ebf90: two calls).
//     logAnalytics does not load "user_email" either: the compiler has folded it into the one
//     string it loads (arm64 0x1ebf98, PP[4133]), and no String of the snapshot is "user_email".
//   - What a function loads is demanded of it wherever the source wrote it: rangeGuardSubstring
//     loads "hello" (arm64 0x1ed4a8, PP[4092]), which runGroundTruth passes to it.
//   - A constant piece of an interpolating string is a literal like any other: _runAll loads
//     twelve strings that main.dart writes, ten of them such pieces (arm64 PP[3974] to PP[3992]).
//   - A call is demanded as often as the code has it: _runAll calls safeDivide twice (arm64
//     0x1e8cb4 and 0x1e8d2c), runGroundTruth describeConfig twice.
//   - A function with a => body is one like any other: sendEmailToAnalytics calls getUserEmail
//     (arm64 0x1ebf78), which loads the address it returns.
func TestMeterDemandsOnlyWhatIsThere(t *testing.T) {
	truth := loadOrBuildTruth(t)
	for _, sample := range meterSamples {
		t.Run(sample, func(t *testing.T) {
			m := openMeter(t, sample)
			for name, want := range map[string]truthFunc{
				"_runAll": {
					Literals: []string{"--- Ground Truth ---", "--- Signal Ground Truth ---", `buildSeparator("-", 5) = `,
						`countVowels("compare sample") = `, "factorial(6) = ", "fibonacci(10) = ", "findFirstPrime(10, 20) = ",
						"isPrime(97) = ", "processItems = ", `reverseString("flutter") = `, "safeDivide(10, 0) = ",
						"safeDivide(10, 3) = "},
					Callees: []string{"buildSeparator", "countVowels", "factorial", "processItems", "reverseString",
						"runGroundTruth", "runSignalGroundTruth", "safeDivide", "safeDivide"},
				},
				"sendEmailToAnalytics": {Callees: []string{"getUserEmail", "logAnalytics"}},
				"initState":            {Callees: []string{"_runAll"}},
				"getUserEmail":         {Literals: []string{"email:user@example.com"}},
				"rangeGuardSubstring":  {Literals: []string{"hello"}},
			} {
				got, ok := m.demanded(truth, name)
				if !ok || !slices.Equal(got.Literals, want.Literals) || !slices.Equal(got.Callees, want.Callees) {
					t.Errorf("%s (%v) demands the literals %q and the callees %q, want %q and %q",
						name, ok, got.Literals, got.Callees, want.Literals, want.Callees)
				}
			}
			runGroundTruth, _ := m.demanded(truth, "runGroundTruth")
			if n := len(slices.DeleteFunc(runGroundTruth.Callees, func(c string) bool { return c != "describeConfig" })); n != 2 {
				t.Errorf("runGroundTruth demands %d calls of describeConfig, want 2", n)
			}
			fn, ok := m.function("logAnalytics")
			if folded := "analytics:user_email:email:user@example.com"; !ok || !m.loads(t, fn)[folded] {
				t.Errorf("logAnalytics (%v) does not load %q", ok, folded)
			}
			// The strings of the sources that the binary holds as values, wherever they went:
			// "prod" is a field of a const ConfigData only, "Wednesday" was folded into _runAll's
			// text, and the only String "Triangle" is the name of the class, whose name() the
			// program never calls, so the literal of that method is gone. "even" was folded too:
			// the only String "even" names TextLeadingDistribution.even, a constant of the
			// framework, which a text prints as that and not as a string.
			for lit, want := range map[string]bool{"flutter": true, "compare sample": true, "prod": true,
				"user_email": false, "Wednesday": false, "Triangle": false, "even": false} {
				if m.holds(lit) != want {
					t.Errorf("the snapshot holds the value %q: %v, want %v", lit, m.holds(lit), want)
				}
			}
		})
	}
}

// A literal is recovered as a string literal of the text or as a constant piece of one that
// interpolates, and a callee as a call. A substring of another string, a name inside a string
// and a comment are neither.
func TestMeterReadsTheText(t *testing.T) {
	lits, calls := printed("// library: package:a/b(\"c\").dart\n" +
		"dynamic f_ab12() {\n" +
		"  final t1 = logAnalytics(\"analytics:user_email:x\"); /* \"not(\" */\n" +
		"  t1.f7 = \"say \\\"hi\\\"\\n\";\n" +
		"  Class.helper_b5d4c(1);\n" +
		"  return \"a ${Class.helper_b5d4c(\"nested\")} b classify(1) $t1 tail\";\n" +
		"}\n")
	for _, lit := range []string{"analytics:user_email:x", "say \"hi\"\n", "nested", "a ", " b classify(1) ", " tail"} {
		if !lits[lit] {
			t.Errorf("the literal %q is not found", lit)
		}
	}
	for _, lit := range []string{"user_email", "c", "not(", "classify", "$t1", ""} {
		if lits[lit] {
			t.Errorf("%q is taken for a literal", lit)
		}
	}
	for name, want := range map[string]int{"logAnalytics": 1, "Class.helper": 2, "classify": 0, "b": 0} {
		if calls[name] != want {
			t.Errorf("%d calls of %s, want %d", calls[name], name, want)
		}
	}
}

// A meter that asks for nothing must not pass: the numbers of functions and of facts are
// part of the floors.
func TestFloorsNeedTheTotals(t *testing.T) {
	for _, sample := range meterSamples {
		if v := qualityFloors[sample].violations(qualityResult{}); len(v) == 0 {
			t.Errorf("%s: a meter that demands nothing meets every floor", sample)
		}
	}
}

// The known misses are exact: a fact that is printed again fails as one that is newly lost
// does, also when one of each leaves every number as it was.
func TestFloorsNameTheMisses(t *testing.T) {
	truth := loadOrBuildTruth(t)
	for _, sample := range meterSamples {
		t.Run(sample, func(t *testing.T) {
			r, fl := measureQuality(t, sample, truth), qualityFloors[sample]
			if v := fl.violations(r); len(v) > 0 {
				t.Errorf("as measured: %v", v)
			}
			if len(r.missingLits) == 0 || len(r.missingSource) == 0 {
				t.Fatal("no miss to start from")
			}
			found := r
			found.missingSource, found.sourceHit = r.missingSource[1:], r.sourceHit+1
			if len(fl.violations(found)) == 0 {
				t.Errorf("%s is printed again and the floors still hold", r.missingSource[0])
			}
			swapped := r
			swapped.missingLits = append(slices.Clone(r.missingLits[1:]), `bigSwitch "one"`)
			if len(fl.violations(swapped)) == 0 {
				t.Errorf("another literal is lost than %s and the floors still hold", r.missingLits[0])
			}
		})
	}
}

// The changes of a text that a reviewer of this meter made to try it. Each loses a fact or
// moves it, so the list of misses has to change. The two that it does not see lose a string
// that no source writes, which the meter does not measure.
func TestMeterCatches(t *testing.T) {
	type edit struct{ symbol, old, new string } // an empty old appends
	const folded = "a string that the compiler has folded together is no literal of a source"
	changes := []struct {
		name  string
		edits []edit
		limit string // why the meter does not see it
	}{
		{"a call is gone", []edit{{"checkRoot", "isRooted(", "unknownCall("}}, ""},
		{"a call of a => function is gone", []edit{{"sendEmailToAnalytics", "getUserEmail(", "unknownCall("}}, ""},
		{"one of two calls is gone", []edit{{"runGroundTruth", "describeConfig(constInstance(ConfigData), t3)", `""`}}, ""},
		{"a literal is gone", []edit{{"securityCheck", `"rooted"`, "null"}}, ""},
		{"a moved literal is gone", []edit{{"StringTools.reverseString", `"flutter"`, "null"}}, ""},
		{"the literal of a => function is gone", []edit{{"getServerIp", `"10.0.0.5"`, "null"}}, ""},
		{"a folded string is gone", []edit{{"logAnalytics", `"analytics:user_email:email:user@example.com"`, "null"}}, folded},
		{"a piece of an interpolation is gone", []edit{{"runGroundTruth", "totalArea = ", ""}}, ""},
		{"a folded interpolation is gone", []edit{{"_CompareHomePageState._runAll", `"classify(7) = odd"`, "null"}}, folded},
		{"a literal is in another function", []edit{{"securityCheck", `"rooted"`, "null"}, {"isRooted", "", "\nx = \"rooted\";"}}, ""},
		{"two literals are swapped", []edit{{"checkPtrace", `"ptrace"`, `"TracerPid"`}, {"checkTracerPid", `"TracerPid"`, `"ptrace"`}}, ""},
		{"a literal is longer", []edit{{"securityCheck", `"clean"`, `"unclean one"`}}, ""},
		{"a call is in a comment", []edit{{"checkRoot", "isRooted(", "x( // isRooted("}}, ""},
		{"a call is in a string", []edit{{"checkRoot", "isRooted(", `x("isRooted(1)" + `}}, ""},
		{"a call of another class", []edit{{"_CompareHomePageState._runAll", "StringTools.reverseString(", "Other.reverseString("}}, ""},
		// Two classes of the sources have a build(), and other functions print the string too.
		{"a literal is gone from one of two functions of a name", []edit{{"CompareApp.build", `"Compare Sample"`, "null"}}, ""},
	}
	truth := loadOrBuildTruth(t)
	for _, sample := range meterSamples {
		t.Run(sample, func(t *testing.T) {
			m := openMeter(t, sample)
			d := m.demands(truth)
			texts := m.texts(t, d)
			base := d.score(t, truth, texts)
			for _, c := range changes {
				changed := maps.Clone(texts)
				for _, e := range c.edits {
					fn, ok := m.function(e.symbol)
					src := changed[fn.VA]
					if !ok || src == "" || !strings.Contains(src, e.old) {
						t.Fatalf("%s: the text of %s has no %q to change", c.name, e.symbol, e.old)
					}
					if e.old == "" {
						src += e.new
					} else {
						src = strings.ReplaceAll(src, e.old, e.new)
					}
					changed[fn.VA] = src
				}
				r := d.score(t, truth, changed)
				caught := !slices.Equal(r.missingLits, base.missingLits) ||
					!slices.Equal(r.missingCallee, base.missingCallee) || !slices.Equal(r.missingSource, base.missingSource)
				if caught != (c.limit == "") {
					t.Errorf("%s: the misses change: %v (%s)", c.name, caught, c.limit)
				}
			}
		})
	}
}

// The facts of the sources: the functions, with a block or a => body, a member by its class
// as its symbol goes, what each calls, and every string that the code can hold, which of an
// interpolating one are its constant pieces and the literals inside its ${}. Functions of one
// name go by class and name, and a call of that name says nothing about which is meant.
func TestExtractTruth(t *testing.T) {
	funcs, lits := extractTruth(map[string]string{"a.dart": `import 'dart:convert';
@pragma('vm:never-inline')
String top() => 'arrow';
abstract class A extends B<C> {
  static int f(int n) {
    return g('count=${h("inner")} items', "it's", 'ab', top());
  }
  String kind(int n) => 'of ${top()}: $n!';
}
class E {
  String kind(int n) {
    return g(kind(n));
  }
}
int g(String s) {
  return const D(name: 'const data').n;
}
`})
	wantFuncs := map[string]truthFunc{
		"top":    {},
		"f":      {Class: "A", Callees: []string{"g", "top"}},
		"A.kind": {Callees: []string{"top"}},
		"E.kind": {Callees: []string{"g"}},
		"g":      {},
	}
	if !reflect.DeepEqual(funcs, wantFuncs) {
		t.Errorf("functions %+v, want %+v", funcs, wantFuncs)
	}
	want := []string{" items", "arrow", "const data", "count=", "inner", "it's", "of "}
	if !slices.Equal(lits, want) {
		t.Errorf("literals %q, want %q", lits, want)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
