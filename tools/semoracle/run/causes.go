package run

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/mem"
)

// common is what the functions with one cause have in common: verdict, reason, and the detail
// without what is of one function only.
type common struct {
	verdict judge.Verdict
	reason  string
	detail  string
	isApp   bool // a real app, of which no detail is kept
}

// Causes writes what the results that are not equal come from: verdict by verdict, and for
// each the causes that most functions share first. With each go its architectures and
// versions, how many differences need a call that changes memory, and how to look at its three
// smallest functions. Functions of a real app count, and are not shown; those of held-out do not
// even count.
func Causes(w io.Writer, results []Result) {
	groups := map[common][]Result{}
	for _, r := range sorted(results) {
		if r.Population == HeldOut || r.Finding.Verdict == judge.Equal {
			continue
		}
		c := common{r.Finding.Verdict, r.Finding.Reason, generalize(r.Finding.Reason, r.Finding.Detail), IsRealApp(r.Sample)}
		groups[c] = append(groups[c], r)
	}
	rank := func(v judge.Verdict) int { return slices.Index(judge.Verdicts, v) }
	order := slices.SortedFunc(maps.Keys(groups), func(a, b common) int {
		app := 0
		if a.isApp != b.isApp {
			app = 1
			if b.isApp {
				app = -1
			}
		}
		return cmp.Or(cmp.Compare(rank(a.verdict), rank(b.verdict)), cmp.Compare(len(groups[b]), len(groups[a])),
			cmp.Compare(a.reason, b.reason), cmp.Compare(a.detail, b.detail), app)
	})
	for _, c := range order {
		what := strings.TrimSpace(string(c.verdict) + " " + c.reason)
		if c.detail != "" {
			what += ": " + c.detail
		}
		if c.isApp {
			what += ", of the real app" // nothing more is kept
		}
		_, _ = fmt.Fprintf(w, "%5d  %s\n       %s\n", len(groups[c]), what, spread(groups[c]))
		if c.isApp {
			_, _ = fmt.Fprintln(w)
			continue
		}
		if kinds := calleeKinds(groups[c]); kinds != "" {
			_, _ = fmt.Fprintf(w, "       X is %s\n", kinds)
		}
		slices.SortStableFunc(groups[c], func(a, b Result) int { return cmp.Compare(a.Size, b.Size) })
		for _, r := range groups[c][:min(3, len(groups[c]))] {
			so := path.Join(Dir(r.Population, r.Sample), r.Sample+".so")
			_, _ = fmt.Fprintf(w, "       %s  # %s, %d bytes\n", explainCommand(so, r), cmp.Or(r.Func, "without a name"), r.Size)
		}
		_, _ = fmt.Fprintln(w)
	}
}

// calleeKinds counts what the arguments of a cause go to, "" if it is not about arguments.
func calleeKinds(results []Result) string {
	kinds := map[string]int{}
	for _, r := range results {
		if kind := kindOf(r.Finding.Detail); kind != "" {
			kinds[kind]++
		}
	}
	var out []string
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		out = append(out, fmt.Sprintf("%s %d", kind, kinds[kind]))
	}
	return strings.Join(out, ", ")
}

// spread says where the functions of a cause are.
func spread(results []Result) string {
	archs := map[string]int{}
	var versions []string
	after := 0
	for _, r := range results {
		archs[archOf(r.Sample)]++
		version, _, _ := strings.Cut(strings.TrimPrefix(r.Sample, "dart-"), "-")
		versions = append(versions, version)
		if r.AfterCall {
			after++
		}
	}
	var out []string
	for _, arch := range slices.Sorted(maps.Keys(archs)) {
		out = append(out, fmt.Sprintf("%s %d", arch, archs[arch]))
	}
	first, last := slices.MinFunc(versions, compareVersions), slices.MaxFunc(versions, compareVersions)
	text := strings.Join(out, ", ") + "; " + first
	if last != first {
		text += " to " + last
	}
	if after > 0 {
		text += fmt.Sprintf("; %d after a call", after)
	}
	return text
}

// compareVersions puts 3.9.2 in front of 3.10.7.
func compareVersions(a, b string) int {
	numbers := func(version string) (out []int) {
		for part := range strings.SplitSeq(version, ".") {
			n, _ := strconv.Atoi(part)
			out = append(out, n)
		}
		return out
	}
	return slices.Compare(numbers(a), numbers(b))
}

// phrases are what a detail can say of a name, as package judge, replay and machine write it.
// The first one that fits a detail counts. In what they become, X is a name and N a number.
// Everything without a name in it is not here, and stays as it is but for the numbers. A phrase
// that is missing here splits a cause by the name in it.
var phrases = func() (out []phrase) {
	const name = `(.+?)` // of the program, which can have blanks
	for _, p := range [][2]string{
		{`a field of the Thread`, "$0"},
		{`the operand of a type test`, "$0"},
		{`the result of a call`, "$0"},
		{`(address|class) of a new object`, "$0"},
		{`operand of an allocation`, "$0"},
		{`the function and the context of a closure`, "$0"},
		{`(nothing says|agrees|depends) .*`, "$0"},
		{`a call by selector, the machine calls ` + name, "a call by selector, the machine calls X"},
		{name + `, the machine calls the stub ` + name, "X, the machine calls the stub X"},
		{name + `, the machine calls the one at \S+`, "X, the machine calls the one at N"},
		{name + `, the machine calls selector \d+`, "X, the machine calls selector N"},
		{name + `, the machine calls ` + name, "X, the machine calls X"},
		{name + `, the symbol table says ` + name, "X, the symbol table says X"},
		{name + `, the text throws a value`, "X, the text throws a value"},
		{name + `, the text throws ` + name, "X, the text throws X"},
		{name + `, the machine makes an? ` + name, "X, the machine makes a X"},
		{`the machine calls a closure`, "$0"},
		{`the machine calls ` + name, "the machine calls X"},
		{`null, the code returns the result of ` + name, "null, the code returns the result of X"},
		{name + ` for a closure`, "X for a closure"},
		{name + ` for the stub ` + name, "X for the stub X"},
		{name + ` in another class than ` + name, "X in another class than X"},
		{`nobody knows what ` + name + ` takes`, "nobody knows what X takes"},
		{`too many ways to place the arguments of ` + name, "too many ways to place the arguments of X"},
		{`values are pushed that ` + name + ` does not take`, "values are pushed that X does not take"},
		{name + ` may take more than is printed`, "X may take more than is printed"},
		{name + ` does not use all that is printed`, "X does not use all that is printed"},
		{name + ` takes \d+ arguments, printed are \d+`, "X takes N arguments, printed are N"},
		{`an operation of the text may throw ` + name, "an operation of the text may throw X"},
		{`the type arguments of ` + name, "the type arguments of X"},
		{`(the (?:class|length|operands)|an operand|argument|operand) of ` + name, "$1 of X"},
		{`(unknown name|field|cast to|operator|no double for) ` + name, "$1 X"},
	} {
		out = append(out, phrase{regexp.MustCompile(`^` + p[0] + `$`), p[1]})
	}
	return out
}()

type phrase struct {
	is      *regexp.Regexp
	becomes string
}

var (
	quoted     = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	argument   = regexp.MustCompile(`^argument \d+ of (.+?)( is |: )(.*)$`)
	behind     = regexp.MustCompile(`^(differs .*?: )(?:([a-z]+(?:-[a-z]+)*) )?(.*)$`)
	neither    = regexp.MustCompile(`^neither (.*) nor (.*)$`)
	otherValue = regexp.MustCompile(`^(.*), the machine has (.*)$`)
	notStored  = regexp.MustCompile(`^the text does not store (\S+) at \d+ of .*$`)
	store      = regexp.MustCompile(`^\[0x[0-9a-f]+\](?: = (\S+))?$`)
	digits     = regexp.MustCompile(`\b(0x[0-9a-f]+|\d+)\b`)
)

// generalize is a detail without what is of one function only: X stands for a name, S for a
// string and N for a number that counts something. A value is given by its sort, since a null
// for an integer is another fault than an integer for a double.
func generalize(reason, detail string) string {
	switch {
	case reason == "call-or-load", reason == "call-or-store", reason == "goto-target", reason == "call-extra", reason == "call-missing",
		reason == "throw-missing", reason == "throw-extra", reason == "string-content":
		if detail != "" {
			return "X" // nothing but a name
		}
	case reason == "thr-content", reason == "inline-allocation", reason == "suspend":
		return detail // a field of the Thread, or a stub
	case strings.HasPrefix(reason, "stub "):
		return "" // the reason has the name already
	}
	return general(quoted.ReplaceAllString(detail, "S"))
}

func general(detail string) string {
	if m := argument.FindStringSubmatch(detail); m != nil {
		return "argument N of X" + m[2] + general(calleeAndRest(m)[1])
	}
	if m := neither.FindStringSubmatch(detail); m != nil {
		return "neither " + general(m[1]) + " nor " + general(m[2])
	}
	if m := behind.FindStringSubmatch(detail); m != nil {
		if m[2] != "" {
			m[2] += " "
		}
		return m[1] + m[2] + general(m[3])
	}
	if m := otherValue.FindStringSubmatch(detail); m != nil {
		text, machine := sortOf(m[1]), sortOf(strings.TrimPrefix(m[2], "the double "))
		if strings.HasPrefix(m[2], "the double ") {
			machine = aDouble
		} else if machine == anInteger && !strings.HasPrefix(m[2], "0x") {
			machine = aDouble // an integer of the machine is always printed as a word
		}
		if text == anInteger && !strings.HasPrefix(m[2], "the double ") && (machine == aDouble || machine == aBox) {
			text = aDouble // only for one the box or the register of a double is looked at
		}
		return text + ", the machine has " + machine
	}
	if m := notStored.FindStringSubmatch(detail); m != nil {
		return "the text does not store " + sortOf(m[1]) + " at N of X"
	}
	if m := store.FindStringSubmatch(detail); m != nil {
		if m[1] == "" {
			return "[N]"
		}
		return "[N] = " + sortOf(m[1])
	}
	for _, p := range phrases {
		if p.is.MatchString(detail) {
			return p.is.ReplaceAllString(detail, p.becomes)
		}
	}
	return digits.ReplaceAllString(detail, "N")
}

// calleeAndRest are the callee of a match of argument, and what is said of the argument. The
// callee of a type test has an " is " of its own.
func calleeAndRest(m []string) [2]string {
	if m[1] == "assert type" && m[2] == " is " {
		if class, rest, ok := strings.Cut(m[3], " is "); ok {
			return [2]string{m[1] + " is " + class, rest}
		}
	}
	return [2]string{m[1], m[3]}
}

const (
	anInteger = "an integer"
	aDouble   = "a double"
	aBox      = "a box"
	anObject  = "a new object"
)

// sortOf is what sort of value a printed one is. The oracle's own addresses are made up, so as
// numbers they say nothing, but where they lead does. An integer can have several readings
// (R1), and a double without a fraction looks like an integer.
func sortOf(value string) string {
	value, _, _ = strings.Cut(value, " or ")
	if strings.HasPrefix(value, "a box with ") {
		return aBox
	}
	if word, ok := strings.CutPrefix(value, "0x"); ok {
		w, err := strconv.ParseUint(word, 16, 64)
		if err != nil {
			return value
		}
		return sortOfWord(w)
	}
	if _, err := strconv.ParseInt(value, 10, 64); err == nil {
		return anInteger
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		return aDouble
	}
	return value
}

func sortOfWord(w uint64) string {
	const newObjects, end = facts.FreshBase, mem.HeapBase + mem.ImageSize
	var img *facts.Image // the bools lie at the same place in all
	switch {
	case w&1 == 0:
		return anInteger
	case w == mem.Null:
		return "null"
	case w == img.Bool(true):
		return "true"
	case w == img.Bool(false):
		return "false"
	case w >= newObjects && w < end, w >= newObjects-mem.HeapBase && w < end-mem.HeapBase: // or compressed
		return anObject
	case w >= mem.HeapBase && w < newObjects:
		return "a constant"
	case w >= end && w < 2*mem.HeapBase:
		return "an object"
	}
	return anInteger
}

// kindOf is what sort of code the callee of an argument is, "" for a detail without one.
func kindOf(detail string) string {
	m := argument.FindStringSubmatch(quoted.ReplaceAllString(detail, "S"))
	if m == nil {
		return ""
	}
	switch callee := calleeAndRest(m)[0]; {
	case strings.HasPrefix(callee, "selector "):
		return "a selector"
	case callee == "a closure":
		return "a closure"
	case isStub(callee):
		return "a stub"
	}
	return "a function"
}

// isStub reports whether a callee is a stub of the VM or a type test: the names of the first
// have one word with a capital, those of functions have a class in front or a small letter.
func isStub(callee string) bool {
	return strings.HasPrefix(callee, "assert type") || strings.HasPrefix(callee, "TypeTestingStub") || vmStub.MatchString(callee)
}

var vmStub = regexp.MustCompile(`^[A-Z]\w*$`)
