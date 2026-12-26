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
	"sync"

	"aotopsy/tools/semoracle/judge"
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
		_, _ = fmt.Fprintf(w, "%5d  %s\n       %s\n", len(groups[c]), what, spread(groups[c]))
		if c.isApp {
			_, _ = fmt.Fprint(w, "       of the real app, nothing more is kept\n\n")
			continue
		}
		slices.SortStableFunc(groups[c], func(a, b Result) int { return cmp.Compare(a.Size, b.Size) })
		for _, r := range groups[c][:min(3, len(groups[c]))] {
			so := path.Join(Dir(r.Population, r.Sample), r.Sample+".so")
			_, _ = fmt.Fprintf(w, "       %s  # %s, %d bytes\n", explainCommand(so, r), cmp.Or(r.Func, "without a name"), r.Size)
		}
		_, _ = fmt.Fprintln(w)
	}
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

// ownWords are the words that the oracle itself says in a detail. Whatever else stands there is
// of the binary. A word that is missing here only makes a cause harder to read.
var ownWords = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	for word := range strings.FieldsSeq(`a access address agrees all allocation ambiguous an and anonymous another are argument
		arguments as asks at be behind bool box but by bytes cache call caller callers calls can case cast changed
		class classes closure code collection comparisons constant contains copied decompiler depends differs dispatch
		does double end false field for function has heap identical identity if in index indirect instead integer
		integers into is it knows last length literal lost machine makes many may more name named neither no nobody
		nor not nothing null number object objects of on one only operand operands operation operator or other out
		overlapping panic parameter parts passes place print printed prints pushed range raw reach reaches read
		reads register remainder rest result return returns same says scope selector set several side since source
		stack store stores string stub subtype symbol table tagged take taken takes test text than that the them
		this through throw throws to too trace tried true two type unknown use value values vector ways what where
		whether which whose wide window with word words`) {
		out[word] = true
	}
	return out
})

var (
	quoted   = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	typeArgs = regexp.MustCompile(`<[^<>\s][^<>]*>`)
	compound = regexp.MustCompile(`^[a-z]+(-[a-z]+)+$`) // smi-notation and the like
)

// generalize is a detail with N for each number, S for each string and X for each name in it.
func generalize(_, detail string) string {
	// Spaces are what words are told apart by, so strings and type arguments go first.
	detail = quoted.ReplaceAllString(detail, "\x01")
	for {
		next := typeArgs.ReplaceAllString(detail, "\x02")
		if next == detail {
			break
		}
		detail = next
	}
	var out []string
	words := strings.Fields(detail)
	for n, word := range words {
		// "new C" is a name, "a new object" is not.
		if word == "new" && n+1 < len(words) {
			if next := strings.TrimRight(words[n+1], ",:;"); next == "object" || next == "objects" {
				out = append(out, word)
				continue
			}
		}
		front, bare, behind := "", word, ""
		if inner := strings.TrimRight(word, ",:;"); inner != "" {
			bare, behind = inner, word[len(inner):]
		}
		if inner, ok := strings.CutPrefix(bare, "["); ok && strings.HasSuffix(inner, "]") && isNumber(strings.TrimSuffix(inner, "]")) {
			front, bare, behind = "[", strings.TrimSuffix(inner, "]"), "]"+behind
		}
		switch {
		case bare == "\x01":
			bare = "S"
		case isNumber(bare):
			bare = "N"
		case ownWords()[bare], compound.MatchString(bare), bare == "=":
		default:
			bare = "X"
			// A name of several words is one name.
			if len(out) > 0 && out[len(out)-1] == "X" {
				out = out[:len(out)-1]
			}
		}
		out = append(out, front+bare+behind)
	}
	return strings.Join(out, " ")
}

func isNumber(s string) bool {
	if _, err := strconv.ParseInt(s, 0, 64); err == nil {
		return true
	}
	if _, err := strconv.ParseUint(s, 0, 64); err == nil {
		return true
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}
