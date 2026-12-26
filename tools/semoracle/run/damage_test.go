//go:build semoracle

package run

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"aotopsy/tools/semoracle/judge"
)

// damage is one change of a text that makes it say something else.
type damage struct {
	what string
	line int
	text string
}

var (
	literal    = regexp.MustCompile(`(^|[^\w."])(\d+)\b`)
	fieldName  = regexp.MustCompile(`\.f(\d+)\b`)
	comparison = regexp.MustCompile(` (<=|>=|==|!=|<|>) `)
	arithmetic = regexp.MustCompile(` ([+\-*&|]) `)
	storeLine  = regexp.MustCompile(`^\s*\w+(\.\w+|\[.*\])+ = .*;$`)
)

// damages are all changes of some kinds: another literal, field, comparison or operator, and
// a store left out.
func damages(src string) []damage {
	var out []damage
	lines := strings.Split(strings.TrimSuffix(src, "\n"), "\n")
	replace := func(n, from, to int, with, what string) {
		changed := slices.Clone(lines)
		changed[n] = lines[n][:from] + with + lines[n][to:]
		out = append(out, damage{fmt.Sprintf("%s %q for %q", what, with, lines[n][from:to]), n + 1, strings.Join(changed, "\n") + "\n"})
	}
	for n, line := range lines {
		code, _, _ := strings.Cut(line, "//")
		if n == 0 || strings.TrimSpace(code) == "" {
			continue // the signature
		}
		for _, m := range literal.FindAllStringSubmatchIndex(code, -1) {
			v, err := strconv.ParseInt(code[m[4]:m[5]], 10, 64)
			if err != nil || strings.HasPrefix(code[m[5]:], ".") || strings.HasSuffix(code[:m[4]], "toSigned(") {
				continue // one bit more than 32 is no damage to a word of 32
			}
			replace(n, m[4], m[5], strconv.FormatInt(v+1, 10), "literal")
		}
		for _, m := range fieldName.FindAllStringSubmatchIndex(code, -1) {
			v, _ := strconv.Atoi(code[m[2]:m[3]])
			replace(n, m[2], m[3], strconv.Itoa(v+4), "field")
		}
		for _, m := range comparison.FindAllStringSubmatchIndex(code, -1) {
			other := map[string]string{"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "=="}[code[m[2]:m[3]]]
			replace(n, m[2], m[3], other, "comparison")
		}
		for _, m := range arithmetic.FindAllStringSubmatchIndex(code, -1) {
			other := map[string]string{"+": "-", "-": "+", "*": "+", "&": "|", "|": "&"}[code[m[2]:m[3]]]
			replace(n, m[2], m[3], other, "operator")
		}
		if storeLine.MatchString(code) {
			changed := slices.Delete(slices.Clone(lines), n, n+1)
			out = append(out, damage{"without " + strings.TrimSpace(line), n + 1, strings.Join(changed, "\n") + "\n"})
		}
	}
	return out
}

// undamaged are cases of the self-test that are equal, and in which no single change of a
// literal, field, comparison or operator leaves the meaning as it is.
var undamaged = []string{
	"bits", "cast-len", "div-const", "div-var", "dot", "fib", "helper", "load-before-call", "mod-const", "sign-of", "smi-const-store",
}

// No text with a damage stays equal. Five are chosen for each function.
func TestDamagedTextsAreNotEqual(t *testing.T) {
	const seed, each = 1, 5
	tried := 0
	for _, c := range cases(t) {
		if !slices.Contains(undamaged, c.Name) || c.Sample == arm210 || c.Sample == x64210 {
			continue
		}
		if _, err := os.Stat(samplePath(c.Sample)); errors.Is(err, fs.ErrNotExist) && !c.IsSynthetic() {
			t.Skipf("sample %s is absent", c.Sample)
		}
		all := damages(c.Text)
		slices.SortStableFunc(all, func(a, b damage) int {
			if hash(seed, hashText(a.text)) < hash(seed, hashText(b.text)) {
				return -1
			}
			return 1
		})
		for _, d := range all[:min(each, len(all))] {
			tried++
			damaged := c
			damaged.Text = d.text
			r, err := damaged.Run(openSample, Config{})
			if err != nil {
				t.Fatal(err)
			}
			if r.Finding.Verdict == judge.Equal || r.Finding.Verdict == judge.Unreadable {
				t.Errorf("%s %s, line %d, %s: %s\n%s", c.Name, c.Sample, d.line, d.what, r.Finding.Verdict, d.text)
			}
		}
	}
	if tried < 60 {
		t.Errorf("only %d damages", tried)
	}
}

// Rect.contains compares seven doubles, and two that are equal matter only if all other
// comparisons say yes. No damage of it stays equal.
func TestEqualOperandsWhereTheyDecide(t *testing.T) {
	const src = `dynamic Rect_contains(dynamic arg0, dynamic arg1) {
  var phi_b5_x0;
  if (arg1.f7 < arg0.f7 || arg1.f7.isNaN || arg0.f7.isNaN || arg0.f23 <= arg1.f7 || arg0.f23.isNaN || arg1.f15 < arg0.f15 || arg1.f15.isNaN || arg0.f15.isNaN) {
    phi_b5_x0 = false;
  } else {
    phi_b5_x0 = arg0.f31 > arg1.f15 ? true : false;
  }
  return phi_b5_x0;
}
`
	img, fn := function(t, arm313, "Rect.contains")
	if r := Function(img, src, fn, Config{}); r.Finding.Verdict != judge.Equal {
		t.Errorf("%+v", r)
	}
	for _, d := range damages(src) {
		if r := Function(img, d.text, fn, Config{}); r.Finding.Verdict == judge.Equal {
			t.Errorf("line %d, %s: %+v", d.line, d.what, r)
		}
	}
}

func hashText(s string) uint64 {
	h := uint64(len(s))
	for _, b := range []byte(s) {
		h = h*1099511628211 ^ uint64(b)
	}
	return h
}
