package replay

import (
	"fmt"
	"math"
	"slices"
	"testing"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/text"
)

// The outcome says what the text has asked, with which answers, and what it has compared.
func TestAnswers(t *testing.T) {
	for _, c := range []struct {
		body string
		want []string // in order, of the conditions in the order of text.Conditions
	}{
		{"if (arg0 < 3) { return 1; } return 2;", []string{"0 false 5 3"}},
		{"if (!(arg0 == 5)) { return 1; } return 2;", []string{"0 true 5 5"}},
		{"if (arg0 > 9 || arg0 == 5 || arg0 == 6) { return 1; } return 2;", []string{"0 false 5 9", "1 true 5 5"}},
		{"if (arg0 > 9 && arg0 == 5) { return 1; } return 2;", []string{"0 false 5 9"}},
		{"if (arg0 > 1 && !(arg0 == 5 && arg0 < 3)) { return 1; } return 2;", []string{"0 true 5 1", "1 true 5 5", "2 false 5 3"}},
		{"return arg0 > 9 || arg0 == 5;", []string{"0 false 5 9"}},
		{"return arg0 > 9 ? 1 : 2;", []string{"0 false 5 9"}},
		{"return null ?? 3;", []string{"0 true"}},
		{"return arg0 ?? 3;", []string{"0 false"}},
		{"if (x9) { return 1; } return 2;", nil},
		{"return x9 || arg0 == 5;", nil},
		{"switch (arg0) { case 1: return 1; case 5: return 2; case 6: return 3; }", []string{"0 false 5 1", "1 true 5 5"}},
		// Once for each order of the operands.
		{"for (a = 0; a < 6; a = a + 1) { }", []string{"0 true 0 6", "0 true 4 6", "0 true 5 6", "0 false 6 6"}},
	} {
		w := newWorld(t).arg(0, 5)
		o := w.run("int arg0", c.body)
		fn, err := text.Parse("dynamic f(int arg0) {\n" + c.body + "\n}\n")
		if err != nil {
			t.Fatal(err)
		}
		// Run has its own tree, but both are the same.
		var asked []text.Expr
		for _, x := range text.Conditions(fn) {
			if !slices.Contains(asked, x.X) {
				asked = append(asked, x.X)
			}
		}
		out := Run(fn, w.tr, w.m, w.img, w.in, 0)
		var got []string
		for _, a := range out.Answers {
			s := fmt.Sprint(slices.Index(asked, a.X), " ", a.Held)
			if a.Kind == machine.Integers {
				s += fmt.Sprintf(" %d %d", int64(a.Left), int64(a.Right))
			}
			got = append(got, s)
		}
		if !slices.Equal(got, c.want) || len(o.Answers) != len(out.Answers) {
			t.Errorf("%s: %q, want %q", c.body, got, c.want)
		}
	}

	w := newWorld(t)
	w.in.FP[0] = math.Float64bits(2.5)
	fn, err := text.Parse("dynamic f(double farg0) {\nif (farg0.isNaN || farg0 < 3.5) { return 1; } return 2;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	out := Run(fn, w.tr, w.m, w.img, w.in, 0)
	if len(out.Answers) != 2 || out.Answers[0].Kind != machine.Doubles || out.Answers[0].Left != math.Float64bits(2.5) ||
		out.Answers[1].Kind != machine.Doubles || out.Answers[1].Right != math.Float64bits(3.5) || out.Answers[0].Held || !out.Answers[1].Held {
		t.Errorf("%+v", out.Answers)
	}
}
