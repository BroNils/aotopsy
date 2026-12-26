package replay

import (
	"math"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/text"
)

// Answer is what has come out of a condition of the text, with the first operands in one of
// the orders that machine.Decision tells apart too. Kind is Integers or Doubles, about Left
// and Right, or Other, about nothing that is known.
type Answer struct {
	text.Condition
	Kind        machine.Comparison
	Left, Right uint64
}

// asking is what the replay knows about the conditions it is evaluating.
type asking struct {
	operands map[text.Expr][2]Value // of comparisons, as they were evaluated last
	left     map[*text.Binary]bool  // what the left operand of && or || was
	known    map[answered]bool
}

type answered struct {
	text.Condition
	order int
}

func newAsking() asking {
	return asking{operands: map[text.Expr][2]Value{}, left: map[*text.Binary]bool{}, known: map[answered]bool{}}
}

// answer notes that x, which decides where the text goes on, has been held.
func (r *replayer) answer(x text.Expr, held bool) {
	switch b := x.(type) {
	case *text.Unary:
		if b.Op == "!" {
			r.answer(b.X, !held)
			return
		}
	case *text.Binary:
		if b.Op == "&&" || b.Op == "||" {
			// The left one has been noted. The right one was evaluated if that did not decide.
			if left, known := r.asking.left[b]; known && left != (b.Op == "||") {
				r.answer(b.R, held)
			}
			return
		}
	}
	a := Answer{Condition: text.Condition{X: x, Held: held}}
	if v, ok := r.asking.operands[x]; ok {
		a.Kind, a.Left, a.Right = compared(v[0], v[1])
	}
	key := answered{a.Condition, a.order()}
	if !r.asking.known[key] {
		r.asking.known[key] = true
		r.out.Answers = append(r.out.Answers, a)
	}
}

// compared is what a comparison of two values was about.
func compared(a, b Value) (kind machine.Comparison, left, right uint64) {
	word := func(v Value) bool { return v.Kind == Int || v.Kind == Ref || v.Kind == Null || v.Kind == Bool }
	number := func(v Value) (uint64, bool) {
		if v.Kind == Int && v.Origin == Literal {
			return math.Float64bits(float64(int64(v.Bits))), true
		}
		return v.Bits, v.Kind == Double
	}
	switch {
	case word(a) && word(b):
		return machine.Integers, a.Bits, b.Bits
	case a.Kind == Double || b.Kind == Double:
		l, isLeft := number(a)
		if r, isRight := number(b); isLeft && isRight {
			return machine.Doubles, l, r
		}
	}
	return machine.Other, 0, 0
}

// order tells apart operands that are far from each other from close ones.
func (a Answer) order() int {
	switch a.Kind {
	case machine.Integers:
		if d := a.Left - a.Right; d+2 <= 4 {
			return int(int64(d))
		}
		if int64(a.Left) < int64(a.Right) {
			return -3
		}
		return 3
	case machine.Doubles:
		l, r := math.Float64frombits(a.Left), math.Float64frombits(a.Right)
		switch {
		case l < r:
			return -1
		case l > r:
			return 1
		case l != r:
			return 2
		}
	}
	return 0
}
