package replay

import (
	"reflect"
	"slices"
	"strings"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/text"
)

// syntax is what a text prints, wherever it is.
type syntax struct {
	called    map[string]int        // how many calls are printed by name, by that name
	binaries  []*text.Binary        // what can stand for a call of an operator method (R10)
	divisions []text.Expr           // different ones that throw if the divisor is zero
	numbers   []text.Expr           // what the text computes with or orders
	tests     map[*text.Binary]bool // of the tag of a word, see testsTag
	yields    bool
}

func syntaxOf(fn *text.Func) syntax {
	s := syntax{called: map[string]int{}, tests: map[*text.Binary]bool{}, yields: text.Yields(fn)}
	for _, p := range fn.Params {
		switch p.Type {
		case "int", "double", "num", "bool":
			s.numbers = append(s.numbers, &text.Ident{Name: p.Name})
		}
	}
	for _, x := range text.Exprs(fn) {
		s.noteNumbers(x)
		// The printer repeats expressions, and the same one again is the same operation of the
		// code.
		if text.Divisor(x) != nil && !slices.ContainsFunc(s.divisions, func(y text.Expr) bool { return reflect.DeepEqual(x, y) }) {
			s.divisions = append(s.divisions, x)
		}
		switch x := x.(type) {
		case *text.Binary:
			s.binaries = append(s.binaries, x)
		case *text.Call:
			if name := printedPath(x.Fn); name != "" {
				s.called[name]++
			}
		}
	}
	return s
}

// noteNumbers notes the operands of x if they are numbers, or a bool that a `!` turns round. A
// test of a tag asks whether its operand is one, `+`, `-` and masks are also made with addresses,
// and the index of a map can be anything.
func (s *syntax) noteNumbers(x text.Expr) {
	switch x := x.(type) {
	case *text.Binary:
		switch x.Op {
		case ">>":
			if n, ok := x.R.(*text.Int); ok && n.Value == 0 {
				s.noteTest(x)
				return
			}
			fallthrough
		case "*", "/", "~/", "%", "<<", ">>>", "<", "<=", ">", ">=":
			s.numbers = append(s.numbers, x.L, x.R)
		case "&":
			if n, ok := x.R.(*text.Int); ok && n.Value == 1 {
				s.noteTest(x)
			}
		case "+", "-":
			for _, side := range []text.Expr{x.L, x.R} {
				switch side.(type) {
				case *text.Int, *text.Double:
					s.numbers = append(s.numbers, x.L, x.R)
				}
			}
		}
	case *text.Unary:
		s.numbers = append(s.numbers, x.X)
	case *text.Call:
		if f, ok := x.Fn.(*text.Field); ok {
			if _, isConversion := conversions[f.Name]; isConversion {
				s.numbers = append(s.numbers, f.X)
			}
		}
	}
}

// noteTest notes that x tests the lowest bit of a word, or of several that have been put
// together for that.
func (s *syntax) noteTest(x text.Expr) {
	b, ok := x.(*text.Binary)
	if !ok || s.tests[b] {
		return
	}
	n, isConstant := b.R.(*text.Int)
	switch {
	case b.Op == ">>" && isConstant && n.Value == 0:
	case b.Op == "&" || b.Op == "|":
		s.noteTest(b.R)
	default:
		return
	}
	s.tests[b] = true
	s.noteTest(b.L)
}

// testsTag reports whether x is part of a test of the lowest bit, the tag of a word.
func (s syntax) testsTag(x *text.Binary) bool { return s.tests[x] }

// isNumber reports whether the text knows that x is a number: it is one, or is declared as one, or
// the text computes with x in some place.
func (s syntax) isNumber(x text.Expr) bool {
	switch x := x.(type) {
	case *text.Int, *text.Double, *text.Bool, *text.Null:
		return true
	case *text.Binary:
		return x.Op != "??"
	}
	return slices.ContainsFunc(s.numbers, func(y text.Expr) bool { return reflect.DeepEqual(x, y) })
}

// printedPath is a name with its class, "" for any other expression.
func printedPath(x text.Expr) string {
	switch x := x.(type) {
	case *text.Ident:
		return plainName(x.Name)
	case *text.Field:
		if of := printedPath(x.X); of != "" {
			return of + "." + x.Name
		}
	}
	return ""
}

// plainName is a name without library keys and spaces.
func plainName(name string) string {
	return strings.ReplaceAll(libraryKey.ReplaceAllString(name, ""), " ", "")
}

// names reports whether the text prints calls of f by its name.
func (s syntax) names(f facts.Func) bool {
	name := plainName(f.Name)
	if name == "" || s.called[name] > 0 {
		return name != ""
	}
	for printed := range s.called {
		if plain, offset, ok := facts.SplitName(printed); ok && plain == name && offset == f.Offset {
			return true
		}
	}
	return false
}

// checks is the number of places in the text that end in a stub: its calls, and the
// operators that throw this error.
func (s syntax) checks(stub string) int {
	n := 0
	if stub == machine.DivisionByZero {
		n = len(s.divisions)
	}
	for name, calls := range s.called {
		if machine.CheckName(name) == machine.CheckName(stub) {
			n += calls
		}
	}
	return n
}

// operators says what this replay has taken the operators of the text for.
type operators struct {
	taken  map[int]*text.Binary  // for a call, by the number of its effect
	inline map[*text.Binary]bool // for a computation of the code itself
}

// isUnsure reports whether the call that x was taken for can be meant by another operator
// of the text, or by x at another time: by one that was not taken for a call.
func (r *replayer) isUnsure(x *text.Binary) bool {
	isCall := func(x *text.Binary) bool {
		for _, taken := range r.operators.taken {
			if taken == x {
				return !r.operators.inline[x]
			}
		}
		return false
	}
	return !isCall(x) || slices.ContainsFunc(r.syntax.rivals(x), func(x *text.Binary) bool { return !isCall(x) })
}

// rivals are the other operators of the text that could be a call of the same method with
// the same operands. One with another literal has other operands.
func (s syntax) rivals(x *text.Binary) []*text.Binary {
	method := func(op string) string {
		if op == "!=" {
			return "=="
		}
		return op
	}
	literal := func(x *text.Binary) any {
		for _, side := range []text.Expr{x.L, x.R} {
			switch side := side.(type) {
			case *text.Int:
				return side.Value
			case *text.Double:
				return side.Value
			case *text.Str:
				if len(side.Parts) == 1 && side.Parts[0].X == nil {
					return side.Parts[0].Text
				}
			}
		}
		return nil
	}
	var out []*text.Binary
	for _, other := range s.binaries {
		a, b := literal(x), literal(other)
		if other != x && method(other.Op) == method(x.Op) && !isInline(other) && (a == nil || b == nil || a == b) {
			out = append(out, other)
		}
	}
	return out
}
