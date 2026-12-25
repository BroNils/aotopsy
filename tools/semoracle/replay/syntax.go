package replay

import (
	"reflect"
	"slices"
	"strings"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/text"
)

// syntax is what a text prints, wherever it is.
type syntax struct {
	called    map[string]int // how many calls are printed by name, by that name
	binaries  []*text.Binary // what can stand for a call of an operator method (R10)
	divisions []text.Expr    // different ones that throw if the divisor is zero
}

// divide notes x, unless its divisor is a number that is not zero. The printer repeats
// expressions, and the same one again is the same operation of the code.
func (s *syntax) divide(x, divisor text.Expr) {
	if n, ok := divisor.(*text.Int); ok && n.Value != 0 {
		return
	}
	if !slices.ContainsFunc(s.divisions, func(y text.Expr) bool { return reflect.DeepEqual(x, y) }) {
		s.divisions = append(s.divisions, x)
	}
}

func syntaxOf(fn *text.Func) syntax {
	s := syntax{called: map[string]int{}}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface:
			walk(v.Elem())
		case reflect.Pointer:
			if v.IsNil() {
				return
			}
			switch x := v.Interface().(type) {
			case *text.Binary:
				s.binaries = append(s.binaries, x)
				if x.Op == "~/" || x.Op == "%" {
					s.divide(x, x.R)
				}
			case *text.Call:
				if name := printedPath(x.Fn); name != "" {
					s.called[name]++
				}
				if f, ok := x.Fn.(*text.Field); ok && f.Name == "remainder" && len(x.Args) == 1 {
					s.divide(x, x.Args[0].Value)
				}
			}
			walk(v.Elem())
		case reflect.Slice:
			for n := range v.Len() {
				walk(v.Index(n))
			}
		case reflect.Struct:
			for n := range v.NumField() {
				walk(v.Field(n))
			}
		}
	}
	walk(reflect.ValueOf(fn))
	return s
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
func (s syntax) names(f facts.Func) bool { return f.Name != "" && s.called[plainName(f.Name)] > 0 }

// checks is the number of places in the text that end in a stub: its calls, and the
// operators that throw this error. The shared stubs come with and without FP registers.
func (s syntax) checks(stub string) int {
	kind := func(name string) string {
		name, _, _ = strings.Cut(name, "SharedWith")
		return name
	}
	n := 0
	if stub == divisionByZero {
		n = len(s.divisions)
	}
	for name, calls := range s.called {
		if kind(name) == kind(stub) {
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
