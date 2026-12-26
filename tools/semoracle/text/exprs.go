package text

import (
	"reflect"
	"slices"
)

// Exprs lists every expression of a function and of its helpers, each in front of those
// inside it.
func Exprs(fn *Func) []Expr {
	var out []Expr
	each(fn, func(node any) {
		if x, ok := node.(Expr); ok {
			out = append(out, x)
		}
	})
	return out
}

// Divisor is what x divides an integer by, so that it throws if that is zero: the right side of
// `~/`, `%` and their assignments, and the argument of remainder. It is nil if x does not
// divide, or by a number that is not zero.
func Divisor(x Expr) Expr {
	var by Expr
	switch x := x.(type) {
	case *Binary:
		if x.Op == "~/" || x.Op == "%" {
			by = x.R
		}
	case *Assign:
		if x.Op == "~/=" || x.Op == "%=" {
			by = x.Value
		}
	case *Call:
		if f, ok := x.Fn.(*Field); ok && f.Name == "remainder" && len(x.Args) == 1 {
			by = x.Args[0].Value
		}
	}
	if n, ok := by.(*Int); ok && n.Value != 0 {
		return nil
	}
	return by
}

// Yields reports whether a function has a yield.
func Yields(fn *Func) bool {
	found := false
	each(fn, func(node any) {
		if _, ok := node.(*Yield); ok {
			found = true
		}
	})
	return found
}

// each visits every expression and statement of a function and of its helpers.
func each(fn *Func, visit func(node any)) {
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return
			}
			if v.Kind() == reflect.Pointer {
				visit(v.Interface())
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
}

// Condition is one of the two things that can come out where the text goes one way or
// another. X is what is asked: an operand of `&&`, `||` and `!` if those are there; a value
// of a case, about which Held says that it is the one; or an expression with `??`, `??=` or
// `?.`, about which Held says that the operand is null. Line is that of the statement.
type Condition struct {
	X    Expr
	Held bool
	Line int
}

// Conditions lists what can come out in a function and its helpers. A literal is no question,
// and in a row of operands of `||`, or of `&&`, one that was there before is none either.
func Conditions(fn *Func) []Condition {
	var out []Condition
	line := 0
	seen := map[Expr]bool{}
	ask := func(x Expr) {
		for _, x := range operands(x) {
			if _, isLiteral := x.(*Bool); !isLiteral && !seen[x] {
				seen[x] = true
				out = append(out, Condition{x, false, line}, Condition{x, true, line})
			}
		}
	}
	each(fn, func(node any) {
		if s, ok := node.(Stmt); ok && s.Base().Line != 0 {
			line = s.Base().Line
		}
		switch s := node.(type) {
		case *If:
			ask(s.Cond)
		case *While:
			ask(s.Cond)
		case *DoWhile:
			ask(s.Cond)
		case *For:
			if s.Cond != nil {
				ask(s.Cond)
			}
		case *Cond:
			ask(s.If)
		case *Binary:
			switch s.Op {
			case "&&", "||":
				ask(s.L)
			case "??":
				ask(s)
			}
		case *Assign:
			if s.Op == "??=" {
				ask(s)
			}
		case *Field:
			if s.NullAware {
				ask(s)
			}
		case *Switch:
			var last Expr
			reached := true
			for _, c := range s.Cases {
				for _, v := range c.Values {
					out = append(out, Condition{v, true, line})
					last = v
				}
				if len(c.Body) > 0 && c.Default {
					m, isMarker := c.Body[0].(*Marker)
					reached = !isMarker || m.Form != UnreachableDefault
				}
			}
			if last != nil && reached {
				out = append(out, Condition{last, false, line})
			}
		}
	})
	return out
}

// operands are what x asks, one after the other.
func operands(x Expr) []Expr {
	switch b := x.(type) {
	case *Unary:
		if b.Op == "!" {
			return operands(b.X)
		}
	case *Binary:
		if b.Op == "||" || b.Op == "&&" {
			var out []Expr
			for _, o := range append(operands(b.L), operands(b.R)...) {
				if !isRow(x, b.Op) || !slices.ContainsFunc(out, func(y Expr) bool { return reflect.DeepEqual(o, y) }) {
					out = append(out, o)
				}
			}
			return out
		}
	}
	return []Expr{x}
}

// isRow reports whether x has no other logical operator than op.
func isRow(x Expr, op string) bool {
	switch b := x.(type) {
	case *Unary:
		return b.Op != "!" || len(operands(b.X)) == 1 && isRow(b.X, op)
	case *Binary:
		if b.Op == "||" || b.Op == "&&" {
			return b.Op == op && isRow(b.L, op) && isRow(b.R, op)
		}
	}
	return true
}
