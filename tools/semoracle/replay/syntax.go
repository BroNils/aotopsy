package replay

import (
	"reflect"
	"strings"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/text"
)

// syntax is what of a text can stand for a call of an operator method (R10).
type syntax struct {
	called   map[string]bool // functions whose calls are printed by name
	binaries []*text.Binary
}

func syntaxOf(fn *text.Func) syntax {
	s := syntax{called: map[string]bool{}}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return
			}
			switch x := v.Interface().(type) {
			case *text.Binary:
				s.binaries = append(s.binaries, x)
			case *text.Call:
				if name := printedPath(x.Fn); name != "" {
					s.called[name] = true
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
func (s syntax) names(f facts.Func) bool { return f.Name != "" && s.called[plainName(f.Name)] }

// hasRival reports whether another operator of the text could be the call that x is taken
// for. One with another literal has other operands.
func (s syntax) hasRival(x *text.Binary) bool {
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
	for _, other := range s.binaries {
		a, b := literal(x), literal(other)
		if other != x && method(other.Op) == method(x.Op) && !isInline(other) && (a == nil || b == nil || a == b) {
			return true
		}
	}
	return false
}
