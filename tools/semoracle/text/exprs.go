package text

import "reflect"

// Exprs lists every expression of a function and of its helpers, each in front of those
// inside it.
func Exprs(fn *Func) []Expr {
	var out []Expr
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return
			}
			if x, ok := v.Interface().(Expr); ok && v.Kind() == reflect.Pointer {
				out = append(out, x)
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
	return out
}
