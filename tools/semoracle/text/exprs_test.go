package text

import (
	"fmt"
	"slices"
	"testing"
)

func TestExprs(t *testing.T) {
	fn, err := Parse(`int f(int arg0) {
  var a;
  for (a = 0; a < arg0; a = a + 1) {
    if (a == 3) {
      g("x${a * 5}y", [a ~/ 2]);
    } else {
      return _block_1(a - 1);
    }
  }
  return a;
}
dynamic _block_1(p0) {
  return p0 % 7;
}
`)
	if err != nil {
		t.Fatal(err)
	}
	var ops, calls []string
	for _, x := range Exprs(fn) {
		switch x := x.(type) {
		case *Binary:
			ops = append(ops, x.Op)
		case *Call:
			calls = append(calls, fmt.Sprint(x.Fn.(*Ident).Name))
		}
	}
	if want := []string{"<", "+", "==", "*", "~/", "-", "%"}; !slices.Equal(slices.Sorted(slices.Values(ops)), slices.Sorted(slices.Values(want))) {
		t.Errorf("operators %q, want %q", ops, want)
	}
	if want := []string{"g", "_block_1"}; !slices.Equal(calls, want) {
		t.Errorf("calls %q, want %q", calls, want)
	}
}
