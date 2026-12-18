package stmt

import "testing"

// Constant folding must evaluate with Dart's semantics, not Go's.
//
// `%` is Euclidean in Dart (never negative); Go's `%` truncates, so folding
// `-7 % 3` gave -1 where Dart gives 2. `>>>` (F-033: what LSR/SHR mean) was not
// folded at all.
func TestFoldIntUsesDartSemantics(t *testing.T) {
	cases := []struct {
		op   string
		a, b int64
		want int64
	}{
		{"%", -7, 3, 2},
		{"%", -7, -3, 2},
		{"%", 7, -3, 1},
		{"%", 7, 3, 1},
		{">>>", -8, 1, int64(uint64(1)<<63 - 4)},
		{">>>", 16, 2, 4},
		{">>", -8, 1, -4},
	}
	for _, c := range cases {
		got, ok := foldInt(c.op, c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("foldInt(%q, %d, %d) = %d, %v; want %d", c.op, c.a, c.b, got, ok, c.want)
		}
	}
}
