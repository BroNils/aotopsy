package replay

import (
	"math"
	"math/bits"
	"slices"

	"aotopsy/tools/semoracle/machine"
)

// The errors of integer operations: the runtime entries that throw them.
const (
	divisionByZero = "IntegerDivisionByZeroException"
	negativeShift  = "ArgumentErrorUnboxedInt64"
)

// intOps are the integer operators as the Dart VM computes them, wrapping at 64
// bits (SDK @3.13.0 runtime/vm/object.cc:23786-23926). The second result names the
// error the operation throws.
var intOps = map[string]func(x, y int64) (int64, string){
	"+": func(x, y int64) (int64, string) { return x + y, "" },
	"-": func(x, y int64) (int64, string) { return x - y, "" },
	"*": func(x, y int64) (int64, string) { return x * y, "" },
	"&": func(x, y int64) (int64, string) { return x & y, "" },
	"|": func(x, y int64) (int64, string) { return x | y, "" },
	"^": func(x, y int64) (int64, string) { return x ^ y, "" },
	"~/": func(x, y int64) (int64, string) {
		if y == 0 {
			return 0, divisionByZero
		}
		return x / y, "" // Go wraps MinInt64 / -1 too
	},
	"%": func(x, y int64) (int64, string) {
		if y == 0 {
			return 0, divisionByZero
		}
		m := x % y
		switch {
		case m < 0 && y < 0:
			m -= y
		case m < 0:
			m += y
		}
		return m, ""
	},
	"remainder": func(x, y int64) (int64, string) {
		if y == 0 {
			return 0, divisionByZero
		}
		return x % y, ""
	},
	"<<": func(x, y int64) (int64, string) {
		if y < 0 {
			return 0, negativeShift
		}
		return x << uint64(y), ""
	},
	">>": func(x, y int64) (int64, string) {
		if y < 0 {
			return 0, negativeShift
		}
		return x >> uint64(y), ""
	},
	">>>": func(x, y int64) (int64, string) {
		if y < 0 {
			return 0, negativeShift
		}
		return int64(uint64(x) >> uint64(y)), ""
	},
	"mulHigh64": func(x, y int64) (int64, string) {
		high, _ := bits.Mul64(uint64(x), uint64(y))
		signed := int64(high)
		if x < 0 {
			signed -= y
		}
		if y < 0 {
			signed -= x
		}
		return signed, ""
	},
	"min": func(x, y int64) (int64, string) { return min(x, y), "" },
	"max": func(x, y int64) (int64, string) { return max(x, y), "" },
}

// onWords are the operators the text also uses on addresses and on the bits of
// tagged words. The others only make sense on numbers.
var onWords = map[string]bool{"+": true, "-": true, "&": true, "|": true, "^": true, ">>": true}

// doubleOps are the double operators. NaN and signed zeros follow IEEE 754 as in
// Go; % is DartModulo (SDK @3.13.0 runtime/vm/runtime_entry.cc:4870-4883).
var doubleOps = map[string]func(x, y float64) float64{
	"+": func(x, y float64) float64 { return x + y },
	"-": func(x, y float64) float64 { return x - y },
	"*": func(x, y float64) float64 { return x * y },
	"/": func(x, y float64) float64 { return x / y },
	"%": func(x, y float64) float64 {
		m := math.Mod(x, y)
		switch {
		case m == 0:
			return 0
		case m < 0:
			return m + math.Abs(y)
		}
		return m
	},
	"min": func(x, y float64) float64 {
		if math.IsNaN(x) || math.IsNaN(y) {
			return math.NaN()
		}
		return math.Min(x, y)
	},
	"max": func(x, y float64) float64 {
		if math.IsNaN(x) || math.IsNaN(y) {
			return math.NaN()
		}
		return math.Max(x, y)
	},
}

// ordered compares with <, <=, > or >=; every comparison with NaN is false.
func ordered[T int64 | float64](op string, x, y T) bool {
	switch op {
	case "<":
		return x < y
	case "<=":
		return x <= y
	case ">":
		return x > y
	}
	return x >= y
}

var orderings = map[string]bool{"<": true, "<=": true, ">": true, ">=": true}

// integer returns v as an operand of the integer operator op, or why it is none.
func (r *replayer) integer(v Value, op string) (Value, string) {
	bitwise := onWords[op] && op != "+" && op != "-"
	switch v.Kind {
	case Tainted:
		return v, v.Why
	case Int:
		return v, ""
	case Ref, Null:
		if onWords[op] {
			return v, ""
		}
		// A pointer is a number only as a Mint, whatever its site is elsewhere.
		var in []reading
		for _, x := range v.all() {
			if x.dart != 0 {
				in = append(in, reading{bits: x.bits})
			}
		}
		if len(in) > 0 {
			v.Kind, v.Bits, v.readings = Int, in[0].bits, in
			return v, ""
		}
	case Bool:
	default:
		return v, "no number for " + op
	}
	// The machine has not taken the word for a tagged integer, so if it computes with
	// it, it does so as it is. Only the lower half of a compressed field is known.
	if r.compressed && v.Origin == Loaded && !bitwise {
		return v, "no number for " + op
	}
	return v, ""
}

// both combines the readings of two operands that do not contradict each other. Two
// compressed fields used as they are printed are read in the same way: both hold
// tagged words, and no code combines a tagged with an untagged integer without
// shifting one of them, which the text would show. A parameter, a result or a field
// of full width can hold either.
func (r *replayer) both(a, b Value, with func(x, y uint64) reading) []reading {
	var out []reading
	left, right := r.live(a), r.live(b)
	alike := r.compressed && a.bare && b.bare && a.Origin == Loaded && b.Origin == Loaded && len(left) > 1 && len(right) > 1
	for _, x := range left {
		for _, y := range right {
			if shared := x.known & y.known; (x.dart^y.dart)&shared != 0 {
				continue
			}
			if alike && (x.dart == 0) != (y.dart == 0) {
				continue
			}
			z := with(x.bits, y.bits)
			z.known, z.dart = x.known|y.known, x.dart|y.dart
			if !slices.Contains(out, z) {
				out = append(out, z)
			}
		}
	}
	return out
}

// binary is a op b for the operators that evaluate both operands.
func (r *replayer) binary(op string, a, b Value) Value {
	a, b = r.unbox(a), r.unbox(b)
	switch {
	case a.Kind == Tainted:
		return a
	case b.Kind == Tainted:
		return b
	case a.Origin == FromCall && b.Origin == FromCall && !onlyWords(op):
		// Whether two results are taken from the integer or the FP registers is not
		// to be seen here.
		return tainted("result-register")
	case op == "==":
		return r.equal(a, b)
	case op == "!=":
		return r.not(r.equal(a, b))
	case r.onDoubles(op, a, b):
		return r.doubles(op, a, b)
	}
	if a.Kind == Fresh || b.Kind == Fresh {
		return r.interior(op, a, b)
	}
	x, why := r.integer(a, op)
	if why != "" {
		return tainted(why)
	}
	y, why := r.integer(b, op)
	if why != "" {
		return tainted(why)
	}
	if orderings[op] {
		return r.withReadings(Bool, r.both(x, y, func(x, y uint64) reading {
			return reading{bits: r.img.Bool(ordered(op, int64(x), int64(y)))}
		}))
	}
	f, ok := intOps[op]
	if !ok {
		return tainted("operator " + op)
	}
	if op == ">>" && b.Kind == Int && b.Origin == Literal && b.Bits == 0 {
		// Only a test of the lowest bit, the tag of a word, is printed like this.
		x = x.raw()
	}
	thrown := map[string]bool{}
	rs := r.both(x, y, func(x, y uint64) reading {
		z, err := f(int64(x), int64(y))
		thrown[err] = true
		return reading{bits: uint64(z)}
	})
	switch {
	case len(thrown) > 1:
		return tainted("smi-notation")
	case !thrown[""]:
		for err := range thrown {
			r.throw(err, Value{})
		}
	}
	return r.withReadings(Int, rs)
}

// onlyWords reports whether op exists for integers only.
func onlyWords(op string) bool {
	_, integers := intOps[op]
	_, doubles := doubleOps[op]
	return integers && !doubles
}

// interior is address arithmetic on an object the text allocates.
func (r *replayer) interior(op string, a, b Value) Value {
	if a.Kind != Fresh && op == "+" {
		a, b = b, a
	}
	by, ok := r.settle(b)
	switch {
	case a.Kind != Fresh || b.Kind != Int || !ok:
	case op == "+":
		a.off += int64(by)
		return a
	case op == "-":
		a.off -= int64(by)
		return a
	}
	return tainted("address of a new object")
}

// isDouble reports whether v is a double, or a pointer behind which the machine reads
// one where a box holds it, unless the object is known to be no box.
func (r *replayer) isDouble(v Value) bool {
	if v.Kind != Ref {
		return v.Kind == Double
	}
	class, why := r.class(v)
	return (why != "" || int(class) == r.ct.Double) && len(r.payloads(v.Bits, true)) > 0
}

// onDoubles reports whether op works on doubles here. A pointer with an integer
// can also be an address.
func (r *replayer) onDoubles(op string, a, b Value) bool {
	x, y := r.isDouble(a), r.isDouble(b)
	return op == "/" || a.Kind == Double || b.Kind == Double || x && y || (x || y) && !onWords[op]
}

// asDouble is the double v stands for, or why there is none. A literal integer is a
// double where one is wanted, as in Dart.
func (r *replayer) asDouble(v Value) (float64, string) {
	switch {
	case v.Kind == Tainted:
		return 0, v.Why
	case v.Kind == Double:
		return v.float(), ""
	case v.Kind == Int && v.Origin == Literal:
		return float64(int64(v.Bits)), ""
	}
	if r.isDouble(v) {
		switch found := r.payloads(v.Bits, true); len(found) {
		case 0:
		case 1:
			return math.Float64frombits(found[0]), ""
		default:
			return 0, "box with two values"
		}
	}
	if v.Origin == FromCall && v.Call < len(r.calls) {
		return math.Float64frombits(r.calls[v.Call].ResultFP), ""
	}
	return 0, "no double"
}

func (r *replayer) doubles(op string, a, b Value) Value {
	x, why := r.asDouble(a)
	if why != "" {
		return tainted(why)
	}
	y, why := r.asDouble(b)
	if why != "" {
		return tainted(why)
	}
	if orderings[op] {
		return r.boolean(ordered(op, x, y))
	}
	if op == "~/" {
		if q := x / y; q >= math.MinInt64 && q < math.MaxInt64 {
			return number(int64(q))
		}
		return tainted("double out of the integer range")
	}
	if f, ok := doubleOps[op]; ok {
		return double(f(x, y))
	}
	return tainted("no double for " + op)
}

func (r *replayer) boolean(b bool) Value {
	return Value{Kind: Bool, Bits: r.img.Bool(b), Origin: Computed}
}

func (r *replayer) not(v Value) Value {
	return r.mapBits(v, func(x uint64) uint64 { return x ^ r.img.Bool(true) ^ r.img.Bool(false) })
}

// mapBits applies f to every reading of v.
func (r *replayer) mapBits(v Value, f func(uint64) uint64) Value {
	if v.Kind == Tainted {
		return v
	}
	rs := slices.Clone(v.all())
	for n := range rs {
		rs[n].bits = f(rs[n].bits)
	}
	return r.withReadings(v.Kind, rs)
}

// equal is a == b where it is no call: equal numbers, or the same object.
func (r *replayer) equal(a, b Value) Value {
	if b.Kind == Double || b.Kind == Str || b.Kind == Fresh || b.Kind == Pair {
		a, b = b, a
	}
	switch a.Kind {
	case Double:
		x, _ := r.asDouble(a)
		y, why := r.asDouble(b)
		if why != "" {
			return tainted(why)
		}
		return r.boolean(x == y)
	case Str:
		return r.equalString(a, b)
	case Fresh:
		switch {
		case b.Kind == Fresh && a.Bits == b.Bits && a.off == b.off:
			return r.boolean(true)
		case a.off != 0 || b.off != 0 || b.Kind == Tainted:
			return tainted("address of a new object")
		}
		// Nothing outside the function knows the object.
		return r.boolean(false)
	case Pair:
		return tainted("record")
	}
	if a.Kind == Null || b.Kind == Null || a.isBool() || b.isBool() {
		// No integer is one of these objects.
		if a.Kind != Bool {
			a = a.raw()
		}
		if b.Kind != Bool {
			b = b.raw()
		}
	}
	if low := a.Bits ^ b.Bits; r.compressed && a.Bits != b.Bits && uint32(low) == 0 && (isPointer(a.Bits) || isPointer(b.Bits)) {
		return tainted("compressed-comparison") // the code compares 32 bits, the text all
	}
	if a.Bits != b.Bits && r.isDouble(a) && r.isDouble(b) {
		return tainted("box identity")
	}
	return r.withReadings(Bool, r.both(a, b, func(x, y uint64) reading { return reading{bits: r.img.Bool(x == y)} }))
}

// isBool reports whether v is one bool whatever the readings.
func (v Value) isBool() bool { return v.Kind == Bool && v.readings == nil }

func (r *replayer) equalString(s, v Value) Value {
	if v.Kind == Str {
		return r.boolean(s.Str == v.Str)
	}
	if v.Kind != Ref {
		return r.boolean(false)
	}
	at := r.strings(s.Str)
	if slices.Contains(at, v.Bits) {
		return r.boolean(true)
	}
	if o, known := r.img.ObjectAt(v.Bits); len(at) == 0 || known && o.IsStr && o.Str == s.Str {
		return tainted("string identity")
	}
	return r.boolean(false)
}

// unary is -v, ~v or !v.
func (r *replayer) unary(op string, v Value) Value {
	v = r.unbox(v)
	if v.Kind == Tainted {
		return v
	}
	if op == "!" {
		if v.Kind == Bool {
			return r.not(v)
		}
		return tainted("no bool")
	}
	if op == "-" && r.isDouble(v) {
		x, why := r.asDouble(v)
		if why != "" {
			return tainted(why)
		}
		return double(-x).as(v.negated())
	}
	if op == "-" && v.Origin == FromCall {
		return tainted("result-register")
	}
	x, why := r.integer(v, op)
	if why != "" {
		return tainted(why)
	}
	x.Kind = Int
	f := func(x uint64) uint64 { return -x }
	if op == "~" {
		f = func(x uint64) uint64 { return ^x }
	}
	out := r.mapBits(x, f)
	if op == "-" {
		out.Origin = v.negated()
	}
	return out
}

// negated is the origin of -v: a negative literal is a literal.
func (v Value) negated() Origin {
	if v.Origin == Literal {
		return Literal
	}
	return Computed
}

// convert is one of the conversions the printer writes as a member of a number.
// known is false for any other member.
func (r *replayer) convert(v Value, name string, args []Value) (out Value, known bool) {
	switch name {
	case "toSigned", "toUnsigned":
		if len(args) != 1 || args[0].Kind != Int || args[0].Origin != Literal || args[0].Bits < 1 || args[0].Bits > 64 {
			return tainted("argument of " + name), true
		}
		x, why := r.integer(v, "&")
		if why != "" {
			return tainted(why), true
		}
		if x.bare {
			// The conversion of a word that nothing has been done with is the code's
			// own, for the word as it is.
			x = x.raw()
		}
		x.Kind = Int
		unused := 64 - args[0].Bits
		return r.mapBits(x, func(x uint64) uint64 {
			if name == "toSigned" {
				return uint64(int64(x<<unused) >> unused)
			}
			return x << unused >> unused
		}), true
	case "toDouble":
		if r.isDouble(v) {
			return v, true
		}
		x, why := r.integer(v, "*")
		if why != "" {
			return tainted(why), true
		}
		n, ok := r.settle(x)
		if !ok {
			return tainted("smi-notation"), true
		}
		return double(float64(int64(n))), true
	case "toInt":
		x, why := r.asDouble(v)
		if why != "" {
			return tainted(why), true
		}
		if x > math.MinInt64 && x < math.MaxInt64 {
			return number(int64(x)), true
		}
		return tainted("double out of the integer range"), true
	case "abs":
		if r.isDouble(v) {
			x, why := r.asDouble(v)
			if why != "" {
				return tainted(why), true
			}
			return double(math.Abs(x)), true
		}
		x, why := r.integer(v, "*")
		if why != "" {
			return tainted(why), true
		}
		return r.mapBits(x, func(x uint64) uint64 {
			if int64(x) < 0 {
				return -x
			}
			return x
		}), true
	case "remainder":
		if len(args) != 1 {
			return tainted("argument of " + name), true
		}
		if r.isDouble(v) || r.isDouble(args[0]) {
			return tainted("double remainder"), true
		}
		return r.binary(name, v, args[0]), true
	case "isNaN", "isInfinite", "isNegative":
		x, why := r.asDouble(v)
		if why != "" {
			return tainted(why), true
		}
		switch name {
		case "isNaN":
			return r.boolean(math.IsNaN(x)), true
		case "isInfinite":
			return r.boolean(math.IsInf(x, 0)), true
		}
		return r.boolean(math.Signbit(x) && !math.IsNaN(x)), true
	case "round", "floor", "ceil":
		return tainted("the class of " + name), true
	}
	return Value{}, false
}

func (r *replayer) sqrt(v Value) Value {
	x, why := r.asDouble(v)
	if why != "" {
		return tainted(why)
	}
	return double(math.Sqrt(x))
}

// throw ends the outcome as a throw by the named stub.
func (r *replayer) throw(stub string, thrown Value) {
	if r.tries > 0 {
		r.end(machine.Unmodelled, "handlers", Value{})
	}
	r.end(machine.Threw, stub, thrown)
}
