package replay

import (
	"math"
	"math/bits"
	"slices"

	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
)

// negativeShift is the runtime entry that throws for a shift by a negative number.
const negativeShift = "ArgumentErrorUnboxedInt64"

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
			return 0, machine.DivisionByZero
		}
		return x / y, "" // Go wraps MinInt64 / -1 too
	},
	"%": func(x, y int64) (int64, string) {
		if y == 0 {
			return 0, machine.DivisionByZero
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
			return 0, machine.DivisionByZero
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
	if r.isMisread(v) {
		return v, misread
	}
	switch v.Kind {
	case Tainted:
		return v, v.Why
	case Int:
		return v, ""
	case Ref, Null:
		if r.unknownBox(v) {
			return v, UnknownBox
		}
		if in := r.inMint(v); len(in) > 0 {
			r.openBox(v.Bits)
			if !onWords[op] {
				// It is a number only as a Mint, whatever its site is elsewhere.
				v.Kind, v.Bits, v.readings = Int, in[0].bits, in
			} else if v.readings == nil {
				v.readings = append([]reading{{bits: v.Bits}}, in...)
			}
			return v, ""
		}
		if onWords[op] && v.Origin != FromCall {
			return v, ""
		}
	case Bool:
	default:
		return v, "no number for " + op
	}
	if v = r.knownSmi(v); v.Kind == Tainted {
		return v, v.Why
	}
	// The machine has not taken the word for a tagged integer, so if it computes with
	// it, it does so as it is. Only the lower half of a compressed field is known.
	if r.compressed && v.Origin == Loaded && !bitwise {
		return v, "no number for " + op
	}
	return v, ""
}

// inMint are the integers the machine reads in the _Mint that v points at, none when v
// is no _Mint.
func (r *replayer) inMint(v Value) []reading {
	var in []reading
	if v.Kind == Ref && int(r.classAt(v.Bits)) == r.ct.Mint {
		for _, n := range r.payloads(v.Bits, false) {
			in = append(in, reading{bits: n})
		}
	}
	return in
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
	if op == "==" || op == "!=" {
		return r.compare(op, a, b, false)
	}
	v := r.compute(op, a, b)
	if v.Kind == Tainted {
		r.noteMayThrow(op, b)
	}
	if v.Kind == Int && (a.isOfBool() || b.isOfBool()) {
		v.ofBool = max(a.ofBool, b.ofBool, inPlace)
		if op != "&" && op != "|" && op != "^" && !(op == ">>" && b.Bits == 0) {
			v.ofBool = moved
		}
	}
	return r.aboutClass(v, op, a, b)
}

// compare is a == b or a != b. areNumbers says that the text knows the operands to be numbers.
func (r *replayer) compare(op string, a, b Value, areNumbers bool) Value {
	x, y := r.unbox(a), r.unbox(b)
	var v Value
	switch {
	case x.Kind == Tainted:
		v = x
	case y.Kind == Tainted:
		v = y
	case x.Origin == FromCall && y.Origin == FromCall:
		v = tainted("result-register") // see compute
	default:
		v = r.equalObjects(x, y, areNumbers)
	}
	if op == "!=" {
		v = r.not(v)
	}
	return r.aboutClass(v, op, a, b)
}

// aboutClass is v, the result of a op b, with what it says about the class of an object.
func (r *replayer) aboutClass(v Value, op string, a, b Value) Value {
	if a.classOf != 0 && b.Kind == Int && b.Origin == Literal {
		switch {
		case op == "+" || op == "-":
			v.classOf = a.classOf
		case v.Kind == Bool && r.provesClass(op, a, b.Bits):
			v.provesOf = a.classOf
		}
	}
	return v
}

// noteMayThrow notes the stub that an operation with an open result can throw through:
// whether it does depends on its right operand only.
func (r *replayer) noteMayThrow(op string, b Value) {
	f, ok := intOps[op]
	if !ok {
		return
	}
	stub := ""
	for _, y := range []int64{0, -1} {
		if _, err := f(1, y); err != "" {
			stub = err
		}
	}
	if stub == "" || slices.Contains(r.out.MayThrow, stub) {
		return
	}
	if y, why := r.integer(r.unbox(b), op); why == "" && y.Kind == Int {
		one := Value{Kind: Int, Origin: Literal, Bits: 1}
		throws := false
		r.both(one, y, func(x, y uint64) reading {
			_, err := f(int64(x), int64(y))
			throws = throws || err != ""
			return reading{}
		})
		if !throws {
			return
		}
	}
	r.out.MayThrow = append(r.out.MayThrow, stub)
}

// provesClass reports whether only the class that the object has gives this outcome of
// comparing its id, or a number that differs from it by a printed one, with n. The
// neighbours decide, as the outcomes of a comparison are ranges. A Smi has an id but is
// no object.
func (r *replayer) provesClass(op string, id Value, n uint64) bool {
	outcome := func(step int64) bool {
		x := int64(id.Bits) + step
		switch op {
		case "==", "!=":
			return x == int64(n)
		}
		return ordered(op, x, int64(n))
	}
	below := int64(-1)
	if int(r.classAt(id.classOf)) == r.ct.Mint {
		below = -2
	}
	return outcome(0) != outcome(below) && outcome(0) != outcome(1)
}

func (r *replayer) compute(op string, a, b Value) Value {
	if op == "&" && r.compressed && a.Kind == Fresh && b.Kind == Int && b.Origin == Literal && b.Bits == math.MaxUint32 {
		// This is how the printer writes a compressed store of the object.
		if o := r.fresh(a); int(o.class) == r.ct.Mint {
			return tainted("address of a new object")
		}
		return a
	}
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
	case (op == "min" || op == "max") && (a.Kind == Double) != (b.Kind == Double):
		return r.extreme(op, a, b)
	case r.onDoubles(op, a, b):
		return r.doubles(op, a, b)
	case a.Kind == Bool && b.Kind == Bool && (op == "&" || op == "|" || op == "^"):
		f, yes := intOps[op], r.img.Bool(true)
		bit := func(x uint64) int64 {
			if x == yes {
				return 1
			}
			return 0
		}
		return r.withReadings(Bool, r.both(a, b, func(x, y uint64) reading {
			z, _ := f(bit(x), bit(y))
			return reading{bits: r.img.Bool(z == 1)}
		}))
	}
	if a.Kind == Fresh || b.Kind == Fresh {
		return r.interior(op, a, b)
	}
	if op == ">>" && b.Kind == Int && b.Origin == Literal && b.Bits == 0 {
		// Only a test of the lowest bit, the tag of a word, is printed like this.
		a = a.raw()
		if a.Kind == Ref {
			a.Kind = Int
		}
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

// UnknownBox is why a pointer is not taken for a number, see replayer.unknownBox. A class for
// the object can settle that.
const UnknownBox = "class of a box"

// isDouble reports whether v is a double, or the address of an object whose class is
// _Double. What the code reads behind another pointer is a field, which the text has
// to name.
func (r *replayer) isDouble(v Value) bool {
	return v.Kind == Double || v.Kind == Ref && int(r.classAt(v.Bits)) == r.ct.Double
}

// extreme is min or max of an integer and a double, which gives one of the two as it
// is (SDK @3.13.0 sdk/lib/_internal/vm/lib/math_patch.dart:20-67).
func (r *replayer) extreme(op string, a, b Value) Value {
	number := func(v Value) (float64, string) {
		if v.Kind == Double || r.isDouble(v) {
			return r.asDouble(v)
		}
		if r.unknownBox(v) {
			return 0, UnknownBox
		}
		n, ok := r.settle(v)
		switch {
		case v.Kind != Int || v.Origin == FromCall:
			return 0, "no number for " + op
		case !ok:
			return 0, "smi-notation"
		case int64(n) > 1<<53 || int64(n) < -1<<53:
			return 0, "integer that is no double"
		}
		return float64(int64(n)), ""
	}
	x, why := number(a)
	if why != "" {
		return tainted(why)
	}
	y, why := number(b)
	if why != "" {
		return tainted(why)
	}
	first := a
	switch {
	case x == y && op == "min" && b.Kind == Double:
		if x == 0 && math.Signbit(y) {
			first = b
		}
	case x == y && op == "max" && b.Kind != Double:
		if y == 0 && math.Signbit(x) {
			first = b
		}
	case math.IsNaN(y), (op == "min") == (x > y) && x != y && !math.IsNaN(x):
		first = b
	}
	return first.as(Computed)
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
	if r.unknownBox(v) {
		return 0, UnknownBox
	}
	if r.isDouble(v) {
		switch found := r.payloads(v.Bits, true); len(found) {
		case 0:
			return 0, "unread"
		case 1:
			r.openBox(v.Bits)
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

// vmObject is the snapshot reference of one of the VM's objects, by its place among them, 0 if
// the version has none of that name.
func (r *replayer) vmObject(name string) int {
	return slices.Index(snapshot.BaseObjectNames(r.img.Version), name) + 1
}

// constant is the object of the snapshot at v, if there is one.
func (r *replayer) constant(v Value) facts.PoolSlot {
	if v.Kind != Ref {
		return facts.PoolSlot{}
	}
	o, _ := r.img.ObjectAt(v.Bits)
	return o
}

// isSentinel reports whether v is what the VM puts into a field that has no value yet.
func (r *replayer) isSentinel(v Value) bool {
	ref := r.constant(v).Ref
	return ref > 0 && (ref == r.vmObject("sentinel") || ref == r.vmObject("transition_sentinel"))
}

// equalObjects is a == b where the code makes no call for it. It says whether they are the same
// object, or for Others the opposite: the class of a decides what `==` means. String compares
// characters, and an object with NaN in it need not be equal to itself.
// That a function `==` of the class is not in the snapshot proves nothing, as the compiler
// leaves out what nobody calls. The VM's own objects, which only the printer names, are equal to
// nothing else.
//
// Null, a bool and a Smi are equal to themselves, but an `==` that the code contains can say no
// to them, since a program comes there with another first operand only. That a vector has put
// them there does not show that the text means them, unless it knows them to be numbers.
func (r *replayer) equalObjects(a, b Value, areNumbers bool) Value {
	isGiven := func(v Value) bool {
		return (v.Kind == Null || v.isBool() || v.Kind == Int && v.Bits&1 == 0) && v.Origin != Literal && v.Origin != Computed
	}
	isSame := isGiven(a) && isGiven(b) && a.Kind == b.Kind && a.Bits == b.Bits && !areNumbers
	v := r.boolean(true) // one word is one object, or one number, whatever it is
	if !isSame {
		v = r.equal(a, b)
	}
	if !v.isBool() || len(r.inMint(a)) > 0 || r.isDouble(a) {
		return v
	}
	isObject := func(v Value) bool { return v.Kind == Fresh || v.Kind == Str || v.Kind == Ref && !r.isSentinel(v) }
	isString := func(v Value) bool { return v.Kind == Str || r.constant(v).IsStr }
	if !isSame && (!isObject(a) || !isObject(b) || isString(a) && isString(b)) {
		return v
	}
	if r.out.ObjectsFrom < 0 {
		r.out.ObjectsFrom = len(r.out.Effects)
	}
	n := len(r.out.otherwise)
	otherwise := n < len(r.assumed) && r.assumed[n]
	if r.out.otherwise = append(r.out.otherwise, otherwise); otherwise {
		return r.not(v)
	}
	return v
}

// equal is a == b if that is no call of a method: equal numbers, or the same object.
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
	if a.Bits == b.Bits && slices.ContainsFunc(r.payloads(a.Bits, true), func(n uint64) bool { return math.IsNaN(math.Float64frombits(n)) }) {
		return tainted("box identity") // NaN is not equal to itself
	}
	if a.Bits != b.Bits {
		// Two pointers are compared as numbers only if the machine reads both.
		number := func(v Value) bool { return v.Kind == Int || r.unknownBox(v) || len(r.inMint(v)) > 0 }
		for _, v := range []*Value{&a, &b} {
			in := r.inMint(*v)
			switch {
			case !number(a) || !number(b):
				if v.Kind == Ref {
					*v = v.raw()
				}
			case r.unknownBox(*v):
				return tainted(UnknownBox)
			case len(in) > 0:
				r.openBox(v.Bits)
				if v.readings == nil {
					v.readings = append([]reading{{bits: v.Bits}}, in...)
				}
			}
		}
	}
	printed := a.Kind == Int && a.Origin == Literal || b.Kind == Int && b.Origin == Literal
	if low := a.Bits ^ b.Bits; r.compressed && !printed && low != 0 && uint32(low) == 0 && (isPointer(a.Bits) || isPointer(b.Bits)) {
		return tainted("compressed-comparison") // the code compares 32 bits, the text all
	}
	if a.Bits != b.Bits && r.isDouble(a) && r.isDouble(b) {
		return tainted("box identity")
	}
	return r.withReadings(Bool, r.both(a, b, func(x, y uint64) reading { return reading{bits: r.img.Bool(x == y)} }))
}

// identical is identical(a, b): the same object, or numbers of one class with equal
// bits (SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:3486-3576).
func (r *replayer) identical(a, b Value) Value {
	a, b = r.unbox(a), r.unbox(b)
	canBeNumber := func(v Value) bool { return v.Kind == Int || v.Kind == Double || v.Kind == Ref }
	switch {
	case a.Kind == Tainted:
		return a
	case b.Kind == Tainted:
		return b
	case a.Bits != b.Bits && (r.unknownBox(a) && canBeNumber(b) || r.unknownBox(b) && canBeNumber(a)):
		return tainted(UnknownBox)
	case !r.isDouble(a) && !r.isDouble(b):
		return r.equal(a, b)
	case !r.isDouble(a) || !r.isDouble(b):
		return r.boolean(false)
	}
	x, why := r.asDouble(a)
	if why != "" {
		return tainted(why)
	}
	y, why := r.asDouble(b)
	if why != "" {
		return tainted(why)
	}
	return r.boolean(math.Float64bits(x) == math.Float64bits(y))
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
			out := r.not(v)
			out.provesOf = v.provesOf
			return out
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
	x, why := r.integer(v, "*") // a number, not an address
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
	if v.isOfBool() {
		out.ofBool = max(v.ofBool, inPlace)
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
		if x.bare && x.Kind != Ref {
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

// throw ends the outcome as a throw by the named stub. What is thrown is an object, so a
// pointer is never the number in the box behind it.
func (r *replayer) throw(stub string, thrown Value) {
	if r.tries > 0 {
		r.end(machine.Unmodelled, machine.Handlers, Value{})
	}
	if thrown.Kind == Ref {
		thrown = thrown.raw()
	}
	r.end(machine.Threw, stub, thrown)
}
