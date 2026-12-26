package replay

import (
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/text"
)

// Expressions. Operands are evaluated as Dart does, from left to right: the target
// of an assignment before its value, a receiver before the arguments.

// eval is the value of x. A nil x is the receiver of the cascade around it.
func (r *replayer) eval(x text.Expr) Value {
	v := r.chain(x)
	r.short = false
	return v
}

// target is what a member, an index or a call is selected from. If a `?.` in it has found null,
// short is set: then nothing that is selected behind that is evaluated, and the whole is null.
// The text does not say whether there are parentheses, which end this, around x.
func (r *replayer) target(x text.Expr) (v Value, short bool) {
	v = r.chain(x)
	return v, r.short
}

// chain is eval for x with more selected from it.
func (r *replayer) chain(x text.Expr) Value {
	switch x := x.(type) {
	case nil:
		return r.receiver
	case *text.Int:
		return Value{Kind: Int, Bits: uint64(x.Value), Origin: Literal}
	case *text.Double:
		return double(x.Value).as(Literal)
	case *text.Bool:
		return r.boolean(x.Value).as(Literal)
	case *text.Null:
		return r.object(r.img.Null(), Literal)
	case *text.Str:
		return r.str(x)
	case *text.Ident:
		return r.ident(x)
	case *text.Field:
		return r.member(x)
	case *text.Index:
		return r.subscript(x)
	case *text.Deref:
		return r.field(r.pointer(x.X), 0, x)
	case *text.Unary:
		return r.unary(x.Op, r.eval(x.X))
	case *text.Binary:
		return r.operator(x)
	case *text.Cond:
		return r.conditional(x)
	case *text.Is:
		return r.is(x)
	case *text.As:
		return r.cast(x)
	case *text.Assign:
		return r.assign(x)
	case *text.Cascade:
		return r.cascade(x)
	case *text.Call:
		return r.call(x)
	case *text.New:
		return r.construct(x)
	case *text.Record:
		return r.record(x)
	case *text.List:
		for _, e := range x.Elems {
			r.eval(e)
		}
		return tainted("collection literal")
	case *text.Await:
		r.eval(x.X)
		r.end(machine.Unmodelled, machine.Suspend, Value{})
	case *text.Marker:
		return tainted(x.Form)
	}
	return tainted("expression")
}

var (
	// localName are the names the printer gives to registers, stack slots, results
	// and parameters: without a value they are unknown, not names of the program.
	localName  = regexp.MustCompile(`^(_?t\d+|(phi|local|stack)_\w+|f?arg\d+)$`)
	fpArgument = regexp.MustCompile(`^farg(\d)$`)
	libraryKey = regexp.MustCompile(`@\d+`)
)

func (r *replayer) isLocal(name string) bool {
	_, ok := r.vars[name]
	return ok || name == "argsDesc" || localName.MatchString(name)
}

func (r *replayer) ident(x *text.Ident) Value {
	if v, ok := r.vars[x.Name]; ok {
		return v
	}
	switch x.Name {
	case "argsDesc":
		reg := sdk.X86ArgsDesc
		if r.isARM64() {
			reg = sdk.ARM64ArgsDesc
		}
		return r.object(r.register(mem.Loc{Kind: mem.Reg, N: reg}), Param)
	case "sentinel", "transition_sentinel":
		ref := r.vmObject(x.Name)
		for n := 0; ref > 0; n++ {
			p, ok := r.img.Pool(n)
			if !ok {
				break
			}
			if p.Ref == ref {
				return r.object(r.img.PoolWord(n), Literal)
			}
		}
	}
	if slots := r.statics(x.Name); len(slots) == 1 && !r.isLocal(x.Name) {
		return r.initialized(r.field(r.static(slots[0]), 0, x), Value{}, x)
	}
	return tainted("unknown name " + x.Name)
}

// static is the address of a static field, by its place in their table.
func (r *replayer) static(slot int) Value {
	return Value{Kind: Int, Bits: r.img.StaticBase() + uint64(slot*sdk.FieldTableSlotBytes), Origin: Computed}
}

// path spells an expression that is only names, such as `BwRegistry.hits`. ok is
// false when it starts from a value, which a static field is too.
func (r *replayer) path(x text.Expr) (string, bool) {
	switch x := x.(type) {
	case *text.Ident:
		return x.Name, !r.isLocal(x.Name) && x.Name != "THR"
	case *text.Field:
		of, ok := r.path(x.X)
		if ok && !x.NullAware && !displacement.MatchString(x.Name) && len(r.statics(of)) == 0 {
			return of + "." + x.Name, true
		}
	}
	return "", false
}

// statics are the slots of the static field that a path names.
func (r *replayer) statics(path string) []int {
	return r.img.StaticNamed(strings.TrimPrefix(libraryKey.ReplaceAllString(path, ""), "global."))
}

// place is what an assignable expression stands for: the slot off behind base, or,
// if why says so, one that the text does not give. The operands are evaluated.
type place struct {
	base Value
	off  int64
	why  string
	// method is the name of the call that can do the assignment instead, with the
	// operand index if there is one (R10).
	method string
	index  []Value
	// clamped says that the assignment changes the value, see facts.TypedData.
	clamped bool
	// short says that there is no assignment, see replayer.target.
	short bool
}

func (r *replayer) place(x text.Expr) place {
	switch x := x.(type) {
	case *text.Deref:
		return place{base: r.pointer(x.X)}
	case *text.Index:
		base, short := r.target(x.X)
		if short {
			return place{short: true}
		}
		i := r.eval(x.Index)
		off, e, why := r.element(base, i)
		return place{base: base, off: off, why: why, method: "[]=", index: []Value{i}, clamped: e.clamped}
	case *text.Field:
		if of, ok := x.X.(*text.Ident); ok && of.Name == "THR" {
			off, ok := r.threadField(x.Name)
			if !ok {
				return place{why: "field " + x.Name}
			}
			return place{base: Value{Kind: Int, Bits: r.img.ThrBase(), Origin: Computed}, off: off}
		}
		if name, ok := r.path(x); ok {
			slots := r.statics(name)
			if len(slots) != 1 {
				return place{why: "unknown name " + name}
			}
			return place{base: r.static(slots[0])}
		}
		base, short := r.target(x.X)
		if short || x.NullAware && r.isNull(x, base) {
			return place{short: true}
		}
		off, why := r.offsetOf(base, x.Name)
		if displacement.MatchString(x.Name) {
			return place{base: base, off: off, why: why}
		}
		return place{base: base, off: off, why: why, method: "set:" + x.Name}
	}
	return place{why: "no place"}
}

// pointer evaluates what `*(x)` reads or writes. The pointers that it is computed from
// are addresses, never the numbers in boxes.
func (r *replayer) pointer(x text.Expr) Value {
	b, ok := x.(*text.Binary)
	if !ok || b.Op != "+" && b.Op != "-" {
		return r.eval(x)
	}
	word := func(x text.Expr) Value {
		v := r.pointer(x)
		if v.Kind == Ref {
			v = Value{Kind: Int, Bits: v.Bits, Origin: Computed}
		}
		return v
	}
	left := word(b.L)
	return r.binary(b.Op, left, word(b.R))
}

func (r *replayer) assign(x *text.Assign) Value {
	var old func() Value
	var set func(v Value)
	if f, ok := x.Target.(*text.Field); ok && isThread(f) && (f.Name == "top" || f.Name == "end") {
		r.end(machine.Unmodelled, "inline-allocation", tainted(f.Name))
	}
	if id, ok := x.Target.(*text.Ident); ok {
		old = func() Value { return r.ident(id) }
		set = func(v Value) { r.vars[id.Name] = v }
	} else {
		p := r.place(x.Target)
		if p.short {
			return r.object(r.img.Null(), Computed)
		}
		old = func() Value {
			if p.why != "" {
				return tainted(p.why)
			}
			return r.field(p.base, p.off, x)
		}
		set = func(v Value) {
			fits := no
			operands := append(append([]Value{p.base}, p.index...), v)
			if p.method != "" {
				fits = r.fits(p.method, operands...)
			}
			switch {
			case fits == yes && !r.storesAt(p):
				r.invoke(p.method, operands, x)
			case fits == yes || fits == maybe && p.why != "":
				r.end(machine.Unmodelled, "call-or-store", tainted(p.method))
			case p.why != "":
				r.end(machine.Unmodelled, "tainted-store", tainted(p.why))
			case p.clamped && v.Kind == Int:
				r.store(p.base, p.off, r.mapBits(v, func(x uint64) uint64 { return uint64(min(max(int64(x), 0), math.MaxUint8)) }))
			default:
				r.store(p.base, p.off, v)
			}
		}
	}
	var v Value
	switch x.Op {
	case "=":
		v = r.eval(x.Value)
	case "??=":
		if v = old(); !r.isNull(x, v) {
			return v
		}
		v = r.eval(x.Value)
	default:
		op, left := strings.TrimSuffix(x.Op, "="), old()
		right := r.eval(x.Value)
		left, right = r.bitOperands(op, left, right, false)
		v = r.binary(op, left, right)
	}
	set(v)
	return v
}

// storesAt reports whether the machine stores at p.
func (r *replayer) storesAt(p place) bool {
	if p.why != "" {
		return false
	}
	if p.base.Kind == Fresh {
		return true
	}
	at, why := r.address(p.base)
	return why == "" && r.storeWidth[at+uint64(p.off)] != 0
}

func (r *replayer) cascade(x *text.Cascade) Value {
	of := r.eval(x.X)
	outer := r.receiver
	for _, section := range x.Sections {
		r.receiver = of
		r.eval(section)
	}
	r.receiver = outer
	return of
}

// pair are the fields of a record of two, in the order in which they lie: those without a name
// first, and then the others by name (SDK @3.13.0 runtime/vm/object.h:11683).
type pair [2]field

type field struct {
	name string // $1 and $2 of those without one
	v    Value
}

func (r *replayer) record(x *text.Record) Value {
	var fields []field
	positional := 0
	for _, a := range x.Fields {
		f := field{a.Name, r.eval(a.Value)}
		if f.name == "" {
			positional++
			f.name = "$" + strconv.Itoa(positional) // which is less than any letter
		}
		fields = append(fields, f)
	}
	if len(fields) != 2 {
		return tainted("record")
	}
	slices.SortStableFunc(fields, func(a, b field) int { return strings.Compare(a.name, b.name) })
	r.pairs = append(r.pairs, pair(fields))
	return Value{Kind: Pair, Bits: uint64(len(r.pairs) - 1), Origin: Computed}
}

// conversions are the members of numbers that the printer writes without a call, with the
// number of their arguments.
var conversions = map[string]int{
	"isNaN": 0, "isInfinite": 0, "isNegative": 0, "toSigned": 1, "toUnsigned": 1, "toDouble": 0,
	"toInt": 0, "abs": 0, "remainder": 1, "round": 0, "floor": 0, "ceil": 0,
}

// member is x.name: a static field, a field of an object, or a getter.
func (r *replayer) member(x *text.Field) Value {
	if _, ok := r.path(x); ok || isThread(x) {
		p := r.place(x)
		if p.why != "" {
			return tainted(p.why)
		}
		return r.initialized(r.field(p.base, p.off, x), Value{}, x)
	}
	of, short := r.target(x.X)
	if short {
		return of
	}
	of = r.unboxFor(x.Name, of)
	if x.NullAware && r.isNull(x, of) {
		r.short = true
		return r.object(r.img.Null(), Computed)
	}
	if _, ok := conversions[x.Name]; ok {
		r.asking.operands[x] = [2]Value{of, double(0)} // of isNaN
		return r.converted(x.Name, of, nil, x)
	}
	if of.Kind == Pair {
		for _, f := range r.pairs[of.Bits] {
			if f.name == x.Name {
				return f.v
			}
		}
	}
	off, why := r.offsetOf(of, x.Name)
	if displacement.MatchString(x.Name) {
		return r.field(of, off, x)
	}
	v := tainted(why)
	if why == "" {
		v = r.field(of, off, x)
	}
	return r.loadOrCall(r.fits(x.Name, of), r.initialized(v, of, x), x.Name, []Value{of}, x)
}

// initialized is v, which has been loaded from a field of an object, or from a static field if of
// is no value. If that has none yet and the code runs its initializer first, it is what that gives
// (SDK @3.13.0 runtime/vm/compiler/backend/il.cc:4590-4664, 4799-4851), unless the text prints the
// call. Of an object whose class nobody knows it is not known either which field is meant.
func (r *replayer) initialized(v, of Value, at any) Value {
	e := r.upcoming()
	if e == nil || r.syntax.called[e.Target.Stub] > 0 || v.Kind != Tainted && !r.isSentinel(v) {
		return v
	}
	switch e.Target.Stub {
	case "InitStaticField", "InitLateStaticField", "InitLateFinalStaticField":
		if of.Kind != 0 || v.Kind == Tainted {
			return v
		}
	case "InitInstanceField", "InitLateInstanceField", "InitLateFinalInstanceField":
		m, _ := machine.Model(r.img.Version, r.img.Arch, e.Target.Stub)
		if of.Kind != Ref && of.Kind != Fresh || !r.holds(e, e.Regs[m.Args[0]], of) {
			return v
		}
	default:
		return v
	}
	if made := r.invoke(e.Target.Stub, nil, at); v.Kind != Tainted {
		return made
	}
	return v
}

// isNull decides whether v is null, which is what the operator in x asks.
func (r *replayer) isNull(x text.Expr, v Value) bool {
	null := r.object(r.img.Null(), Literal)
	b := r.decided(r.binary("==", v, null))
	r.asking.operands[x] = [2]Value{v, null}
	r.answer(x, b)
	return b
}

// loadOrCall is v, the result of a load, or that of the call that the same syntax
// stands for. A tainted load is no evidence of one.
func (r *replayer) loadOrCall(fits answer, v Value, name string, args []Value, at any) Value {
	switch {
	case fits == no, fits == maybe && v.Kind != Tainted:
		return v
	case fits == yes && v.Kind == Tainted:
		return r.invoke(name, args, at)
	}
	r.end(machine.Unmodelled, "call-or-load", tainted(name))
	return Value{}
}

func isThread(x *text.Field) bool {
	of, ok := x.X.(*text.Ident)
	return ok && of.Name == "THR"
}

// unboxFor keeps a box where its own field is read.
func (r *replayer) unboxFor(name string, v Value) Value {
	if displacement.MatchString(name) {
		return v
	}
	return r.unbox(v)
}

// subscript is x[i]: a load, or a call of an operator method.
func (r *replayer) subscript(x *text.Index) Value {
	base, short := r.target(x.X)
	if short {
		return base
	}
	i := r.eval(x.Index)
	if id, ok := x.X.(*text.Ident); ok && id.Name == "argsDesc" {
		if n, ok := r.settle(i); ok && base.Kind == Ref {
			return r.field(base, r.arrayElements().at(n)-1, x)
		}
		return tainted("argsDesc")
	}
	if v, ok := r.lookup(base, i, x); ok {
		return v
	}
	fits := r.fits("[]", base, i)
	if r.isString(base) {
		// No load gives this String, so what can be a call of the method is one.
		switch fits {
		case yes:
			return r.invoke("[]", []Value{base, i}, x)
		case maybe:
			r.end(machine.Unmodelled, "call-or-load", tainted("[]"))
		}
		unit, _ := r.codeUnit(base, i, x)
		return r.character(unit)
	}
	v, e := r.index(base, i, x)
	if e.isString && v.Kind != Tainted {
		v = tainted(stringElement)
	}
	return r.loadOrCall(fits, v, "[]", []Value{base, i}, x)
}

// lookup is m[k] or m.containsKey(k) where the code contains that method of the VM's maps: it calls
// the lookup itself, and compares what that gives (SDK @3.13.0
// sdk/lib/_internal/vm_shared/lib/compact_hash.dart:670-700, @2.12.0
// sdk/lib/_internal/vm/lib/compact_hash.dart:375-380). Nobody has modelled the comparison, so the
// value is open, and so is what the text calls.
func (r *replayer) lookup(m, k Value, at any) (v Value, ok bool) {
	e := r.upcoming()
	if e == nil || e.Target.VA == 0 || e.Target.Stub != "" || r.namesNextCallee() || !r.passes(e, []Value{m, k}) {
		return Value{}, false
	}
	if f, _ := r.img.Func(e.Target.VA); !strings.HasSuffix(f.Name, "._getValueOrData") {
		return Value{}, false
	}
	r.invoke("", []Value{m, k}, at)
	return tainted("a lookup in a map"), true
}

func (r *replayer) operator(x *text.Binary) Value {
	switch x.Op {
	case "&&", "||":
		return r.shortCircuit(x)
	case "??":
		a := r.eval(x.L)
		isNull, why := r.truth(r.binary("==", a, r.object(r.img.Null(), Literal)))
		switch {
		case why != "":
			_, _, undo := r.unlessPure(x.R, why)
			undo()
			return tainted(why)
		case isNull:
			r.answer(x, true)
			return r.eval(x.R)
		}
		r.answer(x, false)
		return a
	}
	a := r.eval(x.L)
	b := r.eval(x.R)
	r.asking.operands[x] = [2]Value{a, b}
	name := x.Op
	if name == "!=" {
		name = "=="
	}
	if isInline(x) || r.namesNextCallee() {
		r.operators.inline[x] = true
		return r.inline(x, a, b)
	}
	if name == "==" {
		n := len(r.out.Effects)
		if v, called := r.equalStrings(a, b, x); called {
			r.operators.taken[n] = x
			if x.Op == "!=" {
				v = r.unary("!", v)
			}
			return v
		}
	}
	switch fits := r.fits(name, a, b); {
	case fits == no:
	case fits == yes && (a.Kind == Tainted || b.Kind == Tainted):
		r.end(machine.Unmodelled, "call-or-load", tainted(name))
	case fits == yes:
		r.operators.taken[len(r.out.Effects)] = x
		v := r.invoke(name, []Value{a, b}, x)
		if x.Op == "!=" {
			v = r.unary("!", v)
		}
		return v
	case a.Kind == Ref || b.Kind == Ref || r.callAt(r.untested()).Target.Stub != "":
		// A method that nobody can name, on objects that are no plain numbers, or
		// one that the VM looks up for just these operands.
		r.end(machine.Unmodelled, "call-or-load", tainted(name))
	}
	r.operators.inline[x] = true
	return r.inline(x, a, b)
}

// inline is x, with the operands a and b, computed by the code itself.
func (r *replayer) inline(x *text.Binary, a, b Value) Value {
	if x.Op == "==" || x.Op == "!=" {
		return r.compare(x.Op, a, b, r.syntax.isNumber(x.L) || r.syntax.isNumber(x.R))
	}
	testsTag := r.syntax.testsTag(x)
	a, b = r.bitOperands(x.Op, a, b, testsTag)
	v := r.binary(x.Op, a, b)
	if n, ok := x.R.(*text.Int); testsTag && ok && n.Value == 1 {
		v.ofBool = notOfBool // 0 or 1, the answer of the test
	}
	return v
}

// boolBit is the bit in which the addresses of true and false differ (SDK @3.13.0
// runtime/vm/pointer_tagging.h:37).
const boolBit = 4

// bitOperands are a and b as the operands of op. Where the text asks for the tag of a word, for
// the half of it that a compressed field holds or for the bit that tells the bools apart, they are
// the words themselves. Any other shift or mask of an address, or of what is made of that of a
// bool, marks what follows, see Outcome.AddressFrom, and so do the first two if the bits do not lie
// where they were.
func (r *replayer) bitOperands(op string, a, b Value, testsTag bool) (Value, Value) {
	by := func(n uint64) bool { return b.Kind == Int && b.Origin == Literal && b.Bits == n }
	isNotation := testsTag || op == "&" && by(math.MaxUint32)
	if isNotation || op == ">>" && by(boolBit) && a.isBool() {
		a, b = a.asWord(), b.asWord()
	}
	isAddress := func(v Value) bool {
		return !v.isInt && (v.isOfBool() || v.Kind == Null || v.Kind == Ref && len(r.inMint(v)) == 0)
	}
	isLogic := op == "&" || op == "|" || op == "^"
	switch {
	case !isLogic && op != "<<" && op != ">>" && op != ">>>", a.isBool() && b.isBool():
	case isNotation && a.ofBool != moved && b.ofBool != moved:
	case r.out.AddressFrom < 0 && (isAddress(a) || isLogic && isAddress(b)):
		r.out.AddressFrom = len(r.out.Effects)
	}
	return a, b
}

// isInline reports whether the form of x says that the code computes it itself: a
// comparison with the constant null or a bool, a shift by a constant, which is how the
// printer writes a test of a bit, and anything whose left operand is a number that is
// printed or comes out of a bit operation.
func isInline(x *text.Binary) bool {
	isConstant := func(x text.Expr) bool {
		switch x.(type) {
		case *text.Null, *text.Bool:
			return true
		}
		return false
	}
	isNumber := func(x text.Expr) bool {
		switch x.(type) {
		case *text.Int, *text.Double:
			return true
		}
		return false
	}
	left := x.L
	if u, ok := left.(*text.Unary); ok {
		left = u.X
	}
	if b, ok := left.(*text.Binary); ok {
		switch b.Op {
		case "&", "|", "^", "<<", ">>", ">>>":
			return true
		}
	}
	return isConstant(x.L) || isConstant(x.R) || isNumber(left) || x.Op == ">>" && isNumber(x.R)
}

func (r *replayer) shortCircuit(x *text.Binary) Value {
	stop := x.Op == "||"
	left := r.eval(x.L)
	a, why := r.truth(left)
	delete(r.asking.left, x)
	if why == "" {
		r.asking.left[x] = a
		if r.answer(x.L, a); a == stop {
			return r.boolean(stop)
		}
		return r.eval(x.R)
	}
	// Whether the right side runs is not known. If it decides, the result rests on what
	// it assumes.
	b, bad, undo := r.unlessPure(x.R, why)
	if bad == "" && b == stop {
		return r.boolean(stop)
	}
	undo()
	return tainted(why)
}

func (r *replayer) conditional(x *text.Cond) Value {
	c, why := r.truth(r.eval(x.If))
	switch {
	case why != "":
		for _, arm := range []text.Expr{x.Then, x.Else} {
			_, _, undo := r.unlessPure(arm, why)
			undo()
		}
		return tainted(why)
	case c:
		r.answer(x.If, true)
		return r.eval(x.Then)
	}
	r.answer(x.If, false)
	return r.eval(x.Else)
}

// unlessPure evaluates an expression that runs only if a tainted condition holds.
// When it does anything but compute, the replay ends at that condition. The results are
// those of truth; undo takes back what the evaluation has assumed, for a caller that
// does not use them. A type test in x proves nothing, as it may never run.
func (r *replayer) unlessPure(x text.Expr, why string) (b bool, bad string, undo func()) {
	if !computes(x) {
		r.end(machine.Unmodelled, "tainted-branch", tainted(why))
	}
	raw, tested, out := r.raw, maps.Clone(r.tested), r.out
	defer func() {
		r.tested = tested
		if e := recover(); e != nil {
			if _, ok := e.(halt); !ok {
				panic(e)
			}
			r.out = out
			r.end(machine.Unmodelled, "tainted-branch", tainted(why))
		}
	}()
	calls, effects := r.next, len(r.out.Effects)
	b, bad = r.truth(r.eval(x))
	if r.next != calls || len(r.out.Effects) != effects {
		r.out = out
		r.end(machine.Unmodelled, "tainted-branch", tainted(why))
	}
	return b, bad, func() {
		r.raw, r.out.RawFrom, r.out.BoxFrom, r.out.AddressFrom = raw, out.RawFrom, out.BoxFrom, out.AddressFrom
		r.out.ObjectsFrom, r.out.otherwise = out.ObjectsFrom, out.otherwise
	}
}

// computes reports whether x can be evaluated without calling, allocating or
// assigning, as far as its form says.
func computes(x text.Expr) bool {
	switch x := x.(type) {
	case nil, *text.Int, *text.Double, *text.Bool, *text.Null, *text.Ident, *text.Marker:
		return true
	case *text.Str:
		return !slices.ContainsFunc(x.Parts, func(p text.Part) bool { return p.X != nil })
	case *text.Field:
		return computes(x.X)
	case *text.Index:
		return computes(x.X) && computes(x.Index)
	case *text.Deref:
		return computes(x.X)
	case *text.Unary:
		return computes(x.X)
	case *text.Binary:
		return computes(x.L) && computes(x.R)
	case *text.Cond:
		return computes(x.If) && computes(x.Then) && computes(x.Else)
	case *text.Is:
		return computes(x.X)
	case *text.Call:
		if f, ok := x.Fn.(*text.Field); ok {
			_, known := conversions[f.Name]
			return (known || f.Name == "codeUnitAt") && computes(f.X)
		}
		id, ok := x.Fn.(*text.Ident)
		return ok && id.Name == "classId" && len(x.Args) == 1 && computes(x.Args[0].Value)
	}
	return false
}

// Types.

// is evaluates a type test: by the class of the value, or as the call of the
// InstanceOf stub that the machine makes there.
func (r *replayer) is(x *text.Is) Value {
	v := r.unbox(r.eval(x.X))
	result := func(b Value) Value {
		if x.Not {
			return r.unary("!", b)
		}
		return b
	}
	e := r.upcoming()
	called := e != nil && e.Target.Stub == "InstanceOf"
	if called && (len(r.pushed) > 0 || strings.Contains(x.Type, "<")) {
		return result(r.invoke("InstanceOf", []Value{v, tainted(text.TypeConstant)}, x))
	}
	b, why := r.hasType(v, x.Type)
	if why != "" && called {
		r.end(machine.Unmodelled, "type-test", tainted(why))
	}
	if why != "" {
		return tainted(why)
	}
	is := r.boolean(b)
	if b && v.Kind == Ref && oneClass[libraryKey.ReplaceAllString(x.Type, "")] {
		is.provesOf = v.Bits
	}
	return result(is)
}

// oneClass are the types of numbers to which only objects of one class belong; a Smi
// is no object.
var oneClass = map[string]bool{"double": true, "_Double": true, "int": true, "_Mint": true}

// cast is x as T, which gives x itself. The machine calls a type testing stub, or
// has tested the class before.
func (r *replayer) cast(x *text.As) Value {
	v := r.eval(x.X)
	if e := r.upcoming(); e != nil && r.isTypeTest(e) && e.Target.Stub != "InstanceOf" {
		tested, named := facts.TypeTested(e.Target.Stub)
		if !named || tested == "?" || tested == libraryKey.ReplaceAllString(x.Type, "") {
			r.invoke("as "+x.Type, []Value{v}, x)
			return v
		}
	}
	if b, why := r.hasType(r.unbox(v), x.Type); why != "" || !b {
		return tainted("cast to " + x.Type)
	}
	return v
}

// hasType reports whether v is a T, or why that is not known.
func (r *replayer) hasType(v Value, t string) (bool, string) {
	t = libraryKey.ReplaceAllString(t, "")
	name, nullable := strings.CutSuffix(t, "?")
	name, args, generic := strings.Cut(name, "<")
	isNull := v.Kind == Null
	switch {
	case v.Kind == Tainted:
		return false, v.Why
	case name == "dynamic" || name == "void" || name == "Object" && nullable || isNull && nullable:
		return true, ""
	case name == "Object":
		return !isNull, ""
	case isNull:
		return name == "Null", ""
	}
	class, why := r.class(v)
	if why != "" && v.Kind == Int {
		// A Smi or a Mint, which are of the same types but for their own.
		is, bad := r.hasType(number(0), t)
		if other, _ := r.hasType(number(math.MaxInt64), t); bad == "" && is == other {
			return is, ""
		}
	}
	if why != "" {
		return false, why
	}
	if _, known := r.img.Class(class); !known {
		return false, "unknown class"
	}
	ids := r.img.ClassesNamed(name)
	if len(ids) == 0 {
		return false, "unknown name " + name
	}
	is := r.img.IsSubclass(class, ids[0])
	for _, id := range ids[1:] {
		if r.img.IsSubclass(class, id) != is {
			return false, "several classes " + name
		}
	}
	if is && generic {
		return false, "type arguments <" + args
	}
	return is, ""
}

func (r *replayer) isARM64() bool { return r.img.Arch == binfmt.ArchARM64 }
