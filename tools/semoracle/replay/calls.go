package replay

import (
	"slices"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/text"
)

// upcoming is the machine's next call, nil behind the last one.
func (r *replayer) upcoming() *machine.Event { return r.callAt(r.next) }

func (r *replayer) isTypeTest(e *machine.Event) bool {
	if e.Target.Stub == "" {
		return false
	}
	s, _ := machine.Model(r.img.Version, r.img.Arch, e.Target.Stub)
	return s.Effect == machine.TypeTest
}

// testsType reports whether a printed callee is a type test.
func (r *replayer) testsType(callee string) bool {
	if callee == "assertAssignable" || strings.HasPrefix(callee, "as ") || strings.HasPrefix(callee, "TypeTestingStub") {
		return true
	}
	s, _ := machine.Model(r.img.Version, r.img.Arch, callee)
	return s.Effect == machine.TypeTest
}

// untested is the number of the machine's next event that is no type test. A text that
// leaves a type test out calls what comes behind it.
func (r *replayer) untested() int {
	n := r.next
	for n < len(r.calls) && r.isTypeTest(r.calls[n]) {
		n++
	}
	return n
}

// callAt is call n of the machine, nil behind the last one.
func (r *replayer) callAt(n int) *machine.Event {
	if n < len(r.calls) {
		return r.calls[n]
	}
	return nil
}

// answer says whether the machine's next event is a certain call.
type answer uint8

const (
	no answer = iota
	yes
	maybe
)

// fits reports whether the machine's next event is a call of a method or getter of
// that name with these operands, the receiver first (R10). A call through the dispatch
// table can lead to a function that the snapshot does not name or that facts do not
// find there.
func (r *replayer) fits(name string, operands ...Value) answer {
	e := r.callAt(r.untested())
	if e == nil || !r.passes(e, operands) {
		return no
	}
	switch e.Target.Stub {
	case "":
	case "SwitchableCallMiss", "MegamorphicCall": // find the method by themselves
		return maybe
	default:
		return no
	}
	targets := []uint64{e.Target.VA}
	if e.Target.VA == 0 {
		if e.Target.Closure {
			return no
		}
		targets = r.img.DispatchTargets(int(e.Target.Slot))
	}
	unsure := e.Target.VA == 0
	for _, va := range targets {
		f, _ := r.img.Func(va)
		full := strings.TrimPrefix(f.Name, "dyn:")
		member := strings.TrimPrefix(full[strings.LastIndexByte(full, '.')+1:], "dyn:")
		if member == name || member == "get:"+name {
			if slices.Contains(r.around, strings.TrimPrefix(member, "get:")) {
				return maybe // or it is the call this is an argument of
			}
			return yes
		}
		unsure = unsure || f.Name == ""
	}
	if unsure {
		return maybe
	}
	return no
}

// namesNextCallee reports whether the text prints calls of the function that the machine
// calls next by its name. The printer writes operators for calls through the dispatch
// table and those that the VM looks up.
func (r *replayer) namesNextCallee() bool {
	e := r.callAt(r.untested())
	if e == nil || e.Target.VA == 0 || e.Target.Stub != "" {
		return false
	}
	f, _ := r.img.Func(e.Target.VA)
	return r.syntax.names(f)
}

// passes reports whether e has all operands where a call takes them: on the stack, the
// last one lowest, or in the argument registers, a double in one of either class.
// Which of the two the callee expects is not known.
func (r *replayer) passes(e *machine.Event, operands []Value) bool {
	onStack := len(operands) <= len(e.Stack)
	for n, v := range operands {
		at := len(operands) - 1 - n
		onStack = onStack && e.Passed>>at&1 == 1 && r.holds(e, e.Stack[at], v)
	}
	if onStack {
		return true
	}
	cc, _ := sdk.DartRegisterCallingConvention(r.img.Version, r.isARM64())
	general, fp := cc.GPR, cc.FirstFPU
	for _, v := range operands {
		switch {
		case v.Kind == Double && fp < len(e.FP) && len(cc.GPR) > 0 && e.FP[fp] == v.Bits:
			fp++
		case len(general) > 0 && r.holds(e, e.Regs[general[0]], v):
			general = general[1:]
		default:
			return false
		}
	}
	return true
}

// holds reports whether the argument word at the event e can be v: v itself, the Smi
// or the box of a number. What the text does not say can be anything.
func (r *replayer) holds(e *machine.Event, word uint64, v Value) bool {
	switch v.Kind {
	case Ref, Null, Bool:
		return r.isInteger(word, v.Bits, e.Epoch) // or a number that looks like one of these
	case Str:
		at := r.strings(v.Str)
		return len(at) == 0 || slices.ContainsFunc(at, func(w uint64) bool { return r.isWord(word, w) })
	case Int:
		return slices.ContainsFunc(v.all(), func(x reading) bool { return r.isInteger(word, x.bits, e.Epoch) })
	case Double:
		return word == v.Bits || r.isBoxOf(word, r.ct.Double, v.Bits, e.Epoch)
	case Fresh:
		o := r.fresh(v)
		return o.event == nil || r.isWord(word, o.event.Addr+uint64(v.off))
	}
	return true
}

// isWord reports whether a register or a slot holds the word w. The upper half of a
// register with a compressed word is the heap base or nothing.
func (r *replayer) isWord(held, w uint64) bool {
	return held == w || r.compressed && uint32(held) == uint32(w)
}

// isInteger reports whether a register or a slot holds n as it is, as a Smi or in a box.
func (r *replayer) isInteger(held, n uint64, epoch int) bool {
	return r.isWord(held, n) || r.isSmi(int64(n)) && r.isWord(held, n<<1) || r.isBoxOf(held, r.ct.Mint, n, epoch)
}

// isBoxOf reports whether held is the address of a box of a class with that content,
// as the machine sees it.
func (r *replayer) isBoxOf(held uint64, class int, content uint64, epoch int) bool {
	if r.compressed && held>>32 == 0 {
		held |= mem.HeapBase
	}
	return isPointer(held) && int(r.header(held, epoch, mem.Machine)) == class &&
		r.m.Load(held-1+uint64(r.core.MintValueOff), 8, epoch, mem.Machine) == content
}

// invoke makes the next call, with what push(...) has left in front of args, and
// returns its result. at is its place in the text. Type tests of the machine that lie in
// front of a call which is none are left out by the text.
func (r *replayer) invoke(callee string, args []Value, at any) Value {
	pushed := len(r.pushed)
	args = append(r.pushed, args...)
	r.pushed = nil
	if callee != "" && !r.testsType(callee) {
		r.next = r.untested()
	}
	for _, a := range args {
		r.escape(a)
	}
	r.effect(Effect{Kind: machine.Call, Callee: callee, Args: args, Pushed: pushed, Class: -1, Call: r.next})

	n, e := r.next, r.upcoming()
	r.next++
	if e == nil {
		// The text goes on calling where the machine has stopped.
		r.epoch++
		v := r.word(r.m.Value(mem.Loc{Kind: mem.CallResult, N: n}), FromCall, at)
		v.Call = n
		return v
	}
	r.epoch = e.Epoch
	if r.isTypeTest(e) {
		if e.Result == 0 {
			return tainted("result of a type test")
		}
		v := r.object(e.Result, FromCall)
		v.Call = n
		return v
	}
	r.epoch++
	v := r.word(e.Result, FromCall, at)
	v.Call, v.site = n, at
	return v
}

// argumentsOf are the arguments of a printed call of callee.
func (r *replayer) argumentsOf(callee string, args []text.Arg) []Value {
	member := callee[strings.LastIndexByte(callee, '.')+1:]
	r.around = append(r.around, strings.TrimPrefix(strings.TrimPrefix(member, "dyn:"), "get:"))
	defer func() { r.around = r.around[:len(r.around)-1] }()
	return r.arguments(args)
}

// arguments are the values of args. Which location a named one has follows from the order of
// the names in the callee, which the text does not say.
func (r *replayer) arguments(args []text.Arg) []Value {
	var out []Value
	for _, a := range args {
		v := r.eval(a.Value)
		if a.Name != "" {
			v = tainted("named argument")
		}
		out = append(out, v)
	}
	return out
}

// typed puts the vector of type arguments of `f<T>(x)` in front of the others. A type test
// has the type in its name.
func (r *replayer) typed(callee string, x *text.Call, args []Value) []Value {
	if x.TypeArgs == "" || r.testsType(callee) {
		return args
	}
	return append([]Value{tainted(text.TypeArguments)}, args...)
}

// call is x(...).
func (r *replayer) call(x *text.Call) Value {
	if name, ok := r.path(x.Fn); ok {
		return r.named(name, x)
	}
	field, ok := x.Fn.(*text.Field)
	if !ok {
		of, short := r.target(x.Fn)
		if short {
			return of
		}
		return r.invoke("call", r.typed("call", x, append([]Value{of}, r.arguments(x.Args)...)), x)
	}
	of, short := r.target(field.X)
	if short {
		return of
	}
	if field.NullAware && r.isNull(field, of) {
		r.short = true
		return r.object(r.img.Null(), Computed)
	}
	args := r.argumentsOf(field.Name, x.Args)
	if takes, ok := conversions[field.Name]; ok && takes == len(args) {
		return r.converted(field.Name, r.unbox(of), args, x)
	}
	if field.Name == "codeUnitAt" && len(args) == 1 {
		if v, ok := r.codeUnitAt(of, args[0], x); ok {
			return v
		}
	}
	if field.Name == "containsKey" && len(args) == 1 {
		if v, ok := r.lookup(of, args[0], x); ok {
			return v
		}
	}
	return r.invoke(r.unlessGuessed(field.Name), r.typed(field.Name, x, append([]Value{of}, args...)), x)
}

// converted is a member of a number that the printer also writes for instructions. It
// is a call when the machine calls it there; toSigned and toUnsigned are only ever
// written for the code's own extensions.
func (r *replayer) converted(name string, of Value, args []Value, at any) Value {
	fits := no
	if name != "toSigned" && name != "toUnsigned" {
		fits = r.fits(name, append([]Value{of}, args...)...)
	}
	switch fits {
	case yes:
		return r.invoke(name, append([]Value{of}, args...), at)
	case maybe:
		r.end(machine.Unmodelled, "call-or-load", tainted(name))
	}
	if name == "toSigned" || name == "toUnsigned" {
		of = of.asWord()
	}
	v, _ := r.convert(of, name, args)
	if of.isOfBool() {
		v.ofBool = max(of.ofBool, inPlace)
	}
	return v
}

// unlessGuessed is the printed name of a callee, "" where the text marks it as a
// guess.
func (r *replayer) unlessGuessed(name string) string {
	if strings.Contains(r.current.Base().Comment, "indirect via: ") {
		return ""
	}
	return name
}

// named is a call by a name of the program or of the printer.
func (r *replayer) named(name string, x *text.Call) Value {
	if i := slices.IndexFunc(r.fn.Helpers, func(f *text.Func) bool { return f.Name == name }); i >= 0 {
		return r.helper(r.fn.Helpers[i], r.arguments(x.Args))
	}
	if strings.HasPrefix(name, "_block_") {
		r.end(machine.Unmodelled, "goto-target", tainted(name))
	}
	switch name {
	case "push":
		r.pushed = append(r.pushed, r.arguments(x.Args)...)
		return Value{}
	case "dispatchCall":
		return r.indirect(x, r.listed(x))
	case "dynamicCall", "native_transition_call":
		return r.unknown(x)
	case "classId":
		return r.classID(r.arguments(x.Args))
	case "sqrt", "min", "max", "mulHigh64":
		return r.math(name, r.arguments(x.Args))
	case "bitField":
		return tainted(name)
	case "String.fromCharCode":
		if v, ok := r.fromCharCode(x.Args); ok {
			return v
		}
	case "assertAssignable":
		args := r.arguments(x.Args)
		r.invoke(name, slices.Clone(args), x)
		if len(args) == 0 {
			return tainted("argument of " + name)
		}
		return args[0]
	}
	if v, ok := r.stub(name, x); ok {
		return v
	}
	if len(x.Args) == 0 && r.allocates(name) {
		r.pushed = nil
		return r.allocate(name, r.classIDOf(name), "")
	}
	args := r.typed(name, x, r.argumentsOf(name, x.Args))
	v := r.invoke(r.unlessGuessed(name), args, x)
	if strings.Contains(r.current.Base().Comment, "does not return") {
		r.throw(name, Value{})
	}
	return v
}

// taken are the arguments of a call that is not made with invoke: what push(...) has
// left belongs to it all the same.
func (r *replayer) taken(args []text.Arg) []Value {
	values := r.arguments(args)
	values = append(r.pushed, values...)
	r.pushed = nil
	return values
}

// stub is a call of one of the VM's stubs, by its name. ok is false when name is
// none.
func (r *replayer) stub(name string, x *text.Call) (v Value, ok bool) {
	if sdk.ClassifyStubRole(r.img.Version, name).IsSuspend() {
		r.end(machine.Unmodelled, machine.Suspend, tainted(name))
	}
	if strings.HasPrefix(name, "Allocate") && name != "Allocate" || name == "CloneContext" {
		class := r.stubClass(name)
		if args := r.taken(x.Args); len(args) > 0 && class >= 0 && (int(class) == r.ct.Mint || int(class) == r.ct.Double) {
			return tainted("operand of " + name), true // a box is no effect that could have one
		}
		opaque := ""
		if name == "CloneContext" {
			opaque = "copied context"
		}
		return r.allocate(name, class, opaque), true
	}
	model, ok := machine.Model(r.img.Version, r.img.Arch, name)
	if !ok {
		if name == "identical" {
			args := r.taken(x.Args)
			switch {
			case len(args) != 2:
				return tainted("argument of identical"), true
			case r.fits(name, args...) == yes:
				return r.invoke(name, args, x), true
			}
			return r.identical(args[0], args[1]), true
		}
		return Value{}, false
	}
	switch model.Effect {
	case machine.Throws:
		args := r.taken(x.Args)
		thrown := tainted("argument of " + name)
		if len(args) > 0 {
			thrown = args[0]
		}
		for _, a := range args {
			r.out.Operands = append(r.out.Operands, r.give(a))
		}
		r.throw(name, thrown)
	case machine.Omitted, machine.Compares:
		// No event: bookkeeping, or an answer in the flags.
		r.taken(x.Args)
		return tainted(name), true
	}
	return Value{}, false
}

// indirect is a call whose callee the text does not name.
func (r *replayer) indirect(x *text.Call, args []Value) Value {
	callee := ""
	if len(x.Args) > 0 && x.Args[0].Name == "selector" {
		if n, ok := x.Args[0].Value.(*text.Int); ok {
			callee = "dispatchCall:" + strconv.FormatInt(n.Value, 10)
		}
	}
	return r.invoke(callee, args, x)
}

// listed are the arguments of dispatchCall and dynamicCall, printed as a list.
func (r *replayer) listed(x *text.Call) []Value {
	var out []Value
	for _, a := range x.Args {
		if l, ok := a.Value.(*text.List); ok {
			for _, e := range l.Elems {
				out = append(out, r.eval(e))
			}
		}
	}
	return out
}

// unknown is dynamicCall or native_transition_call. Some of them are stubs that the
// trace has no event for, so the next event must be an indirect call to which the
// printed arguments are passed.
func (r *replayer) unknown(x *text.Call) Value {
	var args []Value
	if id, ok := x.Fn.(*text.Ident); ok && id.Name == "dynamicCall" {
		args = r.listed(x)
	} else {
		args = r.arguments(x.Args)
	}
	if slices.ContainsFunc(args, func(v Value) bool { return v.Kind == Tainted && v.Why == text.PoolPlaceholder }) {
		return tainted("subtype test cache") // the lookup is no event
	}
	e := r.upcoming()
	if e == nil || !e.Target.Indirect || !r.passes(e, append(slices.Clone(r.pushed), args...)) {
		r.end(machine.Unmodelled, "unknown-call", Value{})
	}
	return r.invoke("", args, x)
}

func (r *replayer) classID(args []Value) Value {
	if len(args) != 1 {
		return tainted("argument of classId")
	}
	v := r.unbox(args[0])
	if v.Kind == Int {
		rs := slices.Clone(v.all())
		for n, x := range rs {
			rs[n].bits = uint64(r.integerClass(x))
		}
		return r.withReadings(Int, rs)
	}
	id, why := r.class(v)
	if why != "" {
		return tainted(why)
	}
	n := number(int64(id))
	if v.Kind == Ref {
		n.classOf = v.Bits
	}
	return n
}

func (r *replayer) math(name string, args []Value) Value {
	want := 2
	if name == "sqrt" {
		want = 1
	}
	if len(args) != want {
		return tainted("argument of " + name)
	}
	if name == "sqrt" {
		return r.sqrt(r.unbox(args[0]))
	}
	return r.binary(name, args[0], args[1])
}

// helper runs one of the functions printed behind this one for blocks that several
// places jump to.
func (r *replayer) helper(f *text.Func, args []Value) Value {
	if r.depth++; r.depth > maxDepth {
		r.end(machine.Steps, "", Value{})
	}
	outer, statement := r.vars, r.current
	r.vars = map[string]Value{}
	for n, p := range f.Params {
		r.vars[p.Name] = tainted("argument of " + f.Name)
		if n < len(args) {
			r.vars[p.Name] = args[n]
		}
	}
	v := r.body(f)
	r.vars, r.current = outer, statement
	r.depth--
	return v
}

// maxDepth bounds helpers that call each other, as a loop does.
const maxDepth = 10000

// Allocations.

// stubClass is the class of what an allocation stub makes, -1 when its name does
// not say it.
func (r *replayer) stubClass(name string) int32 {
	switch {
	case name == "AllocateArray":
		return int32(r.ct.Array)
	case name == "AllocateGrowableArray":
		return int32(r.ct.GrowableObjectArray)
	case name == "AllocateContext", name == "CloneContext":
		return int32(r.ct.Context)
	case strings.HasPrefix(name, "AllocateClosure"):
		return int32(r.ct.Closure)
	case strings.HasPrefix(name, "AllocateMint"):
		return int32(r.ct.Mint)
	case name == "AllocateDouble":
		return int32(r.ct.Double)
	}
	if t, ok := facts.TypedDataAllocatedBy(name); ok {
		return r.img.TypedDataClass(t)
	}
	return -1
}

// classIDOf is the class a printed name stands for, -1 when there is none or
// several. The printer tells functions of one name apart by a piece of the address.
func (r *replayer) classIDOf(name string) int32 {
	name = libraryKey.ReplaceAllString(name, "")
	ids := r.img.ClassesNamed(name)
	if short, _, ok := facts.SplitName(name); ok && len(ids) == 0 {
		ids = r.img.ClassesNamed(short)
	}
	if len(ids) != 1 {
		return -1
	}
	return ids[0]
}

// allocates reports whether `C()` makes an object of class C: C is a class, and the
// machine does not call its constructor there. If it does but has allocated a C in
// front of that call which the text has not printed yet, this is the allocation, and
// the constructor comes next.
func (r *replayer) allocates(name string) bool {
	name = libraryKey.ReplaceAllString(name, "")
	short, _, _ := facts.SplitName(name)
	classes := slices.Concat(r.img.ClassesNamed(name), r.img.ClassesNamed(short))
	if len(classes) == 0 {
		return false
	}
	e := r.callAt(r.untested())
	if e == nil || e.Target.VA == 0 {
		return true
	}
	if f, _ := r.img.Func(e.Target.VA); f.Name != "new "+name && f.Name != "new "+short {
		return true
	}
	return slices.ContainsFunc(r.allocs, func(a allocation) bool {
		return a.before <= r.untested() && slices.Contains(classes, a.event.AllocClass)
	})
}

// construct is `new C(...)`.
func (r *replayer) construct(x *text.New) Value {
	name := strings.TrimSuffix(x.Class, ".")
	if len(x.Args) == 0 && r.allocates(name) {
		r.pushed = nil
		return r.allocate("new "+name, r.classIDOf(name), "")
	}
	if name == "String.fromCharCode" {
		if v, ok := r.fromCharCode(x.Args); ok {
			return v
		}
	}
	return r.invoke(r.unlessGuessed("new "+name), r.arguments(x.Args), x)
}

// allocation is an Alloc event that no object of the text stands for yet; before is
// the number of the call that follows it.
type allocation struct {
	event  *machine.Event
	before int
}

// allocate makes a new object, and takes it for the machine's next one of that
// class. The order of allocations does not matter (R10). An object whose class the
// text does not print is none in particular.
func (r *replayer) allocate(name string, class int32, opaque string) Value {
	o := &object{class: class, opaque: opaque, slots: map[int64]cell{}}
	o.box = class >= 0 && (int(class) == r.ct.Mint || int(class) == r.ct.Double)
	r.objects = append(r.objects, o)
	v := Value{Kind: Fresh, Bits: uint64(len(r.objects)), Origin: Computed}
	if o.box {
		return v
	}
	if n := slices.IndexFunc(r.allocs, func(a allocation) bool { return a.event.AllocClass == class }); class >= 0 && n >= 0 {
		o.event = r.allocs[n].event
		r.allocs = slices.Delete(r.allocs, n, n+1)
	}
	var length Value
	if _, ok := r.elementsOf(class); ok || int(class) == r.ct.Context {
		length = tainted("length")
	}
	r.effect(Effect{Kind: machine.Alloc, Base: v, Callee: name, Class: class, Val: length})
	return v
}

// str is a string literal. An interpolation is the call of `_interpolate` with a new
// array of its parts, or of `_interpolateSingle` with the only part (SDK @3.13.0
// sdk/lib/_internal/vm/lib/string_patch.dart:868-882).
func (r *replayer) str(x *text.Str) Value {
	// What push(...) has left is for the call that gets the string.
	pushed := r.pushed
	r.pushed = nil
	defer func() { r.pushed = pushed }()
	var parts []Value
	literal := true
	for _, p := range x.Parts {
		if p.X != nil {
			literal = false
			parts = append(parts, r.eval(p.X))
			continue
		}
		parts = append(parts, Value{Kind: Str, Str: p.Text, Origin: Literal})
	}
	switch {
	case len(parts) == 0:
		return Value{Kind: Str, Origin: Literal}
	case literal:
		return parts[0]
	case len(parts) == 1:
		return r.invoke("_StringBase._interpolateSingle", parts, x)
	}
	array := r.allocate("AllocateArray", int32(r.ct.Array), "")
	r.out.Effects[len(r.out.Effects)-1].Val = number(int64(len(parts)))
	e := r.arrayElements()
	for n, v := range parts {
		r.store(array, e.at(uint64(n))-1, v)
	}
	return r.invoke("_StringBase._interpolate", []Value{array}, x)
}
