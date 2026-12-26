// Package replay is the text side of the execution oracle: it evaluates the AST of
// a function's pseudocode against the recorded run of the machine code and yields
// the effects the text claims (tools/semoracle/RULES.md). It judges nothing. Where the
// text does not say something the answer is a tainted value, or the end of the
// outcome with exit machine.Unmodelled and a Reason; everything before that end
// still stands.
//
// Calls. A call of the text takes the result of the machine's next Call event,
// whoever is called, and memory is from then on what that call left (R7). Only type
// tests that the text does not print are passed over, see Effect.Call.
// Behind the machine's last call, results come from the same seeded locations. So a
// load sees the epoch of the place where the text has it. Syntax that can stand for
// a call (R10) is one when the next event calls a function of that name with those
// operands; a string interpolation always is, preceded by the array it passes.
//
// Memory. A load takes the width and register class of the machine's accesses to
// that address (R6): an address the machine never reads, or reads in two ways, is
// tainted, unless the text has stored there. A store has the address Base.Bits +
// Offset, Base being a tagged address, the address of the Thread, of the static
// field table, or a number the text computes addresses with.
//
// New objects are numbered in the order of the text. Their stores are effects with
// a Fresh base; what an allocation gets as an operand (class, length, type
// arguments, the function of a closure) is only known as far as the text prints it.
// Every other slot starts as null, or as zero in a typed list, without an effect.
// Boxes are no objects: a value in a box is the number (R2).
//
// Meaning (R22). An expression means what it does in Dart, unless it is one of the printer's
// notations: `s[i]` is a String, and what a narrow list gives back has been cut. Where a class
// decides that and is not known, the value is tainted ("string-element"), or the outcome says
// what has been taken for granted (Outcome.ObjectsFrom).
//
// Classes. The name of a field, the place of an element and the number behind a pointer
// depend on the class of the object: the printed one, that of a constant, or one that is
// known (mem.Memory.KnowsClass). Without it the value is tainted ("field length"), even
// where the machine's accesses fit: they fit a text that has lost a field too. Two things
// do without a class. Where the code goes to an object with an index, the elements start at
// the place that it adds (machine.Trace.Elements). And a box can be one that the vector
// assumes, as follows.
//
// A text that uses a pointer as a number, in an operation or where the machine passes
// or stores the number, reads through a box without saying so. Of an object of another
// class the pointer stays a pointer. If only the vector says that the object is a
// _Double or a _Mint, everything from Outcome.BoxFrom on counts as resting on that,
// whether it uses the number or not: a text that has lost `.f7` agrees too. The mark
// belongs to the evaluation, not to the number. The class is a fact, without the mark,
// for a constant, for a box that the text or the machine has allocated, and behind a
// test of the text that only this class passes (`is double`, `classId(x) == 61`). A
// printed field and an address in `*(x + 7)` are what they are.
//
// Integers (R1). A machine word that can be tagged stands for itself or for the
// Dart integer in it, and the text does not say for which. The replay follows both
// readings, see Value.Alts. If a branch or an address depends on the reading of a
// parameter, the parameter is taken for the raw word and Outcome.RawFrom says from
// where on: a difference to the machine behind that place shows a wrong text only if
// the parameter is raw indeed. For any other word the replay ends, or the value is
// tainted.
//
// Reasons of an end with exit Unmodelled; Ret is then a tainted value that says
// more:
//
//	tainted-branch        a condition is tainted
//	tainted-store         a store to an address the text does not say
//	call-or-load          a member or an index can be a call or a load
//	call-or-store         an assignment can be a call or a store
//	inline-allocation     a store to the bounds of the allocation area: the text spells
//	                      out an allocation, and does not say of what
//	type-test             a type test that the text does not decide, and that can be
//	                      the machine's next event
//	unknown-call          a call of an unknown callee that the machine's next event
//	                      does not fit
//	handlers              a throw inside a try (R12)
//	suspend               a suspend stub, await or yield (R13)
//	inlined-continuation  the body is that of another function (R14)
//	goto-target           a goto to no label, or to one of several
//	for-in                an iteration whose calls the text does not show
//	a form of text.Marker control flow that is not printed; "orphan-section" also for
//	                      a goto into it
//	the machine's reason  the machine did not run, so there is nothing to replay
//
// Run stores into the text side of the memory: there is one replay for each
// machine.Run, and those of Others, which drop what the one before has stored.
package replay

import (
	"cmp"
	"iter"
	"slices"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/text"
)

// Effect is one thing the text does, in order.
//
// A Call has Callee, the printed name, and Args: the receiver first when it is a
// value, and the arguments of push(...) before all others. Callee is "" when the
// text does not say it, or marks it as a guess. A Store has Base, Offset and Val.
// An Alloc has the new object in Base, the printed name in Callee, its class in
// Class and its length in Val if it can have one. A call by selector has the Callee
// "dispatchCall:" and the printed number.
type Effect struct {
	Kind   machine.EventKind
	Base   Value
	Offset int64
	Val    Value
	Callee string
	Args   []Value
	Pushed int   // how many of Args come from push(...)
	Class  int32 // of an Alloc, -1 when the text does not say it
	At     int   // the line its statement begins on, see text.StmtBase
	// Call is the number of the machine's Call event whose result a Call takes. It is not
	// that of the Call before plus one where the text leaves out type tests, and lies
	// behind the machine's last call where the text goes on calling.
	Call int
	// Unsure marks a Call that an operator stands for, where another operator of the text,
	// which this replay takes for no call or does not reach, can be that call instead. If it
	// is, everything behind the first has gone wrong.
	Unsure bool
}

// InlinedContinuation is a Reason that makes the verdict unmodelled, as machine.Handlers and
// machine.Suspend do.
const InlinedContinuation = "inlined-continuation"

// Outcome is what the text does in one run.
type Outcome struct {
	Effects []Effect
	Exit    machine.ExitKind // Returned, Threw, Steps or Unmodelled
	// Ret is the result, or what is thrown; Ret2 is the second value of a Pair. A
	// return without a value gives null.
	Ret, Ret2 Value
	Pair      bool
	Operands  []Value // what is printed as the operands of a stub that throws
	Reason    string  // of Unmodelled; of Threw the stub, "" for a throw statement
	// Checks is how many places of the whole text end in the stub that the machine has thrown
	// through or, if it has not, that the text has.
	Checks int
	At     int // the line of the statement where it ended, like Effect.At
	// RawFrom is the number of effects in front of the first branch or address that
	// depends on parameters being raw words, -1 when there is none.
	RawFrom int
	// RawParams are the parameters that RawFrom is about, by position in the signature,
	// Params what each parameter is bound to, and Places where the function can have it.
	RawParams []int
	Params    []Value
	Places    []Place
	// BoxFrom is the number of effects in front of the first number that the text reads
	// in a box which is one only because the vector says so, -1 when there is none. All
	// that follows counts as resting on it.
	BoxFrom int
	// AddressFrom is the number of effects in front of the first shift or mask of a word that is
	// the address of an object, of null or of a bool, -1 when there is none. Dart has no such
	// operation. All that follows counts as resting on where the VM has put the object.
	AddressFrom int
	// ObjectsFrom is the number of effects in front of the first `==` or `!=` that has compared
	// objects without a call, -1 when there is none. It has asked whether they are the same, but
	// their class can say otherwise, and the code can contain its `==`: see Others.
	ObjectsFrom int
	otherwise   []bool // whether each of these comparisons has come out so
	// MayThrow are the stubs that an operation of the text can throw through whose result is
	// open. The replay has gone on as if it did not.
	MayThrow []string
	// Answers are what has come out of the conditions that the text has asked, see
	// text.Conditions. The operands are a hint for a search for inputs.
	Answers []Answer
}

// halt unwinds a replay that has ended.
type halt struct{}

type replayer struct {
	fn        *text.Func
	syntax    syntax
	operators operators
	asking    asking
	tr        *machine.Trace
	m         *mem.Memory
	img       *facts.Image
	in        machine.Input
	out       Outcome

	ct         *snapshot.CIDTable
	core       sdk.CoreVMLayout
	vmFields   map[int]map[int64]sdk.CoreVMField
	slot       int  // width of a tagged field
	compressed bool // fields are half a word wide

	loads      map[uint64][]mem.Access
	touches    []touch // by address
	storeWidth map[uint64]int
	calls      []*machine.Event // Call events
	allocs     []allocation     // that no object of the text is bound to
	pool       map[string][]uint64

	next    int // number of the next call
	epoch   int
	pushed  []Value
	around  []string // members of the printed calls whose arguments are being evaluated
	objects []*object
	pairs   []pair
	cells   map[uint64]cell // the text's stores, by address
	marks   uint32

	sites  map[any]uint64
	params uint64 // sites of parameters
	raw    uint64 // sites that are read raw from now on

	tested map[uint64]bool // objects whose class the text has tested, by tagged address

	vars     map[string]Value
	declared []declaration // in the blocks that are open
	receiver Value         // of a cascade
	short    bool          // see target
	numbers  bool          // the text knows that the operands being compared are numbers
	assumed  []bool        // which of the first comparisons of objects come out otherwise
	labels   map[text.Stmt]map[string]int
	current  text.Stmt
	tries    int
	depth    int // of nested helpers
	steps    int
	budget   int
}

// Run evaluates fn against the run tr of the machine on m with the vector in. It
// gives up after four times the instructions the machine took, 1000 statements, or
// maxSteps, whichever is most.
func Run(fn *text.Func, tr *machine.Trace, m *mem.Memory, img *facts.Image, in machine.Input, maxSteps int) Outcome {
	return run(fn, tr, m, img, in, maxSteps, nil)
}

// Others are what the text does if the comparisons that Outcome.ObjectsFrom is about come out
// in another way than in first, which Run has given for the same arguments: one for each way
// there is. In a loop there can be many.
func Others(first Outcome, fn *text.Func, tr *machine.Trace, m *mem.Memory, img *facts.Image, in machine.Input, maxSteps int) iter.Seq[Outcome] {
	return func(yield func(Outcome) bool) {
		for out := first; ; {
			// The last one that was not otherwise is now, and what comes behind it is new.
			last := len(out.otherwise) - 1
			for last >= 0 && out.otherwise[last] {
				last--
			}
			if last < 0 {
				return
			}
			m.Forget(mem.Text)
			if out = run(fn, tr, m, img, in, maxSteps, append(slices.Clone(out.otherwise[:last]), true)); !yield(out) {
				return
			}
		}
	}
}

func run(fn *text.Func, tr *machine.Trace, m *mem.Memory, img *facts.Image, in machine.Input, maxSteps int, assumed []bool) Outcome {
	r := &replayer{
		fn: fn, syntax: syntaxOf(fn), tr: tr, m: m, img: img, in: in, assumed: assumed, out: Outcome{RawFrom: -1, BoxFrom: -1, AddressFrom: -1, ObjectsFrom: -1},
		loads: map[uint64][]mem.Access{}, storeWidth: map[uint64]int{}, pool: map[string][]uint64{},
		cells: map[uint64]cell{}, sites: map[any]uint64{}, vars: map[string]Value{},
		labels: map[text.Stmt]map[string]int{}, tested: map[uint64]bool{},
		operators: operators{taken: map[int]*text.Binary{}, inline: map[*text.Binary]bool{}}, asking: newAsking(),
		budget: max(maxSteps, 4*tr.Instructions, 1000),
	}
	r.ct = snapshot.ProfileForVersion(img.Version).CIDs
	r.core, _ = sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	r.vmFields = sdk.CoreVMFieldTable(img.Version, img.Compressed, r.ct)
	r.slot = int(r.core.ArrayLengthOff - r.core.ArrayTypeArgsOff)
	r.compressed = r.slot == 4
	for _, a := range tr.Loads {
		r.loads[a.Addr] = append(r.loads[a.Addr], a)
		r.touches = append(r.touches, touch{a.Addr, a.Width})
	}
	for n := range tr.Events {
		switch e := &tr.Events[n]; e.Kind {
		case machine.Call:
			r.calls = append(r.calls, e)
		case machine.Alloc:
			r.allocs = append(r.allocs, allocation{e, len(r.calls)})
		case machine.Store:
			r.storeWidth[e.Addr] = e.Width
			r.touches = append(r.touches, touch{e.Addr, e.Width})
		}
	}
	slices.SortFunc(r.touches, func(a, b touch) int { return cmp.Compare(a.addr, b.addr) })
	r.replay()
	if r.current != nil {
		r.out.At = r.current.Base().Line
	}
	r.out.RawParams = r.paramsOf(r.raw)
	switch {
	case tr.Exit == machine.Threw && tr.ExitStub != "":
		r.out.Checks = r.syntax.checks(tr.ExitStub)
	case r.out.Exit == machine.Threw && r.out.Reason != "":
		r.out.Checks = r.syntax.checks(r.out.Reason)
	}
	for n, x := range r.operators.taken {
		if n < len(r.out.Effects) { // the replay takes back what it has only tried at its end
			r.out.Effects[n].Unsure = r.isUnsure(x)
		}
	}
	return r.out
}

func (r *replayer) replay() {
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(halt); !ok {
				panic(e)
			}
		}
	}()
	switch {
	case r.fn.InlinedFrom != 0:
		r.end(machine.Unmodelled, InlinedContinuation, Value{})
	case r.tr.Exit == machine.Unmodelled && r.tr.Instructions == 0:
		r.end(machine.Unmodelled, r.tr.Reason, Value{})
	}
	r.bindParams()
	r.returned(r.body(r.fn))
}

// end stops the replay.
func (r *replayer) end(exit machine.ExitKind, reason string, ret Value) {
	r.out.Exit, r.out.Reason, r.out.Ret = exit, reason, r.give(ret)
	panic(halt{})
}

func (r *replayer) returned(v Value) {
	r.out.Exit = machine.Returned
	epoch, d0 := r.m.Epoch(), []uint64{r.tr.D0}
	if v.Kind == Pair {
		p := r.pairs[v.Bits]
		r.out.Pair = true
		r.out.Ret = r.hand(p[0].v, counterpart{[]uint64{r.tr.X0}, d0, epoch})
		r.out.Ret2 = r.hand(p[1].v, counterpart{[]uint64{r.tr.X1}, d0, epoch})
		return
	}
	r.out.Ret = r.hand(v, counterpart{[]uint64{r.tr.X0}, d0, epoch})
}

func (r *replayer) effect(e Effect) {
	switch to := (counterpart{}); e.Kind {
	case machine.Call:
		for n := range e.Args {
			e.Args[n] = r.hand(e.Args[n], r.argument(n, len(e.Args)))
		}
	case machine.Store:
		if addr, ok := r.slotOf(e.Base, e.Offset); ok {
			for _, m := range r.tr.Events {
				if m.Kind == machine.Store && m.Addr == addr {
					to.words, to.fp, to.epoch = append(to.words, m.Value), append(to.fp, m.Value), m.Epoch
				}
			}
		}
		e.Val = r.hand(e.Val, to)
	}
	e.Base = r.give(e.Base)
	e.At = r.current.Base().Line
	r.out.Effects = append(r.out.Effects, e)
}

// slotOf is the address behind base where the text's stores go.
func (r *replayer) slotOf(base Value, off int64) (uint64, bool) {
	if base.Kind != Fresh {
		return base.Bits + uint64(off), true
	}
	o := r.fresh(base)
	if o.event == nil {
		return 0, false
	}
	return o.event.Addr + uint64(off), true
}

// argument is where the machine has argument n of count in its next call: on the stack
// or in a register of its class, whichever the callee expects.
func (r *replayer) argument(n, count int) counterpart {
	e := r.upcoming()
	if e == nil {
		return counterpart{}
	}
	to := counterpart{epoch: e.Epoch}
	if at := count - 1 - n; at < len(e.Stack) {
		to.words = append(to.words, e.Stack[at])
	}
	cc, _ := sdk.DartRegisterCallingConvention(r.img.Version, r.isARM64())
	if n < len(cc.GPR) {
		to.words = append(to.words, e.Regs[cc.GPR[n]])
	}
	if len(cc.FPUName) > 0 {
		to.fp = e.FP[:]
	}
	return to
}

func (r *replayer) step() {
	if r.steps++; r.steps > r.budget {
		r.end(machine.Steps, "", Value{})
	}
}

// Parameters.

// Place is where a function can have a parameter (R9). Which of the two it is depends on the
// function, and the snapshot does not say it.
type Place struct {
	InRegister bool    // the version passes arguments so, and there is one left for this one
	Reg        mem.Loc // the next argument register of its class
	Slot       int     // the stack slot: the last argument lies lowest, whatever its class
}

// Places are those of the parameters of fn.
func Places(img *facts.Image, fn *text.Func) []Place {
	cc, _ := sdk.DartRegisterCallingConvention(img.Version, img.Arch == binfmt.ArchARM64)
	general, fp := cc.GPR, 0
	var out []Place
	for n, p := range fn.Params {
		at := Place{Slot: len(fn.Params) - 1 - n}
		switch {
		case p.Type == "double":
			index := fp
			if m := fpArgument.FindStringSubmatch(p.Name); m != nil {
				index = int(m[1][0] - '0') // the printer names the register, not the position
			}
			if at.InRegister = max(fp, index) < len(cc.FPUName); at.InRegister {
				at.Reg = mem.Loc{Kind: mem.FPReg, N: cc.FirstFPU + index}
			}
			fp++
		case len(general) > 0:
			at.InRegister, at.Reg = true, mem.Loc{Kind: mem.Reg, N: general[0]}
			general = general[1:]
		}
		out = append(out, at)
	}
	return out
}

func (r *replayer) bindParams() {
	r.out.Places = Places(r.img, r.fn)
	for n, p := range r.fn.Params {
		at := r.out.Places[n]
		var reg Value
		switch {
		case !at.InRegister:
		case at.Reg.Kind == mem.FPReg:
			reg = Value{Kind: Double, Bits: r.register(at.Reg), Origin: Param}
		default:
			reg = r.word(r.register(at.Reg), Param, p.Name)
		}
		v := r.parameter(p.Name, reg, at.Slot)
		v.isInt = p.Type == "int" || p.Type == "num"
		r.vars[p.Name] = v
		r.params |= r.sites[p.Name]
		r.out.Params = append(r.out.Params, r.give(v))
	}
}

// paramsOf are the parameters among sites, by position in the signature.
func (r *replayer) paramsOf(sites uint64) []int {
	var out []int
	for n, p := range r.fn.Params {
		if r.sites[p.Name]&sites != 0 {
			out = append(out, n)
		}
	}
	return out
}

// parameter chooses between a register and a stack slot. A vector puts the same
// value into both, so that the convention does not matter; if it does not, the
// machine's loads must not contradict the register.
func (r *replayer) parameter(name string, reg Value, slot int) Value {
	word, read, isFP := r.stackSlot(slot)
	onStack := r.word(word, Param, name)
	if isFP {
		onStack = Value{Kind: Double, Bits: word, Origin: Param}
	}
	switch {
	case reg.Kind == 0 || reg.Bits == word && (reg.Kind != Double || isFP):
		return onStack
	case read:
		return tainted("parameter-location")
	}
	return reg
}

// register is what a register holds at entry.
func (r *replayer) register(at mem.Loc) uint64 {
	given := r.in.Regs
	if at.Kind == mem.FPReg {
		given = r.in.FP
	}
	if v, ok := given[at.N]; ok {
		return v
	}
	return r.m.Value(at)
}

// stackSlot is incoming stack argument n, and how the machine reads it.
func (r *replayer) stackSlot(n int) (word uint64, read, fp bool) {
	at := machine.StackArguments(r.img.Arch) + 8*uint64(n)
	for _, a := range r.loads[at] {
		read, fp = true, fp || a.FP
	}
	if n < len(r.in.Stack) {
		return r.in.Stack[n], read, fp
	}
	return r.m.Value(mem.Loc{Kind: mem.StackSlot, N: n}), read, fp
}

// threadField is the offset of a named field of the Thread.
func (r *replayer) threadField(name string) (int64, bool) {
	profile := *snapshot.ProfileForVersion(r.img.Version)
	profile.CompressedPointers, profile.BuildMode = r.img.Compressed, snapshot.BuildProduct
	target, ok := vmtables.TargetProfileFromVersion(&profile, r.img.Arch == binfmt.ArchARM64)
	if !ok {
		return 0, false
	}
	for off, field := range vmtables.THRFields(target) {
		if field == name {
			return int64(off), true
		}
	}
	return 0, false
}

// strings are the addresses of the pool's strings with these characters.
func (r *replayer) strings(s string) []uint64 {
	at, ok := r.pool[s]
	if ok {
		return at
	}
	for n := 0; ; n++ {
		p, ok := r.img.Pool(n)
		if !ok {
			break
		}
		if w := r.img.PoolWord(n); p.IsStr && p.Str == s && !slices.Contains(at, w) {
			at = append(at, w)
		}
	}
	r.pool[s] = at
	return at
}

// Statements.

// flow is how a statement ends.
type flow uint8

const (
	onward flow = iota
	breaking
	continuing
	returning
	jumping
)

type signal struct {
	flow  flow
	label string // of a break, continue or goto
	ret   Value
}

// body runs the body of a function in the current variables and returns its result.
func (r *replayer) body(fn *text.Func) Value {
	r.survey(fn.Body)
	switch s := r.block(fn.Body, ""); s.flow {
	case returning:
		return s.ret
	case onward:
		return r.object(r.img.Null(), Computed)
	default:
		r.end(machine.Unmodelled, "goto-target", tainted(s.label))
	}
	return Value{}
}

// survey notes how often each label occurs in each statement, and returns how often
// in all of list.
func (r *replayer) survey(list []text.Stmt) map[string]int {
	all := map[string]int{}
	for _, s := range list {
		own, seen := r.labels[s]
		if !seen {
			own = map[string]int{}
			if l, ok := s.(*text.Label); ok {
				own[l.Name]++
			}
			for _, inner := range lists(s) {
				for name, n := range r.survey(inner) {
					own[name] += n
				}
			}
			r.labels[s] = own
		}
		for name, n := range own {
			all[name] += n
		}
	}
	return all
}

// lists are the statement lists inside s, in the order of the text.
func lists(s text.Stmt) [][]text.Stmt {
	switch s := s.(type) {
	case *text.If:
		return [][]text.Stmt{s.Then, s.Else}
	case *text.While:
		return [][]text.Stmt{s.Body}
	case *text.DoWhile:
		return [][]text.Stmt{s.Body}
	case *text.For:
		return [][]text.Stmt{s.Body}
	case *text.ForIn:
		return [][]text.Stmt{s.Body}
	case *text.Switch:
		var out [][]text.Stmt
		for _, c := range s.Cases {
			out = append(out, c.Body)
		}
		return out
	case *text.Try:
		out := [][]text.Stmt{s.Body}
		for _, c := range s.Catches {
			out = append(out, c.Body)
		}
		return out
	}
	return nil
}

// find is the statement of list that contains label, -1 when none does. The blocks
// behind the marker of the orphan section are no part of the function's control flow.
func (r *replayer) find(list []text.Stmt, label string) int {
	found, orphan := -1, false
	for n, s := range list {
		if m, ok := s.(*text.Marker); ok && m.Form == text.OrphanSection {
			orphan = true
		}
		times := r.labels[s][label]
		if times > 0 && orphan {
			r.end(machine.Unmodelled, text.OrphanSection, tainted(label))
		}
		if times > 1 || times == 1 && found >= 0 {
			r.end(machine.Unmodelled, "goto-target", tainted(label))
		}
		if times == 1 {
			found = n
		}
	}
	return found
}

// declaration is a variable with what its name stood for in front of it, the zero Value if for
// nothing.
type declaration struct {
	name  string
	outer Value
}

// leave ends the scope of all variables but the first n that are declared.
func (r *replayer) leave(n int) {
	for _, d := range slices.Backward(r.declared[n:]) {
		if d.outer.Kind == 0 {
			d.outer = tainted("out of scope")
		}
		r.vars[d.name] = d.outer
	}
	r.declared = r.declared[:n]
}

// block runs list, from its start or from the label enter inside it.
func (r *replayer) block(list []text.Stmt, enter string) signal {
	defer r.leave(len(r.declared))
	n := 0
	if enter != "" {
		n = r.find(list, enter)
	}
	for n < len(list) {
		s := r.statement(list[n], enter)
		enter = ""
		if s.flow != jumping {
			if s.flow != onward {
				return s
			}
			n++
			continue
		}
		to := r.find(list, s.label)
		if to < 0 {
			return s
		}
		n, enter = to, s.label
	}
	return signal{}
}

// statement runs one statement, from its start or from the label enter inside it.
func (r *replayer) statement(s text.Stmt, enter string) signal {
	r.step()
	r.current = s
	switch s := s.(type) {
	case *text.Decl:
		v := tainted("unassigned")
		if s.Value != nil {
			v = r.eval(s.Value)
		}
		r.declared = append(r.declared, declaration{s.Name, r.vars[s.Name]})
		r.vars[s.Name] = v
	case *text.Assign:
		r.eval(s)
	case *text.ExprStmt:
		r.eval(s.X)
	case *text.If:
		if enter != "" {
			if r.find(s.Then, enter) >= 0 {
				return r.block(s.Then, enter)
			}
			return r.block(s.Else, enter)
		}
		if r.condition(s.Cond) {
			return r.block(s.Then, "")
		}
		return r.block(s.Else, "")
	case *text.While:
		return r.loop(s, s.Label, s.Cond, nil, s.Body, enter)
	case *text.DoWhile:
		return r.loopFrom(s, s.Label, s.Cond, nil, s.Body, enter, false)
	case *text.For:
		defer r.leave(len(r.declared))
		if enter == "" && s.Init != nil {
			if out := r.statement(s.Init, ""); out.flow != onward {
				return out
			}
		}
		return r.loop(s, s.Label, s.Cond, s.Step, s.Body, enter)
	case *text.Switch:
		return r.choose(s, enter)
	case *text.Try:
		return r.try(s, enter)
	case *text.Return:
		if s.Value == nil && r.syntax.yields {
			// Before 2.18 the code of a sync* function returns false here, for moveNext (SDK
			// @2.10.0 sdk/lib/_internal/vm/lib/core_patch.dart:165-173).
			r.end(machine.Unmodelled, machine.Suspend, Value{})
		}
		v := r.object(r.img.Null(), Literal)
		if s.Value != nil {
			v = r.eval(s.Value)
		}
		return signal{flow: returning, ret: v}
	case *text.Break:
		return signal{flow: breaking, label: s.Label}
	case *text.Continue:
		return signal{flow: continuing, label: s.Label}
	case *text.Goto:
		return signal{flow: jumping, label: s.Label}
	case *text.Throw:
		r.throw("", r.eval(s.Value))
	case *text.Label:
	case *text.Yield:
		r.end(machine.Unmodelled, machine.Suspend, Value{})
	case *text.ForIn:
		r.end(machine.Unmodelled, "for-in", Value{})
	case *text.Marker:
		r.end(machine.Unmodelled, s.Form, tainted(s.Text))
	default:
		r.end(machine.Unmodelled, "statement", Value{})
	}
	return signal{}
}

// loop runs a loop that tests its condition first, unless it is entered at a label.
func (r *replayer) loop(s text.Stmt, label string, cond text.Expr, step text.Stmt, body []text.Stmt, enter string) signal {
	return r.loopFrom(s, label, cond, step, body, enter, enter == "")
}

func (r *replayer) loopFrom(s text.Stmt, label string, cond text.Expr, step text.Stmt, body []text.Stmt, enter string, test bool) signal {
	for ; ; test = true {
		if test {
			r.step()
			r.current = s
			if cond != nil && !r.condition(cond) {
				return signal{}
			}
		}
		out := r.block(body, enter)
		enter = ""
		own := out.label == "" || out.label == label
		switch {
		case out.flow == breaking && own:
			return signal{}
		case out.flow == continuing && own, out.flow == onward:
		default:
			return out
		}
		if step != nil {
			if out := r.statement(step, ""); out.flow != onward {
				return out
			}
		}
	}
}

// choose runs a switch: the first case with an equal value, or the default. As in
// Dart 3 a case ends the switch.
func (r *replayer) choose(s *text.Switch, enter string) signal {
	var body []text.Stmt
	if enter != "" {
		for _, c := range s.Cases {
			if r.find(c.Body, enter) >= 0 {
				body = c.Body
			}
		}
	} else {
		body = r.selected(s)
	}
	out := r.block(body, enter)
	if out.flow == breaking && out.label == "" {
		return signal{}
	}
	return out
}

func (r *replayer) selected(s *text.Switch) []text.Stmt {
	x := r.eval(s.X)
	var other []text.Stmt
	for _, c := range s.Cases {
		for _, v := range c.Values {
			value := r.eval(v)
			equal, called := r.equalStrings(x, value, v)
			if !called {
				equal = r.binary("==", x, value)
			}
			is := r.decided(equal)
			r.asking.operands[v] = [2]Value{x, value}
			if r.answer(v, is); is {
				return c.Body
			}
		}
		if c.Default {
			other = c.Body
		}
	}
	return other
}

// try runs a try whose handlers are never entered: a throw in it ends the replay.
func (r *replayer) try(s *text.Try, enter string) signal {
	if enter != "" {
		for _, c := range s.Catches {
			if r.find(c.Body, enter) >= 0 {
				return r.block(c.Body, enter)
			}
		}
	}
	r.tries++
	out := r.block(s.Body, enter)
	r.tries--
	return out
}

// condition evaluates x where control flow depends on it.
func (r *replayer) condition(x text.Expr) bool {
	b := r.decided(r.eval(x))
	r.answer(x, b)
	return b
}

func (r *replayer) decided(v Value) bool {
	b, why := r.truth(v)
	if why != "" {
		r.end(machine.Unmodelled, "tainted-branch", tainted(why))
	}
	return b
}

// truth is the bool v, or why it is none.
func (r *replayer) truth(v Value) (bool, string) {
	if v.Kind == Tainted {
		return false, v.Why
	}
	if v.provesOf != 0 {
		r.tested[v.provesOf] = true
	}
	w, ok := r.settle(v)
	switch {
	case !ok:
		return false, "smi-notation"
	case v.Kind != Fresh && w == r.img.Bool(true):
		return true, ""
	case v.Kind != Fresh && w == r.img.Bool(false):
		return false, ""
	}
	return false, "no bool"
}
