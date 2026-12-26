package judge

import (
	"fmt"
	"math/bits"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/replay"
)

// call compares one call.
func (c *comparer) call(e *machine.Event, t replay.Effect, s spot) {
	c.judge(c.callee(e, t.Callee), s, "callee", "callee-open")
	c.arguments(e, t, s)
}

// nameOf spells the callee of the machine.
func (c *comparer) nameOf(e *machine.Event) string {
	switch t := e.Target; {
	case t.Closure:
		return "a closure"
	case t.Stub != "":
		return t.Stub
	case t.VA == 0:
		return fmt.Sprintf("selector %d", t.Slot)
	default:
		if f, _ := c.img.Func(t.VA); f.Name != "" {
			return f.Name
		}
		return fmt.Sprintf("%#x", t.VA)
	}
}

// callee compares the printed name with what the machine calls. A name is wrong for
// certain only if facts name the function, or the printed selector is not the machine's.
func (c *comparer) callee(e *machine.Event, printed string) opinion {
	target := e.Target
	if printed == "" {
		return open("callee-open", "the machine calls "+c.nameOf(e))
	}
	number, isSelector := strings.CutPrefix(printed, "dispatchCall:")
	switch {
	case target.Closure:
		if printed == "call" {
			return opinion{}
		}
		return open("callee-open", printed+" for a closure")
	case target.Stub == "SwitchableCallMiss" || target.Stub == "MegamorphicCall":
		c.unnamed = true // the VM finds the method, by a name that facts do not have
		return opinion{}
	case target.Stub != "":
		if sameName(printed, target.Stub) {
			return opinion{}
		}
		if _, known := machine.Model(c.img.Version, c.img.Arch, printed); known {
			return different("callee", "%s, the machine calls the stub %s", printed, target.Stub)
		}
		return open("callee-open", printed+" for the stub "+target.Stub)
	case target.VA == 0:
		if isSelector {
			if n, err := strconv.ParseInt(number, 10, 64); err != nil || n != target.Slot {
				return different("selector", "%s, the machine calls selector %d", number, target.Slot)
			}
			return opinion{}
		}
		// The set of targets can lack the one that is called and have some that are not, so
		// it can only confirm a name.
		for _, va := range c.img.DispatchTargets(int(target.Slot)) {
			if f, _ := c.img.Func(va); f.Name != "" && compareNames(printed, f.Name, f.Offset, sameMember) == sameFunction {
				return opinion{}
			}
		}
		return open("callee-open", printed+" for "+c.nameOf(e))
	}

	f, _ := c.img.Func(target.VA)
	symbol := c.img.Symtab()[target.VA]
	like := func(same func(printed, name string) bool) likeness {
		best := otherName
		for _, name := range []string{f.Name, symbol} {
			if name != "" {
				best = max(best, compareNames(printed, name, f.Offset, same))
			}
		}
		return best
	}
	switch full := like(sameName); {
	case isSelector:
		return different("callee", "a call by selector, the machine calls %s", c.nameOf(e))
	case full == sameFunction:
		return opinion{}
	case full == twin:
		return different("callee", "%s, the machine calls the one at %#x", printed, target.VA)
	case f.Name == "" && symbol == "":
		c.unnamed = true
		return opinion{}
	case f.Name == "":
		return open("callee-open", printed+", the symbol table says "+symbol)
	case like(sameMember) == otherName:
		return different("callee", "%s, the machine calls %s", printed, f.Name)
	}
	return open("callee-open", printed+" in another class than "+f.Name)
}

var (
	libraryKey = regexp.MustCompile(`@\d+`)
	accessor   = regexp.MustCompile(`^(dyn:)?(get:|set:)?`)
)

// spell brings a printed name and one of facts into one form. The printer writes the parts
// of a mixin application and those of an extension member with spaces.
func spell(name string) string {
	name = strings.TrimPrefix(libraryKey.ReplaceAllString(name, ""), "new ")
	return strings.ReplaceAll(name, " ", "")
}

// likeness says how a printed name fits a function.
type likeness uint8

const (
	otherName likeness = iota
	twin               // a function of the same name at another address
	sameFunction
)

// compareNames compares a printed name with that of the function at an offset from the
// start of the instructions. The printer tells some functions of one name apart by that
// offset, in hexadecimal digits.
func compareNames(printed, name string, offset uint64, same func(printed, name string) bool) likeness {
	if same(printed, name) {
		return sameFunction
	}
	switch plain, at, ok := facts.SplitName(printed); {
	case !ok || !same(plain, name):
		return otherName
	case at != offset:
		return twin
	}
	return sameFunction
}

// sameName reports whether two names are the same. The printer cuts long ones off with an
// ellipsis, and x.name(...) does not print the class.
func sameName(printed, name string) bool {
	p, name := spell(printed), spell(name)
	head, tail, isCut := strings.Cut(p, "…")
	return p == name ||
		isCut && len(head)+len(tail) <= len(name) && strings.HasPrefix(name, head) && strings.HasSuffix(name, tail) ||
		!strings.Contains(p, ".") && sameMember(p, name)
}

// sameMember reports whether two names end in the same member.
func sameMember(printed, name string) bool {
	member := func(s string) string {
		s = memberOf(spell(s))
		return strings.TrimSuffix(accessor.ReplaceAllString(s, ""), "=")
	}
	return member(printed) == member(name)
}

// typeTest compares a type test. What it tests is printed as a type, which facts can only
// spell for a class without type parameters.
func (c *comparer) typeTest(e *machine.Event, t replay.Effect, s spot) {
	tested, isTypeStub := facts.TypeTested(e.Target.Stub)
	printed, isCast := strings.CutPrefix(t.Callee, "as ")
	switch {
	case t.Callee == "":
		c.leave("callee-open", "the machine calls "+e.Target.Stub, s)
	case sameName(t.Callee, e.Target.Stub), isTypeStub && isCast && spell(printed) == tested:
	default:
		c.leave("type-test", t.Callee+", the machine calls "+e.Target.Stub, s)
	}
	m, _ := machine.Model(c.img.Version, c.img.Arch, e.Target.Stub)
	if len(t.Args) == 0 || len(m.Args) == 0 {
		c.leave("args", "the operand of a type test", s)
		return
	}
	operand := func(v replay.Value, n int) {
		if n < len(m.Args) {
			c.judge(c.value(v, word{bits: e.Regs[m.Args[n]], width: 8, tag: Yes, epoch: e.Epoch}), s, "argument", "argument-open")
		}
	}
	args := t.Args
	if e.Target.Stub == "InstanceOf" && len(args) >= 2 {
		// The two type argument vectors, where the text shows them being pushed, come first.
		vectors := args[:len(args)-2]
		args = args[len(args)-2:]
		for n, v := range vectors[max(0, len(vectors)-2):] {
			operand(v, 2+n)
		}
	}
	operand(args[0], 0)
	for _, a := range args[1:] {
		if a.Kind == replay.Tainted {
			c.leave("argument-open", a.Why, s)
		}
	}
}

// Arguments (R8). Which location an argument has follows from its position and its class
// (SDK @3.13.0 runtime/vm/compiler/backend/dart_calling_conventions.cc:49-183): it takes
// the next register of its class, as long as its position is one that can lie in a
// register and one is left, else a stack slot, the last one lowest. Before 3.4, for a
// closure, a dynamic call and some other functions, all lie on the stack (SDK @3.13.0
// runtime/vm/object.cc:27789-27849). Whether the callee takes a double in an FP register
// or in a box is not known, nor which positions can lie in registers, so there can be
// several ways to place the printed arguments. If each of them contradicts the machine,
// the text is wrong.

// location is where an argument lies: a general-purpose or an FP register, by number, or
// a stack slot, counted from the first argument there.
type location struct {
	kind locationKind
	n    int
}

type locationKind uint8

const (
	inRegister locationKind = iota
	inFP
	onStack
)

// signature is what is known about the arguments that a callee takes.
type signature struct {
	registers, stack bool // where they can lie
	in               inputs
	known            bool // in is what the callee reads
	count            int  // how many there are, -1 when that is not known
	boxed            bool // no argument is an untagged number
	targets          []uint64
	passing          passing // what the direct callers of the only target do
}

// reads reports whether the callee reads what lies at a location. A function that copies
// its arguments with the help of the descriptor can read any on the stack.
func (s signature) reads(at location) bool {
	switch at.kind {
	case inRegister:
		return s.in.gprs>>at.n&1 == 1
	case inFP:
		return s.in.fprs>>at.n&1 == 1
	}
	return s.in.stack>>at.n&1 == 1 || s.in.argsDesc
}

func (c *comparer) signatureOf(e *machine.Event) signature {
	sig := signature{registers: len(c.cc.GPR) > 0, stack: true, count: -1}
	if !sig.registers {
		sig.count = c.popped(e.PC)
	}
	desc := sdk.X86ArgsDesc
	if c.arm {
		desc = sdk.ARM64ArgsDesc
	}
	switch t := e.Target; {
	case t.Closure:
		sig.registers, sig.boxed = false, true
		if o, ok := c.img.ObjectAt(e.Regs[desc]); ok && o.ArgsDesc != nil {
			sig.count = o.ArgsDesc.Count + min(o.ArgsDesc.TypeArgs, 1) // one vector, in front of the closure
		}
		return sig
	case t.Stub != "":
		// A dynamic call never lands in a function with arguments in registers, and passes
		// boxes only (SDK @3.13.0 runtime/vm/object.cc:27786-27788,
		// pkg/vm/lib/transformations/type_flow/unboxing_info.dart:253-258).
		sig.registers, sig.boxed = false, true
		return sig
	case t.VA == 0:
		sig.targets = c.img.DispatchTargets(int(t.Slot))
	default:
		sig.targets = []uint64{t.VA}
		if f, _ := c.img.Func(t.VA); !f.Shared { // see callers.go
			sig.passing = passingOf(c.img)[t.VA]
		}
	}
	sig.in, sig.known = c.inputsOf(sig.targets, 0)
	// The targets of a selector can include functions that are none of it.
	if sig.known && e.Target.VA != 0 {
		usesRegisters, usesStack := sig.in.gprs|sig.in.fprs != 0, sig.in.stack != 0 || sig.in.argsDesc
		sig.registers = sig.registers && (usesRegisters || !usesStack)
		sig.stack = !sig.registers || usesStack || !usesRegisters
	}
	return sig
}

// popped is how many words the code takes from the stack right behind a call: the
// arguments that it has pushed, in the versions where all of them are. -1 when it does
// not.
func (c *comparer) popped(pc uint64) int {
	d := c.decode(c.fn.VA)
	if d == nil {
		return -1
	}
	i, ok := d.At(pc)
	if !ok || !i.Call {
		return -1
	}
	next, ok := d.At(i.End)
	switch {
	case !ok:
	case c.arm:
		if rd, rn, imm, ok := arm64.ADD64Immediate(next.Raw); ok && rd == sdk.ARM64SPReg && rn == rd {
			return imm / 8
		}
	case next.X.Op == x86asm.ADD && next.X.Args[0] == x86asm.RSP:
		if imm, ok := next.X.Args[1].(x86asm.Imm); ok {
			return int(imm) / 8
		}
	case next.X.Op == x86asm.POP:
		n := 0
		for ok && next.X.Op == x86asm.POP {
			n++
			next, ok = d.At(next.End)
		}
		return n
	}
	return -1
}

// arguments compares the arguments of a call.
func (c *comparer) arguments(e *machine.Event, t replay.Effect, s spot) {
	sig := c.signatureOf(e)
	if own := len(t.Args) - t.Pushed; sig.count >= 0 && len(t.Args) > sig.count && own <= sig.count && t.Pushed > 0 {
		// What was pushed for a call on another path is still there in the replay. The text
		// does not say where the code drops it.
		c.leave("args", "values are pushed that "+c.nameOf(e)+" does not take", s)
		t.Args = t.Args[t.Pushed:]
	}
	if sig.count >= 0 && len(t.Args) > sig.count {
		c.judge(different("argument-extra", "%d arguments, the machine passes %d", len(t.Args), sig.count), s, "", "")
	}
	takes := c.takes(sig)
	missing := max(0, takes-len(t.Args))
	if takes < 0 {
		missing = unknownMissing
	}
	type seen struct {
		arg int
		at  location
	}
	memo := map[seen]opinion{}
	opinionOn := func(p placed) opinion {
		if o, ok := memo[seen(p)]; ok {
			return o
		}
		o := c.argument(e, sig, t.Args[p.arg], p.at)
		memo[seen(p)] = o
		return o
	}

	var best []placed
	bestScore := -1
	var first opinion // the difference in the likeliest way
	ways, all := c.ways(t.Args, sig, missing)
	if missing == 1 {
		// The likeliest argument to be left out is one that Dart does not write.
		others := func(way []placed) bool { return !c.omitsTypeArguments(e, way) }
		omitting := slices.DeleteFunc(slices.Clone(ways), others)
		ways = append(omitting, slices.DeleteFunc(ways, func(way []placed) bool { return !others(way) })...)
	}
	for _, way := range ways {
		score := 0
		for _, p := range way {
			if p.arg < 0 {
				continue
			}
			o := opinionOn(p)
			if o.outcome == isDifferent {
				score = -1
				if first.outcome != isDifferent {
					first = o
					first.detail = fmt.Sprintf("argument %d of %s is %s", p.arg, c.nameOf(e), o.detail)
				}
				break
			}
			if o.outcome == agrees {
				score += 4
				if len(o.rests) == 0 {
					score += 2
				}
			}
			if sig.reads(p.at) {
				score++
			}
		}
		if score > bestScore {
			best, bestScore = way, score
		}
	}
	if best == nil && len(t.Args) > 0 {
		if !all {
			first = open("args", "too many ways to place the arguments of "+c.nameOf(e))
		}
		c.judge(first, s, "argument", "")
		return
	}

	allRead := true
	printed, general, fp := 0, 0, 0
	for _, p := range best {
		switch p.at.kind {
		case inRegister:
			general++
		case inFP:
			fp++
		}
		if p.arg < 0 {
			continue
		}
		printed++
		o := opinionOn(p)
		if missing > 0 {
			o.pair = nil // which argument is which is only likely
		}
		c.judge(o, s, "argument", "argument-open")
		allRead = allRead && sig.reads(p.at)
	}
	if missing == 1 && c.omitsTypeArguments(e, best) {
		printed++
	}
	switch {
	case sig.count < 0 && c.mayPassMore(e, sig, general, fp):
		c.leave("args", c.nameOf(e)+" may take more than is printed", s)
	case takes < 0:
		c.leave("args", "nobody knows what "+c.nameOf(e)+" takes", s)
	case takes > printed:
		c.leave("args", fmt.Sprintf("%s takes %d arguments, printed are %d", c.nameOf(e), takes, printed), s)
	case sig.count < 0 && !allRead:
		// The callee may ignore an argument that it gets, or the text prints one too many.
		c.leave("args", c.nameOf(e)+" does not use all that is printed", s)
	}
}

// omitsTypeArguments reports whether the text leaves out only the first argument in this way to
// place them, and that is the type arguments that every factory constructor took before 3.13 (SDK
// @3.12.2 runtime/vm/compiler/frontend/kernel_binary_flowgraph.cc:3403-3407, :3489-3496 and
// runtime/vm/object.cc:9731, gone in @3.13.0 runtime/vm/object.cc:9480-9496). Dart writes them only
// if there are any, and the code passes null if not. The first argument of a generative constructor
// is the new object, which is never null.
func (c *comparer) omitsTypeArguments(e *machine.Event, way []placed) bool {
	if len(way) == 0 || way[0].arg >= 0 || snapshot.VersionAtLeast(c.img.Version, "3.13.0") {
		return false
	}
	if f, _ := c.img.Func(e.Target.VA); !strings.HasPrefix(f.Name, "new ") {
		return false
	}
	switch at := way[0].at; at.kind {
	case inRegister:
		return e.Regs[at.n] == c.img.Null()
	case onStack:
		return at.n < len(e.Stack) && e.Passed>>at.n&1 == 1 && e.Stack[at.n] == c.img.Null()
	}
	return false
}

// mayPassMore reports whether the register behind the last argument can hold another one:
// the callee hands it on to somebody unknown, or a caller sets it just for the call, and it
// is not one of the registers that a caller has lost in a call since it set them.
func (c *comparer) mayPassMore(e *machine.Event, sig signature, general, fp int) bool {
	if !sig.registers {
		return false
	}
	passed := registers{sig.in.passed, sig.in.passedFP}.or(sig.passing.given).without(sig.passing.lost)
	if general < len(c.cc.GPR) {
		if r := c.cc.GPR[general]; passed.gprs>>r&1 == 1 && !machine.IsPoison(e.Regs[r]) {
			return true
		}
	}
	if fp < len(c.cc.FPUName) {
		r := c.cc.FirstFPU + fp
		return passed.fprs>>r&1 == 1 && !machine.IsPoison(e.FP[r])
	}
	return false
}

// takes is how many arguments a callee takes at least, from the locations that it reads,
// or exactly, where the code says so. -1 when nobody knows.
func (c *comparer) takes(sig signature) int {
	if sig.count >= 0 {
		return sig.count
	}
	if !sig.known {
		return -1
	}
	n := bits.Len32(sig.in.stack)
	for i := len(c.cc.GPR) - 1; i >= 0; i-- {
		if sig.in.gprs>>c.cc.GPR[i]&1 == 1 {
			n += i + 1 // those in front of it are arguments that the callee ignores
			break
		}
	}
	if fprs := bits.Len32(sig.in.fprs >> c.cc.FirstFPU); fprs > 0 {
		n += fprs
	}
	return n
}

// inLostRegister is the opinion on an argument whose register the caller has lost in a
// call, and not set since.
var inLostRegister = different("argument-extra", "in a register that the code has not set since the last call")

// argument compares one argument with the word at a location.
func (c *comparer) argument(e *machine.Event, sig signature, v replay.Value, at location) opinion {
	w := word{width: 8, epoch: e.Epoch, hasPlace: true, place: place{kind: argument, pc: e.PC, n: int(at.kind)<<8 | at.n}}
	if sig.passing.lost.has(at) && !sig.reads(at) {
		return different("argument-extra", "in a register that a caller, this one or another, has lost in a call and not set since")
	}
	switch at.kind {
	case inFP:
		w.bits, w.fp = e.FP[at.n], true
		if machine.IsPoison(w.bits) {
			return inLostRegister
		}
		return c.value(v, w)
	case inRegister:
		if w.bits = e.Regs[at.n]; machine.IsPoison(w.bits) {
			return inLostRegister
		}
	case onStack:
		if at.n >= len(e.Stack) {
			return open("", "an argument out of the trace's reach")
		}
		if e.Passed>>at.n&1 == 0 {
			return different("argument-extra", "on the stack, where the code passes nothing")
		}
		w.bits = e.Stack[at.n]
	}
	switch {
	case sig.boxed:
		w.tag = Yes
	case v.Kind == replay.Int:
		var s signs
		for _, va := range sig.targets {
			if at.kind == onStack {
				s |= c.param(va, param{stack: true, n: at.n}, maxDepth)
			} else {
				s |= c.param(va, param{reg: at.n}, maxDepth)
			}
		}
		w.tag = s.tag()
	}
	return c.value(v, w)
}

// placed is where an argument lies, by number, or, with the number -1, one that the text
// does not print.
type placed struct {
	arg int
	at  location
}

const (
	// maxWays bounds the ways in which arguments are placed.
	maxWays = 1 << 12
	// unknownMissing is how many arguments a text may leave out of a call of which nobody
	// knows what it takes, before a printed one counts as wrong.
	unknownMissing = 3
)

// ways are the ways in which arguments with these values can lie, the likeliest first, if
// the text leaves out as many as missing says. all is false when there are too many.
func (c *comparer) ways(args []replay.Value, sig signature, missing int) (out [][]placed, all bool) {
	all = true
	var place func(way []placed, next, holes, general, fp, stacked, limit int)
	place = func(way []placed, next, holes, general, fp, stacked, limit int) {
		if len(out) == maxWays {
			all = false
			return
		}
		if next == len(args) && (holes == 0 || sig.count < 0 && !sig.known) {
			done := append([]placed(nil), way...)
			for n, p := range done {
				if p.at.kind == onStack {
					done[n].at.n = stacked - 1 - p.at.n // counted from the last argument
				}
			}
			out = append(out, done)
		}
		put := func(arg int, float bool) {
			next, holes := next, holes
			if arg < 0 {
				holes--
			} else {
				next++
			}
			switch {
			case len(way) < limit && float && fp < len(c.cc.FPUName):
				place(append(way, placed{arg, location{inFP, c.cc.FirstFPU + fp}}), next, holes, general, fp+1, stacked, limit)
			case len(way) < limit && !float && general < len(c.cc.GPR):
				place(append(way, placed{arg, location{inRegister, c.cc.GPR[general]}}), next, holes, general+1, fp, stacked, limit)
			default:
				place(append(way, placed{arg, location{onStack, stacked}}), next, holes, general, fp, stacked+1, limit)
			}
		}
		inRegisters := len(way) < limit
		if next < len(args) {
			v := args[next]
			// Which class of register a number has is not always clear from the text.
			either := inRegisters && (v.Kind == replay.Double || v.Kind == replay.Tainted ||
				v.Kind == replay.Int && (v.Origin == replay.FromCall || v.Origin == replay.Literal))
			put(next, either && v.Kind == replay.Double)
			if either {
				put(next, v.Kind != replay.Double)
			}
		}
		if holes > 0 {
			put(-1, false)
			if inRegisters && len(c.cc.FPUName) > 0 {
				put(-1, true)
			}
		}
	}
	total := len(args) + missing
	if sig.registers {
		place(nil, 0, missing, 0, 0, 0, total)
	}
	if sig.stack {
		most := 0
		if sig.registers {
			most = total - 1
		}
		for limit := most; limit >= 0; limit-- {
			place(nil, 0, missing, 0, 0, 0, limit)
		}
	}
	return out, all
}
