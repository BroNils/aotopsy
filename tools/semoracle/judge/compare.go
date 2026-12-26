package judge

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
)

// Compare judges one vector: the run tr of fn on the memory m against out, what the text
// did for it. loc is where the function returns its result, from ReturnOf.
func Compare(img *facts.Image, fn facts.Func, m *mem.Memory, tr *machine.Trace, out replay.Outcome, loc ReturnLoc) Finding {
	if tr.Exit == machine.Fault {
		detail := tr.Reason
		if b := tr.BadBase; b != nil && detail == "" {
			detail = fmt.Sprintf("%#x reads %#x through %#x", b.PC, b.Addr, b.Base)
		}
		return Finding{Reason: "fault", Detail: detail}
	}
	c := &comparer{
		reader: newReader(img), fn: fn, m: m, tr: tr, out: out, loc: loc,
		ct: snapshot.ProfileForVersion(img.Version).CIDs, objects: newObjects(tr, out),
	}
	c.core, _ = sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	c.run()
	if c.final.Verdict == "" {
		c.final = c.agreement()
	}
	c.final.onObjects = c.onObjects
	c.final.NamesUnverified = c.unnamed
	c.final.shows = c.shows
	return c.final
}

// comparer is one comparison.
type comparer struct {
	*reader
	fn   facts.Func
	m    *mem.Memory
	tr   *machine.Trace
	out  replay.Outcome
	loc  ReturnLoc
	ct   *snapshot.CIDTable
	core sdk.CoreVMLayout

	objects *objects

	final   Finding // when it has been decided
	open    Finding // the first component that leaves the verdict open
	early   string  // why the machine ended in front of the text's end
	unsure  int     // the first effect behind a call that can be another one, 0 for none
	rests   []claim
	shows   []claim
	unnamed bool
	// onObjects says that the difference lies behind Outcome.ObjectsFrom.
	onObjects bool
}

// decided unwinds a comparison that has come to its end.
type decided struct{}

// outcome is what the comparison of one component gives.
type outcome uint8

const (
	agrees outcome = iota
	leavesOpen
	isDifferent
)

// opinion is an outcome with its reason. An opinion without a reason gets that of the
// component.
type opinion struct {
	outcome
	reason, detail string
	rests          []claim
	shows          []claim
	pair           *pairing // the new objects that agreement makes one
}

func open(reason, detail string) opinion {
	return opinion{outcome: leavesOpen, reason: reason, detail: detail}
}

func different(reason, format string, args ...any) opinion {
	return opinion{outcome: isDifferent, reason: reason, detail: fmt.Sprintf(format, args...)}
}

// spot is where a component is: its effect of the text, by number, or one behind the last
// for the exit, its line and the address in the code.
type spot struct {
	effect, line int
	pc           uint64
}

func (c *comparer) spotOf(effect int, pc uint64) spot {
	s := spot{effect: effect, line: c.out.At, pc: pc}
	if effect < len(c.out.Effects) {
		s.line = c.out.Effects[effect].At
	}
	return s
}

// judge takes an opinion on the component at s. It does not return when the opinion
// decides the vector. reason and openReason are for opinions that have none.
func (c *comparer) judge(o opinion, s spot, reason, openReason string) {
	switch o.outcome {
	case isDifferent:
		if c.unsure > 0 && s.effect >= c.unsure {
			c.leave("call-or-load", "differs behind an operator that may not be the call it is taken for: "+cmp.Or(o.reason, reason)+" "+o.detail, s)
			panic(decided{})
		}
		c.onObjects = c.isBehind(c.out.ObjectsFrom, s)
		f := Finding{Verdict: Differs, Reason: cmp.Or(o.reason, reason), Detail: o.detail, Line: s.line, PC: s.pc}
		if c.isBehind(c.out.RawFrom, s) {
			claims, ok := c.untagged(c.out.RawParams)
			if !ok || len(claims) > 0 {
				c.leave("smi-notation", "differs behind a parameter read as a raw word: "+f.Reason+" "+o.detail, s)
				if ok {
					c.final = c.open
					c.final.rests, c.final.wrong = claims, &f
				}
				panic(decided{})
			}
		}
		c.final = f
		panic(decided{})
	case leavesOpen:
		c.leave(cmp.Or(o.reason, openReason), o.detail, s)
	}
	if o.outcome == agrees {
		c.rest(o.rests)
		c.shows = append(c.shows, o.shows...)
		if o.pair != nil {
			c.objects.join(*o.pair)
		}
	}
	if c.isBehind(c.out.BoxFrom, s) {
		c.leave("box-assumed", "", s)
	}
	if c.isBehind(c.out.AddressFrom, s) {
		c.leave("address-bits", "a shift or a mask of the address of an object, which Dart does not have", s)
	}
	if c.isBehind(c.out.RawFrom, s) {
		if claims, ok := c.untagged(c.out.RawParams); ok {
			c.rest(claims)
		} else {
			c.leave("smi-notation", "a parameter that can be a Smi is read as a raw word", s)
		}
	}
}

func (c *comparer) isBehind(mark int, s spot) bool { return mark >= 0 && s.effect >= mark }

// leave notes that the verdict can be no better than honest.
func (c *comparer) leave(reason, detail string, s spot) {
	if c.open.Verdict == "" {
		c.open = Finding{Verdict: Honest, Reason: reason, Detail: detail, Line: s.line, PC: s.pc}
	}
}

func (c *comparer) rest(claims []claim) {
	for _, x := range claims {
		if !slices.Contains(c.rests, x) {
			c.rests = append(c.rests, x)
		}
	}
}

// agreement is the finding of a comparison without a difference.
func (c *comparer) agreement() Finding {
	switch {
	case c.open.Verdict != "":
		return c.open
	case c.out.ObjectsFrom >= 0:
		return Finding{Verdict: Honest, Reason: "object-equality", Detail: "agrees if == asks whether two objects are the same", Line: c.out.At}
	case len(c.rests) > 0:
		return Finding{Verdict: Honest, Reason: "smi-notation", Detail: "nothing in this vector says which integers are tagged", rests: c.rests, early: c.early}
	case c.early != "":
		return Finding{Verdict: Thin, Reason: c.early, Detail: c.tr.ExitStub}
	}
	return Finding{Verdict: Equal}
}

// untagged are the claims that parameters are raw words, without those that the code
// proves. ok is false when one of them is a tagged value, or can be a Smi of which the
// code knows that it is one.
func (c *comparer) untagged(params []int) (claims []claim, ok bool) {
	for _, n := range params {
		switch c.parameterTag(n) {
		case No:
			continue
		case Yes:
			return nil, false
		}
		if c.takesTagged() {
			return nil, false
		}
		claims = append(claims, claim{place{kind: parameter, n: n}, false})
	}
	return claims, true
}

// parameterTag is what the function does with parameter n, wherever it gets it.
func (c *comparer) parameterTag(n int) uint8 {
	at := c.out.Places[n]
	s := c.param(c.fn.VA, param{stack: true, n: at.Slot}, maxDepth)
	if at.InRegister && at.Reg.Kind == mem.Reg {
		s |= c.param(c.fn.VA, param{reg: at.Reg.N}, maxDepth)
	}
	return s.tag()
}

// takesTagged reports whether the function is of a kind that never gets untagged
// integers, see the package comment.
func (c *comparer) takesTagged() bool {
	if isTagged(c.fn.Name) {
		return true
	}
	class, _, ok := strings.Cut(strings.TrimPrefix(c.fn.Name, "new "), ".")
	if !ok {
		return false
	}
	for _, id := range c.img.ClassesNamed(class) {
		for _, num := range c.img.ClassesNamed("num") {
			if c.img.IsSubclass(id, num) {
				return true
			}
		}
	}
	return false
}

// run walks through both sides.
func (c *comparer) run() {
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(decided); !ok {
				panic(e)
			}
		}
	}()
	var calls []int // the events that are calls
	for n, e := range c.tr.Events {
		if e.Kind == machine.Call {
			calls = append(calls, n)
		}
	}
	event, effect := 0, 0 // where the current window begins
	next := 0             // number of the machine's next call
	for n, t := range c.out.Effects {
		if t.Kind != machine.Call {
			continue
		}
		for ; next < t.Call && next < len(calls); next++ {
			c.leave("type-test", c.tr.Events[calls[next]].Target.Stub, c.spotOf(n, c.tr.Events[calls[next]].PC))
		}
		if next = t.Call + 1; t.Call >= len(calls) {
			c.stores(event, len(c.tr.Events), effect, n, true)
			c.behindTheEnd(n)
		}
		e := &c.tr.Events[calls[t.Call]]
		if c.isTypeTest(e) {
			c.typeTest(e, t, c.spotOf(n, e.PC))
			continue
		}
		c.stores(event, calls[t.Call], effect, n, true)
		c.call(e, t, c.spotOf(n, e.PC))
		if t.Unsure && c.unsure == 0 {
			c.unsure = n + 1
		}
		event, effect = calls[t.Call]+1, n+1
		c.observe(event, effect)
	}

	// Behind the text's last call.
	ended := c.out.Exit == machine.Returned || c.out.Exit == machine.Threw
	end := c.spotOf(len(c.out.Effects), 0)
	for ; next < len(calls); next++ {
		e := &c.tr.Events[calls[next]]
		if c.isTypeTest(e) {
			if ended {
				c.leave("type-test", e.Target.Stub, spot{effect: end.effect, pc: e.PC})
			}
			continue
		}
		c.stores(event, calls[next], effect, len(c.out.Effects), ended)
		end.pc = e.PC
		c.textEnd(end)
		c.judge(different("call-missing", "%s", c.nameOf(e)), end, "", "")
	}
	c.stores(event, len(c.tr.Events), effect, len(c.out.Effects), ended)
	c.exit(end)
}

// complete reports whether the machine's run ended where the text says that the function
// does, so that what it has not done by then it does not do. An implicit check is such an
// end if the text prints it. It does if it prints as many of that kind as the code has.
func (c *comparer) complete() bool {
	if c.tr.Exit != machine.Threw || !c.isImplicit(c.tr.ExitStub) {
		return c.tr.Exit == machine.Returned || c.tr.Exit == machine.Threw
	}
	return c.printsCheck() && c.printsAll()
}

// printsAll reports whether the text has the check that the machine has ended in: it prints
// as many of that kind as the code has.
func (c *comparer) printsAll() bool { return c.out.Checks == max(1, c.throwers(c.tr.ExitStub)) }

// printsCheck reports whether both sides have ended in the same implicit check.
func (c *comparer) printsCheck() bool {
	return c.tr.Exit == machine.Threw && c.out.Exit == machine.Threw && c.isImplicit(c.tr.ExitStub) && sameError(c.tr.ExitStub, c.out.Reason)
}

// throwers is the number of places in the code that end in the same error.
func (c *comparer) throwers(stub string) int {
	n := 0
	if d := c.decode(c.fn.VA); d != nil {
		for _, va := range d.All() {
			if i, _ := d.At(va); i.Call && i.Stub != "" && sameError(stub, i.Stub) {
				n++
			}
		}
	}
	return n
}

func (c *comparer) isImplicit(stub string) bool {
	m, ok := machine.Model(c.img.Version, c.img.Arch, stub)
	return ok && m.Implicit
}

func (c *comparer) isTypeTest(e *machine.Event) bool {
	m, ok := machine.Model(c.img.Version, c.img.Arch, e.Target.Stub)
	return ok && m.Effect == machine.TypeTest
}

// behindTheEnd judges call effect n of the text, for which the machine has no event.
func (c *comparer) behindTheEnd(n int) {
	s := c.spotOf(n, 0)
	c.machineEnd(s)
	if c.tr.Exit == machine.Threw && c.tr.ExitStub == "" {
		c.leave("no-return", "", s)
		panic(decided{})
	}
	c.judge(different("call-extra", "%s", c.out.Effects[n].Callee), s, "", "")
}

// machineEnd ends the comparison where the machine has stopped in the middle.
func (c *comparer) machineEnd(s spot) {
	switch {
	case c.complete():
		return
	case c.tr.Exit == machine.Unmodelled:
		c.final = Finding{Verdict: Unmodelled, Reason: c.tr.Reason, Detail: c.tr.ExitStub}
	case c.tr.Exit == machine.Steps:
		c.early = "machine-steps"
	default:
		c.escaped(s)
		c.early = "implicit-check"
		switch {
		case c.out.Checks == 0 || c.out.Exit == machine.Steps:
		case c.out.Exit == machine.Unmodelled:
			c.leave(c.out.Reason, c.out.Ret.Why, s) // maybe behind the check
		case c.printsAll():
			c.passedBy(s)
		default:
			// The text ends in a check too, but maybe in another one, or it does not get to one
			// that may be another one. Nobody will look at that: the block that throws is not one
			// to be covered.
			c.leave(c.early, "the code has another number of them than the text prints", s)
		}
	}
	panic(decided{})
}

// passedBy judges a text that has gone past the check that the machine has ended in, though
// it prints that check.
func (c *comparer) passedBy(s spot) {
	if s.line = c.out.At; c.out.Exit == machine.Threw {
		c.judge(different("thrown", "%s, the text throws %s", c.tr.ExitStub, cmp.Or(c.out.Reason, "a value")), s, "", "")
	}
	c.throwMissing(s)
}

// throwMissing judges a text that goes on where the machine throws. If it has an operation
// that throws the same, and whose operands are open, nobody knows whether it has thrown.
func (c *comparer) throwMissing(s spot) {
	if slices.Contains(c.out.MayThrow, c.tr.ExitStub) {
		c.leave("implicit-check", "an operation of the text may throw "+c.tr.ExitStub, s)
		return
	}
	c.judge(different("throw-missing", "%s", c.tr.ExitStub), s, "", "")
}

// textEnd ends the comparison where the text has stopped in the middle, or has not ended
// although the machine has.
func (c *comparer) textEnd(s spot) {
	switch c.out.Exit {
	case machine.Unmodelled:
		if slices.Contains([]string{machine.Handlers, machine.Suspend, replay.InlinedContinuation}, c.out.Reason) {
			c.final = Finding{Verdict: Unmodelled, Reason: c.out.Reason, Detail: c.out.Ret.Why}
			panic(decided{})
		}
		c.leave(c.out.Reason, c.out.Ret.Why, s)
		panic(decided{})
	case machine.Steps:
		c.judge(different("text-steps", ""), s, "", "")
	}
}

// exit compares the ends of both sides.
func (c *comparer) exit(s spot) {
	c.machineEnd(s)
	c.textEnd(s)
	switch {
	case c.printsCheck():
		c.operandsOfError(s)
		c.judge(opinion{}, s, "", "")
		c.observe(len(c.tr.Events), len(c.out.Effects))
		return // the run may not have come to where the code tests its parameters
	case c.tr.Exit == machine.Threw && c.tr.ExitStub == "":
		// Behind a call that does not return. The text says so, or goes on.
		if c.out.Exit != machine.Threw {
			c.leave("no-return", "", s)
		}
		c.judge(opinion{}, s, "", "")
	case c.tr.Exit == machine.Threw && c.out.Exit == machine.Threw:
		if !sameError(c.tr.ExitStub, c.out.Reason) {
			c.judge(different("thrown", "%s, the text throws %s", c.tr.ExitStub, cmp.Or(c.out.Reason, "a value")), s, "", "")
		}
		m, _ := machine.Model(c.img.Version, c.img.Arch, c.tr.ExitStub)
		if len(m.Args) > 0 && c.out.Ret.Kind != 0 {
			c.judge(c.value(c.out.Ret, word{bits: c.tr.X0, width: 8, tag: Yes, epoch: c.m.Epoch()}), s, "thrown", "thrown-open")
		} else {
			c.operandsOfError(s)
		}
	case c.tr.Exit == machine.Threw:
		c.throwMissing(s)
	case c.out.Exit == machine.Threw:
		c.judge(different("throw-extra", "%s", c.out.Reason), s, "", "")
	default:
		c.result(s)
	}
	c.observe(len(c.tr.Events), len(c.out.Effects))
	c.showParameters()
}

// operandsOfError leaves printed operands of a stub open whose own nobody has modelled.
func (c *comparer) operandsOfError(s spot) {
	if len(c.out.Operands) > 0 {
		c.leave("thrown-open", "the operands of "+c.out.Reason, s)
	}
}

// sameError reports whether a printed error is the one that a stub throws: a throw
// statement has no name, and the shared stubs come with and without FP registers.
func sameError(stub, printed string) bool {
	return machine.CheckName(stub) == machine.CheckName(cmp.Or(printed, "Throw"))
}

// result compares what the function returns.
func (c *comparer) result(s spot) {
	epoch := c.m.Epoch()
	x0 := word{bits: c.tr.X0, width: 8, tag: c.loc.Tagged, place: place{kind: result}, hasPlace: true, epoch: epoch}
	d0 := word{bits: c.tr.D0, width: 8, fp: true, epoch: epoch}
	if c.out.Pair {
		if c.loc.Where != Pair {
			// A caller that uses one field reads one register, which proves nothing.
			c.leave("return-location", "the text returns two values", s)
		}
		x0.tag = Yes
		c.judge(c.value(c.out.Ret, x0), s, "result", "result-open")
		x1 := x0
		x1.bits = c.tr.X1
		c.judge(c.value(c.out.Ret2, x1), s, "result", "result-open")
		// The shape is in the code only where a record is allocated. A function that returns one in
		// two registers does not do that. A caller could, with these two.
		c.leave("record-shape", "the code does not say what the fields of the record are called", s)
		return
	}
	if last := c.objects.call(len(c.objects.calls) - 1); c.out.Ret.Kind == replay.Null && last != nil && !c.isTypeTest(last) &&
		last.Result == c.tr.X0 && x0.bits != c.img.Null() && (c.loc.Where == NoPlace || c.loc.Where == X0 && c.loc.Tagged != No) {
		// The code hands on what the last call has returned. That is null if the callee
		// returns nothing, and the text says that it is.
		c.leave("result-open", "null, the code returns the result of "+c.nameOf(last), s)
		return
	}
	switch c.loc.Where {
	case X0:
		c.judge(c.value(c.out.Ret, x0), s, "result", "result-open")
	case D0:
		c.judge(c.value(c.out.Ret, d0), s, "result", "result-open")
	case Pair:
		if c.out.Ret.Kind == replay.Tainted || c.out.Ret.Kind == replay.Fresh {
			c.leave("result-open", c.out.Ret.Why, s)
			break
		}
		c.judge(different("result-kind", "one value, and the callers take two"), s, "", "")
	default:
		inX0, inD0 := c.value(c.out.Ret, x0), c.value(c.out.Ret, d0)
		if inX0.outcome == isDifferent && inD0.outcome == isDifferent {
			c.judge(different("result", "neither %s nor %s", inX0.detail, inD0.detail), s, "", "")
		}
		if inX0.pair != nil {
			c.objects.join(*inX0.pair)
		}
		c.leave("return-location", "", s)
	}
}

// showParameters notes which parameters this vector has shown to be raw words: it has come
// to a compared end with an odd one that is no pointer.
func (c *comparer) showParameters() {
	for n, v := range c.out.Params {
		if v.Kind == replay.Int && v.Bits&1 == 1 && !isPointer(v.Bits) && c.parameterTag(n) != Yes {
			c.shows = append(c.shows, claim{place{kind: parameter, n: n}, false})
		}
	}
}

// stores compares the stores to old objects in one window: the events [e0, e1) of the
// machine with the effects [t0, t1) of the text. closed says that the text's window ends
// where the text goes on or ends, and not where it has given up.
func (c *comparer) stores(e0, e1, t0, t1 int, closed bool) {
	type entry struct {
		n     int // event or effect
		tests int // type tests in front of it
	}
	text := map[uint64][]entry{}
	tests := 0
	var addrs []uint64
	for n := t0; n < t1; n++ {
		switch t := &c.out.Effects[n]; {
		case t.Kind == machine.Call:
			tests++
		case t.Kind == machine.Store && t.Base.Kind == replay.Str:
			c.leave("store-open", "a store into a string", c.spotOf(n, 0))
		case t.Kind == machine.Store && t.Base.Kind != replay.Fresh:
			at := t.Base.Bits + uint64(t.Offset)
			if isNew(at) {
				// No old object lies there, so a wild index has led to it.
				c.leave("store-open", "a store behind the end of an object", c.spotOf(n, 0))
				continue
			}
			if text[at] == nil {
				addrs = append(addrs, at)
			}
			text[at] = append(text[at], entry{n, tests})
		}
	}
	tests = 0
	var last *machine.Event
	for n := e0; n < e1; n++ {
		e := &c.tr.Events[n]
		if e.Kind == machine.Call {
			tests++
		}
		if e.Kind != machine.Store || isNew(e.Addr) {
			continue
		}
		if last != nil && last.Addr != e.Addr && last.Addr < e.Addr+uint64(e.Width) && e.Addr < last.Addr+uint64(last.Width) {
			c.leave("store-order", "overlapping stores", c.spotOf(t1, e.PC))
		}
		last = e
		here := text[e.Addr]
		if len(here) == 0 {
			s := spot{effect: t1, pc: e.PC}
			switch {
			case !closed:
			case c.continuesWide(n):
				c.leave("store-open", "the rest of a wide store", s)
			case e.Addr >= c.img.ThrBase() && e.Addr < c.img.PoolBase():
				c.leave("store-open", "a field of the Thread", s) // what a transition to C++ code writes
			default:
				c.judge(different("store-missing", "[%#x] = %#x", e.Addr, e.Value), s, "", "")
			}
			continue
		}
		t := &c.out.Effects[here[0].n]
		s := c.spotOf(here[0].n, e.PC)
		if here[0].tests != tests {
			c.leave("store-order", "on the other side of a type test", s)
		}
		c.judge(c.value(t.Val, c.stored(e)), s, "store-value", "store-open")
		text[e.Addr] = here[1:]
	}
	if e1 == len(c.tr.Events) && !c.complete() {
		return // the machine may have been about to make the others
	}
	slices.SortStableFunc(addrs, func(a, b uint64) int {
		first := func(at uint64) int {
			if len(text[at]) == 0 {
				return t1
			}
			return text[at][0].n
		}
		return first(a) - first(b)
	})
	for _, at := range addrs {
		if len(text[at]) > 0 {
			c.judge(different("store-extra", "[%#x]", at), c.spotOf(text[at][0].n, 0), "", "")
		}
	}
}

// continuesWide reports whether event n is a further part of a store that one instruction
// makes of one value: 16 bytes, or a repeated string instruction. The text prints such a
// store once and does not say how wide it is (R6). A pair of registers is two values.
func (c *comparer) continuesWide(n int) bool {
	if n == 0 || c.tr.Events[n-1].Kind != machine.Store || c.tr.Events[n-1].PC != c.tr.Events[n].PC {
		return false
	}
	if !c.arm {
		return true
	}
	const pair = 5 // bits 29 to 27 of a load or store of a pair (Arm ARM C4.1.94)
	d := c.decode(c.fn.VA)
	if d == nil {
		return false
	}
	i, ok := d.At(c.tr.Events[n].PC)
	return ok && i.Raw>>27&7 != pair
}

// stored is the word that a store of the machine writes into an old object.
func (c *comparer) stored(e *machine.Event) word {
	w := word{bits: e.Value, width: e.Width, fp: e.FPValue, epoch: e.Epoch, place: place{kind: storedAt, pc: e.PC}, hasPlace: true}
	switch {
	case e.Addr >= c.img.StaticBase() && e.Addr < machine.StackBase:
		// A static field is never unboxed (SDK @3.13.0 runtime/vm/kernel_loader.cc:713-721,
		// @2.10.0 runtime/vm/kernel_loader.cc:976-986).
		w.tag = Yes
	case e.Addr >= mem.HeapBase+mem.ImageSize && e.Addr < c.img.ThrBase():
		// Latent objects lie one page apart.
		start := e.Addr &^ (mem.PageSize - 1)
		class := int32(-1)
		if c.m.KnowsClass(start + 1) {
			class = c.header(start+1, 0)
		}
		off := int64(e.Addr - start)
		if w.tag = c.slotTag(class, off, e.Width); w.tag != Unknown || c.core.ArrayDataOff == c.img.TypedDataPayload() {
			break
		}
		for _, x := range c.tr.Elements[start+1] {
			if off < x.Start || e.Width != x.Width {
				continue
			}
			// The code says where the elements start, and so whether it is a list of objects.
			switch x.Start {
			case c.core.ArrayDataOff:
				w.tag = Yes
			case c.img.TypedDataPayload():
				w.tag = No
			}
		}
	}
	return w
}
