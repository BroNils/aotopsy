package judge

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
)

// word is what the machine has at the place of a value of the text.
type word struct {
	bits     uint64
	width    int  // in bytes
	fp       bool // out of or into an FP register
	tag      uint8
	epoch    int
	place    place
	hasPlace bool // place says where, so that one vector can speak for another
}

// isPointer reports whether a full word is a tagged address in the heap.
func isPointer(w uint64) bool { return w&1 == 1 && w-mem.HeapBase < 1<<32 }

// isGarbage reports whether a word is what the machine puts into a register that a call
// has clobbered (package machine). It can still lie where a call takes no argument.
func isGarbage(w uint64) bool { return w>>48 == 0xdead }

// isNew reports whether an address belongs to an object that the machine has allocated.
func isNew(addr uint64) bool { return addr >= facts.FreshBase && addr < mem.HeapBase+mem.ImageSize }

// full is the word with the heap base that a compressed pointer lacks. Only fields hold
// compressed ones: code hands a pointer on as soon as it has the base.
func (c *comparer) full(w word) uint64 {
	if c.small && w.bits&1 == 1 && w.width == 4 {
		return w.bits | mem.HeapBase
	}
	return w.bits
}

// is reports whether w is the machine word bits. The upper half of a register with a
// compressed word is the heap base or nothing.
func (c *comparer) is(w word, bits uint64) bool {
	switch {
	case w.width < 8:
		return cut(w.bits, w.width) == cut(bits, w.width)
	case w.bits == bits:
		return true
	}
	return c.small && w.tag != No && uint32(w.bits) == uint32(bits)
}

func cut(bits uint64, width int) uint64 {
	if width < 8 {
		return bits & (1<<(8*width) - 1)
	}
	return bits
}

// header is the class id in the header of the object at a tagged address.
func (c *comparer) header(tagged uint64, epoch int) int32 {
	pos, size, _ := snapshot.ClassIdTagLayout(c.img.Version)
	return int32(c.m.Load(tagged-1, 4, epoch, mem.Machine) >> pos & (1<<size - 1))
}

// inBox is the content of the box of a class at a full tagged address.
func (c *comparer) inBox(at uint64, class, epoch int) (uint64, bool) {
	if !isPointer(at) || int(c.header(at, epoch)) != class {
		return 0, false
	}
	return c.m.Load(at-1+uint64(c.core.MintValueOff), 8, epoch, mem.Machine), true
}

// dart is the Dart integer that w stands for if it is a tagged word.
func (c *comparer) dart(w word) (uint64, bool) {
	if w.bits&1 == 0 {
		if c.small { // the upper half is undefined (SDK @3.13.0 runtime/vm/globals.h:40-42)
			return uint64(int64(int32(w.bits)) >> 1), true
		}
		return uint64(int64(w.bits) >> 1), true
	}
	return c.inBox(c.full(w), c.ct.Mint, w.epoch)
}

// value compares a value of the text with a word of the machine.
func (c *comparer) value(v replay.Value, w word) opinion {
	switch v.Kind {
	case replay.Tainted:
		return open("", v.Why)
	case 0, replay.Pair:
		return open("", "no value")
	case replay.Fresh:
		return c.newObject(v, w)
	case replay.Str:
		return c.str(v, w)
	case replay.Double:
		return c.double(v.Bits, v, w)
	}
	if v.Origin == replay.FromCall {
		// Whether the text means the integer or the FP result of a call, the machine says.
		if e := c.objects.call(v.Call); e != nil && !c.isTypeTest(e) {
			if w.fp || !c.is(w, v.Bits) {
				if o := c.double(e.ResultFP, v, w); o.outcome == agrees {
					return o
				}
			}
		}
	}
	if w.fp {
		switch {
		case v.Kind == replay.Int && v.Origin == replay.Loaded && c.is(w, v.Bits):
			return opinion{} // moved through an FP register
		case v.Kind == replay.Int && v.Origin == replay.Literal && float64(int64(v.Bits)) == math.Float64frombits(w.bits):
			return open("", "an integer literal for a double")
		}
		return different("", "%s, the machine has the double %v", describe(v), math.Float64frombits(w.bits))
	}
	if v.Kind == replay.Int {
		return c.integer(v, w)
	}
	// Null, a bool or another object.
	if c.is(w, v.Bits) {
		if v.Kind == replay.Bool {
			return c.resting(v, opinion{}) // of a comparison
		}
		return opinion{}
	}
	// A number of 64 bits can look like the address of any object. Then the machine passes
	// its box, or its Smi.
	if n, ok := c.inBox(c.full(w), c.ct.Mint, w.epoch); ok && n == v.Bits || !c.small && w.width == 8 && w.bits == v.Bits<<1 {
		return opinion{}
	}
	for _, a := range v.Alts {
		if d, ok := c.dart(w); v.Kind == replay.Ref && ok && d == a {
			return opinion{} // the number in a _Mint, which BoxFrom answers for
		}
		if c.is(w, a) {
			return open("smi-notation", "agrees if a tagged word is read as an integer")
		}
	}
	return different("", "%s, the machine has %#x", describe(v), w.bits)
}

// resting is o for a value whose Bits stand only if certain words are untagged.
func (c *comparer) resting(v replay.Value, o opinion) opinion {
	if len(v.Alts) == 0 {
		return o
	}
	if v.Words {
		return open("smi-notation", "depends on whether a word is tagged")
	}
	claims, ok := c.untagged(v.RawParams)
	if !ok {
		return open("smi-notation", "takes a parameter that can be a Smi for a raw word")
	}
	o.rests = append(o.rests, claims...)
	return o
}

// integer is the integer rule (R1), see the package comment.
func (c *comparer) integer(v replay.Value, w word) opinion {
	full, tag := c.full(w), w.tag
	known := w.hasPlace && !isGarbage(w.bits)
	if tag == Unknown && w.width == 8 && w.bits&1 == 1 {
		tag = No
		if isPointer(full) {
			tag = Yes
		}
	}
	w.tag = tag
	proves := func(o opinion, tagged bool) opinion {
		// A word that has only been passed on can be something that no program would have
		// there. One that the text has computed is an integer.
		if known && w.bits&1 == 1 && w.width == 8 && (v.Origin == replay.Literal || v.Origin == replay.Computed) {
			o.shows = append(o.shows, claim{w.place, tagged})
		}
		return o
	}
	claims := func(o opinion, tagged bool) opinion {
		if !w.hasPlace {
			return open("smi-notation", "nothing says whether the word is tagged")
		}
		o.rests = append(o.rests, claim{w.place, tagged})
		return o
	}
	wrong := func(reason string) opinion {
		return different(reason, "%s, the machine has %#x", describe(v), w.bits)
	}
	dart, isInt := c.dart(w)
	raw := func(n uint64) bool { return cut(n, w.width) == cut(w.bits, w.width) }

	if v.Origin != replay.Literal && v.Origin != replay.Computed && c.is(w, v.Bits) {
		return opinion{} // passed on unchanged, whatever it is
	}
	if tag != No && isPointer(full) && c.is(w, v.Bits) && v.Origin != replay.Literal {
		return opinion{} // a pointer is no Smi, so there is only one notation
	}
	if v.Origin == replay.Literal {
		twice := v.Bits << 1
		switch tag {
		case Yes:
			switch {
			case isInt && dart == v.Bits:
				return proves(opinion{}, true)
			case c.is(w, v.Bits) && w.bits&1 == 0:
				return wrong("smi-literal")
			}
			return wrong("")
		case No:
			switch {
			case raw(v.Bits):
				return proves(opinion{}, false)
			case raw(twice), v.Bits&1 == 0 && raw(uint64(int64(v.Bits)>>1)):
				return wrong("smi-literal")
			}
			return wrong("")
		}
		switch {
		case raw(v.Bits) && raw(twice):
			return opinion{} // 0
		case raw(v.Bits):
			return claims(opinion{}, false)
		case isInt && dart == v.Bits:
			return claims(opinion{}, true)
		}
		return wrong("")
	}

	isAlt := slices.ContainsFunc(v.Alts, func(a uint64) bool { return raw(a) || isInt && a == dart })
	switch tag {
	case Yes:
		switch {
		case isInt && dart == v.Bits:
			return c.tagged(v, proves(opinion{}, true))
		case raw(v.Bits) || c.is(w, v.Bits) || isAlt:
			return open("smi-notation", "agrees only if the text prints words instead of integers")
		}
		return wrong("")
	case No:
		switch {
		case raw(v.Bits):
			return proves(opinion{}, false)
		case isAlt:
			return open("smi-notation", "agrees only if the text prints words instead of integers")
		}
		return wrong("")
	}
	switch {
	case raw(v.Bits) && isInt && dart == v.Bits && len(v.Alts) == 0:
		return opinion{} // 0
	case raw(v.Bits):
		return claims(opinion{}, false)
	case isInt && dart == v.Bits:
		return claims(c.tagged(v, opinion{}), true)
	case isAlt:
		return open("smi-notation", "agrees only if the text prints words instead of integers")
	}
	return wrong("")
}

// tagged is o for an integer Bits that the machine has made a tagged word: the words that
// it was made from were untagged.
func (c *comparer) tagged(v replay.Value, o opinion) opinion {
	if v.Origin != replay.FromCall || len(v.Alts) == 0 {
		return c.resting(v, o)
	}
	// The result of a call: what the function does with it says whether it is tagged.
	e := c.objects.call(v.Call)
	d := c.decode(c.fn.VA)
	if e == nil || d == nil {
		return open("smi-notation", "the result of a call")
	}
	i, ok := d.At(e.PC)
	if !ok || c.follow(d, i.End, holders{regs: 1}, maxDepth).tag() != No {
		return open("smi-notation", "nothing says whether the result of a call is tagged")
	}
	return o
}

// double compares a double, given by its bits, with w.
func (c *comparer) double(bits uint64, v replay.Value, w word) opinion {
	same := func(a, b float64) bool {
		return math.Float64bits(a) == math.Float64bits(b) || math.IsNaN(a) && math.IsNaN(b)
	}
	x := math.Float64frombits(bits)
	switch {
	case w.fp && w.width == 4:
		if y := math.Float32frombits(uint32(w.bits)); same(float64(float32(x)), float64(y)) {
			return opinion{}
		}
	case w.width == 8 && same(x, math.Float64frombits(w.bits)):
		return opinion{} // in an FP register, or unboxed on the stack
	case !w.fp && w.width >= 4:
		if in, ok := c.inBox(c.full(w), c.ct.Double, w.epoch); ok && same(x, math.Float64frombits(in)) {
			return opinion{}
		}
	}
	return different("", "%v, the machine has %s", x, c.describeWord(w))
}

// str compares a string literal with w: a constant string has its characters.
func (c *comparer) str(v replay.Value, w word) opinion {
	o, ok := c.img.ObjectAt(c.full(w))
	switch {
	case w.fp || !ok:
		return different("", "%q, the machine has %s", v.Str, c.describeWord(w))
	case !o.IsStr && (int(o.Class) == c.ct.OneByteString || int(o.Class) == c.ct.TwoByteString):
		return open("string-content", v.Str)
	case !o.IsStr || o.Str != v.Str:
		return different("", "%q, the machine has %s", v.Str, c.describeWord(w))
	}
	return opinion{}
}

func (c *comparer) describeWord(w word) string {
	if w.fp {
		return describe(replay.Value{Kind: replay.Double, Bits: w.bits})
	}
	if o, ok := c.img.ObjectAt(c.full(w)); ok && o.IsStr {
		return describe(replay.Value{Kind: replay.Str, Str: o.Str})
	}
	if in, ok := c.inBox(c.full(w), c.ct.Double, w.epoch); ok {
		return "a box with " + describe(replay.Value{Kind: replay.Double, Bits: in})
	}
	return describe(replay.Value{Kind: replay.Ref, Bits: w.bits})
}

// call is the machine's Call event number n, nil when there is none.
func (o *objects) call(n int) *machine.Event {
	if n >= 0 && n < len(o.calls) {
		return o.calls[n]
	}
	return nil
}

// slotTag is whether an integer in a slot of an object is tagged, from its class, or -1,
// the distance from the object's start, and the width of a store there.
func (c *comparer) slotTag(class int32, off int64, width int) uint8 {
	slot := 8
	if c.small {
		slot = 4
	}
	typed := int(class) - c.ct.TypedDataInt8ArrayCid
	switch known, ok := c.img.Class(class); {
	case width < slot:
		return No
	case typed >= 0 && typed%c.ct.TypedDataCidStride == 0 && typed/c.ct.TypedDataCidStride < typedDataClasses:
		return No
	case int(class) == c.ct.Array, int(class) == c.ct.ImmutableArray, int(class) == c.ct.Context:
		return Yes
	case ok && known.Unboxed[int(off)]:
		return No
	case ok && known.SizeBytes > 0 && width == slot:
		return Yes
	case c.small && width == 8:
		return No // two slots at once, or an unboxed number
	case c.small && width == 4 && off < typedDataPayload:
		return Yes
	}
	return Unknown // an element of a list, whose class nobody knows
}

// typedDataPayload is where the elements of a typed list start (SDK @2.10.0
// runtime/vm/compiler/runtime_offsets_extracted.h:5384, 5606; @3.13.0
// runtime/vm/raw_object.h:3353, 3408), and typedDataClasses the length of
// CLASS_LIST_TYPED_DATA (SDK @2.10.0 runtime/vm/class_id.h:107-121, @3.13.0 :138-152).
const (
	typedDataPayload = 24
	typedDataClasses = 14
)

// describe spells a value for a Finding.
func describe(v replay.Value) string {
	switch v.Kind {
	case replay.Null:
		return "null"
	case replay.Double:
		return fmt.Sprint(math.Float64frombits(v.Bits))
	case replay.Str:
		return fmt.Sprintf("%q", v.Str)
	case replay.Int:
		s := fmt.Sprint(int64(v.Bits))
		for _, a := range v.Alts {
			s += fmt.Sprintf(" or %d", int64(a))
		}
		return s
	}
	return fmt.Sprintf("%#x", v.Bits)
}

// newObject compares an object that the text allocates with w.
func (c *comparer) newObject(v replay.Value, w word) opinion {
	at := c.full(w)
	isObject := c.objects.at[at] != nil
	switch {
	case w.fp:
		return different("object", "a new object, the machine has a double")
	case !isObject && isNew(at) && c.objects.classOf(v.Bits) < 0:
		return open("", "a new object whose class the text does not print")
	case !isObject:
		return different("object", "a new object, the machine has %#x", w.bits)
	}
	if class := c.objects.classOf(v.Bits); class >= 0 && class != c.objects.at[at].AllocClass {
		made, _ := c.img.Class(c.objects.at[at].AllocClass)
		return different("object-class", "%s, the machine makes a %s", c.objects.allocs[v.Bits].Callee, made.Name)
	}
	p := pairing{text: v.Bits, addr: at}
	if known, ok := c.objects.byText[v.Bits]; ok && known.addr != at {
		return different("object", "one object of the text is two of the machine")
	}
	if known, ok := c.objects.byAddr[at]; ok && known.text != v.Bits {
		return different("object", "two objects of the text are one of the machine")
	}
	return opinion{pair: &p}
}

// pairing says that an object of the text is one of the machine.
type pairing struct {
	text, addr uint64
	event      *machine.Event
	alloc      *replay.Effect
	stores     []int // of the machine, by event, that have not been compared
	prints     []int // of the text, by effect
	checked    bool  // the operands of the allocation
}

// objects are the new objects of both sides.
type objects struct {
	calls  []*machine.Event
	at     map[uint64]*machine.Event // by tagged address
	allocs map[uint64]*replay.Effect // by number
	stores map[uint64][]int          // events that store into an object
	prints map[uint64][]int          // effects that store into an object
	byText map[uint64]*pairing
	byAddr map[uint64]*pairing
	pairs  []*pairing // that somebody else can see
}

func newObjects(tr *machine.Trace, out replay.Outcome) *objects {
	o := &objects{
		at: map[uint64]*machine.Event{}, allocs: map[uint64]*replay.Effect{}, stores: map[uint64][]int{}, prints: map[uint64][]int{},
		byText: map[uint64]*pairing{}, byAddr: map[uint64]*pairing{},
	}
	var starts []uint64
	for n := range tr.Events {
		switch e := &tr.Events[n]; e.Kind {
		case machine.Call:
			o.calls = append(o.calls, e)
		case machine.Alloc:
			o.at[e.Addr] = e
			at, _ := slices.BinarySearch(starts, e.Addr)
			starts = slices.Insert(starts, at, e.Addr)
		case machine.Store:
			if isNew(e.Addr) {
				// The last object that begins in front of the address. Stores into boxes, which
				// lie between the objects, are no events.
				if at, _ := slices.BinarySearchFunc(starts, e.Addr, func(tagged, addr uint64) int { return cmp.Compare(tagged-1, addr+1) }); at > 0 {
					o.stores[starts[at-1]] = append(o.stores[starts[at-1]], n)
				}
			}
		}
	}
	for n := range out.Effects {
		switch t := &out.Effects[n]; {
		case t.Kind == machine.Alloc:
			o.allocs[t.Base.Bits] = t
		case t.Kind == machine.Store && t.Base.Kind == replay.Fresh:
			o.prints[t.Base.Bits] = append(o.prints[t.Base.Bits], n)
		}
	}
	return o
}

// classOf is the class of an object of the text, -1 when the text does not print it.
func (o *objects) classOf(text uint64) int32 {
	if t := o.allocs[text]; t != nil {
		return t.Class
	}
	return -1
}

// join makes two objects one.
func (o *objects) join(p pairing) {
	if o.byText[p.text] != nil {
		return
	}
	p.event, p.alloc = o.at[p.addr], o.allocs[p.text]
	p.stores, p.prints = o.stores[p.addr], o.prints[p.text]
	o.byText[p.text], o.byAddr[p.addr] = &p, &p
	o.pairs = append(o.pairs, &p)
}

// observe compares the new objects that a call, or the function's caller, can see, in the
// state before event e1 of the machine and effect t1 of the text (R2). An object that is
// found in a slot is one of them.
func (c *comparer) observe(e1, t1 int) {
	for n := 0; n < len(c.objects.pairs); n++ {
		p := c.objects.pairs[n]
		if p.alloc == nil {
			continue
		}
		var stores, prints []int
		stores, p.stores = before(p.stores, e1)
		prints, p.prints = before(p.prints, t1)
		if !p.checked && int(p.event.AllocClass) == c.ct.Array && p.alloc.Val.Kind == replay.Int {
			c.interpolation(p, stores, prints)
			p.checked = true
			continue
		}
		if !p.checked {
			c.operands(p)
		}
		c.slots(p, stores, prints, !p.checked, t1)
		p.checked = true
	}
}

// escaped looks at the same objects where the machine has stopped in a check that the text
// does not print (R21). The text may have gone on, so a slot is wrong only if no store
// that the text makes there has the machine's last value.
func (c *comparer) escaped(s spot) {
	ended := c.out.Exit == machine.Returned || c.out.Exit == machine.Threw
	for n := 0; n < len(c.objects.pairs); n++ {
		p := c.objects.pairs[n]
		if p.alloc == nil {
			continue
		}
		if !p.checked {
			c.operands(p)
		}
		class, _ := c.img.Class(p.event.AllocClass)
		last := map[int64]int{}
		for _, n := range p.stores {
			last[int64(c.tr.Events[n].Addr-(p.addr-1))] = n
		}
		for _, off := range slices.Sorted(maps.Keys(last)) {
			e := &c.tr.Events[last[off]]
			w := c.inSlot(p, off, e)
			at := spot{effect: s.effect, line: p.alloc.At, pc: e.PC}
			best, printed := opinion{}, false
			for _, n := range p.prints {
				t := &c.out.Effects[n]
				if t.Offset+1 != off {
					continue
				}
				if o := c.value(t.Val, w); !printed || o.outcome < best.outcome {
					best, printed = o, true
					at.line = t.At
				}
			}
			switch {
			case printed:
				c.judge(best, at, "object-slot", "object-open")
			case c.continuesWide(last[off]):
				c.leave("object-open", "the rest of a wide store", at)
			case ended:
				c.unprinted(p, class, off, e, !p.checked, at)
			}
		}
	}
}

// inSlot is the word that a store of the machine writes into a new object.
func (c *comparer) inSlot(p *pairing, off int64, e *machine.Event) word {
	return word{
		bits: e.Value, width: e.Width, fp: e.FPValue, epoch: e.Epoch, tag: c.slotTag(p.event.AllocClass, off, e.Width),
		place: place{kind: storedAt, pc: e.PC}, hasPlace: true,
	}
}

// interpolation compares the parts of a string interpolation. Its array is the only one
// whose length the replay knows, as nobody prints it (R10). The printer writes literal
// parts that follow each other as one, which gives the same string.
func (c *comparer) interpolation(p *pairing, stores, prints []int) {
	type part struct {
		literal bool
		text    string
		value   replay.Value
		word    word
		at      spot
	}
	join := func(list []part) []part {
		var out []part
		for _, x := range list {
			switch last := len(out) - 1; {
			case x.literal && x.text == "":
			case x.literal && last >= 0 && out[last].literal:
				out[last].text += x.text
			default:
				out = append(out, x)
			}
		}
		return out
	}
	constant := func(at uint64) (string, bool) {
		o, _ := c.img.ObjectAt(at)
		return o.Str, o.IsStr
	}

	slot := c.core.ArrayLengthOff - c.core.ArrayTypeArgsOff
	made := make([]part, p.event.AllocLen)
	for n := range made {
		made[n].word = word{bits: c.img.Null(), width: 8, tag: Yes, epoch: p.event.Epoch} // until something is stored
	}
	for _, n := range stores {
		e := &c.tr.Events[n]
		if at := (int64(e.Addr-(p.addr-1)) - c.core.ArrayDataOff) / slot; e.Addr-(p.addr-1) >= uint64(c.core.ArrayDataOff) && at < int64(len(made)) {
			made[at].word = word{bits: e.Value, width: e.Width, tag: Yes, epoch: e.Epoch}
			made[at].at.pc = e.PC
		}
	}
	for n := range made {
		made[n].text, made[n].literal = constant(c.full(made[n].word))
	}
	printed := make([]part, len(prints))
	for i, n := range prints {
		v := c.out.Effects[n].Val
		printed[i] = part{value: v, at: c.spotOf(n, 0)}
		switch v.Kind {
		case replay.Str:
			printed[i].text, printed[i].literal = v.Str, true
		case replay.Ref:
			printed[i].text, printed[i].literal = constant(v.Bits)
		}
	}
	made, printed = join(made), join(printed)

	s := c.spotOf(c.effectOf(p), p.event.PC)
	if len(made) != len(printed) {
		if n := slices.IndexFunc(printed, func(x part) bool { return x.value.Kind == replay.Tainted }); n >= 0 {
			// If the machine has a constant string there, that has become one with its neighbours.
			c.leave("object-open", printed[n].value.Why, printed[n].at)
			return
		}
		c.judge(different("object-length", "%d parts, the machine makes a string of %d", len(printed), len(made)), s, "", "")
	}
	for n, x := range printed {
		s := x.at
		s.pc = made[n].at.pc
		switch {
		case !x.literal || !made[n].literal && x.value.Kind == replay.Ref:
			c.judge(c.value(x.value, made[n].word), s, "object-slot", "object-open")
		case !made[n].literal || x.text != made[n].text:
			c.judge(different("object-slot", "%q, the machine has %s", x.text, c.describeWord(made[n].word)), s, "", "")
		}
	}
}

// before splits an ordered list at a limit.
func before(list []int, limit int) (head, rest []int) {
	at, _ := slices.BinarySearch(list, limit)
	return list[:at], list[at:]
}

// operands compares what two objects of one class, or of a class that the text does not
// print, were allocated with.
func (c *comparer) operands(p *pairing) {
	s := spot{effect: c.effectOf(p), line: p.alloc.At, pc: p.event.PC}
	switch {
	case p.alloc.Class < 0:
		c.leave("object-open", "the class of "+p.alloc.Callee, s)
	case int(p.event.AllocClass) == c.ct.Closure:
		c.leave("object-open", "the function and the context of a closure", s)
	}
	switch length := p.alloc.Val; {
	case length.Kind == replay.Tainted:
		c.leave("object-open", "the length of "+p.alloc.Callee, s)
	case length.Kind == replay.Int && p.event.AllocLen >= 0 && int64(length.Bits) != p.event.AllocLen:
		c.judge(different("object-length", "%d, the machine makes one of %d", int64(length.Bits), p.event.AllocLen), s, "", "")
	}
	made, _ := c.img.Class(p.event.AllocClass)
	at := int64(made.TypeArgs)
	if int(p.event.AllocClass) == c.ct.Array {
		at = c.core.ArrayTypeArgsOff
	}
	if at > 0 {
		slot := int(c.core.ArrayLengthOff - c.core.ArrayTypeArgsOff)
		if w := c.m.Load(p.addr-1+uint64(at), slot, p.event.Epoch, mem.Machine); w != cut(c.img.Null(), slot) {
			c.leave("object-open", "the type arguments of "+p.alloc.Callee, s)
		}
	}
}

func (c *comparer) effectOf(p *pairing) int {
	for n := range c.out.Effects {
		if &c.out.Effects[n] == p.alloc {
			return n
		}
	}
	return 0
}

// slots compares what both sides have stored into an object since the last time, or, the
// first time, since the allocation. Only the last store to a slot can be seen. seen is the
// effect that sees it.
func (c *comparer) slots(p *pairing, stores, prints []int, first bool, seen int) {
	machineHas, textHas, wide := map[int64]*machine.Event{}, map[int64]int{}, map[int64]bool{}
	var offs []int64
	for _, n := range stores {
		e := &c.tr.Events[n]
		off := int64(e.Addr - (p.addr - 1))
		if machineHas[off] == nil {
			offs = append(offs, off)
		}
		machineHas[off] = e
		wide[off] = c.continuesWide(n)
	}
	for _, n := range prints {
		off := c.out.Effects[n].Offset + 1
		if _, seen := textHas[off]; !seen && machineHas[off] == nil {
			offs = append(offs, off)
		}
		textHas[off] = n
	}
	slices.Sort(offs)
	class, _ := c.img.Class(p.event.AllocClass)
	for _, off := range offs {
		e := machineHas[off]
		n, printed := textHas[off]
		if !printed && wide[off] {
			c.leave("object-open", "the rest of a wide store", spot{effect: seen, line: p.alloc.At, pc: e.PC})
			continue
		}
		if !printed {
			// If a branch of the text has left the store out, that branch lies in front of
			// what sees the object, not of the allocation.
			c.unprinted(p, class, off, e, first, spot{effect: seen, line: p.alloc.At, pc: e.PC})
			continue
		}
		t := &c.out.Effects[n]
		w := word{width: 8, epoch: p.event.Epoch}
		s := c.spotOf(n, p.event.PC)
		if e != nil {
			w, s.pc = c.inSlot(p, off, e), e.PC
		} else {
			// Nothing but the allocation has written there, as far as the trace says.
			if t.Val.Kind != replay.Double && c.small && !class.Unboxed[int(off)] {
				w.width = 4
			}
			w.fp = t.Val.Kind == replay.Double
			w.bits = c.m.Load(p.addr-1+uint64(off), w.width, w.epoch, mem.Machine)
			w.tag = c.slotTag(p.event.AllocClass, off, w.width)
		}
		c.judge(c.value(t.Val, w), s, "object-slot", "object-open")
	}
}

// unprinted judges a store of the machine into a new object that the text does not have.
func (c *comparer) unprinted(p *pairing, class facts.Class, off int64, e *machine.Event, first bool, s spot) {
	null := c.is(word{bits: e.Value, width: e.Width, tag: Yes}, c.img.Null())
	array := int(p.event.AllocClass) == c.ct.Array
	switch {
	case first && !e.FPValue && null && !array, first && null && off >= c.core.ArrayDataOff:
		// Every slot starts as null.
	case first && e.Value == 0 && c.slotTag(p.event.AllocClass, off, e.Width) == No && class.SizeBytes == 0:
		// An element of a typed list starts as zero.
	case class.TypeArgs > 0 && off == int64(class.TypeArgs), array && off < c.core.ArrayDataOff,
		int(p.event.AllocClass) == c.ct.Closure, int(p.event.AllocClass) == c.ct.Context && off < c.contextStart():
		c.leave("object-open", "an operand of "+p.alloc.Callee, s)
	default:
		c.judge(different("object-slot", "the text does not store %#x at %d of %s", e.Value, off-1, p.alloc.Callee), s, "", "")
	}
}

// contextStart is where the variables of a Context begin.
func (c *comparer) contextStart() int64 {
	l, _ := sdk.ContextObjectLayout(c.img.Version, c.img.Compressed)
	return l.HeaderSize
}
