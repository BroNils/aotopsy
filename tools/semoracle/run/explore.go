//go:build semoracle

package run

import (
	"maps"
	"math"
	"slices"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
	"aotopsy/tools/semoracle/text"
)

// goal is something that a run can do at a condition: have an outcome, or compare operands
// that are equal, one apart or, of doubles, unordered; or it is a block that a jump through
// a table can lead to. Outcomes and blocks are points of coverage. The others tell `<` from
// `<=`.
type goal struct {
	pc             uint64    // of a condition of the code, or
	asked          text.Expr // one of the text, see text.Conditions
	outcome, block bool
	held           bool   // of an outcome
	via            uint64 // of an outcome that is wanted for one way into the block, see machine.Ways
	// odd is a place outside memory that is wanted to hold an odd number, which shows that it
	// is no Smi. Without that the judge does not know how to read any other number there. It
	// is no point of coverage.
	odd mem.Loc
	// negative says that what an unsigned comparison checks is negative as a number with sign,
	// see checked. That is a point of coverage of its own: the text may have lost that the
	// comparison is unsigned. With the order -1 or farthest it is one certain such number, which
	// is no point. Of a comparison of doubles it is the point of signOf.
	negative bool
	// objects says that two different objects are compared, which `==` in the text can call
	// equal. It is no point of coverage.
	objects bool
	// number is a class that the number at place is wanted to be of, together with that at other
	// if there is one. It is no point of coverage. See numbers.go.
	number       numberClass
	place, other home
	order        int // of the operands: left minus right, see orderOf
	// way tells apart the runs in which operands get an order. That a comparison is wrong
	// for equal ones shows only in a run whose result depends on it.
	way uint64
}

// anyWay is the same outcome, whichever way the code has come.
func (g goal) anyWay() goal {
	g.via = 0
	return g
}

// inAnyWay is the same goal, whichever way the run goes.
func (g goal) inAnyWay() goal {
	g.way = 0
	return g
}

// wayOf is the way that a run has gone: the blocks that it has executed, and which of null
// and the bools it has returned.
func (in *inputs) wayOf(tr *machine.Trace) uint64 {
	way := uint64(1)
	for _, va := range slices.Sorted(maps.Keys(tr.Blocks)) {
		way = hash(way, va)
	}
	if tr.X0 == mem.Null || in.isBool(tr.X0) {
		way = hash(way, uint64(uint32(tr.X0)))
	}
	return way
}

const unordered = 2 // of doubles

// orderOf is the order of the operands of d, and whether it is one that a goal can have.
func orderOf(d machine.Decision) (int, bool) {
	switch d.Kind {
	case machine.Integers:
		l, r := signed(d.Left.Bits, d.Width), signed(d.Right.Bits, d.Width)
		if apart := uint64(l) - uint64(r); apart+1 <= 2 {
			return int(int64(apart)), true
		}
	case machine.Doubles:
		l, r := math.Float64frombits(d.Left.Bits), math.Float64frombits(d.Right.Bits)
		switch {
		case l < r:
			return -1, true
		case l > r:
			return 1, true
		case l == r:
			return 0, true
		}
		return unordered, true
	}
	return 0, false
}

const farthest = -2 // about as small as the width allows

// checked is the operand of an unsigned comparison that is asked whether it lies below the
// other one: the index in the check of an index, and not the length, which is never negative.
// Code asks `index >= length` or `length <= index`, and `length <= 3` or `count > 63` for a
// constant. isLeft says which side it is. ok is false if nothing from outside has a part in
// it, or nothing that can be negative. A class id less the first one of a range is negative
// for the classes in front of the range, if there is one.
func (in *inputs) checked(u use, d machine.Decision) (x machine.Operand, isLeft, ok bool) {
	if d.Kind != machine.Integers || !d.Unsigned {
		return x, false, false
	}
	x, isLeft = d.Left, true
	if d.Above && d.Right.From != 0 {
		x, isLeft = d.Right, false
	}
	for n, s := range u.tr.Sources {
		switch isInMemory := s.At.Kind == mem.MemSlot; {
		case x.From>>n&1 == 0 || s.FP:
		case in.holdsClass(s.At):
			_, inFront := in.classInFront(u, d, latentObject(s.At.Addr))
			ok = ok || inFront
		case isInMemory && in.isTagged(s.At) && (!isDirect(s, x, d.Width) || d.Above && isLeft):
			// A Smi in memory can be a length. It is an index if it is compared as it is, with
			// something that is no constant.
		default:
			ok = true
		}
	}
	return x, isLeft, ok
}

// classInFront is a class for an object with which d checks a small negative number, if d
// asks whether the class of the object is one of a range.
func (in *inputs) classInFront(u use, d machine.Decision, object uint64) (int32, bool) {
	const far = 32
	if d.Right.From != 0 {
		return 0, false
	}
	now, declared := in.classOf(u.v, object), in.declared(u.v, u.tr, object)
	for k := int64(1); k <= far; k++ {
		if class, ok := in.classAt(now, d, -k-signed(d.Right.Bits, d.Width)); ok && (declared == 0 || in.img.IsSubclass(class, declared)) {
			return class, true
		}
	}
	return 0, false
}

// isDirect reports whether an operand is a source, with or without its tag bit.
func isDirect(s machine.Source, x machine.Operand, width int) bool {
	now, word := signed(x.Bits, width), signed(s.Word, max(s.At.Width, 4))
	return now == word || now == word>>1
}

// heldForNegative is the outcome of d for a negative number in the operand checked.
func heldForNegative(d machine.Decision, isLeft bool) bool {
	unused := 64 - 8*d.Width
	l, r := d.Left.Bits<<unused, d.Right.Bits<<unused
	leftIsMore := l > r || l == r && !d.Above
	return (leftIsMore == d.Held) == isLeft
}

// negatives are the goals that d reaches if it has a negative number in the operand checked,
// and the point that there is for that.
func (in *inputs) negatives(u use, d machine.Decision) (point goal, reached []goal, ok bool) {
	x, isLeft, ok := in.checked(u, d)
	if !ok {
		return goal{}, nil, false
	}
	point = goal{pc: d.PC, negative: true, held: heldForNegative(d, isLeft)}
	switch v := signed(x.Bits, d.Width); {
	case v == -1:
		reached = []goal{point, point.ordered(-1)}
	case v < math.MinInt64>>(64-8*d.Width)/4:
		reached = []goal{point, point.ordered(farthest)}
	case v < 0:
		reached = []goal{point}
	}
	return point, reached, true
}

// signOf is the question whether the text has the sign of an integer that the code only
// compares as a double: source n, on one side of a comparison.
type signOf struct {
	point goal // of which held says that it is the left side
	n     int
	words []uint64 // for the source, with which the side can be negative
	// reached says that the side is negative, and at least as large as the other one. For a
	// smaller number it can make no difference that the sign is lost.
	reached bool
}

// signsAsDoubles are those questions about d. There is none about a side that is no integer, or
// is made of several, nor if no integer is as large as the other side.
func (in *inputs) signsAsDoubles(u use, d machine.Decision) []signOf {
	if d.Kind != machine.Doubles {
		return nil
	}
	var out []signOf
	for _, isLeft := range []bool{true, false} {
		x, other := d.Left, math.Abs(math.Float64frombits(d.Right.Bits))
		if !isLeft {
			x, other = d.Right, math.Abs(math.Float64frombits(d.Left.Bits))
		}
		if x.From == 0 || x.From&(x.From-1) != 0 {
			continue
		}
		n, value := index(x.From), math.Float64frombits(x.Bits)
		s, f := u.tr.Sources[n], in.formOf(u, n)
		if s.FP || f != anyNumber && f != smi || in.lengths[lengthLoadOf(s)] == isLength {
			continue
		}
		// The first one stays large if its upper half gets lost, or if it is squared. The second
		// one is a compressed Smi.
		for _, w := range []int64{-1<<61 + 1<<31, -1 << 29} {
			largest := math.Abs(float64(w))
			if f == smi {
				largest /= 2
			}
			sign := signOf{point: goal{pc: d.PC, negative: true, held: isLeft}, n: n, reached: value < 0 && -value >= other}
			for _, word := range []uint64{uint64(w), uint64(-w)} {
				if s.At.Kind == mem.MemSlot && s.At.Width < 8 {
					word &= 1<<(8*s.At.Width) - 1
				}
				if in.fits(f, word, s.At.Width) {
					sign.words = append(sign.words, word)
				}
			}
			if len(sign.words) > 0 {
				if other <= largest {
					out = append(out, sign)
				}
				break
			}
		}
	}
	return out
}

// isWord reports whether an operand of width bytes is the word s as it is.
func (in *inputs) isWord(s machine.Source, x machine.Operand, width int) bool {
	unused := 64 - 8*width
	return !s.FP && x.Bits<<unused == in.full(s)<<unused
}

// pair are the sources that d asks whether they are the same object, two of them or one and a
// constant String. ok is false if one is a number for all that is known, or if d asks something
// else. The text says of no other constant what it is. reached says that they are two objects.
func (in *inputs) pair(tr *machine.Trace, d machine.Decision) (sources []machine.Source, reached, ok bool) {
	if d.Kind != machine.Integers || !d.Equality || d.Left.From == d.Right.From {
		return nil, false, false
	}
	reached = true
	for _, x := range []machine.Operand{d.Left, d.Right} {
		if x.From == 0 {
			if o, _ := in.img.ObjectAt(in.object(d, x.Bits)); !o.IsStr {
				return nil, false, false
			}
			continue
		}
		s := tr.Sources[index(x.From)]
		isNumber := in.numbers[homeOf(s)] || in.lengths[lengthLoadOf(s)] == isLength
		if x.From&(x.From-1) != 0 || !in.isWord(s, x, d.Width) || isNumber || isHeader(s.At) || !in.isGiven(s.At) && !(s.At.Kind == mem.MemSlot && in.isTagged(s.At)) {
			return nil, false, false
		}
		w := in.full(s)
		reached = reached && in.isObject(w) && w != in.img.Null() && !in.isBool(w)
		sources = append(sources, s)
	}
	unused := 64 - 8*d.Width
	return sources, reached && d.Left.Bits<<unused != d.Right.Bits<<unused, true
}

// proposePair makes objects of what d compares.
func (in *inputs) proposePair(v *vector, tr *machine.Trace, d machine.Decision) []proposal {
	sources, reached, ok := in.pair(tr, d)
	if !ok || reached {
		return nil
	}
	v = v.clone()
	p := proposal{goal: goal{pc: d.PC, objects: true}, from: v}
	for n, s := range sources {
		h, a := homeOf(s), in.pointerAt(v, s.At, chosen)
		v.objects, in.paired[h] = append(v.objects, h), true
		if s.At.Kind == mem.MemSlot && s.At.Width < 8 {
			a.word &= 1<<(8*s.At.Width) - 1
		}
		if p.at, p.word = a.at, a.word; n < len(sources)-1 {
			in.assign(v, a)
		}
	}
	return []proposal{p}
}

func (g goal) ordered(order int) goal {
	g.order = order
	return g
}

// proposal is a change of a vector that may lead to a goal.
type proposal struct {
	goal
	from   *vector
	at     mem.Loc
	word   uint64
	object uint64 // that gets a class, instead of a location that gets a word
	class  int32
	// isLast says that the vector lacks nothing else for the goal. Others have to change two
	// words for it, and would use up its tries.
	isLast bool
}

func (in *inputs) apply(p proposal) *vector {
	v := p.from.clone()
	if p.object != 0 {
		v.classes[p.object] = p.class
		if p.class == int32(in.ct.Mint) {
			at := mem.Loc{Kind: mem.MemSlot, Addr: p.object - 1 + uint64(in.core.MintValueOff), Width: 8}
			in.assign(v, assignment{at: at, trust: chosen, word: in.boundary(inMint, 8, hashOf(v.seed, at), false)})
		}
		return v
	}
	in.assign(v, assignment{at: p.at, trust: chosen, word: p.word})
	return v
}

// proposals are the changes of v that can give one of its decisions another outcome, or
// other operands. Which operation lies between a source and an operand is not known. It is
// a difference to a constant, a shift by the tag bit, or nothing in nearly all code, so
// these are tried, and the run shows what has become of it.
func (in *inputs) proposals(v *vector, tr *machine.Trace, answers []replay.Answer) []proposal {
	u := in.uses(v, tr)
	decisions := in.allDecisions(tr, answers)
	out := in.proposeNumbers(u, v, decisions)
	for _, d := range decisions {
		at := d.goal
		flip := goal{pc: at.pc, asked: at.asked, outcome: true, held: !d.Held, via: d.Via}
		for n, s := range tr.Sources {
			add := func(g goal, words ...uint64) {
				for _, w := range words {
					if s.At.Kind == mem.MemSlot && s.At.Width < 8 {
						w &= 1<<(8*s.At.Width) - 1
					}
					if w != s.Word {
						out = append(out, proposal{goal: g, from: v, at: s.At, word: w})
					}
				}
			}
			inLeft, inRight := d.Left.From>>n&1 == 1, d.Right.From>>n&1 == 1
			switch {
			case !inLeft && !inRight:
			case in.holdsClass(s.At):
				object := latentObject(s.At.Addr)
				for _, distance := range []int64{0, 1, -1} {
					if class, ok := in.classAt(in.classOf(v, object), d.Decision, distance); ok {
						g := at
						g.order = int(distance)
						out = append(out, proposal{goal: g, from: v, object: object, class: class}, proposal{goal: flip, from: v, object: object, class: class})
					}
				}
				if class := in.ordinary(v, tr, object); class > 0 {
					out = append(out, proposal{goal: flip, from: v, object: object, class: class})
				}
			case d.Kind == machine.Table:
				// The first entry is that of index 0, and behind the code's own checks the index
				// is the number that the code has.
				jump, _ := in.code.At(d.PC)
				for index, target := range jump.Next {
					w := uint64(index)
					if in.formOf(u, n) == smi {
						w <<= 1
					}
					add(goal{pc: target, block: true}, w)
				}
			case d.Kind == machine.Bits:
				before := len(out)
				add(flip, in.flipped(u, v, n, d.Decision)...)
				if in.computed[tagTest{d.PC, s.At}] && in.otherIsObject(tr, d.Decision) {
					for i := range out[before:] {
						out[before+i].isLast = true
					}
				}
			case d.Kind == machine.Doubles && s.FP:
				in.proposeDoubles(d.Decision, s, at, flip, inLeft, add)
			case d.Kind == machine.Doubles && inLeft != inRight:
				// An integer that has been converted, which can be the other side.
				other := math.Float64frombits(d.Right.Bits)
				if inRight {
					other = math.Float64frombits(d.Left.Bits)
				}
				v := int64(other)
				if f := in.formOf(u, n); float64(v) == other && (f == anyNumber || f == smi) {
					if w, ok := in.wordOf(v, f, s.At); ok {
						add(at, w)
						add(flip, w)
					}
				}
			case d.Kind == machine.Integers && inLeft && inRight:
				// The code asks whether the word has 32 bits, or fits a Smi.
				if in.formOf(u, n) == anyNumber {
					add(flip, 5, 1<<40+5, 1<<63+5)
				}
			case d.Kind == machine.Integers:
				in.proposeIntegers(u, v, n, d.Decision, at, flip, inLeft, add)
			}
		}
	}
	for _, d := range tr.Decisions {
		out = append(out, in.proposeNegatives(u, v, d)...)
		out = append(out, in.proposePair(v, tr, d)...)
		for _, sign := range in.signsAsDoubles(u, d) {
			for _, w := range sign.words {
				out = append(out, proposal{goal: sign.point, from: v, at: tr.Sources[sign.n].At, word: w})
			}
		}
	}
	for n, s := range tr.Sources {
		// If the code has thrown for the number, it does so for its neighbours, and that shows
		// nothing about them.
		if !in.isGiven(s.At) || s.Word&1 == 1 || in.formOf(u, n) != anyNumber || tr.Exit != machine.Returned {
			continue
		}
		for _, w := range []uint64{s.Word + 1, s.Word - 1} { // one of them can be beyond a limit
			if in.fits(anyNumber, w, 8) && !(u.limits>>n&1 == 1 && int64(w) < 0) {
				out = append(out, proposal{goal: goal{odd: s.At}, from: v, at: s.At, word: w})
			}
		}
	}
	return out
}

// proposeNegatives looks for words that make negative what the unsigned comparison d checks.
func (in *inputs) proposeNegatives(u use, v *vector, d machine.Decision) []proposal {
	x, _, _ := in.checked(u, d)
	point, _, ok := in.negatives(u, d)
	if !ok {
		return nil
	}
	var out []proposal
	now := signed(x.Bits, d.Width)
	least := int64(math.MinInt64) >> (64 - 8*d.Width)
	for n, s := range u.tr.Sources {
		f := in.formOf(u, n)
		if x.From>>n&1 == 1 && in.holdsClass(s.At) {
			object := latentObject(s.At.Addr)
			if class, ok := in.classInFront(u, d, object); ok {
				out = append(out, proposal{goal: point, from: v, object: object, class: class})
			}
			continue
		}
		isSmiInMemory := s.At.Kind == mem.MemSlot && in.isTagged(s.At)
		if x.From>>n&1 == 0 || f != anyNumber && f != smi || isSmiInMemory && !isDirect(s, x, d.Width) {
			continue
		}
		for _, target := range []struct {
			order int
			value int64
		}{{-1, -1}, {-1, -2}, {farthest, least + 1}, {farthest, least / 2}, {farthest, least/2 + 2}} {
			// The operand is the word plus something, half of it, or twice the word.
			delta := uint64(target.value) - uint64(now)
			for _, w := range []uint64{s.Word + delta, s.Word + 2*delta, s.Word + uint64(int64(delta)>>1)} {
				if f == smi && s.At.Kind != mem.MemSlot && in.img.Compressed {
					w = uint64(signed(w, 4))
				}
				if s.At.Kind == mem.MemSlot && s.At.Width < 8 {
					w &= 1<<(8*s.At.Width) - 1
				}
				if w != s.Word && in.fits(f, w, s.At.Width) {
					out = append(out, proposal{goal: point.ordered(target.order), from: v, at: s.At, word: w})
				}
			}
		}
	}
	return out
}

// otherIsObject reports whether the words that a test of several tags takes as they are are
// all objects.
func (in *inputs) otherIsObject(tr *machine.Trace, d machine.Decision) bool {
	tests := in.testsTags(tr, d)
	for n, s := range tr.Sources {
		if tests>>n&1 == 1 && !in.computed[tagTest{d.PC, s.At}] && s.Word&1 == 0 {
			return false
		}
	}
	return tests != 0
}

// isGiven reports whether a place holds an argument or what a call has returned.
func (in *inputs) isGiven(at mem.Loc) bool {
	return at.Kind == mem.CallResult || in.places[at] != nil
}

// decision is one of the code, or an answer of the text that is written like one, with the
// condition that it is about.
type decision struct {
	machine.Decision
	goal goal
}

func (in *inputs) allDecisions(tr *machine.Trace, answers []replay.Answer) []decision {
	return slices.Concat(ofCode(tr), in.ofText(tr, answers))
}

func ofCode(tr *machine.Trace) []decision {
	var out []decision
	for _, d := range tr.Decisions {
		out = append(out, decision{d, goal{pc: d.PC}})
	}
	return out
}

// ofText are the answers of the text. An operand comes from the sources that hold it, as a
// word or as a Smi. If none does, it has been computed, and any number can have a part in it.
func (in *inputs) ofText(tr *machine.Trace, answers []replay.Answer) []decision {
	from := func(kind machine.Comparison, bits uint64) (mask uint64) {
		for n, s := range tr.Sources {
			switch {
			case s.FP != (kind == machine.Doubles) || isHeader(s.At):
			case s.Word == bits, kind == machine.Integers && (in.full(s) == bits || uint64(signed(s.Word, max(s.At.Width, 4))>>1) == bits):
				mask |= 1 << n
			}
		}
		return mask
	}
	out := asDecisions(answers)
	for i := range out {
		d := &out[i]
		if d.Kind == machine.Other {
			continue
		}
		d.Left.From = from(d.Kind, d.Left.Bits)
		d.Right.From = from(d.Kind, d.Right.Bits) &^ d.Left.From
		if d.Left.From|d.Right.From == 0 {
			for n, s := range tr.Sources {
				if s.FP == (d.Kind == machine.Doubles) && (s.FP || s.Number) {
					d.Left.From |= 1 << n
				}
			}
		}
	}
	return out
}

func asDecisions(answers []replay.Answer) []decision {
	var out []decision
	for _, a := range answers {
		out = append(out, decision{machine.Decision{
			Outcome: machine.Outcome{Held: a.Held}, Kind: a.Kind, Width: 8,
			Left: machine.Operand{Bits: a.Left}, Right: machine.Operand{Bits: a.Right},
		}, goal{asked: a.X}})
	}
	return out
}

// flipped are words for source n with which a test of bits can go the other way.
func (in *inputs) flipped(u use, v *vector, n int, d machine.Decision) []uint64 {
	s := u.tr.Sources[n]
	mask := d.Right.Bits
	switch {
	case mask == tagMask && in.testsTags(u.tr, d)>>n&1 == 1:
		small := hashOf(v.seed, s.At) % 64
		switch areObjects, isComputed := d.Left.Bits&1 == 1, in.computed[tagTest{d.PC, s.At}]; {
		case isComputed && areObjects:
			return []uint64{small}
		case isComputed:
			return []uint64{in.boundary(inMint, 8, hashOf(v.seed, s.At), false)} // the code has to box it
		case areObjects:
			return []uint64{small << 1}
		case s.Word&1 == 1:
			return nil // it is the other word that is no object
		}
		return []uint64{in.pointerAt(v, s.At, chosen).word}
	case mask == tagMask && u.tested>>n&1 == 1 && in.isTagged(s.At):
		if s.Word&1 == 1 {
			return []uint64{hashOf(v.seed, s.At) % 64 << 1}
		}
		return []uint64{in.pointerAt(v, s.At, chosen).word}
	case u.bools>>n&1 == 1:
		return []uint64{in.otherBool(s.Word)}
	case s.Address:
		return nil
	case isHeader(s.At): // the bits of the garbage collector
		return []uint64{s.Word &^ mask, s.Word | mask, s.Word ^ 0xff}
	}
	var out []uint64
	f := in.formOf(u, n)
	low := mask & -mask
	for _, w := range []uint64{s.Word ^ low, s.Word ^ low<<1, s.Word &^ mask, s.Word &^ (mask << 1), s.Word | mask} {
		if f != noNumber && in.fits(f, w, s.At.Width) {
			out = append(out, w)
		}
	}
	return out
}

func (in *inputs) otherBool(w uint64) uint64 {
	return in.img.Bool(uint32(w) != uint32(in.img.Bool(true)))
}

// object is the tagged address that an operand of d can be, 0 for a number. A comparison of
// 4 bytes is one of compressed words, in which an odd one is a pointer.
func (in *inputs) object(d machine.Decision, bits uint64) uint64 {
	switch {
	case bits&1 == 0:
		return 0
	case d.Width == 4 && in.img.Compressed:
		return bits | mem.HeapBase
	case bits >= mem.HeapBase && bits < mem.HeapBase+1<<32:
		return bits
	}
	return 0
}

// proposeIntegers looks for words with which the source s of d makes the operands equal, or
// one apart in either direction.
func (in *inputs) proposeIntegers(u use, v *vector, n int, d machine.Decision, at, flip goal, inLeft bool, add func(goal, ...uint64)) {
	s := u.tr.Sources[n]
	mine, other := d.Left, d.Right
	if !inLeft {
		mine, other = other, mine
	}
	// Null, a bool or another object is the same or it is not.
	full := in.object(d, other.Bits)
	if _, isConstant := in.img.ObjectAt(full); isConstant || latentObject(full) != 0 && s.Word&1 == 1 {
		if d.Left.Bits != d.Right.Bits {
			add(flip, full)
			return
		}
		if in.isBool(full) {
			add(flip, in.otherBool(full))
			return
		}
		add(flip, in.pointerAt(v, s.At, chosen).word, hashOf(v.seed, s.At)%64<<1)
		return
	}
	if u.bools>>n&1 == 1 {
		return
	}
	f := in.formOf(u, n)
	if f == noNumber && s.Address {
		return // a pointer against a number, for which there is a test of the tag as well
	}
	distance := signed(other.Bits, d.Width) - signed(mine.Bits, d.Width)
	// Whether the operand is the word, or the word without or with a tag bit, can show.
	now, word := signed(mine.Bits, d.Width), signed(s.Word, max(s.At.Width, 4))
	if s.At.Kind != mem.MemSlot && f != smi {
		word = signed(s.Word, d.Width)
	}
	same, untagged, tagged := now == word, now == word>>1, now == word<<1
	if !same && !untagged && !tagged {
		same, untagged = true, true
	}
	if w := -s.Word; s.At.Kind != mem.MemSlot && other.Bits == 0 && other.From == 0 && in.fits(f, w, 8) {
		add(flip, w) // a remainder has the sign of the number that is divided
	}
	for _, apart := range []int64{0, 1, -1} {
		g := at
		g.order = int(apart)
		delta := distance + apart
		if !inLeft {
			delta = distance - apart
		}
		var words []uint64
		if same {
			words = append(words, s.Word+uint64(delta))
		}
		if untagged {
			words = append(words, s.Word+uint64(2*delta))
		}
		if tagged {
			// Numbers that are one apart have Smis that are two apart.
			words = append(words, s.Word+uint64((distance+2*(delta-distance))/2))
		}
		for _, w := range words {
			if s.At.Kind != mem.MemSlot && in.img.Compressed && f == smi {
				w = uint64(signed(w, 4))
			}
			isLimit := u.limits>>n&1 == 1 || in.lengths[lengthLoadOf(s)] == isLength
			if in.fits(f, w, s.At.Width) && !(isLimit && f == smi && signed(w, max(s.At.Width, 4)) < 0) {
				add(g, w)
				add(flip, w)
			}
		}
	}
}

// proposeDoubles does the same for doubles: equal, less, greater, and not ordered.
func (in *inputs) proposeDoubles(d machine.Decision, s machine.Source, at, flip goal, inLeft bool, add func(goal, ...uint64)) {
	mine, other := math.Float64frombits(d.Left.Bits), math.Float64frombits(d.Right.Bits)
	if !inLeft {
		mine, other = other, mine
	}
	if math.IsNaN(other) || s.At.Kind == mem.MemSlot && s.At.Width != 8 {
		return
	}
	word := math.Float64frombits(s.Word)
	for order, target := range []float64{other, math.Nextafter(other, math.Inf(1)), math.NaN(), math.Nextafter(other, math.Inf(-1))} {
		switch {
		case order == 3:
			order = -1
			fallthrough
		case order == 1:
			if !inLeft {
				order = -order
			}
		}
		words := []uint64{math.Float64bits(target)}
		if moved := word + (target - mine); mine != word && !math.IsNaN(moved) {
			words = append(words, math.Float64bits(moved))
		}
		if scaled := word * (target / mine); mine != word && !math.IsNaN(scaled) && !math.IsInf(scaled, 0) {
			words = append(words, math.Float64bits(scaled))
		}
		at.order = order
		add(at, words...)
		add(flip, words[0])
	}
}
