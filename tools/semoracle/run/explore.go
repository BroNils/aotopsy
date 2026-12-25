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
// `<=`. With integers two below as well, an index that has to be less than something is an
// odd number in one of two vectors, which shows that it is no Smi.
type goal struct {
	pc             uint64    // of a condition of the code, or
	asked          text.Expr // one of the text, see text.Conditions
	outcome, block bool
	held           bool   // of an outcome
	via            uint64 // of an outcome that is wanted for one way into the block, see machine.Ways
	// odd is a place outside memory that is wanted to hold an odd number, which shows that it
	// is no Smi. Without that the judge does not know how to read any other number there. It
	// is no point of coverage.
	odd   mem.Loc
	order int // of the operands: left minus right, see orderOf
	// way tells apart the runs in which operands get an order. That a comparison is wrong
	// for equal ones shows only in a run whose result depends on it.
	way uint64
}

// anyWay is the same outcome, whichever way the code has come.
func (g goal) anyWay() goal {
	g.via = 0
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
		if apart := uint64(l) - uint64(r); apart+2 <= 3 {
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
	var out []proposal
	for _, d := range slices.Concat(ofCode(tr), in.ofText(tr, answers)) {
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
				out = append(out, proposal{goal: flip, from: v, object: object, class: in.plain})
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
	for n, s := range tr.Sources {
		if !in.isGiven(s.At) || s.Word&1 == 1 || in.formOf(u, n) != anyNumber {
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

// object is the tagged address that an operand x of d can be, 0 for a number. A comparison of
// 4 bytes is one of compressed words, in which an odd one is a pointer, unless the vector has
// put a number there.
func (in *inputs) object(u use, d machine.Decision, x machine.Operand) uint64 {
	bits := x.Bits
	if x.From != 0 && x.From&(x.From-1) == 0 {
		s := u.tr.Sources[index(x.From)]
		if in.isMintValue(u, s.At) || s.At.Kind != mem.MemSlot && uint32(s.Word) == uint32(bits) && !in.isObject(s.Word) {
			return 0
		}
	}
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
	full := in.object(u, d, other)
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
	for _, apart := range []int64{0, 1, -1, -2} {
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
			if in.fits(f, w, s.At.Width) && !(u.limits>>n&1 == 1 && f == smi && signed(w, max(s.At.Width, 4)) < 0) {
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
