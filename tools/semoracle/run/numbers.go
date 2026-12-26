//go:build semoracle

package run

import (
	"math"
	"slices"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
)

// numberClass is a kind of number in which operators differ that agree for nearly all others:
// `>>` and `>>>`, `%` and remainder, `==` and identical. A text that has the wrong one of them
// leaves no trace of that in the run, so every number is tried, whatever is done with it.
type numberClass uint8

const (
	zero numberClass = iota + 1
	negativeZero
	negative // and with a remainder and a fraction, see isOf
	tooWide  // for 32 bits
	least    // that the place can hold, for a double that is minus infinity
	most
	notANumber
	infinite
	together // with another number, one of the pairs below, of which goal.order says which
)

var (
	classesOfIntegers = []numberClass{zero, negative, tooWide, least, most}
	classesOfDoubles  = []numberClass{zero, negativeZero, negative, least, notANumber, infinite}
)

// remainders is a multiple of all numbers up to 16 and of 1000, that is of nearly everything
// that a program divides by. A number that is one less than a multiple of it has a remainder for
// each of them.
const remainders = 720720 * 1000

// lowerHalf is that of the numbers whose upper half matters. No other word has the same one: the
// replay takes two words that differ in the upper half only for compressed ones.
const lowerHalf = 0x12345677

// numberPair are two numbers in which something shows only if they come together. With isOrdered
// it matters which operand has which.
type numberPair[T int64 | float64] struct {
	first, second T
	isOrdered     bool
}

var (
	pairsOfDoubles = []numberPair[float64]{
		{first: math.NaN(), second: math.NaN()},
		{first: 0, second: math.Copysign(0, -1)},
		{first: math.Inf(1), second: math.Inf(1)}, // the difference is NaN
		{first: 1.5, second: 1.5},                 // the difference is 0.0, whichever way round
		{first: 0, second: math.Inf(1)},           // the product is NaN
	}
	pairsOfIntegers = []numberPair[int64]{
		{first: math.MaxInt64, second: -2}, // the difference wraps, whichever way round
		{first: math.MaxInt64, second: 1},  // the sum wraps
		{first: -1, second: -2},
		{first: -1, second: 0, isOrdered: true},          // the sum has a remainder
		{first: -1<<30 + 5, second: 33, isOrdered: true}, // shifted by 1 this is another number
	}
	// pairsAsDoubles are for integers that have been converted: they are the same double.
	pairsAsDoubles = []numberPair[int64]{{first: 1<<53 + lowerHalf + 1, second: 1<<53 + lowerHalf + 2}}
)

// placeOf is where a number comes from in every vector: a home, but the elements of a list that
// one instruction loads are the same place, and so is what one call returns in every turn of a loop.
func placeOf(tr *machine.Trace, s machine.Source) home {
	h := homeOf(s)
	h.load.off = 0
	if s.At.Kind != mem.CallResult {
		return h
	}
	n := s.At.N % machine.SecondResult
	h.at.N -= n
	for _, e := range tr.Events {
		if e.Kind != machine.Call {
			continue
		}
		if n--; n < 0 {
			h.load.pc = e.PC
			break
		}
	}
	return h
}

// numberForm is formOf, but a parameter that the text declares as an integer is one also if the
// code only copies it, or a part of it.
func (in *inputs) numberForm(u use, n int) form {
	f, s := in.formOf(u, n), u.tr.Sources[n]
	switch {
	case f != noNumber || !in.integers[s.At] || s.Address || u.bools>>n&1 == 1:
		return f
	case in.isTagged(s.At):
		return smi
	}
	return anyNumber
}

// classes are the kinds of number that source n of a run has to have held before a function is
// equal, as far as its place can hold them.
func (in *inputs) classes(u use, n int) []numberClass {
	s, f := u.tr.Sources[n], in.numberForm(u, n)
	switch {
	case f == noNumber || f == smi && s.Word&1 == 1:
		return nil
	case f == double:
		return classesOfDoubles
	case !in.numbers[homeOf(s)]:
		return nil // the code only asks whether it is a certain word, which can be an object
	}
	if in.lengths[lengthLoadOf(s)] == isLength {
		return []numberClass{zero} // no list is as long as the others are large
	}
	neverNegative := f == smi && u.limits>>n&1 == 1
	return slices.DeleteFunc(slices.Clone(classesOfIntegers), func(c numberClass) bool {
		_, ok := in.numberOf(c, f, s.At)
		return !ok || neverNegative && (c == negative || c == least)
	})
}

// numberOf is a word of form f that is of class c, ok is false if the place cannot hold one.
func (in *inputs) numberOf(c numberClass, f form, at mem.Loc) (word uint64, ok bool) {
	if f == double {
		var x float64
		switch c {
		case negativeZero:
			x = math.Copysign(0, -1)
		case negative:
			x = -1<<20 - 0.5
		case least:
			x = math.Inf(-1)
		case notANumber:
			x = math.NaN()
		case infinite:
			x = math.Inf(1)
		}
		return math.Float64bits(x), true
	}
	var values []int64
	switch c {
	case zero:
		values = []int64{0}
	case negative: // the first one is a Smi, the others are none
		values = []int64{-1, -2*remainders - 1, (math.MinInt64/2/remainders-1)*remainders - 1}
	case tooWide:
		values = []int64{1<<40 + lowerHalf, 1<<62 + lowerHalf}
	case least:
		if f == anyNumber && in.integers[at] {
			return 1 << 63, true // the text says that this is no Smi 0 with an undefined upper half
		}
		values = []int64{math.MinInt64, math.MinInt64 + lowerHalf, -1 << 62, -1 << 30}
	case most:
		values = []int64{math.MaxInt64, 1<<62 - 1, 1<<30 - 1}
	}
	for _, v := range values {
		if word, ok := in.wordOf(v, f, at); ok {
			return word, true
		}
	}
	return 0, false
}

// hasLeast reports whether v has -2^63 for a parameter in a build with compressed pointers, where
// inputs.fits does not allow it for any other place.
func (in *inputs) hasLeast(v *vector) bool {
	return in.img.Compressed && slices.ContainsFunc(in.params, func(p parameter) bool {
		n := len(v.assigned) - 1
		for v.assigned[n].at != p.at { // every vector has a word for each parameter, see base
			n--
		}
		return !v.assigned[n].isKind && v.assigned[n].word == 1<<63 && !p.fp
	})
}

// wordOf is the word of form f for the integer v, ok is false if the place cannot hold it.
func (in *inputs) wordOf(v int64, f form, at mem.Loc) (word uint64, ok bool) {
	if word = uint64(v); f == smi {
		if !in.isSmi(v) {
			return 0, false
		}
		word <<= 1
	}
	if at.Kind == mem.MemSlot && at.Width < 8 {
		word &= 1<<(8*at.Width) - 1
	}
	return word, in.fits(f, word, at.Width)
}

// isOf reports whether the word of a source of form f is a number of class c.
func (in *inputs) isOf(c numberClass, f form, s machine.Source) bool {
	if f == double {
		switch x := math.Float64frombits(s.Word); c {
		case negative:
			return x < -1<<20 && x != math.Trunc(x)
		case notANumber:
			return math.IsNaN(x)
		}
	}
	if word, ok := in.numberOf(c, f, s.At); ok && word == s.Word {
		return true
	}
	v := in.integer(f, s)
	switch {
	case f == double:
		return false
	case c == negative:
		return v < 0 && (v+1)%remainders == 0
	case c == tooWide:
		return int64(int32(v)) != v && uint32(v) != 0
	}
	return false
}

// integer is the number that the word of a source of form f stands for.
func (in *inputs) integer(f form, s machine.Source) int64 {
	switch {
	case f == smi && in.img.Compressed:
		return signed(s.Word, 4) >> 1 // the upper half is undefined
	case f == smi:
		return int64(s.Word) >> 1
	}
	return int64(s.Word)
}

// numbersReached are the classes that the numbers of a run have been of, as goals in a way.
func (in *inputs) numbersReached(u use, among []decision, way uint64) []goal {
	var out []goal
	for n, s := range u.tr.Sources {
		f := in.numberForm(u, n)
		for _, c := range in.classes(u, n) {
			if in.isOf(c, f, s) {
				out = append(out, goal{number: c, place: placeOf(u.tr, s), way: way})
			}
		}
	}
	for _, p := range in.numbersTogether(u, among) {
		if p.way = way; p.reached {
			out = append(out, p.goal)
		}
	}
	return out
}

// proposeNumbers gives the sources of a run the classes that they have to have been of.
func (in *inputs) proposeNumbers(u use, v *vector, among []decision) []proposal {
	var out []proposal
	for n, s := range u.tr.Sources {
		f := in.numberForm(u, n)
		for _, c := range in.classes(u, n) {
			if word, _ := in.numberOf(c, f, s.At); !in.isOf(c, f, s) {
				out = append(out, proposal{goal: goal{number: c, place: placeOf(u.tr, s)}, from: v, at: s.At, word: word})
			}
		}
	}
	for _, p := range in.numbersTogether(u, among) {
		if p.reached {
			continue
		}
		from := v.clone()
		in.assign(from, assignment{at: u.tr.Sources[p.m].At, trust: chosen, word: p.second})
		out = append(out, proposal{goal: p.goal, from: from, at: u.tr.Sources[p.n].At, word: p.first})
	}
	return out
}

// pairWanted is a pair of numbers that the sources n and m have to have been, by their words,
// reached if they are that.
type pairWanted struct {
	goal
	reached       bool
	n, m          int
	first, second uint64
}

// numbersTogether are the pairs that the sources have to have been which the code computes or
// compares with each other. For doubles it is enough that the text compares them.
func (in *inputs) numbersTogether(u use, among []decision) []pairWanted {
	sources := u.tr.Sources
	asDoubles := make([]uint64, len(sources))
	for n, s := range sources {
		asDoubles[n] = s.WithAsDouble
	}
	for _, d := range among {
		if l, r := d.Left.From, d.Right.From; l != 0 && r != 0 && l != r && l&(l-1)|r&(r-1) == 0 {
			if n, m := index(l), index(r); sources[n].FP && sources[m].FP {
				asDoubles[n] |= r
				asDoubles[m] |= l
			}
		}
	}

	var out []pairWanted
	known := map[goal]bool{}
	add := func(p pairWanted, order int) {
		p.goal = goal{number: together, order: order, place: placeOf(u.tr, sources[p.n]), other: placeOf(u.tr, sources[p.m])}
		if !known[p.goal] {
			known[p.goal] = true
			out = append(out, p)
		}
	}
	for n, a := range sources {
		for m, b := range sources {
			if n == m || (a.With|asDoubles[n])>>m&1 == 0 {
				continue
			}
			f, g := in.numberForm(u, n), in.numberForm(u, m)
			if f == double && g == double {
				for i, p := range pairsOfDoubles {
					if n < m {
						first, second := math.Float64bits(p.first), math.Float64bits(p.second)
						reached := sameDoubles(a.Word, first) && sameDoubles(b.Word, second) || sameDoubles(a.Word, second) && sameDoubles(b.Word, first)
						add(pairWanted{n: n, m: m, first: first, second: second, reached: reached}, i)
					}
				}
				continue
			}
			if f == double || g == double {
				continue
			}
			integers := func(pairs []numberPair[int64], order int) {
				for i, p := range pairs {
					first, ok := in.beside(u, n, p.first)
					second, ok2 := in.beside(u, m, p.second)
					if !ok || !ok2 || n > m && !p.isOrdered {
						continue
					}
					reached := a.Word == first && b.Word == second
					add(pairWanted{n: n, m: m, first: first, second: second, reached: reached}, order+i)
				}
			}
			if a.With>>m&1 == 1 {
				integers(pairsOfIntegers, 0)
			}
			if asDoubles[n]>>m&1 == 1 {
				integers(pairsAsDoubles, len(pairsOfIntegers))
			}
		}
	}
	return out
}

// sameDoubles compares by bits, but takes one NaN for another.
func sameDoubles(a, b uint64) bool {
	return a == b || math.IsNaN(math.Float64frombits(a)) && math.IsNaN(math.Float64frombits(b))
}

// beside is the word for the integer v in the place of source n, ok is false if it has no numbers
// like that.
func (in *inputs) beside(u use, n int, v int64) (word uint64, ok bool) {
	like := most
	switch {
	case v == 0:
		like = zero
	case v < 0:
		like = negative
	}
	if !slices.Contains(in.classes(u, n), like) {
		return 0, false
	}
	return in.wordOf(v, in.numberForm(u, n), u.tr.Sources[n].At)
}
