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
	overflow // of the sum or the difference of two numbers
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
		return math.Float64bits(map[numberClass]float64{
			zero: 0, negativeZero: math.Copysign(0, -1), negative: -1<<20 - 0.5, least: math.Inf(-1), notANumber: math.NaN(), infinite: math.Inf(1),
		}[c]), true
	}
	for _, v := range map[numberClass][]int64{
		zero:     {0},
		negative: {-1, -2*remainders - 1, (math.MinInt64/2/remainders-1)*remainders - 1}, // the others are no Smi
		tooWide:  {1<<40 + lowerHalf, 1<<62 + lowerHalf},
		least:    {math.MinInt64, math.MinInt64 + lowerHalf, -1 << 62, -1 << 30},
		most:     {math.MaxInt64, 1<<62 - 1, 1<<30 - 1},
	}[c] {
		if word = uint64(v); f == smi {
			if !in.isSmi(v) {
				continue
			}
			word <<= 1
		}
		if at.Kind == mem.MemSlot && at.Width < 8 {
			word &= 1<<(8*at.Width) - 1
		}
		if in.fits(f, word, at.Width) {
			return word, true
		}
	}
	return 0, false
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
	for _, p := range in.pairsOfNumbers(u, among) {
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
	for _, p := range in.pairsOfNumbers(u, among) {
		if p.reached {
			continue
		}
		from := v.clone()
		in.assign(from, assignment{at: u.tr.Sources[p.m].At, trust: chosen, word: p.second})
		out = append(out, proposal{goal: p.goal, from: from, at: u.tr.Sources[p.n].At, word: p.first})
	}
	return out
}

// numberPair is what two sources n and m have to have been together, reached if they are so, and
// two words for it.
type numberPair struct {
	goal
	reached       bool
	n, m          int
	first, second uint64
}

// pairsOfNumbers are the pairs of doubles that the code or the text has compared, and the pairs of
// integers that the code has computed or compared with each other. Two doubles have to have been
// NaN both, and zeros of different sign. The sum and the difference of two integers have to have
// been numbers that wrap, and both have to have been a negative number with a remainder: beside a
// large second number a negative first one does not make them so.
func (in *inputs) pairsOfNumbers(u use, among []decision) []numberPair {
	var out []numberPair
	known := map[goal]bool{}
	add := func(p numberPair) {
		if p.place, p.other = placeOf(u.tr, u.tr.Sources[p.n]), placeOf(u.tr, u.tr.Sources[p.m]); !known[p.goal] {
			known[p.goal] = true
			out = append(out, p)
		}
	}
	for _, d := range among {
		l, r := d.Left.From, d.Right.From
		if l == 0 || r == 0 || l == r || l&(l-1)|r&(r-1) != 0 || in.formOf(u, index(l)) != double || in.formOf(u, index(r)) != double {
			continue
		}
		n, m := min(index(l), index(r)), max(index(l), index(r))
		a, b := u.tr.Sources[n], u.tr.Sources[m]
		nan, minus := math.Float64bits(math.NaN()), math.Float64bits(math.Copysign(0, -1))
		add(numberPair{goal: goal{number: notANumber}, n: n, m: m, first: nan, second: nan, reached: in.isOf(notANumber, double, a) && in.isOf(notANumber, double, b)})
		add(numberPair{goal: goal{number: negativeZero}, n: n, m: m, second: minus, reached: a.Word|b.Word == minus && a.Word != b.Word})
	}
	for n, a := range u.tr.Sources {
		for m, b := range u.tr.Sources {
			if a.With>>m&1 == 0 {
				continue
			}
			f, g := in.numberForm(u, n), in.numberForm(u, m)
			x, y := in.integer(f, a), in.integer(g, b)
			if f == anyNumber && g == anyNumber && n < m {
				// Nobody knows which one is subtracted, so both differences have to wrap.
				add(numberPair{
					goal: goal{number: overflow, order: -1}, n: n, m: m, first: math.MaxInt64, second: ^uint64(1),
					reached: (x < 0) != (y < 0) && (x-y < 0) != (x < 0) && (y-x < 0) != (y < 0),
				})
				add(numberPair{
					goal: goal{number: overflow, order: 1}, n: n, m: m, first: math.MaxInt64, second: 1,
					reached: (x < 0) == (y < 0) && (x+y < 0) != (x < 0),
				})
			}
			if slices.Contains(in.classes(u, n), negative) && slices.Contains(in.classes(u, m), zero) {
				first, _ := in.numberOf(negative, f, a.At)
				add(numberPair{goal: goal{number: negative}, n: n, m: m, first: first, reached: in.isOf(negative, f, a) && y == 0})
			}
		}
	}
	return out
}
