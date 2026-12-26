package judge

import (
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
)

// What the direct callers of a function do to a register says whether an argument lies in
// it, also when the function never reads it (R8). A register that some caller has lost in
// a call, and not set since, is no argument. One that a caller sets and does not use itself
// is one: the compiler removes instructions whose result nobody needs. Code that several
// functions share says nothing: its callers mean functions with different arguments.

// registers is a set of general-purpose and of FP registers, by number.
type registers struct{ gprs, fprs uint32 }

func (a registers) or(b registers) registers  { return registers{a.gprs | b.gprs, a.fprs | b.fprs} }
func (a registers) and(b registers) registers { return registers{a.gprs & b.gprs, a.fprs & b.fprs} }
func (a registers) without(b registers) registers {
	return registers{a.gprs &^ b.gprs, a.fprs &^ b.fprs}
}

func (a registers) has(at location) bool {
	switch at.kind {
	case inRegister:
		return a.gprs>>at.n&1 == 1
	case inFP:
		return a.fprs>>at.n&1 == 1
	}
	return false
}

// passing is what the direct callers of one function do.
type passing struct {
	lost  registers // at some call, on some path
	given registers // set at some call for nobody else, on all paths
}

// passingsKey is the key of the table that passingOf keeps with an image.
type passingsKey struct{}

// passingOf is what the callers of each function do, by its address.
func passingOf(img *facts.Image) map[uint64]passing {
	return img.Derived(passingsKey{}, func() any { return newReader(img).passings() }).(map[uint64]passing)
}

// site is a direct call.
type site struct {
	callee uint64
	passing
}

func (r *reader) passings() map[uint64]passing {
	// Behind a call that returns a record, the register of its second field is not lost. The
	// record can come from a callee of the callee, so this takes some rounds.
	records := map[uint64]bool{}
	sites := map[uint64][]site{}
	callers := map[uint64][]uint64{}
	var work []uint64
	for _, f := range r.img.Funcs() {
		work = append(work, f.VA)
	}
	for first := true; len(work) > 0; first = false {
		again := map[uint64]bool{}
		for _, va := range work {
			f, _ := r.img.Func(va)
			d, err := machine.Decode(r.img, f) // not kept: these are all functions
			if err != nil {
				continue
			}
			found, record := r.sites(d, records)
			sites[va] = found
			if first {
				for _, s := range found {
					callers[s.callee] = append(callers[s.callee], va)
				}
			}
			if record && !records[va] {
				records[va] = true
				for _, c := range callers[va] {
					again[c] = true
				}
			}
		}
		if first {
			// Those that come before one of their callees did not know about it.
			for va := range records {
				for _, c := range callers[va] {
					again[c] = true
				}
			}
		}
		work = work[:0]
		for va := range again {
			work = append(work, va)
		}
	}
	out := map[uint64]passing{}
	for _, found := range sites {
		for _, s := range found {
			p := out[s.callee]
			out[s.callee] = passing{p.lost.or(s.lost), p.given.or(s.given)}
		}
	}
	return out
}

// sites follows the registers through a function to its direct calls. record reports
// whether it can return with something of its own in the register of a second field.
func (r *reader) sites(d *machine.Decoded, records map[uint64]bool) (found []site, record bool) {
	type state struct {
		lost    registers // on some path
		given   registers // set, and not read since, on all paths
		touched bool      // the second register no longer holds what it held at the start
	}
	before := map[uint64]state{}
	at := map[uint64]passing{}
	second := uint32(1) << r.second()
	fprs := uint32(1)<<16 - 1
	work := []uint64{d.Entry}
	before[d.Entry] = state{}
	for len(work) > 0 {
		va := work[len(work)-1]
		work = work[:len(work)-1]
		i, ok := d.At(va)
		if !ok {
			continue
		}
		s := before[va]
		if i.Call {
			callee, isFunc := r.img.Func(i.Target)
			if i.Target != 0 && isFunc {
				at[va] = passing{s.lost, s.given}
			}
			operands, _ := d.Operands(i)
			gprs, fp, answer := d.Clobbers(i)
			lost := registers{gprs: gprs}
			if fp {
				lost.fprs = fprs &^ 1 // the first can hold the result
			}
			if answer >= 0 {
				lost.gprs &^= 1 << answer
			}
			_, dispatches, _ := d.Selector(i)
			returnsRecord := dispatches || records[callee.VA]
			if returnsRecord {
				lost.gprs &^= second
			}
			s.given = s.given.without(registers{gprs: gprs | operands, fprs: lost.fprs | 1})
			s.lost = s.lost.or(lost)
			if returnsRecord {
				s.lost.gprs &^= second
			}
			s.touched = s.touched || gprs&second != 0
		} else {
			reads, writes, either := registers{gprs: i.Reads}, registers{gprs: i.Writes}, registers{}
			for n := range 16 {
				switch read, written, known := i.TouchesFP(r.img.Arch, n); {
				case !known:
					either.fprs |= 1 << n
				case read && written:
					reads.fprs |= 1 << n
					writes.fprs |= 1 << n
				case read:
					reads.fprs |= 1 << n
				case written:
					writes.fprs |= 1 << n
				}
			}
			s.given = s.given.without(reads).without(either).or(writes)
			s.lost = s.lost.without(writes).without(either)
			s.touched = s.touched || i.Writes&second != 0
		}
		if i.Return && s.touched && s.lost.gprs&second == 0 {
			record = true
		}
		for _, next := range i.Next {
			old, seen := before[next]
			joined := s
			if seen {
				joined = state{old.lost.or(s.lost), old.given.and(s.given), old.touched || s.touched}
			}
			if !seen || joined != old {
				before[next] = joined
				work = append(work, next)
			}
		}
	}
	for va, p := range at {
		i, _ := d.At(va)
		callee, _ := r.img.Func(i.Target)
		found = append(found, site{callee.VA, p})
	}
	return found, record
}
