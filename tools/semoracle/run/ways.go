//go:build semoracle

package run

import (
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
)

const maxWays = 16 // in which comparisons of objects can come out, see compare

// compare judges what the text has done beside the run tr of a vector. Where two objects are
// compared without a call, their class decides what comes out, and the code can contain its
// `==`. So a difference behind that counts only if there is one whatever comes out.
func (s *search) compare(tr *machine.Trace, out replay.Outcome, m *mem.Memory, in machine.Input) judge.Finding {
	f := judge.Compare(s.img, s.fn, m, tr, out, s.loc)
	if is, onObjects := f.Difference(); !is || !onObjects {
		return f
	}
	ways := 1
	for other := range replay.Others(out, s.ast, tr, m, s.img, in, 0) {
		if ways++; ways > maxWays {
			return f.Doubted("object-equality", "behind more comparisons of objects than are tried")
		}
		if is, _ := judge.Compare(s.img, s.fn, m, tr, other, s.loc).Difference(); !is {
			return f.Doubted("object-equality", "but not if the class of an object has another ==")
		}
	}
	return f
}
