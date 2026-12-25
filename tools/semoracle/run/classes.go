//go:build semoracle

package run

import (
	"maps"
	"slices"
	"strings"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
)

// An object of a vector has a class only when something needs it: the code looks at the
// header, or the replay cannot go on without one. A class that nothing has asked for would
// make a claim about the object that the program may contradict.

// repairTested gives a class to every object whose header the run has decided something on:
// one that the code compares the header with, or an ordinary one. An object behind a word
// whose tag was tested before 8 bytes were read at the place of an integer is a _Mint.
func (in *inputs) repairTested(v *vector, tr *machine.Trace) bool {
	changed := false
	u := in.uses(v, tr)
	for n, s := range tr.Sources {
		if in.formOf(u, n) == inMint {
			if object := latentObject(s.At.Addr); v.classes[object] == 0 {
				v.classes[object] = int32(in.ct.Mint)
				changed = true
			}
		}
	}
	for n, s := range tr.Sources {
		if !in.holdsClass(s.At) {
			continue
		}
		object := latentObject(s.At.Addr)
		if _, known := v.classes[object]; known {
			continue
		}
		var wanted []int32
		decides := false
		for _, d := range tr.Decisions {
			if (d.Left.From|d.Right.From)>>n&1 == 0 {
				continue
			}
			decides = true
			for _, distance := range []int64{0, 1, -1} {
				if class, ok := in.classAt(in.classOf(v, object), d, distance); ok {
					wanted = append(wanted, class)
				}
			}
		}
		if !decides {
			continue
		}
		wanted = append(wanted, in.plain)
		v.classes[object] = wanted[hashOf(v.seed, s.At)%uint64(len(wanted))]
		changed = true
	}
	return changed
}

// holdsClass reports whether a location is a part of a header that has a part of the class
// id. A write barrier looks at other bits.
func (in *inputs) holdsClass(at mem.Loc) bool {
	pos, size, _ := snapshot.ClassIdTagLayout(in.img.Version)
	first := int(at.Addr%mem.PageSize) * 8
	return isHeader(at) && first < pos+size && first+8*at.Width > pos
}

// classOf is the class id in the header of an object.
func (in *inputs) classOf(v *vector, object uint64) int32 {
	if class, ok := v.classes[object]; ok {
		return class
	}
	pos, size, _ := snapshot.ClassIdTagLayout(in.img.Version)
	return int32(in.memory(v).Load(object-1, 4, 0, mem.Machine) >> pos & (1<<size - 1))
}

// classAt is the class with which the decision d, that an object of class now has led to,
// would have compared numbers that far apart. Code subtracts the first id of a range before
// it compares, which keeps distances.
func (in *inputs) classAt(now int32, d machine.Decision, distance int64) (int32, bool) {
	if d.Kind != machine.Integers || d.Left.From != 0 && d.Right.From != 0 {
		return 0, false
	}
	left, right := signed(d.Left.Bits, d.Width), signed(d.Right.Bits, d.Width)
	id := int64(now) + right - left + distance
	if d.Left.From == 0 {
		id = int64(now) + left - right + distance
	}
	// No object has the class of a Smi, which comes in front of that of a _Mint, and the only
	// ones of these two classes lie at fixed places.
	if id <= 0 || id > 1<<20 || id == int64(in.ct.Mint-1) || slices.Contains(in.fixed, int32(id)) {
		return 0, false
	}
	_, ok := in.img.Class(int32(id))
	return int32(id), ok
}

// signed extends the low bytes of a word.
func signed(w uint64, width int) int64 {
	unused := 64 - 8*max(width, 1)
	return int64(w<<unused) >> unused
}

// repairUnknown gives classes to objects without one where the replay says that it needs
// them: that of a box where the text takes an object for the number that the code reads in
// it, that of a list with the elements that the code reads, that of a closure, or one that
// has the field that the text names.
func (in *inputs) repairUnknown(v *vector, tr *machine.Trace, out replay.Outcome) bool {
	reasons := reasonsOf(out)
	if len(reasons) == 0 {
		return false
	}
	accesses := map[uint64][]mem.Access{} // by object
	for _, a := range tr.Loads {
		if object := latentObject(a.Addr); object != 0 {
			accesses[object] = append(accesses[object], a)
		}
	}
	for _, e := range tr.Events {
		if object := latentObject(e.Addr); e.Kind == machine.Store && object != 0 {
			accesses[object] = append(accesses[object], mem.Access{Addr: e.Addr, Width: e.Width, FP: e.FPValue})
		}
	}
	changed := false
	for _, object := range slices.Sorted(maps.Keys(accesses)) {
		if _, known := v.classes[object]; known {
			continue
		}
		for _, why := range reasons {
			if class := in.classFor(why, object, accesses[object]); class > 0 {
				v.classes[object] = class
				changed = true
				break
			}
		}
	}
	return changed
}

// reasonsOf are the things that the text left open in an outcome.
func reasonsOf(out replay.Outcome) []string {
	var all []string
	add := func(values ...replay.Value) {
		for _, x := range values {
			if x.Kind == replay.Tainted && !slices.Contains(all, x.Why) {
				all = append(all, x.Why)
			}
		}
	}
	for _, e := range out.Effects {
		add(e.Base, e.Val)
		add(e.Args...)
	}
	add(out.Ret, out.Ret2)
	return all
}

// classFor is a class for an object that is accessed in these ways and that the reason why
// can be about, 0 if there is none.
func (in *inputs) classFor(why string, object uint64, accesses []mem.Access) int32 {
	at := func(off int64, width int) (fp, ok bool) {
		n := slices.IndexFunc(accesses, func(a mem.Access) bool { return a.Addr == object-1+uint64(off) && (width == 0 || a.Width == width) })
		return n >= 0 && accesses[n].FP, n >= 0
	}
	switch name, isField := strings.CutPrefix(why, "field "); {
	case why == "class of a box":
		if fp, ok := at(in.core.MintValueOff, 8); ok && fp {
			return int32(in.ct.Double)
		} else if ok {
			return int32(in.ct.Mint)
		}
	case why == "element-layout" || why == "load-width" || why == "sign":
		return in.listFor(object, accesses)
	case name == "context", name == "receiver":
		// From 3.13 on they are among the closure's elements.
		l, _ := sdk.ClosureObjectLayout(in.img.Version, in.img.Compressed)
		for _, a := range accesses {
			off := int64(a.Addr - (object - 1))
			if off == l.ContextOff || l.ContextOff < 0 && off >= l.ElementsStart && a.Width == in.slot {
				return int32(in.ct.Closure)
			}
		}
	case isField:
		for id := int32(1); id < 1<<16; id++ {
			c, ok := in.img.Class(id)
			if !ok {
				continue
			}
			for off, field := range c.Fields {
				if _, read := at(int64(off), 0); field == name && read {
					return id
				}
			}
		}
	}
	return 0
}

// Kinds of typed lists, by their position in CLASS_LIST_TYPED_DATA (SDK @2.10.0
// runtime/vm/class_id.h:107-121, @3.13.0 runtime/vm/class_id.h:138-152).
var (
	integerLists = map[int]int{1: 1, 2: 3, 4: 5, 8: 7} // Uint8Array, Int16Array, Int32Array, Int64Array
	doubleLists  = map[int]int{4: 9, 8: 10}            // Float32Array, Float64Array
)

// typedDataPayload is where the elements of a typed list start (see package replay).
const typedDataPayload = 24

// listFor is the class of a list whose elements are read in this way.
func (in *inputs) listFor(object uint64, accesses []mem.Access) int32 {
	readsLength := func(off int64) bool {
		return slices.ContainsFunc(accesses, func(a mem.Access) bool { return a.Addr == object-1+uint64(off) && a.Width == in.slot })
	}
	tagged := false
	for _, a := range accesses {
		off := int64(a.Addr - (object - 1))
		if !a.FP && a.Width == in.slot {
			tagged = tagged || off >= in.core.ArrayDataOff
			continue
		}
		kinds := integerLists
		if a.FP {
			kinds = doubleLists
		}
		kind, ok := kinds[a.Width]
		switch {
		case !ok:
		case a.Width == 1 && off >= in.core.OneByteStringData && readsLength(in.core.StringLengthOff) && !readsLength(in.core.TypedDataBaseLengthOff):
			return int32(in.ct.OneByteString)
		case off >= typedDataPayload:
			return int32(in.ct.TypedDataInt8ArrayCid + kind*in.ct.TypedDataCidStride)
		}
	}
	if tagged {
		return int32(in.ct.Array)
	}
	return 0
}
