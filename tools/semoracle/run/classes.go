//go:build semoracle

package run

import (
	"maps"
	"slices"

	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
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
		if declared := in.declared(v, tr, object); declared > 0 {
			wanted = slices.DeleteFunc(wanted, func(class int32) bool { return !in.img.IsSubclass(class, declared) })
		}
		if class := in.ordinary(v, tr, object); class > 0 {
			wanted = append(wanted, class)
		}
		if len(wanted) == 0 {
			continue
		}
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
	c, ok := in.img.Class(int32(id))
	return int32(id), ok && !c.Abstract
}

// signed extends the low bytes of a word.
func signed(w uint64, width int) int64 {
	unused := 64 - 8*max(width, 1)
	return int64(w<<unused) >> unused
}

// repairUnknown gives classes to objects without one where the replay says that it needs
// them: that of a box where the text takes an object for the number that the code reads in
// it, and else the one that the object is known to have. What the text says about an object
// is no evidence: some class has the field that it names, and right and wrong text would
// both be judged by that.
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
		class := int32(0)
		if in.declared(v, tr, object) > 0 {
			class = in.ordinary(v, tr, object)
		} else if slices.Contains(reasons, replay.UnknownBox) {
			class = in.boxFor(object, accesses[object])
		}
		if class > 0 {
			v.classes[object] = class
			changed = true
		}
	}
	return changed
}

// declared is a class that an object has, or whose subclass it is of, 0 if nobody knows one:
// that of the function's first argument, which facts know, or the one that a type test has
// asked for.
func (in *inputs) declared(v *vector, tr *machine.Trace, object uint64) int32 {
	if in.receiver > 0 && in.receiverOf(v, tr) == object {
		return in.receiver
	}
	for _, e := range tr.Events {
		name, asserts := facts.TypeTested(e.Target.Stub)
		if ids := in.img.ClassesNamed(name); asserts && e.Regs[0] == object && len(ids) == 1 && in.hasFields(ids[0]) {
			return ids[0]
		}
	}
	return 0
}

// ordinary is a class for an object of which nothing else is wanted: the declared one, or one
// of its subclasses if that is abstract. The ids of classes that extend another follow its own,
// those of classes that implement it can lie anywhere. It is 0 if no object can have the
// declared class.
func (in *inputs) ordinary(v *vector, tr *machine.Trace, object uint64) int32 {
	declared := in.declared(v, tr, object)
	if declared == 0 {
		return in.plain
	}
	class, known := in.concrete[declared]
	if !known {
		concrete := slices.DeleteFunc(in.img.Subclasses(declared), func(id int32) bool {
			c, _ := in.img.Class(id)
			return c.Abstract
		})
		if len(concrete) > 0 {
			n, _ := slices.BinarySearch(concrete, declared)
			class = concrete[n%len(concrete)]
		}
		in.concrete[declared] = class
	}
	return class
}

// receiverOf is the function's first argument in a vector, 0 if it is none that a vector
// chooses. It is the first one of the text. If the code reads an argument on the stack that
// lies in front of that, the text has left some out, and nobody knows which one is the first.
func (in *inputs) receiverOf(v *vector, tr *machine.Trace) uint64 {
	if len(in.params) == 0 || in.params[0].fp ||
		slices.ContainsFunc(tr.Sources, func(s machine.Source) bool { return s.At.Kind == mem.StackSlot && s.At.N >= in.printed }) {
		return 0
	}
	for _, a := range slices.Backward(v.assigned) {
		if a.at == in.params[0].at {
			return a.word
		}
	}
	return 0
}

// hasFields reports whether instances of a class are objects with fields of their own, and
// no numbers, strings or lists, whose classes the VM chooses.
func (in *inputs) hasFields(class int32) bool {
	c, ok := in.img.Class(class)
	return ok && class >= int32(in.ct.NumPredefinedCids) && c.SizeBytes > 8
}

// prove says to the memory which classes of the vector the program has there as well: a
// declared one, which is enough for its fields, and one that the code has compared the
// header with and found.
func (in *inputs) prove(v *vector, tr *machine.Trace, m *mem.Memory) {
	for object, class := range v.classes {
		declared := in.declared(v, tr, object)
		proved := declared > 0 && in.img.IsSubclass(class, declared)
		for _, d := range tr.Decisions {
			if !d.Equality || d.Left.Bits != d.Right.Bits {
				continue
			}
			for n, s := range tr.Sources {
				proved = proved || (d.Left.From|d.Right.From) == 1<<n && in.holdsClass(s.At) && latentObject(s.At.Addr) == object
			}
		}
		if proved {
			m.SetClass(object, uint32(class))
		}
	}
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

// boxFor is the class of the box that an object is if the code reads a number where a box
// holds its own, 0 if it does not. Package replay marks what rests on that.
func (in *inputs) boxFor(object uint64, accesses []mem.Access) int32 {
	n := slices.IndexFunc(accesses, func(a mem.Access) bool { return a.Addr == object-1+uint64(in.core.MintValueOff) && a.Width == 8 })
	switch {
	case n < 0:
		return 0
	case accesses[n].FP:
		return int32(in.ct.Double)
	}
	return int32(in.ct.Mint)
}
