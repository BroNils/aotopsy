//go:build semoracle

package run

import (
	"math"
	"slices"
	"strings"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
	"aotopsy/tools/semoracle/text"
)

// trust says why a location holds what it holds. A repair gives a location a word only if
// that is trusted more than the one it has, so no repair can undo another.
type trust uint8

const (
	seeded  trust = iota
	number        // the code uses it as a number or a bool
	pointer       // the code goes through it
	chosen        // to reach something
)

// assignment is a location with the word, or the kind of word, that a vector gives it.
type assignment struct {
	at     mem.Loc
	trust  trust
	isKind bool
	kind   mem.SlotKind
	word   uint64
}

// vector is one input: a seed, which decides every word that nothing else does, and what
// has been learned or chosen since. Words in memory that are learned get a kind, so that
// calls go on changing them (R7). A chosen word stays.
type vector struct {
	seed             uint64
	limitHit, inline bool
	assigned         []assignment
	classes          map[uint64]int32 // by the tagged address of the object
	objects          []home           // that have been given an object only because two are compared
}

// home is where a word comes from in every vector: an argument or the result of a call by its
// place, and a word of memory by the instruction that loads it and its place in the object.
type home struct {
	at   mem.Loc
	load lengthLoad
}

func homeOf(s machine.Source) home {
	if s.At.Kind == mem.MemSlot {
		return home{load: lengthLoadOf(s)}
	}
	return home{at: s.At}
}

func (v *vector) clone() *vector {
	out := *v
	out.assigned, out.objects = slices.Clone(v.assigned), slices.Clone(v.objects)
	out.classes = make(map[uint64]int32, len(v.classes))
	for at, class := range v.classes {
		out.classes[at] = class
	}
	return &out
}

func (v *vector) trusts(at mem.Loc) trust {
	for _, a := range slices.Backward(v.assigned) {
		if a.at == at {
			return a.trust
		}
	}
	return seeded
}

// inputs makes the vectors of one function.
type inputs struct {
	img  *facts.Image
	code *machine.Decoded
	core sdk.CoreVMLayout
	ct   *snapshot.CIDTable
	seed uint64
	slot int // width of a tagged field
	// places are, for the location of a parameter, all places in which one of the calling
	// conventions has it. A vector puts the same word into them.
	places map[mem.Loc][]mem.Loc
	tagged map[mem.Loc]bool // see isTagged
	// computed are the sources of tests of tags out of which the code has computed the word
	// that it tests, together the pcs of these tests. A box that the code has made has no
	// source, and leaves the other word as the only one.
	computed map[tagTest]bool
	together map[uint64]bool
	lengths  map[lengthLoad]certainty
	lists    map[int64][]int32 // the classes of the VM that have their length at an offset
	// numbers are the words that are numbers: the text declares a parameter as one, or some run
	// has used the word so. paired are those that a vector has given an object, see
	// vector.objects.
	numbers, paired map[home]bool
	integers        map[mem.Loc]bool // places of parameters that the text declares as int
	// params are the parameters, by their first place, printed how many the text has, and
	// receiver the class of the first argument, 0 if that is not known or one of numbers,
	// null or bools.
	params   []parameter
	printed  int
	receiver int32
	// descriptors are the arguments descriptors that callers pass, as tagged addresses.
	descriptors []uint64
	plain       int32           // a class whose objects are no boxes
	fixed       []int32         // the classes of null and the bools
	concrete    map[int32]int32 // see ordinary
}

type parameter struct {
	n  int // position in the signature
	at mem.Loc
	fp bool
}

func newInputs(img *facts.Image, fn facts.Func, code *machine.Decoded, ast *text.Func, seed uint64) *inputs {
	in := &inputs{
		img: img, code: code, ct: snapshot.ProfileForVersion(img.Version).CIDs, seed: hash(seed, fn.VA),
		places: map[mem.Loc][]mem.Loc{}, tagged: map[mem.Loc]bool{}, computed: map[tagTest]bool{}, together: map[uint64]bool{}, lengths: map[lengthLoad]certainty{}, lists: map[int64][]int32{}, numbers: map[home]bool{}, paired: map[home]bool{}, integers: map[mem.Loc]bool{}, plain: plainClass(img), concrete: map[int32]int32{},
	}
	in.core, _ = sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	in.slot = int(in.core.ArrayLengthOff - in.core.ArrayTypeArgsOff)
	for class, fields := range sdk.CoreVMFieldTable(img.Version, img.Compressed, in.ct) {
		for off, field := range fields {
			if field.Name == "length" {
				in.lists[off] = append(in.lists[off], int32(class))
			}
		}
	}
	in.fixed = append(img.ClassesNamed("Null"), img.ClassesNamed("bool")...)
	in.printed, in.receiver = len(ast.Params), fn.Receiver
	for _, of := range append(img.ClassesNamed("num"), in.fixed...) {
		if in.receiver > 0 && (img.IsSubclass(in.receiver, of) || img.IsSubclass(of, in.receiver)) {
			in.receiver = 0
		}
	}

	for n, p := range replay.Places(img, ast) {
		var at []mem.Loc
		if p.InRegister {
			at = append(at, p.Reg)
		}
		if p.Slot < machine.StackSlots {
			at = append(at, mem.Loc{Kind: mem.StackSlot, N: p.Slot})
		}
		for _, place := range at {
			in.places[place] = at
			in.numbers[home{at: place}] = slices.Contains([]string{"int", "double", "num", "bool"}, ast.Params[n].Type)
			in.integers[place] = ast.Params[n].Type == "int"
		}
		if len(at) > 0 {
			in.params = append(in.params, parameter{n, at[0], ast.Params[n].Type == "double"})
		}
	}
	return in
}

// plainClass is an ordinary class with fields, the first of the program's own.
func plainClass(img *facts.Image) int32 {
	for id := int32(snapshot.ProfileForVersion(img.Version).CIDs.NumPredefinedCids); id < 1<<16; id++ {
		if c, ok := img.Class(id); ok && !c.Abstract && c.SizeBytes > 8 && len(c.Unboxed) == 0 {
			return id
		}
	}
	return -1
}

// hash mixes parts into 64 bits, with the finalizer of splitmix64.
func hash(parts ...uint64) uint64 {
	h := uint64(0x6a09e667f3bcc908) // so that a first part of 0 counts
	for _, p := range parts {
		h += p + 0x9e3779b97f4a7c15
		h = (h ^ h>>30) * 0xbf58476d1ce4e5b9
		h = (h ^ h>>27) * 0x94d049bb133111eb
		h ^= h >> 31
	}
	return h
}

func hashOf(seed uint64, at mem.Loc) uint64 {
	return hash(seed, uint64(at.Kind), uint64(at.N), at.Addr, uint64(at.Width))
}

// base is vector n of those that nothing has been chosen in. The first ones, `bases` for each
// descriptor, have all combinations of the state of the stack limit, that of the allocation
// area and the descriptor.
func (in *inputs) base(n int) *vector {
	count := max(1, len(in.descriptors))
	state := n / count
	v := &vector{seed: hash(in.seed, uint64(n)), limitHit: state&1 == 1, inline: state&2 == 0, classes: map[uint64]int32{}}
	m := in.memory(v)
	for _, p := range in.params {
		in.assign(v, assignment{at: p.at, word: m.Value(p.at)})
	}
	if len(in.descriptors) > 0 {
		in.assign(v, assignment{at: in.descriptorAt(), trust: chosen, word: in.descriptors[n%count]})
	}
	return v
}

// descriptorAt is the register of the arguments descriptor.
func (in *inputs) descriptorAt() mem.Loc {
	if in.img.Arch == binfmt.ArchARM64 {
		return mem.Loc{Kind: mem.Reg, N: sdk.ARM64ArgsDesc}
	}
	return mem.Loc{Kind: mem.Reg, N: sdk.X86ArgsDesc}
}

// assign gives a location a word, and all other places of the parameter that it holds.
func (in *inputs) assign(v *vector, a assignment) {
	places := in.places[a.at]
	if places == nil {
		places = []mem.Loc{a.at}
	}
	for _, at := range places {
		a.at = at
		v.assigned = append(v.assigned, a)
	}
}

func (in *inputs) memory(v *vector) *mem.Memory {
	m := mem.New(v.seed, mem.Layout{Compressed: in.img.Compressed, WordSize: in.img.WordSize, DartVersion: in.img.Version})
	in.img.Populate(m)
	for _, a := range v.assigned {
		if a.isKind {
			m.SetKind(a.at, a.kind)
		} else {
			m.SetValue(a.at, a.word)
		}
	}
	for at, class := range v.classes {
		m.AssumeClass(at, uint32(class)) // see prove
	}
	return m
}

func (in *inputs) input(v *vector) machine.Input {
	return machine.Input{StackLimitHit: v.limitHit, InlineAlloc: v.inline, Seed: hash(v.seed, 1)}
}

// Repairs. Each of them returns whether it has changed the vector, which then has to run
// again. They only ever raise the trust in a location or give an object its first class, so
// they come to an end.

// repairFault makes the locations that a faulting access went through pointers.
func (in *inputs) repairFault(v *vector, b *machine.BadBase) bool {
	changed := false
	for _, at := range b.From {
		if v.trusts(at) >= pointer {
			continue
		}
		changed = true
		if list := latentObject(at.Addr); at.Kind == mem.MemSlot && at.Width == 8 && list != 0 &&
			at.Addr == list-1+uint64(in.core.PointerBaseDataOff) && (b.Addr-b.Base)&1 == 0 {
			// The untagged pointer of a typed list to its elements: nothing is an odd distance
			// away from it, as from a tagged one. They lie in the list itself.
			in.assign(v, assignment{at: at, trust: pointer, word: list - 1 + uint64(in.img.TypedDataPayload())})
			continue
		}
		in.assign(v, in.pointerAt(v, at, pointer))
	}
	return changed
}

// pointerAt gives a location a pointer to an object of its own.
func (in *inputs) pointerAt(v *vector, at mem.Loc, why trust) assignment {
	if at.Kind == mem.MemSlot && why != chosen {
		return assignment{at: at, trust: why, isKind: true, kind: mem.SlotPointer}
	}
	m := in.memory(v)
	return assignment{at: at, trust: why, word: m.Pointer(uint32(hashOf(v.seed, at) % latentObjects))}
}

const latentObjects = (1<<32 - mem.ImageSize) / mem.PageSize

// use is what the run tr of a vector says about its sources, by number.
type use struct {
	v  *vector
	tr *machine.Trace
	// tested are the sources whose tag the code has tested, bools those that it has
	// compared with true or false, limits those that bound an index, and ordered those that
	// it has asked whether they are less than something, which it asks of no address.
	tested, bools, limits, ordered uint64
}

const (
	tagMask  = 1
	boolMask = 16 // see facts.Image.Bool
)

func (in *inputs) uses(v *vector, tr *machine.Trace) use {
	u := use{v: v, tr: tr}
	for _, d := range tr.Decisions {
		for _, side := range [][2]machine.Operand{{d.Left, d.Right}, {d.Right, d.Left}} {
			from, other := side[0].From, side[1]
			if from == 0 || from&(from-1) != 0 {
				continue // more than one source
			}
			s := tr.Sources[index(from)]
			same := uint32(side[0].Bits) == uint32(s.Word) || d.Width < 4
			switch {
			case d.Kind == machine.Bits && other.Bits == tagMask && same && !s.FP:
				u.tested |= from
			case d.Kind == machine.Bits && other.Bits == boolMask && same, d.Kind == machine.Integers && same && in.isBool(in.object(d, other.Bits)):
				u.bools |= from
			}
		}
		if d.Unsigned && d.Kind == machine.Integers { // x86-64 compares doubles so too
			u.limits |= d.Right.From | d.Left.From
		}
		if d.Kind == machine.Integers && d.Width == 8 && !d.Equality {
			u.ordered |= d.Right.From | d.Left.From
		}
	}
	return u
}

func index(mask uint64) int {
	n := 0
	for ; mask > 1; mask >>= 1 {
		n++
	}
	return n
}

func (in *inputs) isBool(w uint64) bool {
	return uint32(w) == uint32(in.img.Bool(true)) || uint32(w) == uint32(in.img.Bool(false))
}

// latentObject is the tagged address of the latent object that addr lies in, 0 if in none.
func latentObject(addr uint64) uint64 {
	if addr < mem.HeapBase+mem.ImageSize || addr >= mem.HeapBase+1<<32 {
		return 0
	}
	return addr&^(mem.PageSize-1) + 1
}

// isHeader reports whether a location is the header of a latent object.
func isHeader(at mem.Loc) bool {
	return at.Kind == mem.MemSlot && latentObject(at.Addr) != 0 && at.Addr%mem.PageSize < 8
}

// full is a word with the heap base that a compressed pointer lacks.
func (in *inputs) full(s machine.Source) uint64 {
	if s.At.Kind == mem.MemSlot && s.At.Width == 4 && in.img.Compressed && s.Word&1 == 1 {
		return s.Word | mem.HeapBase
	}
	return s.Word
}

// form is how numbers can be written into a location.
type form uint8

const (
	anyNumber form = iota
	smi            // of a tagged word, see isTagged
	inMint         // what a _Mint holds because it is no Smi
	double
	noNumber
)

// isTagged reports whether a location holds a tagged word: a field as wide as one, or any
// other place that the code has gone through in some run, or has compared as a compressed
// word. A test of the lowest bit does not say so, since a program can ask whether a number is
// even.
func (in *inputs) isTagged(at mem.Loc) bool {
	if at.Kind == mem.MemSlot {
		return at.Width == in.slot || at.Width == 8 && at.Addr >= in.img.StaticBase()
	}
	return in.tagged[at]
}

// learn notes the places outside memory that a run has gone through, or has failed to, and
// what else holds for all vectors. It returns whether that was not known before.
func (in *inputs) learn(v *vector, tr *machine.Trace) bool {
	changed := in.learnComputed(tr)
	changed = in.learnLengths(v, tr) || changed
	var found []mem.Loc
	u := in.uses(v, tr)
	for n, s := range tr.Sources {
		if s.Address {
			found = append(found, s.At)
		}
		if h := homeOf(s); (s.Computed || u.ordered>>n&1 == 1) && !in.numbers[h] {
			in.numbers[h] = true
			changed = changed || in.paired[h] // else no vector is less plausible for it
		}
	}
	for _, d := range tr.Decisions {
		// The upper half of a compressed word is undefined, so the code compares the lower one. It
		// compares other integers of 64 bits whole, or makes a Smi of them first, and that of 0 is
		// 0 too.
		if !in.img.Compressed || d.Kind != machine.Integers || d.Width != 4 {
			continue
		}
		for _, x := range []machine.Operand{d.Left, d.Right} {
			if x.From == 0 || x.From&(x.From-1) != 0 {
				continue
			}
			if s := tr.Sources[index(x.From)]; !s.Computed && in.isWord(s, x, d.Width) {
				found = append(found, s.At)
			}
		}
	}
	if tr.BadBase != nil && len(tr.BadBase.From) == 1 { // else only one of them is meant
		found = append(found, tr.BadBase.From...)
	}
	for _, at := range found {
		if at.Kind == mem.MemSlot || in.tagged[at] {
			continue
		}
		changed = true
		in.tagged[at] = true
		for _, place := range in.places[at] {
			in.tagged[place] = true
		}
	}
	return changed
}

// lengthLoad is an instruction that loads a word of a certain place in an object. If that is
// the length of a list in one run, it is so in every run.
type lengthLoad struct{ pc, off uint64 }

func lengthLoadOf(s machine.Source) lengthLoad {
	return lengthLoad{s.PC, s.At.Addr - latentObject(s.At.Addr)}
}

// certainty says whether a word is the length of a list.
type certainty uint8

const (
	noLength  certainty = iota
	mayLength           // if the object is a growable list
	isLength
)

// learnLengths notes which instructions load the length of a list, or may do so. That shows
// only in a run that goes to an element.
func (in *inputs) learnLengths(v *vector, tr *machine.Trace) bool {
	changed := false
	for _, s := range tr.Sources {
		if c, at := in.lengthByElements(v, tr, s), lengthLoadOf(s); c > in.lengths[at] {
			in.lengths[at] = c
			changed = true
		}
	}
	return changed
}

// lengthByElements says whether s is a length, by the class that its object is known to have, or
// by the elements that the run has gone to with an index. Only a list, a string or typed data has such in itself, and only one Smi in front of
// them. A growable list has its elements in another object. One of the program can look like
// that too, and what its fields are called is no evidence.
func (in *inputs) lengthByElements(v *vector, tr *machine.Trace, s machine.Source) certainty {
	object := latentObject(s.At.Addr)
	if object == 0 || !in.isTagged(s.At) || s.Word&1 == 1 {
		return noLength
	}
	start := object - 1
	if lists := in.lists[int64(s.At.Addr-start)]; len(lists) > 0 && slices.Contains(lists, in.declared(v, tr, object)) {
		return isLength
	}
	if elements := tr.Elements[object]; len(elements) > 0 && int64(s.At.Addr-start) < elements[0].Start {
		return isLength
	}
	if s.At.Addr == start+uint64(in.core.GrowableLengthOff) && in.canBeGrowable(v, tr, object) &&
		slices.ContainsFunc(tr.Sources, func(data machine.Source) bool {
			return data.At.Addr == start+uint64(in.core.GrowableDataOff) && len(tr.Elements[latentObject(in.full(data))]) > 0
		}) {
		return mayLength
	}
	return noLength
}

// canBeGrowable reports whether nothing speaks against an object being a growable list: the
// class that the vector gives it, or one that it is known to have or to be a subclass of.
func (in *inputs) canBeGrowable(v *vector, tr *machine.Trace, object uint64) bool {
	list := int32(in.ct.GrowableObjectArray)
	if class, known := v.classes[object]; known {
		return class == list
	}
	declared := in.declared(v, tr, object)
	return declared == 0 || in.img.IsSubclass(list, declared)
}

// negativeLength says whether a list of the vector has fewer than no elements.
func (in *inputs) negativeLength(v *vector, tr *machine.Trace) certainty {
	worst := noLength
	for _, s := range tr.Sources {
		if s.At.Kind != mem.MemSlot || signed(s.Word, s.At.Width) >= 0 {
			continue
		}
		c := max(in.lengthByElements(v, tr, s), in.lengths[lengthLoadOf(s)])
		if object := latentObject(s.At.Addr); c == mayLength {
			switch class, known := v.classes[object]; {
			case known && class == int32(in.ct.GrowableObjectArray):
				c = isLength
			case !in.canBeGrowable(v, tr, object):
				c = noLength
			}
		}
		worst = max(worst, c)
	}
	return worst
}

// doubted is the finding on a vector, unless it is a difference and nobody knows whether a
// program can have made the vector.
func (in *inputs) doubted(f judge.Finding, v *vector, tr *machine.Trace) judge.Finding {
	if in.negativeLength(v, tr) == noLength {
		return f
	}
	return f.Doubted("length-open", "for a number below zero that can be the length of a list")
}

// tagTest is a source of a test of tags at a pc.
type tagTest struct {
	pc uint64
	at mem.Loc
}

// testsTags are the registers and stack slots among the sources of d if that tests the tags
// of several words at once, 0 if not. The compiler does so, with an AND or an OR, before it
// compares two boxes. It has made some of the words itself, out of integers: otherwise d can
// also be the program's question whether x & y is even.
func (in *inputs) testsTags(tr *machine.Trace, d machine.Decision) uint64 {
	from := d.Left.From
	if d.Kind != machine.Bits || d.Right.Bits != tagMask || from&(from-1) == 0 && !in.together[d.PC] {
		return 0
	}
	and, or := ^uint64(0), uint64(0)
	for n, s := range tr.Sources {
		if from>>n&1 == 0 {
			continue
		}
		if s.At.Kind == mem.MemSlot {
			from &^= 1 << n
		}
		and, or = and&in.full(s), or|in.full(s)
	}
	unused := 64 - 8*d.Width
	if !in.together[d.PC] && (and<<unused == d.Left.Bits<<unused || or<<unused == d.Left.Bits<<unused) {
		return 0
	}
	return from
}

// learnComputed notes which sources of tests of tags are not themselves the words that are
// tested: they lack a bit that the AND has, or have one that the OR lacks. It returns
// whether that was not known before.
func (in *inputs) learnComputed(tr *machine.Trace) bool {
	changed := false
	for _, d := range tr.Decisions {
		tests := in.testsTags(tr, d)
		unused := 64 - 8*d.Width
		for n, s := range tr.Sources {
			at := tagTest{d.PC, s.At}
			if tests>>n&1 == 0 || in.computed[at] {
				continue
			}
			if word, bits := s.Word<<unused, d.Left.Bits<<unused; bits&^word != 0 && word&^bits != 0 {
				in.computed[at], in.together[d.PC] = true, true
				changed = true
			}
		}
	}
	return changed
}

// isPlausible reports whether a program can have made the run tr of v: every place that is
// known to hold a tagged word has had one, a number that the compiler has known to be a Smi
// is one, no list has a negative length, and the objects that have passed a type test are of a class that passes. A stub
// that asserts a type always does, in package machine.
func (in *inputs) isPlausible(v *vector, tr *machine.Trace) bool {
	for _, s := range tr.Sources {
		if at := s.At; at.Kind != mem.MemSlot && in.tagged[at] && !in.fits(smi, s.Word, 8) && !in.isObject(s.Word) {
			return false
		}
	}
	if in.negativeLength(v, tr) == isLength || slices.ContainsFunc(v.objects, func(h home) bool { return in.numbers[h] }) {
		return false
	}
	// An object ends with its page. What the code finds behind that is another one, or, for an
	// index that is large enough, nothing.
	pages := map[uint64]bool{0: true}
	for _, s := range tr.Sources {
		pages[latentObject(in.full(s))] = true
	}
	for _, a := range tr.Loads {
		if !pages[latentObject(a.Addr)] || in.isNowhere(a.Addr) {
			return false
		}
	}
	for _, e := range tr.Events {
		if e.Kind == machine.Store && (!pages[latentObject(e.Addr)] || in.isNowhere(e.Addr)) {
			return false
		}
	}
	if class, known := v.classes[in.receiverOf(v, tr)]; known && in.receiver > 0 && !in.img.IsSubclass(class, in.receiver) {
		return false
	}
	for _, d := range tr.Decisions {
		// Of several words whose tags are tested at once, those that the code has not computed
		// are tagged, and the others are integers, unless the code has only found the word
		// through them, as through the arguments descriptor. If the code has made a box of the
		// integer, that is not among the sources of the test.
		tests := in.testsTags(tr, d)
		for n, s := range tr.Sources {
			switch isComputed := in.computed[tagTest{d.PC, s.At}]; {
			case isComputed && !s.Address && in.isObject(s.Word):
				return false
			case tests>>n&1 == 1 && !isComputed && !in.fits(smi, s.Word, 8) && !in.isObject(s.Word):
				return false
			}
		}
		if d.Kind != machine.Integers || d.Width != 4 || !in.img.Compressed {
			continue
		}
		for _, side := range []machine.Operand{d.Left, d.Right} {
			if side.From == 0 || side.From&(side.From-1) != 0 {
				continue
			}
			// Only the comparison of compressed Smis is one of 32 bits of a doubled number.
			s := tr.Sources[index(side.From)]
			// Null and the bools are compared by their lower halves. A word with such a half is the
			// object, or it is none that a program compares with it.
			if full := side.Bits | mem.HeapBase; s.At.Kind != mem.MemSlot && d.Equality && d.Left.Bits == d.Right.Bits &&
				(in.isBool(full) || full == in.img.Null()) && uint32(s.Word) == uint32(side.Bits) && s.Word != full {
				return false
			}
			if s.At.Kind != mem.MemSlot && uint32(side.Bits) == uint32(s.Word<<1) && s.Word != 0 && !in.isSmi(int64(s.Word)) {
				return false
			}
		}
	}
	for _, e := range tr.Events {
		name, asserts := facts.TypeTested(e.Target.Stub)
		// The instance is in R0 or RAX (SDK @3.13.0 runtime/vm/constants_arm64.h:237-238,
		// constants_x64.h, TypeTestABI::kInstanceReg).
		class, known := v.classes[e.Regs[0]]
		if !asserts || !known {
			continue
		}
		types := in.img.ClassesNamed(strings.TrimSuffix(name, "?"))
		if len(types) == 0 && class != int32(in.ct.Mint) || len(types) > 0 &&
			!slices.ContainsFunc(types, func(of int32) bool { return in.img.IsSubclass(class, of) }) {
			return false
		}
	}
	return true
}

// isNowhere reports whether addr lies in one of the gaps behind the Thread, the pool, the static
// fields and what the VM fills in at run time, which package facts puts at equal distances. None
// of them is as large as most.
func (in *inputs) isNowhere(addr uint64) bool {
	const most = 1 << 24
	first := in.img.ThrBase()
	return addr >= first && addr < machine.StackBase-mem.PageSize && (addr-first)%(in.img.PoolBase()-first) >= most
}

// isObject reports whether a full word is the tagged address of an object.
func (in *inputs) isObject(w uint64) bool {
	_, isConstant := in.img.ObjectAt(w)
	return isConstant || w != 0 && latentObject(w) == w
}

// formOf says which numbers source n can be, noNumber if it is not used as one.
func (in *inputs) formOf(u use, n int) form {
	s := u.tr.Sources[n]
	// Whether a word is even is a question about a number, unless the word has a tag.
	isNumber := s.Number || u.ordered>>n&1 == 1 || u.tested>>n&1 == 1 && !in.isTagged(s.At)
	switch {
	case s.FP && (s.At.Kind != mem.MemSlot || s.At.Width == 8):
		return double
	case !s.FP && in.isMintValue(u, s.At):
		return inMint // also where the code only compares or copies it
	case s.FP || s.Address || !isNumber || u.bools>>n&1 == 1 || isHeader(s.At):
		return noNumber
	case in.isTagged(s.At):
		return smi
	case s.At.Kind != mem.MemSlot:
		return anyNumber
	case s.At.Width < in.slot:
		return noNumber // bytes and the like are numbers whatever they are
	}
	return anyNumber
}

// isMintValue reports whether a location holds the number of a _Mint: 8 bytes at its place,
// in an object that is one, or that has no class yet and has shown only that it is no Smi.
func (in *inputs) isMintValue(u use, at mem.Loc) bool {
	object := latentObject(at.Addr)
	if at.Kind != mem.MemSlot || at.Width != 8 || object == 0 || at.Addr != object-1+uint64(in.core.MintValueOff) {
		return false
	}
	if class, known := u.v.classes[object]; known {
		return class == int32(in.ct.Mint)
	}
	tested := false
	for n, s := range u.tr.Sources {
		if isHeader(s.At) && latentObject(s.At.Addr) == object {
			return false
		}
		tested = tested || u.tested>>n&1 == 1 && in.full(s) == object
	}
	return tested
}

// isSmi reports whether an integer fits a Smi.
func (in *inputs) isSmi(v int64) bool {
	bits := 62
	if in.img.Compressed {
		bits = 30
	}
	return v>>bits == 0 || v>>bits == -1
}

// fits reports whether a word can be a number of that form. An integer that looks like an
// address of the oracle could be taken for an object.
func (in *inputs) fits(f form, w uint64, width int) bool {
	inWindow := w >= mem.HeapBase && w < machine.StackTop+1<<30
	switch f {
	case smi:
		v := int64(w)
		if width == 4 {
			v = int64(int32(w))
		}
		return v&1 == 0 && in.isSmi(v>>1)
	case inMint:
		return !inWindow && !in.isSmi(int64(w))
	case anyNumber:
		// The replay cannot tell 1<<31 and above from a compressed Smi, of which the upper half
		// is undefined, nor one that is a multiple of 1<<32 from the Smi 0.
		return !inWindow && !(in.img.Compressed && (w>>31 == 1 || w != 0 && uint32(w) == 0))
	}
	return true
}

// repairNumbers gives every source that the code uses as a number, a double or a bool, and
// that is something else, a word of that sort.
func (in *inputs) repairNumbers(v *vector, tr *machine.Trace) bool {
	u := in.uses(v, tr)
	changed := false
	set := func(a assignment) {
		if v.trusts(a.at) < a.trust {
			in.assign(v, a)
			changed = true
		}
	}
	for n, s := range tr.Sources {
		h := hashOf(v.seed, s.At)
		if u.bools>>n&1 == 1 {
			if !in.isBool(s.Word) {
				set(assignment{at: s.At, trust: number, isKind: s.At.Kind == mem.MemSlot, kind: mem.SlotBool, word: in.img.Bool(h&1 == 0)})
			}
			continue
		}
		f := in.formOf(u, n)
		inMemory := s.At.Kind == mem.MemSlot
		if s.Address && inMemory && in.isTagged(s.At) && s.Word&1 == 1 && !in.isObject(in.full(s)) {
			// The code has gone through it and has met something, by accident.
			set(in.pointerAt(v, s.At, pointer))
			continue
		}
		switch f {
		case double:
			set(assignment{at: s.At, trust: number, isKind: inMemory, kind: mem.SlotDouble, word: doubles[h%uint64(len(doubles))]})
		case smi:
			// A small Smi stays. If the code tests the tag, the word can be a pointer to a box as
			// well, which the code then goes through.
			small := in.fits(smi, s.Word, s.At.Width) && signed(s.Word, max(s.At.Width, 4))>>16 == 0
			if small || u.tested>>n&1 == 1 && in.isObject(in.full(s)) {
				break
			}
			set(assignment{at: s.At, trust: number, isKind: inMemory, kind: mem.SlotSmi, word: h % 64 << 1})
		case inMint:
			if !in.fits(inMint, s.Word, 8) {
				set(assignment{at: s.At, trust: number, word: in.boundary(inMint, s.At.Width, h, false)})
			}
		case anyNumber:
			set(assignment{at: s.At, trust: number, isKind: inMemory, kind: mem.SlotInt, word: h%128 - 20})
		}
	}
	return changed
}

// doubles are ordinary ones.
var doubles = func() []uint64 {
	var out []uint64
	for _, f := range []float64{1.5, -2, 0.25, 8, 3, -0.75, 100.125, 1, -13.5, 0.1, 2.5, 47} {
		out = append(out, math.Float64bits(f))
	}
	return out
}()

// extremes are the doubles that behave in their own ways.
var extremes = func() []uint64 {
	var out []uint64
	for _, f := range []float64{0, math.Copysign(0, -1), math.NaN(), math.Inf(1), math.Inf(-1), 1e300, -1e300, 5e-324, 1 << 53, -1} {
		out = append(out, math.Float64bits(f))
	}
	return out
}()

// limits are the integers at which something changes: the signs, shifts, the ranges of a
// byte, of Smis, of 32 and of 64 bits.
var limits = []int64{
	0, 1, -1, 2, 3, -2, 7, -7, 10, 31, 32, 33, 63, 64, 100, 127, 128, 255, 256, 1000, 65535, 65536,
	1<<30 - 1, 1 << 30, -1 << 30, -1<<30 - 1, 1<<31 - 1, 1 << 31, -1 << 31, 1<<32 - 1,
	1<<62 - 1, 1 << 62, -1 << 62, -1<<62 - 1, math.MaxInt64, math.MinInt64, math.MinInt64 + lowerHalf, 0x123456789abcdef, -0x123456789abcdef,
}

// boundary is a word at a limit that a source of form f can hold.
func (in *inputs) boundary(f form, width int, h uint64, notNegative bool) uint64 {
	if f == double {
		if h>>32&1 == 0 {
			return doubles[h%uint64(len(doubles))]
		}
		return extremes[h%uint64(len(extremes))]
	}
	for n := range uint64(len(limits)) {
		v := limits[(h+n)%uint64(len(limits))]
		w := uint64(v)
		if f == smi {
			if !in.isSmi(v) {
				continue
			}
			w = uint64(v) << 1
		}
		if in.fits(f, w, width) && !(notNegative && v < 0) {
			return w
		}
	}
	return 0
}

// variation is v, whose run was tr, with other numbers in most of its sources; n picks them.
// changed is false if the code uses none as a number.
func (in *inputs) variation(v *vector, tr *machine.Trace, n int) (out *vector, changed bool) {
	out = v.clone()
	u := in.uses(v, tr)
	for i, s := range tr.Sources {
		f, h := in.formOf(u, i), hash(hashOf(uint64(n), s.At), in.seed)
		if f == noNumber || h>>60 < 4 || f == smi && s.Word&1 == 1 {
			continue
		}
		w := in.boundary(f, s.At.Width, h, u.limits>>i&1 == 1 || s.At.Kind == mem.MemSlot && f == smi)
		in.assign(out, assignment{at: s.At, trust: chosen, word: w})
		changed = true
	}
	return out, changed
}
