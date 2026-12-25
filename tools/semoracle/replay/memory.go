package replay

import (
	"cmp"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
)

// object is something the text has allocated. The machine puts its own object at
// the address of event, which is where the text's stores go, so that a call changes
// both sides alike (R7).
type object struct {
	class   int32          // -1 when the text does not print it
	box     bool           // a _Mint or _Double
	event   *machine.Event // nil when the machine has no allocation of that class left
	opaque  string         // why slots that the text has not written are not null, or ""
	escaped bool
	slots   map[int64]cell // of an object without an event
}

// cell is a store of the text. mark are the bytes that stand for v in memory: they
// are gone when a call has written there since. In an object without an event only
// the epoch says so.
type cell struct {
	v     Value
	width int
	mark  uint64
	words bool // mark is the word the machine would have stored, else a mark of its own
	epoch int
}

func (r *replayer) fresh(v Value) *object { return r.objects[v.Bits-1] }

// access is how the machine reads the memory at addr: the width and the register
// class of its loads there in the whole run (R6).
func (r *replayer) access(addr uint64) (width int, fp bool, why string) {
	all := r.loads[addr]
	if len(all) == 0 {
		return 0, false, "unread"
	}
	for _, a := range all[1:] {
		if a.Width != all[0].Width || a.FP != all[0].FP {
			return 0, false, "load-width"
		}
	}
	return all[0].Width, all[0].FP, ""
}

// signedness says how a number narrower than a register is extended.
type signedness uint8

const (
	unknownSign signedness = iota
	signed
	unsigned
)

// load is what the text reads at addr now. tagged says that the memory can hold a
// tagged word, sign how a narrow number is extended; at is the place of the text.
func (r *replayer) load(addr uint64, tagged bool, sign signedness, at any) Value {
	if v, ok := r.stored(addr, r.epoch); ok {
		width := r.cells[addr].width
		if tagged && (width == r.slot || addr >= r.img.StaticBase()) {
			return r.reread(v, at)
		}
		return r.narrowed(v, width, sign, at)
	}
	width, fp, why := r.access(addr)
	if why != "" {
		return tainted(why)
	}
	for a := addr - 7; a < addr+uint64(width); a++ {
		if c, ok := r.cells[a]; ok && a+uint64(c.width) > addr && !(a == addr && r.replaced(c)) {
			return tainted("overlap")
		}
	}
	return r.loadedAs(addr, width, fp, tagged, sign, at)
}

// reread is a value that comes back from a tagged field in which the text has put
// it: the value, or, if that was an integer, the Smi the code has stored for it. A
// field that has only been copied holds a word already.
func (r *replayer) reread(v Value, at any) Value {
	if v.Kind != Int || r.compressed && v.bare && v.Origin == Loaded {
		return v
	}
	bit := r.site(at)
	if bit == 0 {
		return tainted("smi-notation")
	}
	var rs []reading
	for _, x := range v.all() {
		rs = append(rs, reading{x.bits, x.known | bit, x.dart})
	}
	for _, x := range v.all() {
		rs = append(rs, reading{x.bits << 1, x.known | bit, x.dart | bit})
	}
	return r.withReadings(Int, rs).as(v.Origin)
}

// narrowed is a number that comes back from width bytes in which the text has put it: only
// its lower bits are left, or a double of 32 bits.
func (r *replayer) narrowed(v Value, width int, sign signedness, at any) Value {
	if v.Kind == Double && width == 4 {
		if x := double(float64(float32(v.float()))).as(Loaded); x.Bits != v.Bits {
			return x
		}
	}
	if v.Kind != Int || width >= 8 {
		return v
	}
	unused := 64 - 8*width
	var rs []reading
	changed := false
	for _, x := range v.all() {
		low, extended := x.bits<<unused>>unused, uint64(int64(x.bits<<unused)>>unused)
		changed = changed || low != x.bits || extended != x.bits
		switch {
		case low == extended || sign == unsigned:
			rs = append(rs, reading{low, x.known, x.dart})
		case sign == signed:
			rs = append(rs, reading{extended, x.known, x.dart})
		default:
			bit := r.site(at)
			if bit == 0 {
				return tainted("sign")
			}
			rs = append(rs, reading{low, x.known | bit, x.dart}, reading{extended, x.known | bit, x.dart | bit})
		}
	}
	if !changed {
		return v
	}
	return r.withReadings(Int, rs).as(Loaded)
}

// replaced reports whether nothing of c is left once its bytes are not the mark any
// more: a call overwrites whole slots, and what is left of a word is right as it is.
func (r *replayer) replaced(c cell) bool {
	return c.words || c.width < 8 || !r.img.Compressed
}

func (r *replayer) loadedAs(addr uint64, width int, fp, tagged bool, sign signedness, at any) Value {
	w := r.m.Load(addr, width, r.epoch, mem.Text)
	switch {
	case fp && width == 8:
		return Value{Kind: Double, Bits: w, Origin: Loaded}
	case fp && width == 4:
		return double(float64(math.Float32frombits(uint32(w)))).as(Loaded)
	case fp:
		return tainted("load-width")
	case tagged && (width == r.slot || width == 8 && addr >= r.img.StaticBase()):
		if width == 4 && w&1 == 1 {
			w |= mem.HeapBase // decompressed
		}
		return r.word(w, Loaded, at)
	case width == 8:
		return r.object(w, Loaded)
	}
	v := Value{Kind: Int, Bits: w, Origin: Loaded}
	unused := 64 - 8*width
	if extended := uint64(int64(w<<unused) >> unused); extended != w && sign != unsigned {
		if sign == signed {
			v.Bits = extended
			return v
		}
		bit := r.site(at)
		if bit == 0 {
			return tainted("sign")
		}
		v.readings = []reading{{w, bit, 0}, {extended, bit, bit}}
	}
	return v
}

// stored is what the text itself has put at addr, unless a call has overwritten it.
func (r *replayer) stored(addr uint64, epoch int) (Value, bool) {
	c, ok := r.cells[addr]
	if !ok || r.m.Load(addr, c.width, epoch, mem.Text) != c.mark {
		return Value{}, false
	}
	return c.v, true
}

// put records a store of the text at addr.
func (r *replayer) put(addr uint64, width, epoch int, v Value) {
	c := cell{v: v, width: width}
	switch v.Kind {
	case Int, Double, Bool, Null, Ref:
		// The other readings of v would have left other bytes, and so can the integer
		// that a literal is printed for.
		c.mark, c.words = v.Bits, v.readings == nil && v.Origin != Literal
	}
	if !c.words {
		r.marks++
		c.mark = 0xa5a5a5a5_00000000 | uint64(uint32(0xa5000000+r.marks))
	}
	if width < 8 {
		c.mark &= 1<<(8*width) - 1
	}
	r.cells[addr] = c
	r.m.Store(addr, width, c.mark, epoch, mem.Text)
}

// widthAt is how wide a store of v at addr is: as wide as the machine's accesses
// there, or else as the value.
func (r *replayer) widthAt(addr uint64, v Value) int {
	if w, ok := r.storeWidth[addr]; ok {
		return w
	}
	if w, _, why := r.access(addr); why == "" {
		return w
	}
	if v.Kind == Double || addr >= r.img.StaticBase() {
		return 8
	}
	return r.slot
}

// loadFresh reads the slot at off, counted from the tagged address, of a new object.
// width is that of a slot the text has not written.
func (r *replayer) loadFresh(base Value, off int64, width int, at any) Value {
	o := r.fresh(base)
	off += base.off
	if o.event == nil {
		c, ok := o.slots[off]
		switch {
		case !ok:
			return r.untouched(o, off)
		case c.epoch != r.epoch && o.escaped && !o.box:
			return tainted("changed new object")
		}
		return r.rereadFresh(o, off, c.v, at)
	}
	addr, epoch := o.event.Addr+uint64(off), max(r.epoch, o.event.Epoch)
	if _, touched := r.cells[addr]; !touched {
		first := r.untouched(o, off)
		if first.Kind == Tainted {
			return first
		}
		r.put(addr, width, o.event.Epoch, first)
	}
	if v, ok := r.stored(addr, epoch); ok {
		return r.rereadFresh(o, off, v, at)
	}
	c := r.cells[addr]
	if !r.replaced(c) {
		return tainted("overlap")
	}
	return r.loadedAs(addr, c.width, c.v.Kind == Double, true, unknownSign, at)
}

// rereadFresh is reread for a slot of a new object, which can also be a raw one.
func (r *replayer) rereadFresh(o *object, off int64, v Value, at any) Value {
	c, _ := r.img.Class(o.class)
	_, isTyped := r.img.TypedDataOf(o.class)
	switch e, hasElements := r.elementsOf(o.class); {
	case hasElements && !e.tagged && off+1 >= e.data:
		return r.narrowed(v, int(min(e.size, 8)), e.sign, at)
	case o.box, isTyped, c.Unboxed[int(off)+1]:
		return v
	}
	return r.reread(v, at)
}

// untouched is a slot of a new object that the text has not written: the operands
// of an allocation are not printed, everything else is null, or zero in a typed list.
func (r *replayer) untouched(o *object, off int64) Value {
	class := o.class
	c, _ := r.img.Class(class)
	e, hasElements := r.elementsOf(class)
	typed, isTyped := r.img.TypedDataOf(class)
	context, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
	switch at := off + 1; {
	case o.opaque != "":
		return tainted(o.opaque)
	case class < 0:
		return tainted("class of a new object")
	case o.box, at < 8, int(class) == r.ct.Closure, hasElements && at < e.data,
		int(class) == r.ct.Context && at == context.NumVarsOff,
		c.TypeArgs > 0 && at == int64(c.TypeArgs), c.Unboxed[int(at)]:
		return tainted("operand of an allocation")
	case isTyped && typed.FP:
		return double(0)
	case isTyped:
		return number(0)
	}
	return r.object(r.img.Null(), Computed)
}

// store is an assignment to memory: at base+off, base being a tagged address, an
// address in the Thread or the static fields, or a new object (R15).
func (r *replayer) store(base Value, off int64, v Value) {
	if base.Kind == Tainted {
		r.end(machine.Unmodelled, "tainted-store", base)
	}
	if base.Kind == Pair || base.Kind == Double {
		r.end(machine.Unmodelled, "tainted-store", tainted("no address"))
	}
	if base.Kind == Fresh {
		o := r.fresh(base)
		if off += base.off; !o.box {
			whole := base
			whole.off = 0
			r.effect(Effect{Kind: machine.Store, Base: whole, Offset: off, Val: v})
		}
		if o.escaped {
			r.escape(v)
		}
		if o.event == nil {
			o.slots[off] = cell{v: v, epoch: r.epoch}
			return
		}
		addr := o.event.Addr + uint64(off)
		r.put(addr, r.widthAt(addr, v), max(r.epoch, o.event.Epoch), v)
		return
	}
	at, why := r.address(base)
	if why != "" {
		r.end(machine.Unmodelled, "tainted-store", tainted(why))
	}
	r.effect(Effect{Kind: machine.Store, Base: base.raw(), Offset: off, Val: v})
	r.escape(v)
	addr := at + uint64(off)
	r.put(addr, r.widthAt(addr, v), r.epoch, v)
}

// escape lets calls change an object that had no event to follow.
func (r *replayer) escape(v Value) {
	if v.Kind != Fresh || r.fresh(v).escaped {
		return
	}
	o := r.fresh(v)
	o.escaped = true
	for _, c := range o.slots {
		r.escape(c.v)
	}
}

// address is the word v as an address: a word that is dereferenced is no integer, but one
// that is added to an address can be.
func (r *replayer) address(v Value) (uint64, string) {
	if v.Kind == Int && !v.bare {
		at, ok := r.settle(v)
		if !ok {
			return 0, "smi-notation"
		}
		return at, ""
	}
	switch v.Kind {
	case Tainted:
		return 0, v.Why
	case Str:
		at := r.strings(v.Str)
		if len(at) != 1 {
			return 0, "string identity"
		}
		return at[0], ""
	case Int, Ref, Null, Bool:
		return v.Bits, ""
	}
	return 0, "no address"
}

// field reads base+off.
func (r *replayer) field(base Value, off int64, at any) Value {
	if base.Kind == Fresh {
		return r.loadFresh(base, off, r.slot, at)
	}
	addr, why := r.address(base)
	if why != "" {
		return tainted(why)
	}
	return r.load(addr+uint64(off), addr < r.img.ThrBase() || addr >= r.img.StaticBase(), unknownSign, at)
}

var (
	displacement = regexp.MustCompile(`^([fm])(\d+)$`)
	captured     = regexp.MustCompile(`^captured_(\d+)$`)
)

// maxSupers bounds the walk to the superclasses.
const maxSupers = 64

// offsetOf is where the field name lies behind the tagged address base, or why that
// is not known. `f7` and `m8` are displacements, `captured_N` a variable of a
// Context. Any other name is a field of the object's class, which the text prints for
// a new object, and which has to be known for any other.
func (r *replayer) offsetOf(base Value, name string) (int64, string) {
	if m := displacement.FindStringSubmatch(name); m != nil {
		n, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil {
			return 0, "field " + name
		}
		if m[1] == "m" {
			n = -n
		}
		return n, ""
	}
	if base.Kind == Tainted {
		return 0, base.Why
	}
	context, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
	if m := captured.FindStringSubmatch(name); m != nil {
		n, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil {
			return 0, "field " + name
		}
		return context.HeaderSize + n*context.ElementSize - 1, ""
	}

	class, _ := r.class(base)
	if base.Kind == Ref {
		class = r.knownClassAt(base.Bits)
	}
	// The text prints a private name with the key of its library, facts has it without. A
	// superclass from another library can have a field of that name too.
	bare := libraryKey.ReplaceAllString(name, "")
	if bare != name && r.fieldsNamed(class, bare) > 1 {
		return 0, "ambiguous field " + name
	}
	name = bare
	var found []int64
	for of, depth := class, 0; depth < maxSupers; depth++ {
		c, ok := r.img.Class(of)
		if !ok {
			break
		}
		for off, field := range c.Fields {
			if field == name && !slices.Contains(found, int64(off)-1) {
				found = append(found, int64(off)-1)
			}
		}
		of = c.Super // an inherited field lies where it does in the superclass
	}
	for off, f := range r.vmFields[int(class)] {
		if f.Name == name && !slices.Contains(found, off-1) {
			found = append(found, off-1)
		}
	}
	closure, _ := sdk.ClosureObjectLayout(r.img.Version, r.img.Compressed)
	if (name == "context" || name == "receiver") && int(class) == r.ct.Closure {
		// A tear-off holds the receiver where other closures have the context. From
		// 3.13 it is the last of the closure's elements.
		if closure.ContextOff >= 0 {
			if !slices.Contains(found, closure.ContextOff-1) {
				found = append(found, closure.ContextOff-1)
			}
		} else {
			for n := range int64(8) {
				found = append(found, closure.ElementsStart+n*closure.ElementSize-1)
			}
		}
	}
	if len(found) > 1 && base.Kind != Fresh {
		if at, why := r.address(base); why == "" {
			found = slices.DeleteFunc(found, func(off int64) bool {
				field := at + uint64(off)
				return len(r.loads[field]) == 0 && r.storeWidth[field] == 0
			})
		}
	}
	if len(found) != 1 {
		return 0, "field " + name
	}
	return found[0], ""
}

// fieldsNamed is the number of fields of that name in an object of class, inherited ones
// included.
func (r *replayer) fieldsNamed(class int32, name string) int {
	n := 0
	for c, ok := r.img.Class(class); ok; c, ok = r.img.Class(c.Super) {
		for _, field := range c.Fields {
			if field == name {
				n++
			}
		}
	}
	return n
}

// integerClass is the class of an integer. The code boxes one that it has as it is, which
// gives a Mint where it is no Smi. A tagged word is a Smi.
func (r *replayer) integerClass(x reading) int32 {
	if x.dart != 0 || r.isSmi(int64(x.bits)) {
		// kSmiCid comes right in front of kMintCid (SDK @2.10.0
		// runtime/vm/class_id.h:69-70, @3.13.0 runtime/vm/class_id.h:87-88).
		return int32(r.ct.Mint - 1)
	}
	return int32(r.ct.Mint)
}

// class is the class id of an object, or -1 and why it is not known.
func (r *replayer) class(v Value) (int32, string) {
	switch v.Kind {
	case Tainted:
		return -1, v.Why
	case Int:
		rs := r.live(v)
		class := r.integerClass(rs[0])
		if slices.ContainsFunc(rs, func(x reading) bool { return r.integerClass(x) != class }) {
			return -1, "smi-notation"
		}
		return class, ""
	case Double:
		return int32(r.ct.Double), ""
	case Str:
		if strings.ContainsFunc(v.Str, func(c rune) bool { return c > 0xff }) {
			return int32(r.ct.TwoByteString), ""
		}
		return int32(r.ct.OneByteString), ""
	case Fresh:
		if c := r.fresh(v).class; c >= 0 && v.off == 0 {
			return c, ""
		}
		return -1, "class of a new object"
	case Pair:
		return int32(r.ct.Record), ""
	}
	if o, ok := r.img.ObjectAt(v.Bits); ok {
		if o.Class <= 0 {
			return -1, "class of a constant"
		}
		return o.Class, ""
	}
	// The header of an object never changes. It means something only where the
	// machine looks at it too.
	header := v.Bits - 1
	pos, _, _ := snapshot.ClassIdTagLayout(r.img.Version)
	read := false
	for at := header; at < header+8 && !read; at++ {
		read = slices.ContainsFunc(r.loads[at], func(a mem.Access) bool {
			return a.Width > 1 && at+uint64(a.Width) > header+uint64(pos/8)
		})
	}
	if !read {
		return -1, "unread"
	}
	return r.header(v.Bits, 0, mem.Text), ""
}

// header is the class id in the header of the object at a tagged address, as side
// sees it.
func (r *replayer) header(tagged uint64, epoch int, side mem.Side) int32 {
	pos, size, _ := snapshot.ClassIdTagLayout(r.img.Version)
	return int32(r.m.Load(tagged-1, 4, epoch, side) >> pos & (1<<size - 1))
}

// classAt is the class of the object at a tagged address, whether or not the code
// looks at its header: that of a constant, of an object the machine has allocated, whose
// header only its side of the memory has, the one the vector gave it, or the one the
// text has found in a test. Otherwise, and when there is no such class, it is -1.
func (r *replayer) classAt(tagged uint64) int32 {
	id := int32(-1)
	if o, ok := r.img.ObjectAt(tagged); ok {
		id = o.Class
	} else if isAllocated(tagged) {
		id = r.header(tagged, r.m.Epoch(), mem.Machine)
	} else if r.m.HasClass(tagged) || r.tested[tagged] {
		id = r.header(tagged, 0, mem.Text)
	}
	if _, known := r.img.Class(id); known || r.vmFields[int(id)] != nil {
		return id
	}
	return -1
}

// knownClassAt is classAt without a class that the vector only assumes. What a name means
// depends on the class: under a wrong one, wrong text agrees and right text does not.
func (r *replayer) knownClassAt(tagged uint64) int32 {
	if r.isFact(tagged) || r.m.KnowsClass(tagged) {
		return r.classAt(tagged)
	}
	return -1
}

// elements is how the elements of a list or a string lie in it.
type elements struct {
	data, size int64
	fields     map[int64]int // the fields in front of them, with their widths
	tagged     bool
	sign       signedness
	isString   bool // they are code units
	clamped    bool // see facts.TypedData
}

func (e elements) at(i uint64) int64 { return e.data + int64(i)*e.size }

func (r *replayer) arrayElements() elements {
	return elements{
		data: r.core.ArrayDataOff, size: int64(r.slot), tagged: true,
		fields: map[int64]int{r.core.ArrayTypeArgsOff: r.slot, r.core.ArrayLengthOff: r.slot},
	}
}

// elementsOf is the layout of a class, if it has elements in itself.
func (r *replayer) elementsOf(class int32) (elements, bool) {
	header := map[int64]int{r.core.StringLengthOff: r.slot}
	switch int(class) {
	case r.ct.Array, r.ct.ImmutableArray:
		return r.arrayElements(), true
	case r.ct.OneByteString:
		return elements{data: r.core.OneByteStringData, size: 1, fields: header, sign: unsigned, isString: true}, true
	case r.ct.TwoByteString:
		return elements{data: r.core.TwoByteStringData, size: 2, fields: header, sign: unsigned, isString: true}, true
	}
	t, ok := r.img.TypedDataOf(class)
	out := r.typedElements(int64(t.Size))
	out.clamped = t.Clamped
	switch {
	case t.Size > 8:
	case t.Signed:
		out.sign = signed
	default:
		out.sign = unsigned
	}
	return out, ok
}

// typedElements are elements of a size in a typed list.
func (r *replayer) typedElements(size int64) elements {
	return elements{
		data: r.img.TypedDataPayload(), size: size,
		fields: map[int64]int{facts.TypedDataPointerOff: 8, r.core.TypedDataBaseLengthOff: r.slot},
	}
}

// layouts are all ways in which elements can lie in an object.
func (r *replayer) layouts() []elements {
	array, _ := r.elementsOf(int32(r.ct.Array))
	one, _ := r.elementsOf(int32(r.ct.OneByteString))
	two, _ := r.elementsOf(int32(r.ct.TwoByteString))
	out := []elements{array, one, two}
	for _, size := range []int64{1, 2, 4, 8, 16} {
		out = append(out, r.typedElements(size))
	}
	return out
}

// explains reports whether an access at a distance from the object's start is one
// to its elements or to the fields in front of them.
func (e elements) explains(off int64, width int) bool {
	if off < e.data {
		return off < 8 || e.fields[off] == width
	}
	// An element of 16 bytes is read in two halves.
	size := min(e.size, 8)
	return (off-e.data)%size == 0 && int64(width) == size
}

// touch is a load or store of the machine.
type touch struct {
	addr  uint64
	width int
}

// element is where element i of base lies, counted from the tagged address: in the
// layout of the object's class, if the text says it or it is known, else in the layout in
// which the code goes to elements of the object. That the accesses to an object fit those to
// a list is no evidence of one.
func (r *replayer) element(base, i Value) (int64, elements, string) {
	if base.Kind == Tainted {
		return 0, elements{}, base.Why
	}
	i, why := r.integer(i, "[]")
	if why != "" {
		return 0, elements{}, why
	}
	n, ok := r.settle(i)
	if !ok {
		return 0, elements{}, "smi-notation"
	}
	if base.Kind == Fresh {
		if e, ok := r.elementsOf(r.fresh(base).class); ok && base.off == 0 {
			return e.at(n) - 1, e, ""
		}
		return 0, elements{}, "element-layout"
	}
	at, why := r.address(base)
	if why != "" {
		return 0, elements{}, why
	}
	if o, ok := r.img.ObjectAt(at); ok {
		if e, ok := r.elementsOf(o.Class); ok {
			return e.at(n) - 1, e, ""
		}
		return 0, elements{}, "element-layout"
	}

	start := at - 1
	from, _ := slices.BinarySearchFunc(r.touches, start, func(t touch, at uint64) int { return cmp.Compare(t.addr, at) })
	seen := r.tr.Elements[at]
	possible := slices.DeleteFunc(r.layouts(), func(e elements) bool {
		return slices.ContainsFunc(seen, func(s machine.Elements) bool {
			return s.Start != e.data || int64(s.Width) != e.size || s.FP && e.tagged
		})
	})
	for _, t := range r.touches[from:] {
		off := int64(t.addr - start)
		if off >= mem.PageSize {
			break // latent objects lie one page apart
		}
		possible = slices.DeleteFunc(possible, func(e elements) bool { return !e.explains(off, t.width) })
	}
	if e, ok := r.elementsOf(r.knownClassAt(at)); ok {
		// The class says it all, also whether the numbers in it are signed.
		seen, possible = nil, slices.DeleteFunc(possible, func(p elements) bool { return p.data != e.data || p.size != e.size || p.tagged != e.tagged })
		for n := range possible {
			possible[n] = e
		}
	} else if len(seen) == 0 {
		return 0, elements{}, "element-layout"
	}
	if len(possible) == 0 {
		return 0, elements{}, "element-layout"
	}
	for _, e := range possible[1:] {
		if e.at(n) != possible[0].at(n) || e.size != possible[0].size {
			return 0, elements{}, "element-layout"
		}
		// A list of 8-byte numbers and one of pointers look the same.
		possible[0].tagged = possible[0].tagged || e.tagged
		possible[0].isString = possible[0].isString && e.isString
	}
	e := possible[0]
	for _, s := range seen {
		sign := unsigned
		if s.Signed {
			sign = signed
		}
		switch {
		case !s.Loaded || e.tagged:
		case e.sign == unknownSign:
			e.sign = sign
		case e.sign != sign:
			return 0, elements{}, "sign"
		}
	}
	return e.at(n) - 1, e, ""
}

// index reads element i of base, of a string its code unit.
func (r *replayer) index(base, i Value, at any) (Value, elements) {
	off, e, why := r.element(base, i)
	if why != "" {
		return tainted(why), e
	}
	if base.Kind == Fresh {
		return r.loadFresh(base, off, int(min(e.size, 8)), at), e
	}
	start, _ := r.address(base)
	addr := start + uint64(off)
	if width, _, why := r.access(addr); why == "" && int64(width) != e.size {
		return tainted("load-width"), e
	}
	return r.load(addr, e.tagged, e.sign, at), e
}
