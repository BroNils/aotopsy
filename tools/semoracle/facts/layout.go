package facts

// The address map: where the snapshot's objects, the pool and the Thread lie, and
// what they hold.

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf16"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
	"aotopsy/tools/semoracle/mem"
)

const (
	thrBase    uint64 = 0x2_0000_0000
	thrSize           = 1 << 14 // more than any version's Thread
	poolBase   uint64 = 0x2_1000_0000
	staticBase uint64 = 0x2_2000_0000
	// unresolvedBase is where pool words point that the VM fills at run time with
	// an address this package does not know. No code lies there.
	unresolvedBase uint64 = 0x2_3000_0000

	objectAlignment = 16 // SDK @3.13.0 runtime/vm/pointer_tagging.h:33
	opaqueBase      = mem.HeapBase + mem.ImageSize/2

	// FreshBase starts the part of the heap window, up to HeapBase + ImageSize,
	// that belongs to the objects a run allocates. Nothing of the snapshot lies
	// there, and no seeded pointer leads there.
	FreshBase = mem.HeapBase + 3*mem.ImageSize/4
)

// Null is the tagged address of null.
func (i *Image) Null() uint64 { return mem.Null }

// Bool is the tagged address of a bool: null plus 2 or 3 object alignments (SDK
// @2.10.0 runtime/vm/pointer_tagging.h:40-41, @3.13.0 :44-45).
func (i *Image) Bool(b bool) uint64 {
	if b {
		return mem.Null + 2*objectAlignment
	}
	return mem.Null + 3*objectAlignment
}

// ThrBase is the address of the Thread.
func (i *Image) ThrBase() uint64 { return thrBase }

// PoolBase is the untagged address of the ObjectPool.
func (i *Image) PoolBase() uint64 { return poolBase }

// StaticBase is the address of the static field table, whose slots are 8 bytes
// (sdk.FieldTableSlotBytes).
func (i *Image) StaticBase() uint64 { return staticBase }

// PoolWord is the word a load of pool entry idx yields.
func (i *Image) PoolWord(idx int) uint64 { return i.words[idx] }

// ObjectAt is the object behind a full-width tagged pointer: null, a bool, an
// object of the pool, one that a pool array holds or a string of one character.
func (i *Image) ObjectAt(word uint64) (PoolSlot, bool) {
	s, ok := i.objects[word]
	return s, ok
}

// Populate writes the pool with its objects, null, the bools and the Thread, and
// protects them for every run. In the Thread it fixes null, the bools, the
// sentinel of uninitialised fields, the heap base, the static field table, the table of
// the strings of one character and the entries of the stubs whose address is known. Everything else there keeps its
// seeded content: the stack limit, the allocation area and the barrier mask belong
// to the vector, and the Code objects of stubs (*_stub), the runtime entries and
// the dispatch table are not modelled. The static fields are seeded and stay
// unprotected (R7). A location that is learned as mem.SlotBool holds one of the
// image's two bools.
func (i *Image) Populate(m *mem.Memory) {
	m.SetBools(i.Bool(true), i.Bool(false))
	m.MapImage(mem.HeapBase, i.known)
	m.MapImage(poolBase, i.poolImg)
	for _, o := range i.opaque {
		for _, w := range o.words {
			m.Set(o.addr+w.off, 8, w.value)
		}
	}
	if n := len(i.opaque); n > 0 {
		last := i.opaque[n-1]
		m.ProtectImage(opaqueBase, last.addr+last.size)
	}
	for off, v := range i.thr {
		m.Set(thrBase+uint64(off), 8, v)
	}
	m.ProtectImage(thrBase, thrBase+thrSize)
}

// opaqueObject is an object of which only a few words are known.
type opaqueObject struct {
	addr, size uint64
	words      []opaqueWord
}

type opaqueWord struct{ off, value uint64 }

// layout places objects in the image part of the heap window.
type layout struct {
	img     *Image
	profile *snapshot.VersionProfile
	core    sdk.CoreVMLayout
	cidPos  int
	next    uint64 // of the opaque objects
	byRef   map[int]uint64
	err     error
	// entries are the entry offsets of the Code at a payload and whether it has a
	// monomorphic entry.
	entries func(va uint64) (entry, unchecked int64, monomorphic bool)
}

func newLayout(img *Image, p *snapshot.VersionProfile) *layout {
	core, ok := sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	pos, _, okTag := snapshot.ClassIdTagLayout(img.Version)
	if !ok || !okTag {
		panic(fmt.Sprintf("facts: no object layout for Dart %q", img.Version))
	}
	l := &layout{
		img: img, profile: p, core: core, cidPos: pos, next: opaqueBase, byRef: map[int]uint64{},
		entries: func(va uint64) (int64, int64, bool) {
			f, _ := img.Func(va)
			return int64(f.Entry), int64(f.Entry), f.Entry != 0
		},
	}
	null := l.reserve(4 * objectAlignment) // null, padding, true, false
	boolClass, nullClass := img.classNamed("bool"), img.classNamed("Null")
	l.header(null, nullClass)
	img.objects[img.Null()] = PoolSlot{Kind: cluster.PoolTagged, Class: nullClass, Ref: baseRef(p, "null")}
	for _, b := range []bool{true, false} {
		w := img.Bool(b)
		l.header(w-1, boolClass)
		if b {
			l.put(w-1+8, 1, 1) // value_, SDK @3.13.0 runtime/vm/raw_object.h:3499
		}
		img.objects[w] = PoolSlot{Kind: cluster.PoolTagged, Class: boolClass, Ref: baseRef(p, strconv.FormatBool(b))}
	}
	return l
}

func baseRef(p *snapshot.VersionProfile, name string) int {
	return slices.Index(snapshot.BaseObjectNames(p.DartVersion), name) + 1
}

// reserve returns the untagged address of size fresh bytes of known content.
func (l *layout) reserve(size int) uint64 {
	at := mem.HeapBase + uint64(len(l.img.known))
	size = (size + objectAlignment - 1) &^ (objectAlignment - 1)
	if at+uint64(size) > opaqueBase {
		l.err = fmt.Errorf("the pool's strings and arrays do not fit %d bytes", opaqueBase-mem.HeapBase)
		return mem.HeapBase
	}
	l.img.known = append(l.img.known, make([]byte, size)...)
	return at
}

func (l *layout) put(addr uint64, width int, v uint64) {
	for n := range width {
		l.img.known[addr-mem.HeapBase+uint64(n)] = byte(v >> (8 * n))
	}
}

// tags is an object header: the class id and nothing else. A zero hash means not
// computed yet, and with the generation and marking bits clear no store of the
// object needs a write barrier (SDK @2.10.0 runtime/vm/raw_object.h:110-131,
// @3.13.0 runtime/vm/raw_object.h:189-250).
func (l *layout) tags(class int32) uint64 { return uint64(max(class, 0)) << l.cidPos }

func (l *layout) header(at uint64, class int32) { l.put(at, 8, l.tags(class)) }

// object is the tagged word for s, whose object it places when it is new.
func (l *layout) object(s PoolSlot) uint64 {
	if s.IsSmi {
		return uint64(s.Smi) << 1 // kSmiTagShift, SDK @3.13.0 runtime/vm/pointer_tagging.h:93
	}
	if s.Ref > 0 {
		for _, w := range []uint64{l.img.Null(), l.img.Bool(true), l.img.Bool(false)} {
			if l.img.objects[w].Ref == s.Ref {
				return w
			}
		}
		if w, ok := l.byRef[s.Ref]; ok {
			return w
		}
	}
	ct := l.profile.CIDs
	var at uint64
	switch {
	case s.IsStr:
		at = l.string(s)
	case s.Data != nil:
		at = l.typedData(s)
	case s.ArgsDesc != nil:
		at = l.argsDescriptor(s.ArgsDesc)
	case s.Class > 0 && (s.Class == int32(ct.Double) || s.Class == int32(ct.Mint)):
		// Double and Mint hold their value at the same offset.
		at = l.reserve(16)
		l.header(at, s.Class)
		l.put(at+uint64(l.core.DoubleValueOff), 8, uint64(s.Imm))
	default:
		at = l.opaque(s)
	}
	if s.Ref > 0 {
		l.byRef[s.Ref] = at + 1
	}
	l.img.objects[at+1] = s
	return at + 1
}

func (l *layout) string(s PoolSlot) uint64 {
	units := utf16.Encode([]rune(s.Str))
	oneByte := s.Class == int32(l.profile.CIDs.OneByteString)
	width, class := 1, l.profile.CIDs.OneByteString
	if !oneByte && (s.Class == int32(l.profile.CIDs.TwoByteString) || slices.Max(append(units, 0)) > 0xff) {
		width, class = 2, l.profile.CIDs.TwoByteString
	}
	data := l.core.OneByteStringData // the same for both
	at := l.reserve(int(data) + len(units)*width)
	l.header(at, int32(class))
	l.smi(at+uint64(l.core.StringLengthOff), len(units))
	for n, u := range units {
		l.put(at+uint64(data)+uint64(n*width), width, uint64(u))
	}
	return at
}

// smi writes a non-negative Smi field. Its upper half is padding or zero when
// the field is compressed, so the width only matters for what follows it.
func (l *layout) smi(at uint64, v int) { l.put(at, l.img.slotSize(), uint64(v)<<1) }

func (l *layout) arraySize(n int) int {
	return int(l.core.ArrayDataOff) + n*l.img.slotSize()
}

// array fills in an array of len(elems) elements at the reserved address at.
func (l *layout) array(at uint64, class int32, typeArgs uint64, elems []uint64) {
	if l.err != nil {
		return
	}
	slot := l.img.slotSize()
	l.header(at, class)
	l.put(at+uint64(l.core.ArrayTypeArgsOff), slot, typeArgs)
	l.smi(at+uint64(l.core.ArrayLengthOff), len(elems))
	for n, e := range elems {
		l.put(at+uint64(l.core.ArrayDataOff)+uint64(n*slot), slot, e)
	}
}

// argsDescriptor builds the immutable array of a descriptor that is not in the
// snapshot: type argument count, count, size, positional count, name and position
// of every named argument, null (SDK @3.9.2 runtime/vm/dart_entry.cc:577-615).
func (l *layout) argsDescriptor(d *ArgsDescriptor) uint64 {
	smi := func(v int) uint64 { return uint64(v) << 1 }
	elems := []uint64{smi(d.TypeArgs), smi(d.Count), smi(d.Size), smi(d.Positional)}
	for n, name := range d.Names {
		elems = append(elems, l.object(PoolSlot{IsStr: true, Str: name}), smi(d.Positional+n))
	}
	elems = append(elems, l.img.Null())
	at := l.reserve(l.arraySize(len(elems)))
	l.array(at, int32(l.profile.CIDs.ImmutableArray), l.img.Null(), elems)
	return at
}

func (l *layout) typedData(s PoolSlot) uint64 {
	of, ok := l.img.TypedDataOf(s.Class)
	if s.Class <= 0 {
		of, ok = TypedDataAllocatedBy("AllocateInt32Array")
	}
	if !ok {
		l.err = fmt.Errorf("class id %d is not typed data", s.Class)
		return mem.HeapBase
	}
	payload := uint64(l.img.TypedDataPayload())
	at := l.reserve(int(payload) + len(s.Data))
	l.header(at, l.img.TypedDataClass(of))
	l.put(at+TypedDataPointerOff, 8, at+payload)
	l.smi(at+uint64(l.core.TypedDataBaseLengthOff), len(s.Data)/of.Size)
	copy(l.img.known[at+payload-mem.HeapBase:], s.Data)
	return at
}

// opaque places an object of which generated code may only trust the header, and
// the code addresses in a Code or a type.
func (l *layout) opaque(s PoolSlot) uint64 {
	const unit = 256 // more than any fixed-size VM object
	size := uint64(max(l.img.classes[s.Class].SizeBytes, 1)+unit-1) &^ (unit - 1)
	// A page starts with an object: mem takes the first word of a page for a header.
	if room := mem.PageSize - l.next%mem.PageSize; size > room {
		l.next += room
	}
	o := opaqueObject{addr: l.next, size: size, words: []opaqueWord{{0, l.tags(s.Class)}}}
	l.next += size
	if l.next > FreshBase {
		l.err = fmt.Errorf("the pool's objects do not fit %d bytes", FreshBase-opaqueBase)
	}
	if s.StubVA != 0 {
		// entry_point_, monomorphic_entry_point_, unchecked_entry_point_,
		// monomorphic_unchecked_entry_point_ (SDK @3.13.0
		// runtime/vm/raw_object.h:2006-2043; the same offsets in @2.10.0
		// runtime/vm/compiler/runtime_offsets_extracted.h). The monomorphic entry
		// is 8 bytes in when there is one (SDK @2.10.0 runtime/vm/object.h:5475,
		// 5485, @3.13.0 runtime/vm/object.h:5848, 5858).
		entry, unchecked, monomorphic := l.entries(s.StubVA)
		mono := s.StubVA
		if monomorphic {
			mono += 8
		}
		o.words = append(o.words,
			opaqueWord{8, s.StubVA + uint64(entry)}, opaqueWord{16, mono},
			opaqueWord{24, s.StubVA + uint64(unchecked)}, opaqueWord{32, mono + uint64(unchecked-entry)})
	}
	if va, ok := l.img.typeTests[s.Ref]; ok {
		// type_test_stub_entry_point_, SDK @2.10.0 runtime/vm/raw_object.h:2208,
		// @3.13.0 runtime/vm/raw_object.h:2978.
		off, _ := sdk.AbstractTypeTTSEntryPointOffset(l.img.Version)
		o.words = append(o.words, opaqueWord{uint64(off), va})
	}
	l.img.opaque = append(l.img.opaque, o)
	return o.addr
}

// poolWord is what entry idx holds. object places the object of a tagged entry.
func (l *layout) poolWord(s PoolSlot, idx int, object func() uint64) uint64 {
	switch {
	case s.Kind == cluster.PoolTagged:
		return object()
	case s.Kind == cluster.PoolImmediate:
		return uint64(s.Imm)
	case s.StubVA != 0:
		return s.StubVA
	}
	// A native function's lazy link entry, or a stub without a known address.
	return unresolvedBase + uint64(idx)*objectAlignment
}

// characters places the VM's table of the strings of one Latin-1 character, by code unit (SDK
// @2.10.0 runtime/vm/symbols.h:542-546, 721-723, @3.13.0 runtime/vm/symbols.h:34-38, 144). The
// code loads `s[i]` from it. They are canonical, so a constant of the pool is the same object.
func (l *layout) characters() uint64 {
	constants := map[string]uint64{}
	for w, s := range l.img.objects {
		if s.IsStr && s.Class != int32(l.profile.CIDs.TwoByteString) {
			constants[s.Str] = w
		}
	}
	const count = 256
	table := l.reserve(8 * count)
	for c := range count {
		s := string(rune(c))
		w, ok := constants[s]
		if !ok {
			w = l.object(PoolSlot{IsStr: true, Str: s, Class: int32(l.profile.CIDs.OneByteString)})
		}
		l.put(table+uint64(8*c), 8, w)
	}
	return table
}

// finish writes the pool object and the Thread.
func (l *layout) finish() error {
	img := l.img
	img.poolImg = make([]byte, img.PoolOffset(len(img.words)))
	binary.LittleEndian.PutUint64(img.poolImg, l.tags(int32(l.profile.CIDs.ObjectPool)))
	// length_, a plain integer (SDK @3.13.0 runtime/vm/raw_object.h:2167).
	binary.LittleEndian.PutUint64(img.poolImg[8:], uint64(len(img.words)))
	for n, w := range img.words {
		binary.LittleEndian.PutUint64(img.poolImg[img.PoolOffset(n):], w)
	}

	img.thr = map[int]uint64{}
	target, ok := vmtables.TargetProfileFromVersion(l.profile, img.Arch == binfmt.ArchARM64)
	if !ok {
		return fmt.Errorf("no Thread layout for Dart %s", img.Version)
	}
	stubs := vmtables.ThreadStubOffsets(target)
	for off, field := range vmtables.THRFields(target) {
		if off < 0 || off+8 > thrSize {
			return fmt.Errorf("field %s of the Thread lies at %#x", field, off)
		}
		switch field {
		case "object_null":
			img.thr[off] = img.Null()
		case "bool_true":
			img.thr[off] = img.Bool(true)
		case "bool_false":
			img.thr[off] = img.Bool(false)
		case "object_sentinel": // SDK @3.11.0 runtime/vm/thread.h:187, @3.13.0 :189
			img.thr[off] = l.object(PoolSlot{Class: int32(l.profile.CIDs.Sentinel), Ref: baseRef(l.profile, "sentinel")})
		case "heap_base": // of null's window, SDK @3.13.0 runtime/vm/thread.cc:187-189
			img.thr[off] = mem.HeapBase
		case "field_table_values":
			img.thr[off] = staticBase
		case "predefined_symbols_address":
			img.thr[off] = l.characters()
		default:
			if va := img.stubVA(stubs[int64(off)]); va != 0 {
				img.thr[off] = va
			}
		}
	}
	return l.err
}
