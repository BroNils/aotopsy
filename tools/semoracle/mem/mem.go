// Package mem is the execution oracle's synthetic memory: a latent address space
// whose contents are a pure function of the vector seed, the address and the
// epoch, so that the machine side (Unicorn) and the text side (the replay of the
// pseudocode) read the same bytes whoever reads first (tools/semoracle/RULES.md R2,
// R5, R6, R7). Nothing is allocated up front.
//
// Addresses. The heap window is 4 GiB. Its first ImageSize bytes belong to the
// objects of the snapshot: null at HeapBase, then whatever facts places there.
// Latent object id lives behind them, at HeapBase + ImageSize + id*PageSize.
// Objects are referred to by their tagged address, one above (kHeapObjectTag = 1,
// SDK @3.13.0 runtime/vm/pointer_tagging.h:89-90). Seeded pointers pick latent
// objects only, never null or the image. HeapBase is 4 GiB aligned, so the low 32
// bits of a heap pointer are its compressed form and HeapBase|low32 gets it back,
// as generated code does with HEAP_BITS (SDK @3.13.0
// runtime/vm/compiler/assembler/assembler_arm64.cc:1148-1150).
//
// Slots. Contents are cut into slots the size of a tagged field: 4 bytes with
// compressed pointers or on a 32-bit target, else 8. A slot holds one SlotKind,
// chosen by the seed (3/8 Smi, 3/8 pointer, 1/8 null, 1/8 raw) unless SetKind
// learned it. A seeded Smi is 0..7. A bool is only ever learned, and is one of the two
// objects that SetBools names. Compressed builds still have full-width
// pointers (the static field table, SDK @3.13.0 runtime/vm/field_table.h:110),
// so SetKind takes the width of the load the value came from: an 8-byte load
// covers 8 bytes, anything narrower one slot. Load, Store and Set take 1 to 8
// bytes; a wider access is several. How a 32-bit machine side addresses the heap
// window, which starts above 4 GiB, is not settled here.
//
// Headers. The first word of every page in the heap window is an object header
// (the tags word, a uword at offset 0: SDK @2.18.0 runtime/vm/raw_object.h:497,
// @3.13.0 runtime/vm/raw_object.h:189). It is random until SetClass puts a class
// id there, and is never mutated.
//
// Epochs. Mutate starts the next epoch, which is what a call did to memory: a
// seeded half of all slots gets a new value of the same kind, whether or not
// anyone has read them, except headers, protected ranges and Set content. Such
// an overwrite also replaces what either side stored there in an earlier epoch.
// Each Side sees its own stores and never the other's.
//
// Protection has two forms, and both cover every slot they touch. ProtectImage is
// part of the image: all epochs of all runs, and only before a run starts (its
// first Mutate, Page or Load). Protect belongs to the current run: it stops the
// mutations of later epochs until Unprotect, and leaves alone what was already
// readable. MapImage is ProtectImage for a range whose bytes are known: every
// vector shares them, only Set overrides them.
//
// Reset starts another run of the same vector: epoch 0, no stores, no access
// log, no handed-out pages, no Protect. Set, SetValue, classes, SetKind, SetBools,
// ProtectImage and MapImage stay.
//
// With Unicorn. Page is the Machine side's image at the current epoch. After
// Mutate, Changed lists the 4-byte units of the pages handed out that must be
// rewritten, each with Load(unit, 4, Epoch(), Machine). The machine side logs its
// own loads with Record, which is what Accesses returns; Load logs nothing.
//
// A Memory is not safe for concurrent use.
package mem

import (
	"encoding/binary"
	"fmt"
	"math"
	"slices"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
)

const (
	// HeapBase starts the latent heap, [HeapBase, HeapBase+4 GiB): one
	// compressed-pointer window.
	HeapBase uint64 = 0x1_0000_0000
	// PageSize is the size of what Page returns, and the distance between latent
	// objects.
	PageSize = 4096
	// Null is the tagged address of the null object.
	Null = HeapBase + uint64(sdk.HeapObjectTag)
	// ImageSize is the part of the window that holds the snapshot's objects.
	ImageSize = 256 << 20

	heapSize = uint64(1) << 32
	objects  = (heapSize - ImageSize) / PageSize
)

// SlotKind is what a slot holds in this vector.
type SlotKind uint8

const (
	SlotSmi SlotKind = iota
	SlotPointer
	SlotNull
	SlotRaw
	// The others are never seeded, only learned.
	SlotBool   // see SetBools
	SlotInt    // 0 to 127, no Smi
	SlotDouble // a multiple of 1/16 between -128 and 128
)

// LocKind is the sort of place a value came from.
type LocKind uint8

const (
	Reg LocKind = iota
	FPReg
	StackSlot
	MemSlot
	CallResult
)

// Loc names where a value came from: register, stack slot or call number N, or
// the load of Width bytes at the memory address Addr.
type Loc struct {
	Kind  LocKind
	N     int
	Addr  uint64
	Width int
}

// Side is one of the two executions that are compared.
type Side uint8

const (
	Machine Side = iota
	Text
)

// Access is one load the machine side made.
type Access struct {
	Addr  uint64
	Width int
	FP    bool
	Epoch int
	Seq   int
}

// Layout is what the contents depend on in the binary under test.
type Layout struct {
	Compressed  bool
	WordSize    int    // 8 or 4
	DartVersion string // decides where SetClass puts the class id
}

type stored struct {
	epoch int
	b     byte
}

// unitBytes is the granularity of contents: no slot is smaller, and every slot
// starts at a multiple of it.
const unitBytes = 4

// unitContent is what is known about some of the bytes of a unit.
type unitContent struct {
	b     [unitBytes]byte
	known [unitBytes]bool
}

// learnedSlot is what SetKind knows about the memory starting at an address.
type learnedSlot struct {
	width uint64
	kind  SlotKind
}

// span is the address range [from, to).
type span struct{ from, to uint64 }

func (s span) overlaps(o span) bool { return max(s.from, o.from) < min(s.to, o.to) }

// mapped is content that starts at from.
type mapped struct {
	from    uint64
	content []byte
}

// guard is one Protect (on) or Unprotect, made at epoch.
type guard struct {
	span
	epoch int
	on    bool
}

// Memory is one vector's memory.
type Memory struct {
	seed            uint64
	layout          Layout
	slot            uint64
	cidPos, cidSize int

	// Stay across Reset.
	fixed  map[uint64]unitContent // Set, by unit
	slots  map[uint64]learnedSlot // learned memory
	kinds  map[Loc]SlotKind       // learned registers, stack slots, call results
	values map[Loc]uint64         // SetValue, of the same
	image  []span                 // ProtectImage
	bytes  []mapped               // MapImage
	bools  [2]uint64              // SetBools
	// assumed are the objects, by tagged address, whose class is from AssumeClass.
	assumed map[uint64]bool

	// Of the current run.
	started  bool // Mutate, Page or Load has been called
	guards   []guard
	epoch    int
	stores   [2]map[uint64][]stored // by Side, then byte address
	accesses []Access
	pages    map[uint64]bool
}

// New returns the memory of one vector. It panics when the Dart version has no
// known class id layout: there is no header it could write.
func New(seed uint64, l Layout) *Memory {
	pos, size, ok := snapshot.ClassIdTagLayout(l.DartVersion)
	if !ok {
		panic(fmt.Sprintf("mem: no class id layout for Dart %q", l.DartVersion))
	}
	slot := uint64(8)
	if l.Compressed || l.WordSize == 4 {
		slot = 4
	}
	m := &Memory{
		seed: seed, layout: l, slot: slot, cidPos: pos, cidSize: size,
		fixed: map[uint64]unitContent{}, slots: map[uint64]learnedSlot{}, kinds: map[Loc]SlotKind{},
		values: map[Loc]uint64{}, assumed: map[uint64]bool{}, pages: map[uint64]bool{},
	}
	m.Reset()
	return m
}

// Pointer is the tagged address of latent object id. It panics when the window
// has no such object.
func (m *Memory) Pointer(id uint32) uint64 {
	if uint64(id) >= objects {
		panic(fmt.Sprintf("mem: latent object %d, the window holds %d", id, objects))
	}
	return HeapBase + ImageSize + uint64(id)*PageSize + uint64(sdk.HeapObjectTag)
}

// SetBools names the tagged addresses of true and false, which a location of kind
// SlotBool holds one of.
func (m *Memory) SetBools(yes, no uint64) { m.bools = [2]uint64{yes, no} }

// SetKind fixes the kind a location holds, learned from a faulting run or, for a
// bool, from how the code uses it. The last call wins where two of them cover the
// same memory. It panics for a bool before SetBools.
func (m *Memory) SetKind(at Loc, k SlotKind) {
	if k == SlotBool && m.bools == [2]uint64{} {
		panic("mem: SlotBool before SetBools")
	}
	if at.Kind != MemSlot {
		m.kinds[Loc{Kind: at.Kind, N: at.N}] = k
		return
	}
	checkWidth(at.Width)
	base, width := at.Addr&^(m.slot-1), m.slot
	if uint64(at.Width) > m.slot {
		width = 8
		delete(m.slots, base+4)
	}
	m.slots[base] = learnedSlot{width, k}
}

// SetValue fixes the word at a location, whatever kind it has.
func (m *Memory) SetValue(at Loc, v uint64) {
	if at.Kind == MemSlot {
		m.Set(at.Addr, at.Width, v)
		return
	}
	m.values[Loc{Kind: at.Kind, N: at.N}] = v
}

// Given is the word that SetValue has put at a location outside memory.
func (m *Memory) Given(at Loc) (v uint64, ok bool) {
	v, ok = m.values[Loc{Kind: at.Kind, N: at.N}]
	return v, ok
}

// Set fixes width bytes of content at addr, for both sides and every epoch. It panics
// below the heap window, where the machine has no memory.
func (m *Memory) Set(addr uint64, width int, v uint64) {
	checkWidth(width)
	if addr < HeapBase {
		panic(fmt.Sprintf("mem: content at %#x, below the heap window", addr))
	}
	for unit, end := addr&^(unitBytes-1), addr+uint64(width); unit < end; unit += unitBytes {
		c := m.fixed[unit]
		for n := range uint64(unitBytes) {
			if at := unit + n; at >= addr && at < end {
				c.b[n], c.known[n] = byte(v>>(8*(at-addr))), true
			}
		}
		m.fixed[unit] = c
	}
}

// SetClass writes cid into the header of the object at the tagged address
// objAddr. The ClassIdTag bits come from snapshot.ClassIdTagLayout (SDK @2.18.0
// runtime/vm/raw_object.h:171-172, @3.13.0 runtime/vm/raw_object.h:309-310); it
// lies in the low 4 bytes of the tags word on every version.
func (m *Memory) SetClass(objAddr uint64, cid uint32) {
	m.writeClass(objAddr, cid)
	delete(m.assumed, objAddr)
}

// AssumeClass does the same for a class that nobody knows to be the right one: the program
// may never have such an object there.
func (m *Memory) AssumeClass(objAddr uint64, cid uint32) {
	m.writeClass(objAddr, cid)
	m.assumed[objAddr] = true
}

func (m *Memory) writeClass(objAddr uint64, cid uint32) {
	tags := objAddr - uint64(sdk.HeapObjectTag)
	b, _ := m.shared(tags, 0) // objects are aligned to more than a unit
	word := uint64(binary.LittleEndian.Uint32(b[:]))
	mask := uint64(1)<<m.cidSize - 1
	m.Set(tags, 4, word&^(mask<<m.cidPos)|(uint64(cid)&mask)<<m.cidPos)
}

// HasClass reports whether the header of the object at the tagged address objAddr has
// been set. Any other header holds seeded content, which can look like a class id.
func (m *Memory) HasClass(objAddr uint64) bool {
	c := m.fixed[objAddr-uint64(sdk.HeapObjectTag)]
	return !slices.Contains(c.known[:], false)
}

// KnowsClass reports whether SetClass has said what the class of an object is.
func (m *Memory) KnowsClass(objAddr uint64) bool { return m.HasClass(objAddr) && !m.assumed[objAddr] }

// Epoch is the number of Mutate calls since Reset.
func (m *Memory) Epoch() int { return m.epoch }

// Mutate starts the next epoch (R7).
func (m *Memory) Mutate() {
	m.started = true
	m.epoch++
}

// Load is the value side reads at epoch at.
func (m *Memory) Load(addr uint64, width int, at int, side Side) uint64 {
	checkWidth(width)
	m.started = true
	var v uint64
	var b [unitBytes]byte
	var written [unitBytes]int
	for i := range uint64(width) {
		a := addr + i
		n := a % unitBytes
		if i == 0 || n == 0 {
			b, written = m.shared(a-n, at)
		}
		v |= uint64(m.newest(a, b[n], written[n], at, side)) << (8 * i)
	}
	return v
}

// Store records that side wrote v at epoch at.
func (m *Memory) Store(addr uint64, width int, v uint64, at int, side Side) {
	checkWidth(width)
	for i := range width {
		a := addr + uint64(i)
		m.stores[side][a] = append(m.stores[side][a], stored{at, byte(v >> (8 * i))})
	}
}

// Forget drops all that side has stored, for another replay beside the same run.
func (m *Memory) Forget(side Side) { clear(m.stores[side]) }

// Value is the word at a location. Outside memory it is what the seed, or a
// learned kind, puts in that register, stack slot or call result. A MemSlot is
// read as the machine side would at the current epoch.
func (m *Memory) Value(at Loc) uint64 {
	if at.Kind == MemSlot {
		return m.Load(at.Addr, at.Width, m.epoch, Machine)
	}
	if v, ok := m.Given(at); ok {
		return v
	}
	kind, learned := m.kinds[Loc{Kind: at.Kind, N: at.N}]
	if !learned {
		kind = seededKind(mix(m.seed, saltKind, uint64(at.Kind), uint64(at.N)))
	}
	v := m.value(kind, mix(m.seed, saltValue, uint64(at.Kind), uint64(at.N)))
	if m.layout.WordSize == 4 {
		v = uint64(uint32(v))
	}
	return v
}

// ProtectImage keeps [from, to) from ever being mutated, in every run: the pool,
// THR and whatever else is part of the image. It panics once the run has started,
// where it would rewrite what was read.
func (m *Memory) ProtectImage(from, to uint64) {
	if m.started {
		panic("mem: ProtectImage after the run has started, use Protect")
	}
	m.image = append(m.image, span{from, to})
}

// MapImage puts content into the image at from. The bytes are not copied, and
// the caller must not change them afterwards. Like ProtectImage it panics once
// the run has started.
func (m *Memory) MapImage(from uint64, content []byte) {
	m.ProtectImage(from, from+uint64(len(content)))
	m.bytes = append(m.bytes, mapped{from, content})
}

// Protect keeps [from, to) from being mutated by the calls that follow, until
// Unprotect or Reset: the frame, fresh objects that have not escaped.
func (m *Memory) Protect(from, to uint64) {
	m.guards = append(m.guards, guard{span{from, to}, m.epoch, true})
}

// Unprotect lets the calls that follow mutate [from, to) again. It does not lift
// ProtectImage.
func (m *Memory) Unprotect(from, to uint64) {
	m.guards = append(m.guards, guard{span{from, to}, m.epoch, false})
}

// Record logs one load by the machine side at the current epoch (R6).
func (m *Memory) Record(addr uint64, width int, fp bool) {
	m.accesses = append(m.accesses, Access{Addr: addr, Width: width, FP: fp, Epoch: m.epoch, Seq: len(m.accesses)})
}

// Accesses are the machine side's loads in order.
func (m *Memory) Accesses() []Access { return m.accesses }

// Page is the image of the page holding addr, as the machine side sees it now.
func (m *Memory) Page(addr uint64) []byte {
	base := addr &^ (PageSize - 1)
	m.started = true
	m.pages[base] = true
	img := make([]byte, 0, PageSize)
	for unit := base; unit < base+PageSize; unit += unitBytes {
		b, written := m.shared(unit, m.epoch)
		for n := range b {
			b[n] = m.newest(unit+uint64(n), b[n], written[n], m.epoch, Machine)
		}
		img = append(img, b[:]...)
	}
	return img
}

// Changed lists, in address order, the 4-byte units of the pages handed out that
// the last Mutate overwrote.
func (m *Memory) Changed() []uint64 {
	if m.epoch == 0 {
		return nil
	}
	var out []uint64
	for page := range m.pages {
		// Every call asks this for all the memory touched so far, and half of the slots are as
		// they were. So first comes what is cheap: whether the last call has changed the slot,
		// with only the ranges that lie at this page. A slot can begin in front of it.
		near := span{page - 8, page + PageSize + 8}
		image := slices.DeleteFunc(slices.Clone(m.image), func(s span) bool { return !s.overlaps(near) })
		guards := slices.DeleteFunc(slices.Clone(m.guards), func(g guard) bool { return !g.overlaps(near) })
		for unit := page; unit < page+PageSize; unit += unitBytes {
			base, width, _, _ := m.slotAt(unit)
			if m.isHeader(unit) || !m.isMutated(base, m.epoch) {
				continue
			}
			slot := span{base, base + width}
			if on, _ := guardedAt(guards, slot, m.epoch); on || slices.ContainsFunc(image, slot.overlaps) {
				continue
			}
			if c := m.known(unit); slices.Contains(c.known[:], false) {
				out = append(out, unit)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Reset starts another run of the same vector.
func (m *Memory) Reset() {
	m.started = false
	m.guards = nil
	m.epoch = 0
	m.stores = [2]map[uint64][]stored{{}, {}}
	m.accesses = nil
	clear(m.pages)
}

// newest is b, written in the given epoch, unless side stored something there
// later, up to epoch at.
func (m *Memory) newest(addr uint64, b byte, written, at int, side Side) byte {
	for _, s := range m.stores[side][addr] {
		if s.epoch >= written && s.epoch <= at {
			b, written = s.b, s.epoch
		}
	}
	return b
}

// shared is the unit both sides find at epoch at before their own stores, and
// the epochs in which its bytes were last written.
func (m *Memory) shared(unit uint64, at int) (b [unitBytes]byte, written [unitBytes]int) {
	c := m.known(unit)
	if !slices.Contains(c.known[:], false) {
		return c.b, written
	}
	base, width, kind, learned := m.slotAt(unit)
	header := m.isHeader(unit)
	switch {
	case header:
		kind = SlotRaw
	case !learned:
		kind = seededKind(mix(m.seed, saltKind, base))
	}
	epoch := 0
	if !header {
		epoch = m.lastMutation(base, width, at)
	}
	word := m.value(kind, mix(m.seed, saltValue, base, uint64(epoch))) >> (8 * (unit - base))
	for n := range c.b {
		if !c.known[n] {
			c.b[n], written[n] = byte(word>>(8*n)), epoch
		}
	}
	return c.b, written
}

// known are the bytes of a unit that are the same in every epoch, from Set and MapImage.
func (m *Memory) known(unit uint64) unitContent {
	c := m.fixed[unit]
	for _, r := range m.bytes {
		for n := range c.b {
			if off := unit + uint64(n) - r.from; !c.known[n] && off < uint64(len(r.content)) {
				c.b[n], c.known[n] = r.content[off], true
			}
		}
	}
	return c
}

// isHeader reports whether a unit belongs to the header of an object.
func (m *Memory) isHeader(unit uint64) bool {
	return unit-HeapBase < heapSize && unit%PageSize < uint64(m.layout.WordSize)
}

// slotAt is the slot holding addr, and its kind if one was learned.
func (m *Memory) slotAt(addr uint64) (base, width uint64, kind SlotKind, learned bool) {
	base = addr &^ (m.slot - 1)
	if s, ok := m.slots[base]; ok {
		return base, s.width, s.kind, true
	}
	// The upper half of a full word learned 4 bytes below is part of it.
	if below, ok := m.slots[base-4]; ok && below.width > m.slot {
		return base - 4, below.width, below.kind, true
	}
	return base, m.slot, 0, false
}

// lastMutation is the newest epoch up to at whose call overwrote the slot
// [base, base+width), 0 if none did.
func (m *Memory) lastMutation(base, width uint64, at int) int {
	slot := span{base, base + width}
	if slices.ContainsFunc(m.image, slot.overlaps) {
		return 0
	}
	for e := at; e > 0; e-- {
		on, since := guardedAt(m.guards, slot, e)
		switch {
		case on:
			e = since + 1 // no call mutated it in (since, e]
		case m.isMutated(base, e):
			return e
		}
	}
	return 0
}

// isMutated reports whether the call that began epoch e overwrote the slot at base, if
// nothing protects that.
func (m *Memory) isMutated(base uint64, e int) bool {
	return mix(m.seed, saltMutate, base, uint64(e))&1 == 1
}

// guardedAt reports whether guards protect a slot from the call that began epoch e, and
// since which epoch.
func guardedAt(guards []guard, slot span, e int) (on bool, since int) {
	for _, g := range guards {
		if g.epoch < e && g.overlaps(slot) {
			on, since = g.on, g.epoch
		}
	}
	return on, since
}

// checkWidth rejects what does not fit a word.
func checkWidth(width int) {
	if width < 1 || width > 8 {
		panic(fmt.Sprintf("mem: width %d, want 1 to 8 bytes", width))
	}
}

// value is the word of kind k that h picks.
func (m *Memory) value(k SlotKind, h uint64) uint64 {
	switch k {
	case SlotSmi:
		return (h % 8) << 1 // kSmiTagShift, SDK @3.13.0 runtime/vm/pointer_tagging.h:93
	case SlotPointer:
		return m.Pointer(uint32(h % objects))
	case SlotNull:
		return Null
	case SlotBool:
		return m.bools[h%2]
	case SlotInt:
		return h % 128
	case SlotDouble:
		return math.Float64bits(float64(int64(h%4096)-2048) / 16)
	}
	return h
}

func seededKind(h uint64) SlotKind {
	switch h % 8 {
	case 0, 1, 2:
		return SlotSmi
	case 3, 4, 5:
		return SlotPointer
	case 6:
		return SlotNull
	}
	return SlotRaw
}

// Salts keep the three seeded choices independent.
const (
	saltKind = iota
	saltValue
	saltMutate
)

// mix folds parts into 64 well-spread bits with the splitmix64 finalizer.
func mix(parts ...uint64) uint64 {
	var h uint64
	for _, p := range parts {
		h += p + 0x9e3779b97f4a7c15
		h = (h ^ h>>30) * 0xbf58476d1ce4e5b9
		h = (h ^ h>>27) * 0x94d049bb133111eb
		h ^= h >> 31
	}
	return h
}
