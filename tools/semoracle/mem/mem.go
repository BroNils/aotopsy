// Package mem is the execution oracle's synthetic memory: a latent address space
// whose contents are a pure function of the vector seed, the address and the
// epoch, so that the machine side (Unicorn) and the text side (the replay of the
// pseudocode) read the same bytes whoever reads first (docs/rsi/ORACLE.md R2,
// R5, R6, R7). Nothing is allocated up front.
//
// Addresses. Latent object id lives at HeapBase + id*PageSize and is referred to
// by its tagged address, one above (kHeapObjectTag = 1, SDK @3.13.0
// runtime/vm/pointer_tagging.h:89-90). Object 0 is null, and no seeded pointer
// picks it. HeapBase is 4 GiB aligned, so the low 32 bits of a heap pointer are
// its compressed form and HeapBase|low32 gets it back, as generated code does
// with HEAP_BITS (SDK @3.13.0
// runtime/vm/compiler/assembler/assembler_arm64.cc:1148-1150).
//
// Slots. Contents are cut into slots the size of a tagged field: 4 bytes with
// compressed pointers or on a 32-bit target, else 8. A slot holds one SlotKind,
// chosen by the seed (3/8 Smi, 3/8 pointer, 1/8 null, 1/8 raw) unless SetKind
// learned it. A seeded Smi is 0..7. Compressed builds still have full-width
// pointers (the static field table, SDK @3.13.0 runtime/vm/field_table.h:110),
// so a kind learned for an 8-byte aligned address covers all 8 bytes, unless one
// was also learned for the upper 4. How a 32-bit machine side addresses the heap
// window, which starts above 4 GiB, is not settled here.
//
// Headers. The first word of every page in the heap window is an object header
// (the tags word, a uword at offset 0: SDK @2.18.0 runtime/vm/raw_object.h:497,
// @3.13.0 runtime/vm/raw_object.h:189). It is random until SetClass puts a class
// id there, and is never mutated.
//
// Epochs. Mutate starts the next epoch, which is what a call did to memory: a
// seeded half of all slots gets a new value of the same kind, whether or not
// anyone has read them, except headers, Protect-ed ranges and Set content. Such
// an overwrite also replaces what either side stored there in an earlier epoch.
// Each Side sees its own stores and never the other's.
//
// Reset starts another run of the same vector: epoch 0, no stores, no access
// log, no handed-out pages. Set, SetClass, SetKind and Protect stay.
//
// With Unicorn. Page is the Machine side's image at the current epoch. After
// Mutate, Changed lists the 4-byte units of the pages handed out that must be
// rewritten, each with Load(unit, 4, Epoch(), Machine). The machine side logs its
// own loads with Record, which is what Accesses returns; Load logs nothing.
//
// A Memory is not safe for concurrent use.
package mem

import (
	"fmt"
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

	heapSize = uint64(1) << 32
	objects  = heapSize / PageSize
)

// SlotKind is what a slot holds in this vector.
type SlotKind uint8

const (
	SlotSmi SlotKind = iota
	SlotPointer
	SlotNull
	SlotRaw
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
// the memory address Addr.
type Loc struct {
	Kind LocKind
	N    int
	Addr uint64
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

// Memory is one vector's memory.
type Memory struct {
	seed            uint64
	layout          Layout
	slot            uint64
	cidPos, cidSize int

	// Stay across Reset.
	fixed     map[uint64]byte
	kinds     map[Loc]SlotKind
	protected [][2]uint64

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
		fixed: map[uint64]byte{}, kinds: map[Loc]SlotKind{}, pages: map[uint64]bool{},
	}
	m.Reset()
	return m
}

// Pointer is the tagged address of latent object id, id < 1<<20.
func (m *Memory) Pointer(id uint32) uint64 {
	return HeapBase + uint64(id)*PageSize + uint64(sdk.HeapObjectTag)
}

// SetKind fixes the kind a location holds, learned from a faulting run.
func (m *Memory) SetKind(at Loc, k SlotKind) {
	if at.Kind == MemSlot {
		at = Loc{Kind: MemSlot, Addr: at.Addr &^ (m.slot - 1)}
	}
	m.kinds[at] = k
}

// Set fixes width bytes of content at addr, for both sides and every epoch.
func (m *Memory) Set(addr uint64, width int, v uint64) {
	for i := range width {
		m.fixed[addr+uint64(i)] = byte(v >> (8 * i))
	}
}

// SetClass writes cid into the header of the object at the tagged address
// objAddr. The ClassIdTag bits come from snapshot.ClassIdTagLayout (SDK @2.18.0
// runtime/vm/raw_object.h:171-172, @3.13.0 runtime/vm/raw_object.h:309-310); it
// lies in the low 4 bytes of the tags word on every version.
func (m *Memory) SetClass(objAddr uint64, cid uint32) {
	tags := objAddr - uint64(sdk.HeapObjectTag)
	var word uint64
	for i := range 4 {
		b, _ := m.shared(tags+uint64(i), 0)
		word |= uint64(b) << (8 * i)
	}
	mask := uint64(1)<<m.cidSize - 1
	m.Set(tags, 4, word&^(mask<<m.cidPos)|(uint64(cid)&mask)<<m.cidPos)
}

// Epoch is the number of Mutate calls since Reset.
func (m *Memory) Epoch() int { return m.epoch }

// Mutate starts the next epoch (R7).
func (m *Memory) Mutate() { m.epoch++ }

// Load is the value side reads at epoch at.
func (m *Memory) Load(addr uint64, width int, at int, side Side) uint64 {
	var v uint64
	for i := range width {
		v |= uint64(m.byteAt(addr+uint64(i), at, side)) << (8 * i)
	}
	return v
}

// Store records that side wrote v at epoch at.
func (m *Memory) Store(addr uint64, width int, v uint64, at int, side Side) {
	for i := range width {
		a := addr + uint64(i)
		m.stores[side][a] = append(m.stores[side][a], stored{at, byte(v >> (8 * i))})
	}
}

// Value is the word at a location. Outside memory it is what the seed, or a
// learned kind, puts in that register, stack slot or call result. A MemSlot is
// read as the machine side would at the current epoch.
func (m *Memory) Value(at Loc) uint64 {
	if at.Kind == MemSlot {
		return m.Load(at.Addr, m.layout.WordSize, m.epoch, Machine)
	}
	kind, learned := m.kinds[at]
	if !learned {
		kind = seededKind(mix(m.seed, saltKind, uint64(at.Kind), uint64(at.N)))
	}
	v := m.value(kind, mix(m.seed, saltValue, uint64(at.Kind), uint64(at.N)))
	if m.layout.WordSize == 4 {
		v = uint64(uint32(v))
	}
	return v
}

// Protect keeps [from, to) from ever being mutated: the pool, the frame, THR and
// fresh objects that have not escaped.
func (m *Memory) Protect(from, to uint64) {
	m.protected = append(m.protected, [2]uint64{from, to})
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
	m.pages[base] = true
	img := make([]byte, PageSize)
	for i := range img {
		img[i] = m.byteAt(base+uint64(i), m.epoch, Machine)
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
		for unit := page; unit < page+PageSize; unit += 4 {
			for i := range uint64(4) {
				if _, written := m.shared(unit+i, m.epoch); written == m.epoch {
					out = append(out, unit)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// Reset starts another run of the same vector.
func (m *Memory) Reset() {
	m.epoch = 0
	m.stores = [2]map[uint64][]stored{{}, {}}
	m.accesses = nil
	clear(m.pages)
}

// byteAt is the newest of the shared content and side's stores as of epoch at.
func (m *Memory) byteAt(addr uint64, at int, side Side) byte {
	b, written := m.shared(addr, at)
	for _, s := range m.stores[side][addr] {
		if s.epoch >= written && s.epoch <= at {
			b, written = s.b, s.epoch
		}
	}
	return b
}

// shared is the byte both sides find at epoch at before their own stores, and
// the epoch in which it was last written.
func (m *Memory) shared(addr uint64, at int) (byte, int) {
	if b, ok := m.fixed[addr]; ok {
		return b, 0
	}
	base := addr &^ (m.slot - 1)
	kind, learned := m.kinds[Loc{Kind: MemSlot, Addr: base}]
	if !learned && m.slot == 4 && m.layout.WordSize == 8 && base%8 == 4 {
		// The upper half of a full word learned 4 bytes below is part of it.
		if k, ok := m.kinds[Loc{Kind: MemSlot, Addr: base - 4}]; ok {
			base, kind, learned = base-4, k, true
		}
	}
	header := addr-HeapBase < heapSize && addr%PageSize < uint64(m.layout.WordSize)
	switch {
	case header:
		kind = SlotRaw
	case !learned:
		kind = seededKind(mix(m.seed, saltKind, base))
	}
	written := 0
	if !header && !m.isProtected(addr) {
		written = m.lastMutation(base, at)
	}
	word := m.value(kind, mix(m.seed, saltValue, base, uint64(written)))
	return byte(word >> (8 * (addr - base))), written
}

func (m *Memory) isProtected(addr uint64) bool {
	return slices.ContainsFunc(m.protected, func(r [2]uint64) bool { return addr >= r[0] && addr < r[1] })
}

// lastMutation is the newest epoch up to at whose call overwrote the slot at
// base, 0 if none did.
func (m *Memory) lastMutation(base uint64, at int) int {
	for e := at; e > 0; e-- {
		if mix(m.seed, saltMutate, base, uint64(e))&1 == 1 {
			return e
		}
	}
	return 0
}

// value is the word of kind k that h picks.
func (m *Memory) value(k SlotKind, h uint64) uint64 {
	switch k {
	case SlotSmi:
		return (h % 8) << 1 // kSmiTagShift, SDK @3.13.0 runtime/vm/pointer_tagging.h:93
	case SlotPointer:
		return m.Pointer(uint32(1 + h%(objects-1)))
	case SlotNull:
		return Null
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
