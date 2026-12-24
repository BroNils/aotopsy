package mem

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"aotopsy/internal/snapshot"
)

var (
	compressed = Layout{Compressed: true, WordSize: 8, DartVersion: "3.13.0"}
	full       = Layout{Compressed: false, WordSize: 8, DartVersion: "2.18.0"}
)

const window = uint64(1) << 32

// slotWidth is the size of one tagged field under l.
func slotWidth(l Layout) int {
	if l.Compressed {
		return 4
	}
	return 8
}

// kindOf classifies a slot-wide word by what it looks like.
func kindOf(w uint64, width int) SlotKind {
	null := Null
	if width == 4 {
		null &= window - 1
	}
	switch {
	case w%2 == 0 && w <= 14:
		return SlotSmi
	case w == null:
		return SlotNull
	case w%PageSize == 1:
		return SlotPointer
	}
	return SlotRaw
}

// object is the untagged address of latent object id.
func object(m *Memory, id uint32) uint64 { return m.Pointer(id) - 1 }

func TestContentsAreAPureFunction(t *testing.T) {
	for _, l := range []Layout{compressed, full} {
		a, b, other := New(7, l), New(7, l), New(8, l)
		differs := false
		for i := range 100 {
			addr := HeapBase + uint64(i)*3*PageSize + uint64(i)*8
			pa := a.Page(addr)
			if len(pa) != PageSize {
				t.Fatalf("Page(%#x) has %d bytes, want %d", addr, len(pa), PageSize)
			}
			if !bytes.Equal(pa, b.Page(addr)) {
				t.Fatalf("two memories with seed 7 disagree on page %#x", addr)
			}
			differs = differs || !bytes.Equal(pa, other.Page(addr))
		}
		if !differs {
			t.Fatal("seeds 7 and 8 give the same contents")
		}
	}
}

func TestPageAndLoadAgree(t *testing.T) {
	for _, l := range []Layout{compressed, full} {
		m := New(3, l)
		base := object(m, 5)
		m.Set(base+24, 8, 0x1122334455667788)
		m.Store(base+40, 4, 0xdeadbeef, 0, Machine)
		m.Store(base+48, 4, 0xfeedface, 0, Text)
		m.SetKind(Loc{Kind: MemSlot, Addr: base + 64}, SlotPointer)
		for epoch := range 3 {
			page := m.Page(base + 100)
			for off := uint64(0); off < 256; off += 8 {
				want := binary.LittleEndian.Uint64(page[off:])
				if got := m.Load(base+off, 8, m.Epoch(), Machine); got != want {
					t.Fatalf("epoch %d offset %d: Load = %#x, Page = %#x", epoch, off, got, want)
				}
			}
			m.Mutate()
		}
	}
}

func TestSlotKinds(t *testing.T) {
	for _, l := range []Layout{compressed, full} {
		width := slotWidth(l)
		m := New(11, l)

		// Unlearned slots: every kind occurs, and each word has its kind's shape.
		seen := map[SlotKind]int{}
		for off := uint64(16); off < 2048; off += uint64(width) {
			seen[kindOf(m.Load(object(m, 1)+off, width, 0, Machine), width)]++
		}
		for _, k := range []SlotKind{SlotSmi, SlotPointer, SlotNull, SlotRaw} {
			if seen[k] == 0 {
				t.Errorf("%+v: no unlearned slot holds kind %d: %v", l, k, seen)
			}
		}

		// Learned kinds win over the seed's choice, at every address.
		for i := range uint64(64) {
			addr := object(m, 2) + 16 + i*16
			for _, k := range []SlotKind{SlotSmi, SlotPointer, SlotNull, SlotRaw} {
				m.SetKind(Loc{Kind: MemSlot, Addr: addr}, k)
				w := m.Load(addr, width, 0, Machine)
				switch k {
				case SlotSmi:
					if w%2 != 0 || w>>1 > 7 {
						t.Fatalf("%+v: Smi slot holds %#x", l, w)
					}
				case SlotPointer:
					if w%2 != 1 {
						t.Fatalf("%+v: pointer slot holds %#x", l, w)
					}
					target := w
					if l.Compressed {
						if w >= window {
							t.Fatalf("compressed pointer %#x does not fit 32 bits", w)
						}
						target = HeapBase | w
					}
					if target < HeapBase || target >= HeapBase+window {
						t.Fatalf("%+v: pointer %#x leaves the heap window", l, target)
					}
					if target == Null {
						t.Fatalf("%+v: a pointer slot holds null", l)
					}
					got := m.Load(target-1+8, 8, 0, Machine)
					if page := m.Page(target - 1); binary.LittleEndian.Uint64(page[8:]) != got {
						t.Fatalf("Load(ptr-1+8) = %#x disagrees with the page", got)
					}
				case SlotNull:
					want := Null
					if l.Compressed {
						want &= window - 1
					}
					if w != want {
						t.Fatalf("%+v: null slot holds %#x, want %#x", l, w, want)
					}
				case SlotRaw:
					if kindOf(w, width) != SlotRaw {
						t.Fatalf("%+v: raw slot holds %#x", l, w)
					}
				}
			}
		}
	}
}

// A compressed build still has full-width slots (the static field table, stack
// slots): a kind learned for one must read right at 8 bytes too.
func TestLearnedKindCoversAFullWord(t *testing.T) {
	m := New(5, compressed)
	for i := range uint64(32) {
		addr := object(m, 3) + 16 + i*8
		m.SetKind(Loc{Kind: MemSlot, Addr: addr}, SlotPointer)
		w := m.Load(addr, 8, 0, Machine)
		if w < HeapBase || w >= HeapBase+window || w%PageSize != 1 {
			t.Fatalf("8-byte pointer load gives %#x", w)
		}
		if low := m.Load(addr, 4, 0, Machine); low != uint64(uint32(w)) {
			t.Fatalf("4-byte load %#x is not the low half of %#x", low, w)
		}
		m.SetKind(Loc{Kind: MemSlot, Addr: addr}, SlotNull)
		if w := m.Load(addr, 8, 0, Machine); w != Null {
			t.Fatalf("8-byte null load gives %#x", w)
		}
		m.SetKind(Loc{Kind: MemSlot, Addr: addr}, SlotSmi)
		if w := m.Load(addr, 8, 0, Machine); w%2 != 0 || w>>1 > 7 {
			t.Fatalf("8-byte Smi load gives %#x", w)
		}
	}

	// A kind learned for the upper half itself takes those four bytes back.
	addr := object(m, 3) + 512
	m.SetKind(Loc{Kind: MemSlot, Addr: addr}, SlotPointer)
	m.SetKind(Loc{Kind: MemSlot, Addr: addr + 4}, SlotSmi)
	if w := m.Load(addr+4, 4, 0, Machine); w%2 != 0 || w > 14 {
		t.Fatalf("upper slot learned as Smi holds %#x", w)
	}

	// The whole 8 bytes change together, and Changed reports both halves.
	raw := object(m, 4) + 16
	for i := range uint64(32) {
		m.SetKind(Loc{Kind: MemSlot, Addr: raw + i*8}, SlotRaw)
	}
	before := m.Page(raw)
	m.Mutate()
	for _, a := range m.Changed() {
		binary.LittleEndian.PutUint32(before[a%PageSize:], uint32(m.Load(a, 4, m.Epoch(), Machine)))
	}
	if !bytes.Equal(before, m.Page(raw)) {
		t.Fatal("patching the slots Changed reports does not give the new page")
	}
}

func TestHeaderCarriesClass(t *testing.T) {
	for _, version := range []string{"2.18.0", "3.13.0"} {
		pos, size, ok := snapshot.ClassIdTagLayout(version)
		if !ok {
			t.Fatalf("no class id layout for %s", version)
		}
		for _, comp := range []bool{false, true} {
			m := New(9, Layout{Compressed: comp, WordSize: 8, DartVersion: version})
			for id := uint32(1); id < 20; id++ {
				p := m.Pointer(id)
				m.SetClass(p, 61)
				for epoch := 0; epoch <= 3; epoch++ {
					tags := m.Load(p-1, 8, epoch, Text)
					if cid := tags >> pos & (1<<size - 1); cid != 61 {
						t.Fatalf("%s object %d epoch %d: class id %d from tags %#x", version, id, epoch, cid, tags)
					}
				}
				m.Mutate()
			}
		}
	}
}

// A class never changes after allocation, whether or not SetClass named it.
func TestHeadersNeverMutate(t *testing.T) {
	m := New(2, compressed)
	for id := range uint32(64) {
		was := m.Load(object(m, id), 8, 0, Machine)
		for epoch := 1; epoch <= 8; epoch++ {
			if got := m.Load(object(m, id), 8, epoch, Machine); got != was {
				t.Fatalf("header of object %d changed at epoch %d: %#x, was %#x", id, epoch, got, was)
			}
		}
	}
}

func TestStoresAreSeparatePerSide(t *testing.T) {
	m := New(4, compressed)
	addr := object(m, 6) + 16
	was := m.Load(addr, 8, 0, Machine)
	if got := m.Load(addr, 8, 0, Text); got != was {
		t.Fatalf("sides disagree before any store: %#x and %#x", was, got)
	}
	m.Store(addr, 8, 0x0102030405060708, 0, Text)
	if got := m.Load(addr, 8, 0, Machine); got != was {
		t.Fatalf("a text store changed the machine side: %#x", got)
	}
	if got := m.Load(addr, 8, 0, Text); got != 0x0102030405060708 {
		t.Fatalf("text side does not see its own store: %#x", got)
	}
	m.Store(addr+2, 2, 0xaaaa, 0, Machine)
	if got, want := m.Load(addr, 8, 0, Machine), was&^0xffff0000|0xaaaa0000; got != want {
		t.Fatalf("partial machine store: %#x, want %#x", got, want)
	}
	if got := m.Load(addr, 8, 0, Text); got != 0x0102030405060708 {
		t.Fatalf("a machine store changed the text side: %#x", got)
	}
}

// A call overwrites earlier stores to the slots it changes, and only those.
func TestMutationOverwritesEarlierStores(t *testing.T) {
	m, clean := New(4, compressed), New(4, compressed)
	base := object(m, 6) + 16
	kept, lost := 0, 0
	for i := range uint64(64) {
		addr := base + i*4
		m.Store(addr, 4, 0x5555, 0, Machine)
		after := clean.Load(addr, 4, 1, Machine)
		got := m.Load(addr, 4, 1, Machine)
		switch {
		case after != clean.Load(addr, 4, 0, Machine):
			if got != after {
				t.Fatalf("slot %d was changed by the call but reads %#x, want %#x", i, got, after)
			}
			lost++
		case got == 0x5555:
			kept++
		}
		if m.Load(addr, 4, 0, Machine) != 0x5555 {
			t.Fatalf("slot %d lost its store at the epoch it was made in", i)
		}
		m.Store(addr, 4, 0x7777, 1, Machine)
		if got := m.Load(addr, 4, 1, Machine); got != 0x7777 {
			t.Fatalf("slot %d: a store after the call reads %#x", i, got)
		}
	}
	if kept == 0 || lost == 0 {
		t.Fatalf("want some stores kept and some overwritten, got %d and %d", kept, lost)
	}
}

func TestMutateKeepsKindAndIsDeterministic(t *testing.T) {
	for _, l := range []Layout{compressed, full} {
		width := slotWidth(l)
		read, unread := New(13, l), New(13, l)
		base := object(read, 7)
		var before []uint64
		for off := uint64(16); off < 2048; off += uint64(width) {
			before = append(before, read.Load(base+off, width, 0, Machine))
		}
		for range 3 {
			read.Mutate()
			unread.Mutate()
		}
		if read.Epoch() != 3 {
			t.Fatalf("Epoch = %d after three Mutate", read.Epoch())
		}
		if !bytes.Equal(read.Page(base), unread.Page(base)) {
			t.Fatal("contents after mutation depend on what was read before it")
		}
		changed := 0
		for i, was := range before {
			now := read.Load(base+16+uint64(i*width), width, 3, Machine)
			if now != was {
				changed++
			}
			if kindOf(now, width) != kindOf(was, width) {
				t.Fatalf("%+v slot %d changed kind: %#x became %#x", l, i, was, now)
			}
		}
		if changed == 0 || changed == len(before) {
			t.Fatalf("%+v: %d of %d slots changed, want a seeded choice", l, changed, len(before))
		}
	}
}

func TestChangedListsWhatMappedPagesMustRewrite(t *testing.T) {
	m := New(21, compressed)
	first, second := object(m, 8), object(m, 9)
	m.Mutate()
	if got := m.Changed(); len(got) != 0 {
		t.Fatalf("no page was handed out, yet Changed = %#x", got)
	}
	images := map[uint64][]byte{second: m.Page(second + 8), first: m.Page(first)}
	for epoch := range 3 {
		m.Mutate()
		changed := m.Changed()
		if len(changed) == 0 || !slices.IsSorted(changed) {
			t.Fatalf("epoch %d: Changed is empty or unsorted: %d entries", epoch, len(changed))
		}
		if units := len(images) * PageSize / 4; len(changed) > units*3/4 {
			t.Fatalf("epoch %d: Changed reports %d of %d units, want about half", epoch, len(changed), units)
		}
		for _, a := range changed {
			img, ok := images[a-a%PageSize]
			if !ok || a%4 != 0 {
				t.Fatalf("Changed reports %#x, not a slot of a handed-out page", a)
			}
			binary.LittleEndian.PutUint32(img[a%PageSize:], uint32(m.Load(a, 4, m.Epoch(), Machine)))
		}
		for page, img := range images {
			if !bytes.Equal(img, m.Page(page)) {
				t.Fatalf("epoch %d: patching the changed slots does not give page %#x", epoch, page)
			}
		}
	}
}

func TestLoadAtEarlierEpoch(t *testing.T) {
	early, late := New(17, compressed), New(17, compressed)
	base := object(early, 10) + 16
	var at0 []uint64
	for i := range uint64(64) {
		at0 = append(at0, early.Load(base+i*4, 4, 0, Machine))
	}
	early.Mutate()
	late.Mutate()
	late.Mutate()
	for i, want := range at0 {
		addr := base + uint64(i)*4
		if got := early.Load(addr, 4, 0, Machine); got != want {
			t.Fatalf("epoch 0 value moved after Mutate: %#x, was %#x", got, want)
		}
		// Never read before the mutations.
		if got := late.Load(addr, 4, 0, Text); got != want {
			t.Fatalf("slot first read after the mutation: %#x, want %#x", got, want)
		}
		if got, w1 := late.Load(addr, 4, 1, Machine), early.Load(addr, 4, 1, Machine); got != w1 {
			t.Fatalf("epoch 1 differs with the current epoch: %#x and %#x", got, w1)
		}
	}
}

func TestSetOverridesContentsForBothSides(t *testing.T) {
	m := New(19, compressed)
	addr := object(m, 11) + 20
	const v = uint64(0x8877665544332211)
	m.Set(addr, 8, v)
	check := func(when string) {
		t.Helper()
		for _, side := range []Side{Machine, Text} {
			if got := m.Load(addr, 8, m.Epoch(), side); got != v {
				t.Fatalf("%s side %d: %#x, want %#x", when, side, got, v)
			}
		}
		page := m.Page(addr)
		if got := binary.LittleEndian.Uint64(page[addr%PageSize:]); got != v {
			t.Fatalf("%s: page holds %#x", when, got)
		}
	}
	check("set")
	for range 8 {
		m.Mutate()
	}
	check("after mutations")
	m.Store(addr, 8, 1, m.Epoch(), Machine)
	if got := m.Load(addr, 8, m.Epoch(), Machine); got != 1 {
		t.Fatalf("a store over fixed content reads %#x", got)
	}
	m.Reset()
	check("after Reset")
}

func TestProtectedRangeNeverMutates(t *testing.T) {
	m := New(23, compressed)
	base := object(m, 12)
	from, to := base+64, base+128
	m.Protect(from, to)
	before := m.Page(base)
	for range 16 {
		m.Mutate()
		for _, a := range m.Changed() {
			if a >= from && a < to {
				t.Fatalf("Changed reports protected slot %#x", a)
			}
		}
	}
	after := m.Page(base)
	if !bytes.Equal(before[64:128], after[64:128]) {
		t.Fatal("protected bytes changed")
	}
	if bytes.Equal(before[128:192], after[128:192]) || bytes.Equal(before[16:64], after[16:64]) {
		t.Fatal("protection reaches past its range")
	}
	m.Reset()
	for range 16 {
		m.Mutate()
	}
	if !bytes.Equal(before[64:128], m.Page(base)[64:128]) {
		t.Fatal("protection did not survive Reset")
	}
}

func TestValueOfLocationsOutsideMemory(t *testing.T) {
	m := New(29, compressed)
	for _, kind := range []LocKind{Reg, FPReg, StackSlot, CallResult} {
		seen := map[SlotKind]bool{}
		for n := range 64 {
			at := Loc{Kind: kind, N: n}
			w := m.Value(at)
			if again := New(29, compressed).Value(at); again != w {
				t.Fatalf("Value(%+v) is not a function of the seed: %#x, %#x", at, w, again)
			}
			seen[kindOf(w, 8)] = true
		}
		if len(seen) != 4 {
			t.Errorf("location kind %d: unlearned values cover %v", kind, seen)
		}
	}
	at := Loc{Kind: Reg, N: 1}
	m.SetKind(at, SlotPointer)
	m.Reset()
	if w := m.Value(at); kindOf(w, 8) != SlotPointer || w < HeapBase || w >= HeapBase+window {
		t.Fatalf("learned pointer register holds %#x", w)
	}
	m.SetKind(at, SlotSmi)
	if w := m.Value(at); kindOf(w, 8) != SlotSmi {
		t.Fatalf("learned Smi register holds %#x", w)
	}
	mem := Loc{Kind: MemSlot, Addr: object(m, 13) + 16}
	if got, want := m.Value(mem), m.Load(mem.Addr, 8, 0, Machine); got != want {
		t.Fatalf("Value of a memory slot = %#x, Load = %#x", got, want)
	}
}

func TestAccessesLogAndReset(t *testing.T) {
	m := New(31, compressed)
	addr := object(m, 14) + 16
	was := m.Load(addr, 8, 0, Machine)
	if got := m.Accesses(); len(got) != 0 {
		t.Fatalf("Load logged an access: %v", got)
	}
	m.Record(addr, 4, false)
	m.Mutate()
	m.Record(addr+8, 8, true)
	want := []Access{
		{Addr: addr, Width: 4, FP: false, Epoch: 0, Seq: 0},
		{Addr: addr + 8, Width: 8, FP: true, Epoch: 1, Seq: 1},
	}
	if got := m.Accesses(); !slices.Equal(got, want) {
		t.Fatalf("Accesses = %v, want %v", got, want)
	}
	m.Store(addr, 8, 1, 0, Machine)
	m.Store(addr, 8, 2, 0, Text)
	m.Page(addr)
	m.Reset()
	if m.Epoch() != 0 || len(m.Accesses()) != 0 {
		t.Fatalf("after Reset: epoch %d, %d accesses", m.Epoch(), len(m.Accesses()))
	}
	for _, side := range []Side{Machine, Text} {
		if got := m.Load(addr, 8, 0, side); got != was {
			t.Fatalf("side %d keeps a store across Reset: %#x, want %#x", side, got, was)
		}
	}
	m.Mutate()
	if got := m.Changed(); len(got) != 0 {
		t.Fatalf("pages handed out before Reset are still tracked: %d slots", len(got))
	}
}
