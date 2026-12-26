package mem

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strings"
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
		m.SetKind(Loc{Kind: MemSlot, Addr: base + 64, Width: 8}, SlotPointer)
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
				m.SetKind(Loc{Kind: MemSlot, Addr: addr, Width: width}, k)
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

// Two kinds are for slots that are learned to hold a number. A call changes it to another
// one, and an integer can be odd, which no Smi is.
func TestNumbers(t *testing.T) {
	m := New(12, compressed)
	odd, doubles, changed := 0, map[float64]bool{}, 0
	for n := range uint64(64) {
		addr := object(m, 3) + 16 + 16*n
		m.SetKind(Loc{Kind: MemSlot, Addr: addr, Width: 8}, SlotInt)
		m.SetKind(Loc{Kind: MemSlot, Addr: addr + 8, Width: 8}, SlotDouble)
		for epoch := range 2 {
			if v := int64(m.Load(addr, 8, epoch, Machine)); v < 0 || v >= 128 {
				t.Errorf("integer %d", v)
			} else {
				odd += int(v & 1)
			}
			f := math.Float64frombits(m.Load(addr+8, 8, epoch, Machine))
			if f*16 != math.Trunc(f*16) || math.Abs(f) > 128 {
				t.Errorf("double %v", f)
			}
			doubles[f] = true
		}
		if m.Load(addr+8, 8, 0, Text) != m.Load(addr+8, 8, 1, Text) {
			changed++
		}
	}
	if odd < 40 || odd > 88 || len(doubles) < 80 || changed < 16 {
		t.Errorf("%d odd integers, %d doubles, %d changed", odd, len(doubles), changed)
	}
}

// A compressed build still has full-width slots (the static field table, stack
// slots): a kind learned from an 8-byte load must read right at 8 bytes.
func TestLearnedKindCoversAFullWord(t *testing.T) {
	m := New(5, compressed)
	for i := range uint64(32) {
		// Also at 4 modulo 8: the width comes from the load, not the address.
		addr := object(m, 3) + 16 + i*12
		at := Loc{Kind: MemSlot, Addr: addr, Width: 8}
		m.SetKind(at, SlotPointer)
		w := m.Load(addr, 8, 0, Machine)
		if w < HeapBase || w >= HeapBase+window || w%PageSize != 1 {
			t.Fatalf("8-byte pointer load gives %#x", w)
		}
		if low := m.Load(addr, 4, 0, Machine); low != w&(window-1) {
			t.Fatalf("4-byte load %#x is not the low half of %#x", low, w)
		}
		m.SetKind(at, SlotNull)
		if w := m.Load(addr, 8, 0, Machine); w != Null {
			t.Fatalf("8-byte null load gives %#x", w)
		}
		m.SetKind(at, SlotSmi)
		if w := m.Load(addr, 8, 0, Machine); w%2 != 0 || w>>1 > 7 {
			t.Fatalf("8-byte Smi load gives %#x", w)
		}
	}

	// Where an 8-byte and a 4-byte load disagree, the one learned last holds.
	addr := object(m, 3) + 512
	full := Loc{Kind: MemSlot, Addr: addr, Width: 8}
	upper := Loc{Kind: MemSlot, Addr: addr + 4, Width: 4}
	m.SetKind(full, SlotPointer)
	m.SetKind(upper, SlotSmi)
	if w := m.Load(addr+4, 4, 0, Machine); w%2 != 0 || w > 14 {
		t.Fatalf("upper slot learned as Smi holds %#x", w)
	}
	m.SetKind(full, SlotPointer)
	if w := m.Load(addr, 8, 0, Machine); w>>32 != HeapBase>>32 {
		t.Fatalf("the full word learned again reads %#x", w)
	}

	// The whole 8 bytes change together, and Changed reports both halves.
	raw := object(m, 4) + 16
	for i := range uint64(32) {
		m.SetKind(Loc{Kind: MemSlot, Addr: raw + i*8, Width: 8}, SlotRaw)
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

// A location learned as a bool holds one of the two words that mem was given, each
// of them for some seed, and no location that has not been learned does.
func TestBools(t *testing.T) {
	const yes, no = Null + 32, Null + 48
	for _, l := range []Layout{compressed, full} {
		width := slotWidth(l)
		cut := func(w uint64, width int) uint64 { return w << (64 - 8*width) >> (64 - 8*width) }
		seen := map[uint64]int{}
		check := func(what string, got uint64, width int) {
			t.Helper()
			if got != cut(yes, width) && got != cut(no, width) {
				t.Errorf("%+v: %s holds %#x", l, what, got)
			}
			seen[got]++
		}
		changed := false
		for seed := range uint64(32) {
			m := New(seed, l)
			m.SetBools(yes, no)
			for _, kind := range []LocKind{Reg, StackSlot, CallResult} {
				at := Loc{Kind: kind, N: 3}
				if w := m.Value(at); w == yes || w == no {
					t.Errorf("%+v is a bool before it is learned", at)
				}
				m.SetKind(at, SlotBool)
				check("location", m.Value(at), 8)
			}
			slot := Loc{Kind: MemSlot, Addr: object(m, 3) + 16, Width: width}
			word := Loc{Kind: MemSlot, Addr: object(m, 4) + 24, Width: 8}
			m.SetKind(slot, SlotBool)
			m.SetKind(word, SlotBool)
			for epoch := range 4 { // a call can change it to the other one
				check("slot", m.Load(slot.Addr, width, epoch, Machine), width)
				check("full word", m.Load(word.Addr, 8, epoch, Text), 8)
				changed = changed || m.Load(slot.Addr, width, epoch, Text) != m.Load(slot.Addr, width, 0, Text)
			}
			was := m.Load(slot.Addr, width, 0, Machine)
			if m.Reset(); m.Load(slot.Addr, width, 0, Machine) != was {
				t.Errorf("Reset changes a learned bool")
			}
		}
		want := 2 // both bools
		if l.Compressed {
			want = 4 // and both cut to a field
		}
		if len(seen) != want {
			t.Errorf("%+v: different words %v, want %d", l, seen, want)
		}
		if !changed {
			t.Errorf("%+v: no call changes a bool", l)
		}
	}
	m := New(1, compressed)
	if got := panicText(func() { m.SetKind(Loc{Kind: Reg, N: 1}, SlotBool) }); !strings.Contains(got, "SetBools") {
		t.Errorf("a bool without its two words: panic %q", got)
	}
}

// A class can be a fact, or only what this vector makes of an object.
func TestAssumedClass(t *testing.T) {
	m := New(9, Layout{Compressed: true, WordSize: 8, DartVersion: "3.13.0"})
	p, q := m.Pointer(1), m.Pointer(2)
	m.AssumeClass(p, 61)
	m.SetClass(q, 61)
	if !m.HasClass(p) || m.KnowsClass(p) || !m.KnowsClass(q) || m.KnowsClass(m.Pointer(3)) {
		t.Error("an assumed class is a known one, or the other way round")
	}
	pos, size, _ := snapshot.ClassIdTagLayout("3.13.0")
	if cid := m.Load(p-1, 4, 0, Machine) >> pos & (1<<size - 1); cid != 61 {
		t.Errorf("class %d", cid)
	}
	m.Load(p-1, 4, 0, Machine)
	if m.SetClass(p, 61); !m.KnowsClass(p) {
		t.Error("the class has not become a fact")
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
				if m.HasClass(p) {
					t.Fatalf("%s object %d has a class before SetClass", version, id)
				}
				m.SetClass(p, 61)
				if !m.HasClass(p) {
					t.Fatalf("%s object %d has no class", version, id)
				}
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

// Changed goes through all the memory that a run has touched, behind every call. It may take a
// short way, but it lists the units that have a byte written in the last epoch, which is
// what the contents themselves say.
func TestChangedAsksOnlyForTheLastCall(t *testing.T) {
	for seed := range uint64(200) {
		l := compressed
		if seed%2 == 1 {
			l = full
		}
		m := New(seed, l)
		m.SetBools(Null+16, Null+24)
		draw := uint64(0)
		pick := func(n uint64) uint64 { draw++; return mix(seed, 99, draw) % n }
		const pages = 5
		at := func() uint64 { return object(m, uint32(pick(pages))) + pick(PageSize-8) }
		for range pick(4) {
			from := at()
			m.ProtectImage(from, from+pick(3*PageSize))
		}
		if pick(3) == 0 {
			m.MapImage(at()&^7, make([]byte, 8+pick(PageSize)))
		}
		for range pick(20) {
			m.Set(at(), 1+int(pick(8)), pick(1<<40))
		}
		for range pick(40) {
			width := 4 << pick(2)
			m.SetKind(Loc{Kind: MemSlot, Addr: at() &^ uint64(width-1), Width: width}, SlotKind(pick(7)))
		}
		for epoch := range 12 {
			if pick(2) == 0 {
				m.Page(object(m, uint32(pick(pages))))
			}
			for range pick(3) {
				from := at()
				if to := from + pick(2*PageSize); pick(2) == 0 {
					m.Protect(from, to)
				} else {
					m.Unprotect(from, to)
				}
			}
			m.Store(at(), 8, pick(1<<40), m.Epoch(), Machine)
			m.Mutate()
			var want []uint64
			for page := range m.pages {
				for unit := page; unit < page+PageSize; unit += unitBytes {
					if _, written := m.shared(unit, m.epoch); slices.Contains(written[:], m.epoch) {
						want = append(want, unit)
					}
				}
			}
			slices.Sort(want)
			if got := m.Changed(); !slices.Equal(got, want) {
				t.Fatalf("seed %d, epoch %d: %d units, want %d", seed, epoch+1, len(got), len(want))
			}
		}
	}
}

func BenchmarkChanged(b *testing.B) {
	m := New(1, compressed)
	for id := range uint32(40) {
		m.Page(object(m, id))
	}
	for range 30 {
		m.Protect(object(m, 50), object(m, 51))
		m.Mutate()
	}
	for b.Loop() {
		m.Changed()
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
	m.ProtectImage(from, to)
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

// words reads the 4-byte units of [from, to) as the machine side did at epoch at.
func words(m *Memory, from, to uint64, at int) []uint64 {
	var out []uint64
	for a := from; a < to; a += 4 {
		out = append(out, m.Load(a, 4, at, Machine))
	}
	return out
}

func TestProtectStartsAtTheCurrentEpoch(t *testing.T) {
	m := New(23, compressed)
	base := object(m, 12)
	from, to := base+64, base+128
	m.Page(base)
	m.Mutate()
	m.Mutate()
	past := [][]uint64{words(m, from, to, 0), words(m, from, to, 1), words(m, from, to, 2)}
	image := m.Page(base)
	m.Protect(from, to)
	for epoch, want := range past {
		if got := words(m, from, to, epoch); !slices.Equal(got, want) {
			t.Fatalf("Protect rewrote epoch %d: %#x, was %#x", epoch, got, want)
		}
	}
	if !bytes.Equal(image, m.Page(base)) {
		t.Fatal("Protect changed a page already handed out")
	}

	// From here on nothing in the range mutates.
	for range 8 {
		m.Mutate()
		for _, a := range m.Changed() {
			if a >= from && a < to {
				t.Fatalf("Changed reports protected slot %#x", a)
			}
		}
	}
	if got := words(m, from, to, 10); !slices.Equal(got, past[2]) {
		t.Fatalf("a protected range mutated: %#x, was %#x", got, past[2])
	}

	// Unprotect frees it from the current epoch on, and no earlier one.
	m.Unprotect(from, to)
	for epoch := 3; epoch <= 10; epoch++ {
		if got := words(m, from, to, epoch); !slices.Equal(got, past[2]) {
			t.Fatalf("Unprotect rewrote epoch %d: %#x", epoch, got)
		}
	}
	reported := false
	for range 8 {
		m.Mutate()
		for _, a := range m.Changed() {
			reported = reported || a >= from && a < to
		}
	}
	if !reported || slices.Equal(words(m, from, to, 18), past[2]) {
		t.Fatal("the range does not mutate again after Unprotect")
	}
	if got := words(m, from, to, 10); !slices.Equal(got, past[2]) {
		t.Fatalf("later mutations rewrote epoch 10: %#x", got)
	}
}

func TestProtectAcrossReset(t *testing.T) {
	m := New(23, compressed)
	base := object(m, 12)
	image, early, late := base+64, base+128, base+192
	at0 := func(from uint64) []uint64 { return words(New(23, compressed), from, from+64, 0) }
	mutated := func(from uint64) bool {
		for range 16 {
			m.Mutate()
		}
		return !slices.Equal(words(m, from, from+64, m.Epoch()), at0(from))
	}

	m.ProtectImage(image, image+64)
	m.Protect(early, early+64) // before the run starts, but still this run's only
	m.Page(base)
	m.Mutate()
	m.Protect(late, late+64)
	for name, from := range map[string]uint64{"image": image, "early": early} {
		if mutated(from) {
			t.Fatalf("%s range mutated while protected", name)
		}
	}
	m.Unprotect(image, image+64)
	if mutated(image) {
		t.Fatal("Unprotect lifted an image protection")
	}

	m.Reset()
	if mutated(image) {
		t.Fatal("image protection did not survive Reset")
	}
	for name, from := range map[string]uint64{"early": early, "late": late} {
		m.Reset()
		if !mutated(from) {
			t.Fatalf("%s run protection survived Reset", name)
		}
	}
}

func TestProtectImageOnlyBeforeTheRunStarts(t *testing.T) {
	m := New(23, compressed)
	addr := object(m, 12) + 64
	for name, start := range map[string]func(){
		"Mutate": m.Mutate,
		"Page":   func() { m.Page(addr) },
		"Load":   func() { m.Load(addr, 4, 0, Text) },
	} {
		m.Reset()
		if got := panicText(func() { m.ProtectImage(addr, addr+8) }); got != "" {
			t.Fatalf("ProtectImage right after Reset panics: %s", got)
		}
		start()
		if got := panicText(func() { m.ProtectImage(addr, addr+8) }); !strings.Contains(got, "ProtectImage") {
			t.Errorf("ProtectImage after %s: panic %q", name, got)
		}
	}
}

// The snapshot's objects and the latent ones share the window, not an address.
func TestSeededPointersLeaveTheImageAlone(t *testing.T) {
	m := New(37, full)
	latent := HeapBase + ImageSize
	if p := m.Pointer(0); p <= latent || p == Null {
		t.Fatalf("latent object 0 is at %#x", p)
	}
	if got := panicText(func() { m.Pointer(1 << 20) }); !strings.Contains(got, "latent object") {
		t.Errorf("Pointer(1<<20): panic %q", got)
	}
	for n := range 4096 {
		at := Loc{Kind: CallResult, N: n}
		m.SetKind(at, SlotPointer)
		if p := m.Value(at); p <= latent || p >= HeapBase+window {
			t.Fatalf("a seeded pointer is %#x, the latent objects start at %#x", p, latent)
		}
	}
}

func TestMapImage(t *testing.T) {
	m := New(41, compressed)
	from := HeapBase + 0x1ffc // across a page start, where a header would be
	content := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	m.MapImage(from, content)
	m.Set(from+1, 1, 0xAA)
	check := func(when string) {
		t.Helper()
		for _, side := range []Side{Machine, Text} {
			if got := m.Load(from, 8, m.Epoch(), side); got != 0x08070605_0403AA01 {
				t.Errorf("%s: side %d reads %#x", when, side, got)
			}
		}
	}
	check("before the run")
	for range 8 {
		m.Mutate()
	}
	check("after eight calls")
	if got := panicText(func() { m.MapImage(from, content) }); !strings.Contains(got, "ProtectImage") {
		t.Errorf("MapImage after the start: panic %q", got)
	}
	m.Reset()
	check("in the next run")
	if page := m.Page(from + 4); page[0] != 5 {
		t.Errorf("the page starts with %d", page[0])
	}
}

func TestLearningAFieldLeavesItsNeighbour(t *testing.T) {
	m, clean := New(5, compressed), New(5, compressed)
	for i := range uint64(32) {
		addr := object(m, 3) + 16 + i*8
		for _, k := range []SlotKind{SlotSmi, SlotPointer, SlotNull, SlotRaw} {
			m.SetKind(Loc{Kind: MemSlot, Addr: addr, Width: 4}, k)
			for epoch := range 4 {
				if got, want := m.Load(addr+4, 4, epoch, Machine), clean.Load(addr+4, 4, epoch, Machine); got != want {
					t.Fatalf("field %d kind %d epoch %d: the neighbour reads %#x, want %#x", i, k, epoch, got, want)
				}
			}
		}
	}
}

func TestProtectRoundsOutwardsToSlots(t *testing.T) {
	for _, l := range []Layout{compressed, full} {
		width := uint64(slotWidth(l))
		m := New(23, l)
		base := object(m, 12)
		m.Protect(base+66, base+67) // inside the slot at 64
		slot, next := words(m, base+64, base+64+width, 0), words(m, base+64+width, base+128, 0)
		for range 16 {
			m.Mutate()
		}
		if got := words(m, base+64, base+64+width, 16); !slices.Equal(got, slot) {
			t.Fatalf("%+v: part of a protected slot changed: %#x, was %#x", l, got, slot)
		}
		if slices.Equal(words(m, base+64+width, base+128, 16), next) {
			t.Fatalf("%+v: protection reaches past the slot", l)
		}
		m.Unprotect(base+65, base+66) // one byte frees the whole slot
		for range 16 {
			m.Mutate()
		}
		if got := words(m, base+64, base+64+width, 32); slices.Equal(got, slot) {
			t.Fatalf("%+v: the slot stays protected after Unprotect", l)
		}
	}

	// A slot learned as a full word is one slot.
	m := New(23, compressed)
	full := object(m, 12) + 128
	m.SetKind(Loc{Kind: MemSlot, Addr: full, Width: 8}, SlotRaw)
	m.ProtectImage(full+6, full+7)
	was := words(m, full, full+8, 0)
	for range 16 {
		m.Mutate()
	}
	if got := words(m, full, full+8, 16); !slices.Equal(got, was) {
		t.Fatalf("part of a protected full word changed: %#x, was %#x", got, was)
	}
}

func TestWidthsAboveEightPanic(t *testing.T) {
	m := New(1, compressed)
	addr := object(m, 1) + 16
	for name, call := range map[string]func(){
		"Load":  func() { m.Load(addr, 16, 0, Machine) },
		"Store": func() { m.Store(addr, 16, 1, 0, Machine) },
		"Set":   func() { m.Set(addr, 16, 1) },
		"SetKind": func() {
			m.SetKind(Loc{Kind: MemSlot, Addr: addr, Width: 16}, SlotRaw)
		},
	} {
		if got := panicText(call); !strings.Contains(got, "16") {
			t.Errorf("%s of 16 bytes: panic %q, want one that names the width", name, got)
		}
	}
	// A memory slot without the width of its access has no slot to name.
	if got := panicText(func() { m.SetKind(Loc{Kind: MemSlot, Addr: addr}, SlotRaw) }); !strings.Contains(got, "width 0") {
		t.Errorf("SetKind without a width: panic %q", got)
	}
}

// panicText is what call panics with, "" if it returns.
func panicText(call func()) (text string) {
	defer func() {
		if r := recover(); r != nil {
			text = fmt.Sprint(r)
		}
	}()
	call()
	return ""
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
	for _, width := range []int{4, 8} {
		mem := Loc{Kind: MemSlot, Addr: object(m, 13) + 16, Width: width}
		if got, want := m.Value(mem), m.Load(mem.Addr, width, 0, Machine); got != want {
			t.Fatalf("Value of a %d-byte memory slot = %#x, Load = %#x", width, got, want)
		}
	}
}

func TestSetValue(t *testing.T) {
	m := New(30, compressed)
	for _, at := range []Loc{{Kind: Reg, N: 2}, {Kind: FPReg, N: 2}, {Kind: StackSlot, N: 2}, {Kind: CallResult, N: 2}, {Kind: MemSlot, Addr: object(m, 15) + 16, Width: 4}} {
		outside := at.Kind != MemSlot
		if _, given := m.Given(at); outside && given {
			t.Errorf("%+v is given before anybody has set it", at)
		}
		m.SetKind(at, SlotPointer)
		m.SetValue(at, 0x1234_5678)
		m.Reset()
		m.Mutate()
		if got := m.Value(at); got != 0x1234_5678 {
			t.Errorf("%+v holds %#x", at, got)
		}
		if got, given := m.Given(at); outside && (!given || got != 0x1234_5678) {
			t.Errorf("%+v: given %#x, %v", at, got, given)
		}
	}
	if m.Value(Loc{Kind: Reg, N: 3}) == 0x1234_5678 {
		t.Error("another register has the value too")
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
