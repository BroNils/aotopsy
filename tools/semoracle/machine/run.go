//go:build semoracle

package machine

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/mem"
)

// The rest of the address map, which nobody else needs.
const (
	// constants holds the FP masks whose addresses are in the Thread.
	constants = StackBase - mem.PageSize
	// The dispatch table register points at tableBase. The index can be negative
	// (sdk.DispatchTableOriginElement), and a seeded header gives any 20-bit class
	// id.
	tableBase = StackTop + 1<<24
	tableEnd  = tableBase + 1<<24
	// A field of the Thread that holds an address nobody knows contains
	// unknownThread plus its offset. Nothing is mapped there or behind it.
	unknownThread uint64 = 0x3_0000_0000
	unknownEnd           = unknownThread + 1<<20
	returnAddress uint64 = 0x3_1000_0000

	frameBytes = 1 << 13 // of the caller, above the stack pointer at entry
	// Half of what lies behind facts.FreshBase is the allocation area for inline
	// allocation, the other half serves the stubs.
	areaBytes = mem.ImageSize / 8
	// maxElements bounds a new array. A length beyond it comes from a seeded value
	// that is no length.
	maxElements = 1 << 16
)

// Run executes fn from its normal entry until it returns, throws or cannot go on,
// for at most maxSteps instructions. It starts a new run on m (Reset), which the
// caller has filled with Populate, and puts the vector's Thread fields there.
//
// The error is for what is wrong with the arguments or with Unicorn. What the code
// does is in the trace, and so is what the oracle does not know about it.
func Run(img *facts.Image, fn facts.Func, m *mem.Memory, in Input, maxSteps int) (*Trace, error) {
	c, err := decode(img, fn)
	if err != nil {
		return nil, err
	}
	r := &runner{
		code: c, m: m, in: in, maxSteps: maxSteps,
		ct: snapshot.ProfileForVersion(img.Version).CIDs,
		tr: &Trace{Blocks: map[uint64]bool{}}, smis: map[uint32]bool{},
		tableCalls: map[int]int64{}, outgoing: map[uint64]bool{},
	}
	r.core, _ = sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	if fn.HasHandlers {
		r.tr.Exit, r.tr.Reason = Unmodelled, "handlers"
		return r.tr, nil
	}
	m.Reset()
	if r.e, err = newEngine(img.Arch, r); err != nil {
		return nil, err
	}
	defer r.e.close()
	if err := r.setUp(); err != nil {
		return nil, err
	}
	for pc := c.entry; !r.ended; {
		r.pending = nil
		stopped := r.e.start(pc)
		switch {
		case r.err != nil:
			return nil, r.err
		case r.ended:
		case r.pending == nil:
			r.end(Unmodelled, fmt.Sprint(stopped), "code")
		default:
			pc = r.transfer(*r.pending)
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	r.tr.Loads = m.Accesses()
	r.tr.X0, r.tr.X1, r.tr.D0 = r.e.reg(0), r.e.reg(r.second()), r.e.fpReg(0)
	return r.tr, nil
}

// runner is one run. Its fields are only touched from the goroutine that Unicorn
// runs on.
type runner struct {
	*code
	m        *mem.Memory
	in       Input
	maxSteps int
	ct       *snapshot.CIDTable
	core     sdk.CoreVMLayout
	e        *engine
	tr       *Trace

	cur      *insn
	base     uint64 // what cur's base register held, if hasBase
	hasBase  bool
	halves   []uint64  // loads that are parts of one that cur has already made
	pending  *transfer // control leaves cur for something that is not executed
	ended    bool
	err      error
	accessed int
	calls    int // Call events

	// Provenance. held are the inputs and results that a register got, holder the
	// one that a register still holds, plus 1.
	held   []held
	holder [32]int
	slots  [StackSlots]uint64 // the words of the incoming stack arguments
	unread uint32             // slots that have not been read, or were overwritten first
	smis   map[uint32]bool    // even 4-byte words that were loaded
	args   uint64             // address of stack argument 0

	clobbered  uint32 // registers that hold poison, because of clobberer
	clobberer  string
	tableCalls map[int]int64 // registers that hold a dispatch table entry: selector offset

	unknown  []int  // Thread fields that hold an address nobody knows
	topField uint64 // the address of Thread::top
	top      uint64 // what it holds, where the code allocates
	next     uint64 // where the stubs allocate
	objects  []*object
	outgoing map[uint64]bool // stack slots that were last written through the stack pointer
}

// held is a value from outside the function that was put into a register.
type held struct {
	at   mem.Loc
	word uint64
	read bool
}

// transfer is a call, a return or a jump out of the function, at cur. outside is
// the target of a branch that Unicorn has already taken.
type transfer struct{ outside uint64 }

func (r *runner) end(k ExitKind, stub, reason string) {
	r.tr.Exit, r.tr.ExitStub, r.tr.Reason = k, stub, reason
	r.ended = true
	r.e.stop()
}

// check keeps the first error of the engine.
func (r *runner) check(err error) {
	if err != nil && r.err == nil {
		r.err = err
		r.e.stop()
	}
}

// second is the register of the second field of an unboxed record, R1 or RDX (SDK
// @3.13.0 runtime/vm/constants_arm64.h:634, constants_x64.h:575).
func (r *runner) second() int {
	if r.isARM64() {
		return 1
	}
	return 2
}

func (r *runner) sp() int {
	if r.isARM64() {
		return sdk.ARM64SPReg
	}
	return sdk.X86SPReg
}

// slotSize is the width of a tagged field.
func (r *runner) slotSize() int { return int(r.core.ArrayLengthOff - r.core.ArrayTypeArgsOff) }

// setUp puts the vector into memory and registers.
func (r *runner) setUp() error {
	pages := map[uint64][]byte{}
	for n, b := range r.fn.Code {
		va := r.fn.VA + uint64(n)
		page := va &^ (mem.PageSize - 1)
		if pages[page] == nil {
			pages[page] = make([]byte, mem.PageSize)
		}
		pages[page][va-page] = b
	}
	for page, content := range pages {
		if err := r.e.mapPage(page, content, true); err != nil {
			return err
		}
	}
	r.m.Protect(StackBase, StackTop)

	r.top = facts.FreshBase + newObjectOffset
	r.next = r.top + areaBytes
	limit, end, mask := StackBase, r.top, uint64(0)
	if r.in.StackLimitHit {
		limit = StackTop
	}
	if r.in.InlineAlloc {
		end = r.top + areaBytes - newObjectOffset
	}
	if r.in.Seed&1 == 1 {
		// Every generational and marking bit: whether the barrier is taken is then
		// up to the headers, which are seeded.
		mask = 0xff
	}
	r.setUpThread(limit, end, mask)

	sp := StackTop - frameBytes
	r.args = sp
	var pinned map[int]uint64
	if r.isARM64() {
		// SDK @3.13.0 runtime/vm/constants_arm64.h:140-155, and what
		// Assembler::RestorePinnedRegisters puts there: @3.13.0
		// compiler/assembler/assembler_arm64.cc:1459-1476, @2.13.0 :1364-1371.
		pinned = map[int]uint64{
			sdk.ARM64SPReg: sp, sdk.ARM64FrameReg: sp + frameBytes/2, sdk.ARM64LinkReg: returnAddress,
			sdk.ARM64THR: r.img.ThrBase(), sdk.ARM64PP: r.img.PoolBase(), sdk.ARM64NullReg: r.img.Null(), sdk.ARM64DT: tableBase,
		}
		heapBits, heapBase, _ := sdk.ARM64HeapRegisterRoles(r.img.Version, r.img.Compressed)
		if pinned[sdk.ARM64HeapBits] = mask; heapBits != "" {
			pinned[sdk.ARM64HeapBits] = mask << 32
			if r.img.Compressed {
				pinned[sdk.ARM64HeapBits] |= mem.HeapBase >> 32
			}
		}
		if heapBase != "" {
			pinned[sdk.ARM64HeapBaseLegacy] = mem.HeapBase
		}
		r.check(r.e.write(r.e.cstack, StackBase+frameBytes))
	} else {
		pinned = map[int]uint64{
			sdk.X86SPReg: sp, sdk.X86FrameReg: sp + frameBytes/2,
			sdk.X86THR: r.img.ThrBase(), sdk.X86PP: r.img.PoolBase() + sdk.HeapObjectTag,
		}
		r.store(sp, 8, returnAddress)
		r.args += 8
	}
	for n := range r.e.gprs {
		if v, ok := pinned[n]; ok {
			r.check(r.e.setReg(n, v))
			continue
		}
		at := mem.Loc{Kind: mem.Reg, N: n}
		v, given := r.in.Regs[n]
		if !given {
			v = r.m.Value(at)
		}
		r.hold(n, at, v)
	}
	for n := range r.e.fprs {
		v, given := r.in.FP[n]
		if !given {
			v = r.m.Value(mem.Loc{Kind: mem.FPReg, N: n})
		}
		r.check(r.e.setFPReg(n, v))
	}
	for n := range max(StackSlots, len(r.in.Stack)) {
		var v uint64
		if n < len(r.in.Stack) {
			v = r.in.Stack[n]
		} else {
			v = r.m.Value(mem.Loc{Kind: mem.StackSlot, N: n})
		}
		if n < StackSlots {
			r.slots[n] = v
		}
		if r.args+8*uint64(n) >= StackTop {
			return fmt.Errorf("%d stack arguments", len(r.in.Stack))
		}
		r.store(r.args+8*uint64(n), 8, v)
	}
	r.unread = 1<<StackSlots - 1
	r.accessed = 0
	return r.err
}

// newObjectOffset is kNewObjectAlignmentOffset: new objects start 8 bytes behind a
// multiple of 16 (SDK @2.10.0 and @3.13.0 runtime/vm/pointer_tagging.h:27).
const newObjectOffset = 8

// setUpThread writes the fields of the Thread that belong to the vector, the
// addresses of the FP constants, and marks the addresses nobody knows.
func (r *runner) setUpThread(limit, end, mask uint64) {
	// SDK @2.10.0 runtime/vm/thread.cc:145-183, @3.13.0 :146-184. The float masks
	// are four words of 4 bytes.
	type constant struct {
		field     string
		low, high uint64
	}
	masks := []constant{
		{"double_nan_address", math.Float64bits(math.NaN()), 0},
		{"double_negate_address", 1 << 63, 1 << 63},
		{"double_abs_address", 1<<63 - 1, 1<<63 - 1},
		{"float_not_address", math.MaxUint64, math.MaxUint64},
		{"float_negate_address", 0x80000000_80000000, 0x80000000_80000000},
		{"float_absolute_address", 0x7fffffff_7fffffff, 0x7fffffff_7fffffff},
		{"float_zerow_address", math.MaxUint64, math.MaxUint32},
	}
	for off, field := range r.thread {
		at := r.img.ThrBase() + uint64(off)
		switch field {
		case "stack_limit":
			r.m.Set(at, 8, limit)
		case "top":
			r.topField = at
			r.m.Set(at, 8, r.top)
		case "end":
			r.m.Set(at, 8, end)
		case "write_barrier_mask":
			r.m.Set(at, 8, mask)
		case "dispatch_table_array":
			r.m.Set(at, 8, tableBase)
		case "object_null", "bool_true", "bool_false", "object_sentinel", "heap_base", "field_table_values":
			// from facts.Image.Populate
		default:
			if n := slices.IndexFunc(masks, func(c constant) bool { return c.field == field }); n >= 0 {
				value := constants + 16*uint64(n)
				r.m.Set(value, 8, masks[n].low)
				r.m.Set(value+8, 8, masks[n].high)
				r.m.Set(at, 8, value)
			} else if _, known := r.img.Func(r.m.Load(at, 8, 0, mem.Machine)); !known {
				r.m.Set(at, 8, unknownThread+uint64(off))
				r.unknown = append(r.unknown, off)
			}
		}
	}
}

// unknownField names the Thread field whose unknown address v is, or is derived
// from.
func (r *runner) unknownField(v uint64) (string, bool) {
	if v < unknownThread || v >= unknownEnd {
		return "", false
	}
	field := -1
	for _, off := range r.unknown {
		if off > field && uint64(off) <= v-unknownThread {
			field = off
		}
	}
	return r.thread[field], true
}

// Registers and memory.

// hold puts a value from outside into a register.
func (r *runner) hold(reg int, at mem.Loc, v uint64) {
	r.held = append(r.held, held{at: at, word: v})
	r.holder[reg] = len(r.held)
	r.clobbered &^= 1 << reg
	r.check(r.e.setReg(reg, v))
}

// set puts a value of the oracle's own into a register.
func (r *runner) set(reg int, v uint64) {
	r.holder[reg] = 0
	r.clobbered &^= 1 << reg
	delete(r.tableCalls, reg)
	r.check(r.e.setReg(reg, v))
}

// poison makes registers useless. The flags are undefined behind a call too.
func (r *runner) poison(regs []int, fp bool, by string) {
	for _, n := range regs {
		r.set(n, r.garbage(n))
		r.clobbered |= 1 << n
	}
	if fp {
		for n := range r.e.fprs {
			r.check(r.e.setFPReg(n, r.garbage(32+n)))
		}
	}
	r.clobberer = by
	r.check(r.e.setFlags(false))
}

// garbage is a word that is no address and no small number.
func (r *runner) garbage(n int) uint64 {
	return 0xdead<<48 | scramble(r.in.Seed+uint64(n))>>16
}

// scramble is the finalizer of splitmix64.
func scramble(h uint64) uint64 {
	h += 0x9e3779b97f4a7c15
	h = (h ^ h>>30) * 0xbf58476d1ce4e5b9
	h = (h ^ h>>27) * 0x94d049bb133111eb
	return h ^ h>>31
}

// store writes to memory for something that is not an instruction.
func (r *runner) store(addr uint64, width int, v uint64) {
	r.m.Store(addr, width, v, r.m.Epoch(), mem.Machine)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	first := min(width, int(mem.PageSize-addr%mem.PageSize))
	r.check(r.e.poke(addr, b[:first]))
	if first < width {
		r.check(r.e.poke(addr+uint64(first), b[first:width]))
	}
}

func (r *runner) load(addr uint64, width int) uint64 {
	return r.m.Load(addr, width, r.m.Epoch(), mem.Machine)
}

// exists reports whether there is memory at addr.
func exists(addr uint64) bool { return addr >= mem.HeapBase && addr < tableEnd }

// pointer is the address behind a tagged field of the given width.
func (r *runner) pointer(word uint64, width int) uint64 {
	if width == 4 && r.img.Compressed {
		return mem.HeapBase | word
	}
	return word
}

// Hooks.

func (r *runner) onCode(va uint64) {
	if r.ended || r.pending != nil || r.err != nil {
		return
	}
	i := r.insns[va]
	if i == nil {
		if r.inside(va) || r.cur == nil {
			r.end(Unmodelled, "", "code")
			return
		}
		r.leave(transfer{outside: va})
		return
	}
	if r.tr.Instructions == r.maxSteps {
		r.end(Steps, "", "")
		return
	}
	if i.reads&r.clobbered != 0 {
		r.end(Unmodelled, r.clobberer, "clobbered-register")
		return
	}
	r.tr.Instructions++
	if r.leaders[va] {
		r.tr.Blocks[va] = true
	}
	r.cur, r.hasBase, r.halves = i, false, nil
	for reads := i.reads; reads != 0; reads &= reads - 1 {
		if h := r.holder[bits.TrailingZeros32(reads)]; h > 0 {
			r.held[h-1].read = true
		}
	}
	if i.base >= 0 && i.accesses && !r.pinnedBase(i.base) {
		r.base, r.hasBase = r.e.reg(i.base), true
	}
	r.trackTableLoad(i)
	for writes := i.writes; writes != 0; writes &= writes - 1 {
		r.holder[bits.TrailingZeros32(writes)] = 0
	}
	r.clobbered &^= i.writes

	switch i.flow {
	case call, ret:
		r.leave(transfer{})
	case jump:
		if !r.inside(i.target) {
			r.leave(transfer{})
		}
	case indirect:
		var to uint64
		if r.isARM64() {
			reg, _ := arm64.IsBR(i.raw)
			to = r.e.reg(reg)
		} else if reg, ok := i.x.Args[0].(x86asm.Reg); ok {
			to = r.e.reg(x86.CanonReg(reg))
		}
		switch targets := r.jumps[va]; {
		case targets == nil:
			r.end(Unmodelled, "", "indirect-jump")
		case !slices.Contains(targets, to):
			// An index that the code has no reason to check, and that no enum has.
			r.tr.BadBase = &BadBase{PC: va, Addr: to, Base: to}
			r.end(Fault, "", "indirect-jump")
		}
	case trap:
		// Behind a call that does not return.
		r.end(Threw, "", "")
	}
}

func (r *runner) leave(t transfer) {
	r.pending = &t
	r.e.stop()
}

// pinnedBase reports whether a base register always points at memory.
func (r *runner) pinnedBase(reg int) bool {
	if r.isARM64() {
		return reg == sdk.ARM64SPReg || reg == sdk.ARM64FrameReg || reg == sdk.ARM64THR || reg == sdk.ARM64PP || reg == sdk.ARM64DT || reg == 31
	}
	return reg == sdk.X86SPReg || reg == sdk.X86FrameReg || reg == sdk.X86THR || reg == sdk.X86PP
}

func (r *runner) onMemory(write bool, addr uint64, size int, value uint64) {
	if r.ended || r.pending != nil || r.err != nil {
		return
	}
	// A repeated string instruction is one instruction with any number of accesses.
	if r.accessed++; r.accessed > 4*r.maxSteps {
		r.end(Steps, "", "")
		return
	}
	if r.bad(addr) {
		r.fault(addr)
		return
	}
	if size > 8 {
		r.check(fmt.Errorf("an access of %d bytes at %#x", size, r.cur.va))
		return
	}
	if write {
		if size < 8 {
			value &= 1<<(8*size) - 1
		}
		r.written(addr, size, value)
		return
	}
	if len(r.halves) > 0 && r.halves[0] == addr {
		r.halves = r.halves[1:]
		return
	}
	if first := addr &^ uint64(size-1); addr%mem.PageSize+uint64(size) > mem.PageSize {
		// Unicorn reports the load, and then the two aligned loads it makes of it.
		r.halves = []uint64{first, first + uint64(size)}
	}
	if addr >= StackTop {
		return // the dispatch table
	}
	r.m.Record(addr, size, r.cur.fp)
	if n := (addr - r.args) / 8; addr >= r.args && n < StackSlots && r.unread>>n&1 == 1 {
		r.unread &^= 1 << n
		if r.load(addr&^7, 8) == r.slots[n] {
			r.held = append(r.held, held{at: mem.Loc{Kind: mem.StackSlot, N: int(n)}, word: r.slots[n], read: true})
		}
	}
	if size == 4 && !r.cur.fp {
		if w := uint32(r.load(addr, 4)); w&sdk.SmiTagMask == 0 {
			r.smis[w] = true
		}
	}
}

func (r *runner) onUnmapped(fetch bool, addr uint64, size int) bool {
	if r.ended || r.pending != nil || r.err != nil {
		return false
	}
	if fetch {
		r.leave(transfer{outside: addr})
		return false
	}
	if r.bad(addr) { // the end of the address space gets here without onMemory
		r.fault(addr)
		return false
	}
	for _, a := range []uint64{addr, addr + uint64(size) - 1} {
		if page := a &^ (mem.PageSize - 1); !r.e.mapped[page] {
			r.check(r.e.mapPage(page, r.m.Page(page), false))
		}
	}
	return r.err == nil
}

// bad reports whether cur must not access addr. Besides an address without memory,
// that is an access through something that is no pointer although memory lies
// behind it: a compressed Smi with the heap base added, and null, of which code
// only reads the header, for the class id.
func (r *runner) bad(addr uint64) bool {
	if !exists(addr) {
		return true
	}
	if !r.hasBase {
		return false
	}
	if r.base == mem.Null {
		header := mem.Null - sdk.HeapObjectTag
		return addr < header || addr >= header+8
	}
	low := r.base - mem.HeapBase
	return r.img.Compressed && r.base&sdk.HeapObjectTag == 0 && low < 1<<32 && (low < 16 || r.smis[uint32(low)])
}

// fault ends the run and names where the bad pointer came from.
func (r *runner) fault(addr uint64) {
	base := addr
	if r.hasBase {
		base = r.base
	} else if !r.isARM64() && r.cur.accesses && r.cur.base < 0 {
		// [2*reg + disp], how x86-64 code reads a box through the untagged half of
		// a pointer (SDK @2.10.0 runtime/vm/compiler/backend/il_x64.cc:4363-4372).
		for _, a := range r.cur.x.Args {
			if m, ok := a.(x86asm.Mem); ok {
				base = addr - uint64(m.Disp) + sdk.HeapObjectTag
			}
		}
	}
	if field, ok := r.unknownField(base); ok {
		r.end(Unmodelled, field, "thr-content")
		return
	}
	b := &BadBase{PC: r.cur.va, Addr: addr, Base: base}
	add := func(at mem.Loc) {
		if !slices.Contains(b.From, at) {
			b.From = append(b.From, at)
		}
	}
	for _, h := range r.held {
		if h.read && h.word == base {
			add(h.at)
		}
	}
	for _, a := range r.m.Accesses() {
		onStack, inPool := a.Addr >= StackBase, a.Addr >= r.img.PoolBase() && a.Addr < r.img.StaticBase()
		if a.FP || a.Width < 4 || onStack || inPool {
			continue
		}
		if w := r.m.Load(a.Addr, a.Width, a.Epoch, mem.Machine); w == base || r.pointer(w, a.Width) == base {
			add(mem.Loc{Kind: mem.MemSlot, Addr: a.Addr, Width: a.Width})
		}
	}
	r.tr.BadBase = b
	r.end(Fault, "", "")
}

// written handles a store that cur is about to make.
func (r *runner) written(addr uint64, size int, value uint64) {
	r.m.Store(addr, size, value, r.m.Epoch(), mem.Machine)
	switch o := r.objectAt(addr); {
	case addr >= StackBase && addr < StackTop:
		r.outgoing[addr] = r.cur.base == r.sp() || !r.isARM64() && r.cur.x.Op == x86asm.PUSH
		if n := (addr - r.args) / 8; addr >= r.args && n < StackSlots {
			r.unread &^= 1 << n
		}
		return
	case addr == r.topField:
		r.allocatedInline(value)
		return
	case o != nil:
		if r.initializes(o, addr-o.start, size, value) || r.ended {
			return
		}
		if o.escaped {
			r.escape(r.pointer(value, size))
		}
	default:
		r.escape(r.pointer(value, size))
	}
	r.tr.Events = append(r.tr.Events, Event{
		Kind: Store, PC: r.cur.va, Epoch: r.m.Epoch(), Addr: addr, Width: size, Value: value, FPValue: r.cur.fp,
	})
}

// Calls.

// transfer does what lies behind a call, a return or a jump out of the function
// and returns where the code goes on.
func (r *runner) transfer(t transfer) uint64 {
	if r.cur.flow == ret && t.outside == 0 {
		r.returned()
		return 0
	}
	target, ok := r.target(t)
	if !ok {
		return 0
	}
	r.enter(target)
	if r.ended || r.err != nil {
		r.ended = true
		return 0
	}
	if r.cur.flow != call {
		r.end(Returned, "", "") // a tail call: the callee returns to our caller
		return 0
	}
	if r.isARM64() {
		r.set(sdk.ARM64LinkReg, r.cur.end())
	}
	return r.cur.end()
}

// returned checks that the function leaves the stack as it found it.
func (r *runner) returned() {
	sp, to := r.e.reg(r.sp()), uint64(0)
	if r.isARM64() {
		to = r.e.reg(int(r.cur.raw >> 5 & 31))
	} else {
		to = r.load(sp, 8)
	}
	if to != returnAddress || sp != StackTop-frameBytes {
		r.end(Unmodelled, "", "return-state")
		return
	}
	r.end(Returned, "", "")
}

// callee is a resolved target: its address, or the selector of a call through the
// dispatch table.
type callee struct {
	Target
	to       uint64
	selector bool
}

func (r *runner) target(t transfer) (callee, bool) {
	c := callee{Target: Target{Slot: -1}, to: t.outside}
	switch i := r.cur; {
	case t.outside != 0:
	case i.target != 0:
		c.to = i.target
	case r.isARM64():
		reg, _ := arm64.BLR(i.raw)
		c.Indirect, c.to = true, r.e.reg(reg)
		if slot, ok := r.tableCalls[reg]; ok {
			c.Slot, c.selector = slot, true
			return c, true
		}
	default:
		c.Indirect = true
		m, inMemory := i.x.Args[0].(x86asm.Mem)
		if !inMemory {
			c.to = r.e.reg(x86.CanonReg(regArg(i.x.Args[0])))
			break
		}
		at := uint64(m.Disp)
		if base := x86.CanonReg(m.Base); base >= 0 {
			v := r.e.reg(base)
			if v == tableBase && m.Index != 0 && m.Scale == 8 {
				origin, _ := sdk.DispatchTableOriginElement(r.img.Version, sdk.ArchX86)
				c.Slot, c.selector = m.Disp/8+int64(origin), true
				return c, true
			}
			at += v
		}
		if index := x86.CanonReg(m.Index); index >= 0 {
			at += r.e.reg(index) * uint64(m.Scale)
		}
		if r.bad(at) {
			r.fault(at)
			return c, false
		}
		r.m.Record(at, 8, false)
		c.to = r.load(at, 8)
	}
	if c.Indirect {
		c.Slot = r.poolSlot(c.to)
	}
	return c, true
}

// poolSlot is the pool entry that the latest load of v came from.
func (r *runner) poolSlot(v uint64) int64 {
	pool := r.img.PoolBase() + uint64(r.img.PoolOffset(0))
	for _, a := range slices.Backward(r.m.Accesses()) {
		if n := (a.Addr - pool) / sdk.PoolElementSize; a.Addr >= pool && a.Width == 8 {
			if _, ok := r.img.Pool(int(min(n, math.MaxInt32))); ok && r.img.PoolWord(int(n)) == v {
				return int64(n)
			}
		}
	}
	return -1
}

// trackTableLoad notes that i loads an entry of the dispatch table, LDR Xt, [X21,
// Xm, LSL #3], and forgets the registers it writes.
func (r *runner) trackTableLoad(i *insn) {
	if !r.isARM64() {
		return
	}
	if i.flow != call { // BLR writes LR, which holds its target
		for reg := range r.tableCalls {
			if i.writes>>reg&1 == 1 {
				delete(r.tableCalls, reg)
			}
		}
	}
	if base, rm, rt, scaled, ok := arm64.LDR64RegisterOffset(i.raw); ok && scaled && base == sdk.ARM64DT {
		if offset, ok := r.selectorOffset(i.va, rm); ok {
			r.tableCalls[rt] = offset
		}
	}
}

// selectorOffset is what the code in front of a dispatch table load adds to the
// class id to get the index in reg, plus the table's origin. The load comes right
// behind Assembler::AddImmediate, which emits nothing for 0 in place, one ADD or
// SUB, or a constant and an ADD (SDK @2.10.0
// runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:1201, @3.13.0 :618-642,
// @3.13.0 assembler/assembler_arm64.cc:866-894).
func (r *runner) selectorOffset(load uint64, reg int) (int64, bool) {
	origin, _ := sdk.DispatchTableOriginElement(r.img.Version, sdk.ArchARM64)
	offset := int64(origin)
	raw := func(va uint64) uint32 {
		if i := r.insns[va]; i != nil {
			return i.raw
		}
		return 0
	}
	add := raw(load - 4)
	if rd, _, imm, ok := arm64.ADD64Immediate(add); ok && rd == reg {
		return offset + int64(imm), true
	}
	if rd, _, imm, ok := arm64.SUB64Immediate(add); ok && rd == reg {
		return offset - int64(imm), true
	}
	if rd, _, ok := arm64.MOVOrr(add); ok && rd == reg {
		return offset, true
	}
	rd, _, rm, _, amount, ok := arm64.ADD64Register(add)
	if !ok || rd != reg || amount != 0 {
		// 2.10 and 2.12 change the class id in place, so that nothing is to be seen
		// of an offset of 0.
		return offset, !snapshot.VersionAtLeast(r.img.Version, "2.13.0")
	}
	at, high := load-8, int64(0)
	if rd, imm, shift, ok := arm64.MOVK64(raw(at)); ok && rd == rm {
		high = int64(imm) << shift
		at -= 4
	}
	if rd, imm, shift, ok := arm64.MOVZ64Shifted(raw(at)); ok && rd == rm {
		return offset + int64(imm)<<shift + high, true
	}
	if rd, imm, ok := arm64.ORR64ImmediateFromZR(raw(at)); ok && rd == rm {
		return offset + int64(imm), true
	}
	return 0, false
}

// enter does what the callee does.
func (r *runner) enter(c callee) {
	if c.selector {
		r.dartCall(c.Target, "a call through the dispatch table")
		return
	}
	f, ok := r.img.Func(c.to)
	if !ok {
		if field, ok := r.unknownField(c.to); ok {
			r.end(Unmodelled, field, "thr-content")
		} else {
			r.end(Unmodelled, "", "unknown-target")
		}
		return
	}
	c.VA = f.VA
	s, isStub := r.img.StubAt(c.to)
	if !isStub {
		r.dartCall(c.Target, f.Name)
		return
	}
	if c.Stub = s.Name; s.Name == "" { // the testing stub of a type that facts cannot spell
		c.Stub = "assert type is ?"
	}
	if c.Stub == "CallToRuntime" {
		entry := sdk.X86ICData
		if r.isARM64() {
			entry = sdk.ARM64ICData
		}
		field, _ := r.unknownField(r.e.reg(entry))
		c.Stub = strings.TrimSuffix(field, "_entry_point")
	}
	switch sdk.ClassifyStubRole(r.img.Version, c.Stub) {
	case sdk.StubRoleAsyncInit, sdk.StubRoleAsyncAwait, sdk.StubRoleAsyncReturn,
		sdk.StubRoleAsyncStarInit, sdk.StubRoleAsyncStarYield, sdk.StubRoleAsyncStarReturn,
		sdk.StubRoleSyncStarInit, sdk.StubRoleSyncStarSuspend, sdk.StubRoleSyncStarReturn, sdk.StubRoleSuspendResume:
		r.end(Unmodelled, c.Stub, "suspend")
		return
	}
	model, ok := Model(r.img.Version, r.img.Arch, c.Stub)
	if !ok {
		r.end(Unmodelled, c.Stub, "stub "+c.Stub)
		return
	}
	switch model.Effect {
	case Omitted:
		r.poison(model.Clobbers, model.ClobbersFP, c.Stub)
		if model.Result >= 0 {
			r.set(model.Result, r.img.Null())
		}
	case Box:
		class := r.ct.Mint
		if c.Stub == "AllocateDouble" {
			class = r.ct.Double
		}
		o := r.allocate(int32(class), 16)
		r.poison(model.Clobbers, model.ClobbersFP, c.Stub)
		r.set(model.Result, o.tagged())
	case Allocates:
		r.allocateFor(c.Target, s, model)
	case Throws:
		r.end(Threw, c.Stub, "")
	case TypeTest:
		n := r.call(c.Target)
		r.poison(model.Clobbers, model.ClobbersFP, c.Stub)
		if model.Result >= 0 {
			at := mem.Loc{Kind: mem.CallResult, N: n}
			e := &r.tr.Events[len(r.tr.Events)-1]
			e.Result = r.img.Bool(bits.OnesCount64(r.m.Value(at))&1 == 1)
			r.set(model.Result, e.Result)
		}
	case Compares:
		equal := r.identical(r.e.reg(r.sp()))
		r.poison(model.Clobbers, model.ClobbersFP, c.Stub)
		r.check(r.e.setFlags(equal))
	case Opaque:
		r.dartCall(c.Target, c.Stub)
	}
}

// identical compares the two tagged words at an address as the Dart function does.
func (r *runner) identical(at uint64) bool {
	a, b := r.load(at, 8), r.load(at+8, 8)
	if a == b || r.img.Compressed && uint32(a) == uint32(b) {
		return true
	}
	if a&b&sdk.HeapObjectTag == 0 || !exists(a) || !exists(b) {
		return false
	}
	pos, width, _ := snapshot.ClassIdTagLayout(r.img.Version)
	class := func(w uint64) int { return int(r.load(w-1, 4) >> pos & (1<<width - 1)) }
	if c := class(a); c != class(b) || c != r.ct.Double && c != r.ct.Mint {
		return false
	}
	value := uint64(r.core.DoubleValueOff) - sdk.HeapObjectTag // the same in a Mint
	return r.load(a+value, 8) == r.load(b+value, 8)
}

// call appends a Call event with the state in front of the call, and returns its
// number.
func (r *runner) call(t Target) int {
	e := Event{Kind: Call, PC: r.cur.va, Epoch: r.m.Epoch(), Target: t}
	for n := range r.e.gprs {
		e.Regs[n] = r.e.reg(n)
	}
	for n := range e.FP {
		e.FP[n] = r.e.fpReg(n)
	}
	args := r.e.reg(r.sp())
	if !r.isARM64() && r.cur.flow != call {
		args += 8 // our own return address
	}
	for n := range e.Stack {
		if at := args + 8*uint64(n); at >= StackBase && at < StackTop {
			e.Stack[n] = r.load(at, 8)
		}
	}
	r.tr.Events = append(r.tr.Events, e)
	r.calls++
	return r.calls - 1
}

// dartCall runs code that nobody looks at: it can change any object that it can
// reach and every register that a Dart function may use, and it returns something.
func (r *runner) dartCall(t Target, name string) {
	n := r.call(t)
	e := &r.tr.Events[len(r.tr.Events)-1]
	r.escapeArguments(e)
	first, second := mem.Loc{Kind: mem.CallResult, N: n}, mem.Loc{Kind: mem.CallResult, N: n + SecondResult}
	e.Result, e.Result2 = r.m.Value(first), r.m.Value(second)
	// A multiple of 1/16 below 128, positive or negative.
	e.ResultFP = math.Float64bits(float64(int64(scramble(r.in.Seed^uint64(n)<<32)>>52)-2048) / 16)

	clobbers, _ := callClobbers(r.img.Version, r.img.Arch)
	r.poison(clobbers, true, name)
	r.hold(0, first, e.Result)
	r.hold(r.second(), second, e.Result2)
	r.check(r.e.setFPReg(0, e.ResultFP))

	r.m.Mutate()
	for _, unit := range r.m.Changed() {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(r.load(unit, 4)))
		r.check(r.e.poke(unit, b[:]))
	}
}

// Objects of the run.

// object is something the run has allocated, in [start, stop).
type object struct {
	start, stop uint64
	class       int32 // -1 until an inline allocation writes the header
	event       int   // index of the Alloc, -1 for a box
	box         bool
	escaped     bool
	// initialized are the offsets that the code has written once, in an object
	// that it allocated by itself.
	initialized map[uint64]bool
}

// typedDataPayload is where the elements of a typed list start: behind the header,
// the pointer to them, and the length (SDK @2.10.0
// runtime/vm/compiler/runtime_offsets_extracted.h:5384, 5606; @3.13.0
// runtime/vm/raw_object.h:3353, 3408).
const typedDataPayload = 24

func (o *object) tagged() uint64 { return o.start + sdk.HeapObjectTag }

func (r *runner) objectAt(addr uint64) *object {
	for _, o := range slices.Backward(r.objects) {
		if addr >= o.start && addr < o.stop {
			return o
		}
	}
	return nil
}

// fresh reserves [start, stop), filled with null, which no call changes as long as
// the object has not escaped (R7).
func (r *runner) fresh(start, stop uint64, class int32) *object {
	null := r.img.Null()
	if r.slotSize() == 4 {
		null = null&math.MaxUint32 | null<<32
	}
	for at := start; at < stop; at += 8 {
		r.store(at, 8, null)
	}
	r.m.Protect(start, stop)
	o := &object{start: start, stop: stop, class: class, event: -1}
	o.box = int(class) == r.ct.Mint || int(class) == r.ct.Double
	r.objects = append(r.objects, o)
	return o
}

// allocate is an allocation by a stub, with a header that asks for no write
// barrier (see facts).
func (r *runner) allocate(class int32, size int) *object {
	size = (size + 15) &^ 15
	if r.next+uint64(size) > mem.HeapBase+mem.ImageSize {
		r.end(Unmodelled, "", "allocation-size")
		return &object{}
	}
	o := r.fresh(r.next, r.next+uint64(size), class)
	r.next = o.stop
	pos, _, _ := snapshot.ClassIdTagLayout(r.img.Version)
	r.store(o.start, 8, uint64(class)<<pos)
	return o
}

// alloc records the allocation of o.
func (r *runner) alloc(o *object, t Target, length int64) {
	o.event = len(r.tr.Events)
	r.tr.Events = append(r.tr.Events, Event{
		Kind: Alloc, PC: r.cur.va, Epoch: r.m.Epoch(), Target: t,
		Addr: o.tagged(), Result: o.tagged(), AllocClass: o.class, AllocLen: length,
	})
}

// allocateFor is one of the allocation stubs. Model says where its operands are.
func (r *runner) allocateFor(t Target, s facts.Stub, model StubModel) {
	operand := func(n int) uint64 { return r.e.reg(model.Args[n]) }
	slot := r.slotSize()
	field := func(o *object, off int64, v uint64) { r.store(o.start+uint64(off), slot, v) }
	class, size, length := s.Class, 0, int64(-1)
	var fill func(o *object)

	switch elements := slices.Index(typedDataStubs, t.Stub); {
	case s.Class >= 0:
		c, _ := r.img.Class(s.Class)
		size = c.SizeBytes
		typeArgs := operand(0)
		fill = func(o *object) {
			if c.TypeArgs > 0 {
				field(o, int64(c.TypeArgs), typeArgs)
			}
		}
	case elements >= 0:
		// The sizes of the elements are in the order of CLASS_LIST_TYPED_DATA.
		sizes := [...]int{1, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 16, 16}
		class = int32(r.ct.TypedDataInt8ArrayCid + elements*r.ct.TypedDataCidStride)
		tagged := operand(0)
		length = r.length(tagged)
		size = typedDataPayload + int(length)*sizes[elements]
		fill = func(o *object) {
			for at := o.start + typedDataPayload; at < o.stop; at += 8 {
				r.store(at, 8, 0)
			}
			r.store(o.start+8, 8, o.start+typedDataPayload)
			field(o, r.core.TypedDataBaseLengthOff, tagged)
		}
	case t.Stub == "AllocateArray":
		class = int32(r.ct.Array)
		typeArgs, tagged := operand(0), operand(1)
		length = r.length(tagged)
		size = int(r.core.ArrayDataOff) + int(length)*slot
		fill = func(o *object) {
			field(o, r.core.ArrayTypeArgsOff, typeArgs)
			field(o, r.core.ArrayLengthOff, tagged)
		}
	case t.Stub == "AllocateContext", t.Stub == "CloneContext":
		class = int32(r.ct.Context)
		layout, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
		from := operand(0)
		length = int64(from)
		if t.Stub == "CloneContext" {
			length = int64(r.load(from-sdk.HeapObjectTag+uint64(layout.NumVarsOff), 4))
		}
		size = int(layout.HeaderSize + length*layout.ElementSize)
		fill = func(o *object) {
			r.store(o.start+uint64(layout.NumVarsOff), 4, uint64(length))
			if t.Stub == "CloneContext" {
				for off := layout.ParentOff; off < int64(size); off += layout.ElementSize {
					r.store(o.start+uint64(off), int(layout.ElementSize), r.load(from-sdk.HeapObjectTag+uint64(off), int(layout.ElementSize)))
				}
			}
		}
	case t.Stub == "AllocateGrowableArray":
		class = int32(r.ct.GrowableObjectArray)
		c, _ := r.img.Class(class)
		size = c.SizeBytes
		typeArgs := operand(0)
		fill = func(o *object) { field(o, r.core.GrowableTypeArgsOff, typeArgs) }
	default: // AllocateClosure*
		class = int32(r.ct.Closure)
		layout, _ := sdk.ClosureObjectLayout(r.img.Version, r.img.Compressed)
		function, context, third := operand(0), operand(1), operand(2)
		size = int(layout.EntryPointOff) + 8
		if layout.ElementsStart >= 0 {
			elements, _ := strconv.Atoi(strings.TrimPrefix(t.Stub, "AllocateClosure"))
			size = int(layout.ElementsStart) + elements*int(layout.ElementSize)
		}
		fill = func(o *object) {
			field(o, layout.FunctionOff, function)
			// AOT_Function_entry_point_offset is 8 (SDK @2.14.0 and @3.13.0
			// runtime/vm/compiler/runtime_offsets_extracted.h).
			r.store(o.start+uint64(layout.EntryPointOff), 8, r.load(function-sdk.HeapObjectTag+8, 8))
			switch {
			case layout.ElementsStart >= 0:
				field(o, layout.LengthAndFlagsOff, third)
				field(o, layout.HashOff, 0)
				r.store(o.start+uint64(size)-uint64(layout.ElementSize), slot, context)
			case t.Stub == "AllocateClosureTA":
				field(o, layout.InstantiatorTAOff, third)
				fallthrough
			default:
				field(o, layout.ContextOff, context)
			}
		}
	}
	switch {
	case length > maxElements || length < -1:
		// The real stub throws. The length is a seeded value that no list has.
		r.tr.BadBase = &BadBase{PC: r.cur.va}
		r.end(Fault, t.Stub, "allocation-size")
		return
	case size < 16: // a class whose instances vary in size
		r.end(Unmodelled, t.Stub, "allocation-size")
		return
	}
	o := r.allocate(class, size)
	if r.ended {
		return
	}
	if !o.box {
		r.alloc(o, t, length)
	}
	fill(o)
	r.poison(model.Clobbers, model.ClobbersFP, t.Stub)
	r.set(model.Result, o.tagged())
}

// length is the number a Smi operand stands for, or one that no array has.
func (r *runner) length(tagged uint64) int64 {
	if tagged&sdk.SmiTagMask != 0 {
		return math.MinInt32
	}
	if r.img.Compressed { // the upper half is undefined
		return int64(int32(tagged)) >> sdk.SmiTagShift
	}
	return max(math.MinInt32, min(math.MaxInt32, int64(tagged)>>sdk.SmiTagShift))
}

// allocatedInline is a store to Thread::top: the code has taken the memory up to
// there for a new object.
func (r *runner) allocatedInline(top uint64) {
	if top <= r.top || top > facts.FreshBase+areaBytes || (top-r.top)%16 != 0 {
		r.end(Unmodelled, "", "inline-allocation")
		return
	}
	r.fresh(r.top, top, -1).initialized = map[uint64]bool{}
	r.top = top
}

// initializes reports whether a store only gives a new object what an allocation
// stub would have given it, or fills a box.
func (r *runner) initializes(o *object, off uint64, size int, value uint64) bool {
	if o.class < 0 {
		if off != 0 || size < 4 {
			r.end(Unmodelled, "", "inline-allocation")
			return true
		}
		pos, width, _ := snapshot.ClassIdTagLayout(r.img.Version)
		o.class = int32(value >> pos & (1<<width - 1))
		if o.box = int(o.class) == r.ct.Mint || int(o.class) == r.ct.Double; !o.box {
			r.alloc(o, Target{Slot: -1}, -1)
		}
		return true
	}
	if o.box || off < 8 {
		return true
	}
	if o.initialized == nil || o.initialized[off] {
		return false
	}
	o.initialized[off] = true
	e := &r.tr.Events[o.event]
	context, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
	switch class := int(o.class); {
	case class == r.ct.Array && off == uint64(r.core.ArrayTypeArgsOff):
		return true
	case class == r.ct.Array && off == uint64(r.core.ArrayLengthOff):
		e.AllocLen = r.length(value)
		return true
	case class == r.ct.Context && off == uint64(context.NumVarsOff):
		e.AllocLen = int64(uint32(value))
		return true
	}
	return r.isNull(value, size)
}

func (r *runner) isNull(v uint64, size int) bool {
	null := r.img.Null()
	if size == 4 {
		return v == null&math.MaxUint32
	}
	return v == null || r.slotSize() == 4 && v == null&math.MaxUint32|null<<32
}

// escapeArguments lets go of the new objects that a call can reach through an
// argument register or an outgoing stack argument. Code writes those through the
// stack pointer and its spill slots through the frame pointer. A pointer that is
// left over in an argument register counts too.
func (r *runner) escapeArguments(e *Event) {
	if cc, ok := sdk.DartRegisterCallingConvention(r.img.Version, r.isARM64()); ok {
		for _, n := range cc.GPR {
			r.escape(e.Regs[n])
		}
	}
	at := e.Regs[r.sp()]
	for _, v := range e.Stack {
		if r.outgoing[at] {
			r.escape(v)
		}
		at += 8
	}
}

// escape lets later calls change the object at a tagged address, and everything it
// leads to. What never changes in a live object stays: headers, lengths, type
// arguments, boxes, closures, and the parent and size of a context.
func (r *runner) escape(tagged uint64) {
	o := r.objectAt(tagged - sdk.HeapObjectTag)
	if o == nil || tagged != o.tagged() || o.escaped || o.class < 0 {
		return
	}
	o.escaped = true
	from := uint64(8)
	switch class := int(o.class); {
	case o.box, class == r.ct.Closure:
		from = o.stop - o.start
	case class == r.ct.Array:
		from = uint64(r.core.ArrayDataOff)
	case class >= r.ct.TypedDataInt8ArrayCid && class < r.ct.TypedDataInt8ArrayCid+len(typedDataStubs)*r.ct.TypedDataCidStride:
		from = typedDataPayload
	case class == r.ct.Context:
		layout, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
		from = uint64(layout.HeaderSize)
	}
	if o.start+from < o.stop {
		r.m.Unprotect(o.start+from, o.stop)
		if c, ok := r.img.Class(o.class); ok && c.TypeArgs > 0 {
			at := o.start + uint64(c.TypeArgs)
			r.m.Protect(at, at+uint64(r.slotSize()))
		}
	}
	for at := o.start + 8; at < o.stop; at += uint64(r.slotSize()) {
		r.escape(r.pointer(r.load(at, r.slotSize()), r.slotSize()))
	}
}
