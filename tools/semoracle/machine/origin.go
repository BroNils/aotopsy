//go:build semoracle

package machine

import (
	"fmt"
	"math"
	"math/bits"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/x86"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/mem"
)

const maxSources = 64 // the bits of an Operand's From

// origins follows the words from outside through registers and memory, to say what a
// decision was about. A set of sources is a mask over Trace.Sources; when there are
// maxSources, further ones are not followed. All of this is a hint for the search for inputs. Only that
// an Outcome was had has to be right, and that comes from the CPU's flags.
type origins struct {
	gprs, fprs [32]uint64
	cells      map[uint64]uint64 // what the function has stored, by 4-byte unit
	// asked and askedCells are those of gprs and cells that a condition has been about, and that
	// have no other part in what lies there.
	asked      [32]uint64
	askedCells map[uint64]uint64
	index      map[Source]int // of sources without their uses
	fpAt       [32]*mem.Loc   // FP registers that still hold a word from outside
	touched    map[*insn][2]uint32

	// pointers are the numbers, from 1, of the sources that registers and the stack hold as
	// addresses: unchanged, or with something added that can be a displacement or an index.
	// 0 is none.
	pointers [32]int
	spilled  map[uint64]int

	inner [32]inner // what the registers hold, as far as it is no object itself

	// Of the instruction cur, which has been announced but not executed.
	inputs  uint64 // sources of all that it reads
	words   uint64 // those of them whose words it reads, and not only an answer about them
	base    uint64 // and of its base register
	through int    // the source that its base register holds as an address
	makes   int    // the one that the register it writes will hold so
	goes    inner  // where it goes, see destination
	leaves  inner  // what it leaves in the register it writes
	loaded  uint64
	word    uint64 // what it has loaded last
	compare *evaluated
	waits   bool // its own condition depends on memory
	// accesses are those that it has made so far.
	accesses int

	flags   evaluated // the comparison that has left the flags
	goesTo  uint64    // where cur, a branch, says that it goes, 0 when it is none
	decided map[relation]bool
	last    Outcome

	// at is the start of the current block and block what is known about it, came the last
	// block in front of it that is no slow path, and via the way in, see Decision.Via.
	at, came, via uint64
	block         blockFacts
	blocks        map[uint64]blockFacts
}

type blockFacts struct{ isSlow, severalWays bool }

// evaluated is a comparison with its operands.
type evaluated struct {
	comparison
	l, r Operand
}

// relation tells apart the ways to an outcome that Trace.Decisions lists.
type relation struct {
	Outcome
	via   uint64
	order int
}

func newOrigins() origins {
	return origins{
		cells: map[uint64]uint64{}, askedCells: map[uint64]uint64{}, index: map[Source]int{}, decided: map[relation]bool{}, touched: map[*insn][2]uint32{},
		spilled: map[uint64]int{}, blocks: map[uint64]blockFacts{},
	}
}

// pointerIn is the source that a register holds as an address.
func (r *runner) pointerIn(n int) int {
	if n < 0 || n >= len(r.e.gprs) {
		return 0
	}
	if r.holder[n] > 0 {
		return bits.Len64(r.gprFrom(n))
	}
	return r.org.pointers[n]
}

// makesPointer is the source that the register which i writes holds as an address when i is
// a move or adds something. The operand that is not scaled is the address.
func (r *runner) makesPointer(i *insn) int {
	if r.isARM64() {
		rn, rm := int(i.raw>>5&31), int(i.raw>>16&31)
		switch op := i.raw >> 24 & 31; {
		case op == 0x0A && i.raw>>29&3 == 1 && rn == 31: // MOV
			return r.pointerIn(rm)
		case op == 0x11, op == 0x0B: // ADD and SUB
			return r.pointerIn(rn)
		}
		return 0
	}
	switch i.x.Op {
	case x86asm.MOV:
		if src, ok := i.x.Args[1].(x86asm.Reg); ok {
			return r.pointerIn(x86.CanonReg(src))
		}
	case x86asm.ADD, x86asm.SUB:
		return r.pointerIn(x86.CanonReg(regArg(i.x.Args[0])))
	case x86asm.LEA:
		if m, ok := i.x.Args[1].(x86asm.Mem); ok {
			return r.pointerIn(x86.CanonReg(m.Base))
		}
	}
	return 0
}

// isHollow reports whether cur goes through a word that is no pointer, though what the code
// has added to it may have made the address of something.
func (r *runner) isHollow() bool {
	n := r.org.through
	if n == 0 {
		return false
	}
	s := r.tr.Sources[n-1]
	if s.At.Kind == mem.MemSlot && s.At.Width == 4 {
		full := r.pointer(s.Word, 4)
		return r.img.Compressed && (s.Word&1 == 0 || full == mem.Null && r.base != mem.Null)
	}
	return !exists(s.Word) || s.Word == mem.Null && r.base != mem.Null
}

// source is the mask of the word at a location.
func (r *runner) source(at mem.Loc, word uint64, fp bool) uint64 {
	key := Source{At: at, Word: word, FP: fp}
	n, ok := r.org.index[key]
	if !ok {
		if n = len(r.tr.Sources); n == maxSources {
			return 0
		}
		r.org.index[key] = n
		if at.Kind == mem.MemSlot {
			key.PC = r.cur.va
		}
		r.tr.Sources = append(r.tr.Sources, key)
	}
	return 1 << n
}

// gprFrom are the sources of a general-purpose register.
func (r *runner) gprFrom(n int) uint64 {
	if h := r.holder[n]; h > 0 {
		return r.source(r.held[h-1].at, r.held[h-1].word, false)
	}
	return r.org.gprs[n]
}

// wordsFrom are those of them whose words have a part in it, and not only an answer about them.
func (r *runner) wordsFrom(n int) uint64 {
	if r.holder[n] > 0 {
		return r.gprFrom(n)
	}
	return r.org.gprs[n] &^ r.org.asked[n]
}

func (r *runner) fprFrom(n int) uint64 {
	if at := r.org.fpAt[n]; at != nil {
		return r.source(*at, r.e.fpReg(n), true)
	}
	return r.org.fprs[n]
}

// memoryFrom are the sources of what lies in memory: those of what the function has stored
// there, or the memory itself if it belongs to an object or a static field.
func (r *runner) memoryFrom(addr uint64, size int, fp bool) uint64 {
	var from uint64
	stored := false
	for unit := addr &^ 3; unit < addr+uint64(size); unit += 4 {
		if s, ok := r.org.cells[unit]; ok {
			stored, from = true, from|s
		}
	}
	if stored {
		return from
	}
	if n := (addr - r.args) / 8; addr >= r.args && n < StackSlots {
		return r.source(mem.Loc{Kind: mem.StackSlot, N: int(n)}, r.slots[n], fp)
	}
	latent := addr >= mem.HeapBase+mem.ImageSize && addr < mem.HeapBase+1<<32
	if static := addr >= r.img.StaticBase() && addr < constants; latent || static {
		return r.source(mem.Loc{Kind: mem.MemSlot, Addr: addr, Width: size}, r.load(addr, size), fp)
	}
	return 0
}

// follow finishes the instruction before i, which has been executed by now, and looks at
// what i is about to read.
func (r *runner) follow(i *insn) {
	o := &r.org
	if o.goesTo != 0 && o.goesTo != i.va {
		r.check(fmt.Errorf("the flags say that the branch at %#x goes to %#x, and it goes to %#x", r.cur.va, o.goesTo, i.va))
	}
	if r.cur != nil && r.cur.flow == next {
		r.retire(r.cur)
	}
	o.inputs, o.base, o.loaded, o.compare, o.waits, o.goesTo = 0, 0, 0, nil, false, 0
	o.words, o.through, o.accesses = 0, 0, 0
	if i.accesses && i.base >= 0 && i.base < len(r.e.gprs) && !r.pinnedBase(i.base) {
		o.base, o.through = r.gprFrom(i.base), r.pointerIn(i.base)
	}
	o.makes = r.makesPointer(i)
	o.goes, o.leaves = r.destination(i), r.makesInner(i)
	for reads := i.reads; reads != 0; reads &= reads - 1 {
		if n := bits.TrailingZeros32(reads); !i.accesses || n != i.base {
			o.inputs, o.words = o.inputs|r.gprFrom(n), o.words|r.wordsFrom(n)
		}
	}
	reads, _ := r.fprsOf(i)
	for ; reads != 0; reads &= reads - 1 {
		from := r.fprFrom(bits.TrailingZeros32(reads))
		o.inputs, o.words = o.inputs|from, o.words|from
	}

	if c, ok := r.comparisonOf(i); ok {
		o.compare = &evaluated{comparison: c}
		o.compare.l, o.compare.r = r.operand(c.left, c.width), r.operand(c.right, c.width)
		o.waits = c.left.in == inMemory || c.right.in == inMemory
	}
	switch cond := r.conditionOf(i); cond.on {
	case onFlags:
		held := r.holds(cond.code, r.e.read(r.e.flags))
		r.decide(i, held, o.flags)
		if i.flow == branch {
			r.goTo(i, held)
		}
	case onOperands:
		if !o.waits {
			r.decideAlone(i, *o.compare)
		}
	}
}

// operand reads one side of a comparison. That of memory comes with the access.
func (r *runner) operand(at operand, width int) Operand {
	v := Operand{Bits: at.imm}
	switch at.in {
	case inGPR:
		v = Operand{r.e.reg(at.reg), r.gprFrom(at.reg)}
	case inFPR:
		return Operand{r.e.fpReg(at.reg), r.fprFrom(at.reg)}
	}
	if at.extend != nil {
		v.Bits = at.extend(v.Bits)
	}
	if width < 8 {
		v.Bits &= 1<<(8*width) - 1
	}
	return v
}

// retire passes the sources of an executed instruction on.
func (r *runner) retire(i *insn) {
	o := &r.org
	if o.compare != nil {
		loaded := Operand{o.word, o.loaded}
		if o.compare.left.in == inMemory {
			o.compare.l = loaded
		}
		if o.compare.right.in == inMemory {
			o.compare.r = loaded
		}
		if o.waits && r.conditionOf(i).on == onOperands {
			r.decideAlone(i, *o.compare)
		} else {
			o.flags = *o.compare
		}
	}
	from := o.inputs | o.loaded
	switch {
	case i.accesses && o.accesses > 0 && o.loaded == 0:
		from |= o.base // out of a table of constants, where the index says what is loaded
		o.words |= o.base
	case r.isARM64() && i.accesses:
		from = o.loaded
	}
	if r.conditionOf(i).on == onFlags {
		from |= o.flags.l.From | o.flags.r.From
	}
	if r.computes(i) {
		for n := range r.tr.Sources {
			if from>>n&1 == 1 {
				r.tr.Sources[n].Number = true
				r.tr.Sources[n].Computed = r.tr.Sources[n].Computed || o.words>>n&1 == 1 && (o.compare == nil || i.writes != 0)
			}
		}
	}
	if two := from & o.words; bits.OnesCount64(two) == 2 {
		n, m := bits.TrailingZeros64(two), bits.Len64(two)-1
		a, b := &r.tr.Sources[n], &r.tr.Sources[m]
		switch {
		case r.computesDoubles(i):
			a.WithAsDouble, b.WithAsDouble = a.WithAsDouble|1<<m, b.WithAsDouble|1<<n
		case r.computes(i):
			a.With, b.With = a.With|1<<m, b.With|1<<n
		}
	}
	for writes := i.writes; writes != 0; writes &= writes - 1 {
		n := bits.TrailingZeros32(writes)
		o.inner[n] = o.leaves
		o.gprs[n], o.asked[n], o.pointers[n] = from, from&^o.words, o.makes
		if n == i.base && r.writesBack(i) {
			o.gprs[n], o.asked[n], o.pointers[n] = o.base, 0, o.through
		}
	}
	_, writes := r.fprsOf(i)
	for ; writes != 0; writes &= writes - 1 {
		n := bits.TrailingZeros32(writes)
		o.fprs[n], o.fpAt[n] = from, nil
	}
}

// writesBack reports whether i, which writes its base register, leaves the address there and
// not something that it has loaded. No instruction does both. On x86-64 only those do so that
// do not name the register as what they write, like REP MOVSB.
func (r *runner) writesBack(i *insn) bool {
	switch {
	case !i.accesses:
		return false
	case !r.isARM64():
		return x86.CanonReg(regArg(i.x.Args[0])) != i.base
	}
	isPair := i.raw>>27&7 == 5
	return int(i.raw&31) != i.base && !(isPair && int(i.raw>>10&31) == i.base)
}

// computesDoubles reports whether an instruction computes with the doubles in FP registers, or
// compares them. One that only moves words into them has a single source, but for the load of a
// pair.
func (r *runner) computesDoubles(i *insn) bool {
	if c := r.org.compare; c != nil {
		return c.kind == Doubles
	}
	_, writes := r.fprsOf(i)
	return writes != 0 && !(r.isARM64() && i.accesses)
}

// computes reports whether an instruction uses its operands as numbers. A move does not, nor
// does what the code does with every tagged word: test the tag, add the heap base, compare
// with null, and test a bool.
func (r *runner) computes(i *insn) bool {
	if c := r.org.compare; c != nil {
		for _, side := range []Operand{c.l, c.r} {
			if w := side.Bits; c.kind == Integers && (r.isConstant(w) || c.width == 4 && r.isConstant(w|mem.HeapBase)) {
				return false
			}
		}
		if c.kind == Bits && (c.r.Bits == 1 || c.r.Bits == 1<<boolBit) {
			return i.x.Op == x86asm.SAR || i.x.Op == x86asm.SHR
		}
	}
	if r.isARM64() {
		raw := i.raw
		switch op := raw >> 25 & 15; {
		case op&14 == 8:
			kind := raw >> 23 & 7
			return kind != 0 && kind != 1 && kind != 5
		case op&7 == 5:
			rm := int(raw >> 16 & 31)
			switch {
			case raw>>24&31 == 0x0A && raw>>5&31 == 31, raw>>21&0xFF == 0xD4: // MOV, CSEL
				return false
			case raw>>24&31 == 0x0B && (rm == sdk.ARM64HeapBits || rm == sdk.ARM64HeapBaseLegacy && r.img.Compressed):
				return false
			}
			return true
		}
		// Conversions of an integer to a double.
		return raw&0x5F20FC00 == 0x1E200000 && (raw>>16&7 == 2 || raw>>16&7 == 3)
	}
	switch i.x.Op {
	case x86asm.ADD:
		m, ok := i.x.Args[1].(x86asm.Mem)
		return !ok || m.Base != x86asm.R14 // the heap base is in the Thread
	case x86asm.SUB, x86asm.IMUL, x86asm.MUL, x86asm.IDIV, x86asm.DIV, x86asm.AND, x86asm.OR, x86asm.XOR, x86asm.NEG, x86asm.NOT,
		x86asm.SHL, x86asm.SHR, x86asm.SAR, x86asm.INC, x86asm.DEC, x86asm.CMP, x86asm.TEST, x86asm.LEA, x86asm.MOVSX, x86asm.MOVSXD, x86asm.CVTSI2SD:
		return true
	}
	return false
}

// boolBit is the bit in which the addresses of true and false differ (facts.Image.Bool).
const boolBit = 4

func (r *runner) isConstant(w uint64) bool {
	return w == r.img.Null() || w == r.img.Bool(true) || w == r.img.Bool(false)
}

// fprsOf are the FP registers that an instruction reads and writes.
func (r *runner) fprsOf(i *insn) (reads, writes uint32) {
	if touched, ok := r.org.touched[i]; ok {
		return touched[0], touched[1]
	}
	of := Instruction{Raw: i.raw, X: i.x}
	for n := range r.e.fprs {
		read, written, known := of.TouchesFP(r.img.Arch, n)
		switch {
		case known:
		case r.isARM64():
			read, written = int(i.raw>>5&31) == n || int(i.raw>>16&31) == n, int(i.raw&31) == n
		default:
			read, written = true, i.x.Args[0] == x86asm.Arg(x86asm.X0+x86asm.Reg(n))
		}
		if read {
			reads |= 1 << n
		}
		if written {
			writes |= 1 << n
		}
	}
	r.org.touched[i] = [2]uint32{reads, writes}
	return reads, writes
}

// loadedFrom notes a load of cur.
func (r *runner) loadedFrom(addr uint64, size int) {
	from, asked := r.memoryFrom(addr, size, r.cur.fp), uint64(0)
	for unit := addr &^ 3; unit < addr+uint64(size); unit += 4 {
		asked |= r.org.askedCells[unit]
	}
	r.org.loaded |= from
	r.org.words |= from &^ asked
	r.org.word = r.load(addr, size)
	r.org.accesses++
	r.org.leaves = r.payload(addr, size, r.org.word)
	r.noteElements(addr, size, true)
	switch _, stored := r.org.cells[addr&^3]; {
	case r.cur.x.Op == x86asm.ADD: // of the heap base in the Thread
	case r.org.accesses > 1:
		r.org.makes = 0 // two registers, and nothing says which is which
	case stored:
		r.org.makes = r.org.spilled[addr]
	default:
		r.org.makes = bits.Len64(from)
	}
	r.wentThrough(addr)
}

// storedFrom notes a store of cur.
func (r *runner) storedFrom(addr uint64, size int) {
	reg, from, words := r.storedRegister(r.org.accesses), r.org.inputs, r.org.words
	if reg >= 0 && reg < len(r.e.gprs) {
		from, words = r.gprFrom(reg), r.wordsFrom(reg) // not that of the other one of a pair
	}
	for unit := addr &^ 3; unit < addr+uint64(size); unit += 4 {
		r.org.cells[unit], r.org.askedCells[unit] = from, from&^words
	}
	r.org.spilled[addr] = r.pointerIn(reg)
	r.org.accesses++
	r.noteElements(addr, size, false)
	r.wentThrough(addr)
}

// storedRegister is the register that access n of cur stores, -1 when it is no
// general-purpose one.
func (r *runner) storedRegister(n int) int {
	switch {
	case r.cur.fp:
		return -1
	case r.isARM64() && n == 1: // the second of a pair
		return int(r.cur.raw >> 10 & 31)
	case r.isARM64():
		return int(r.cur.raw & 31)
	case r.cur.x.Op == x86asm.PUSH:
		return x86.CanonReg(regArg(r.cur.x.Args[0]))
	}
	return x86.CanonReg(regArg(r.cur.x.Args[1]))
}

// wentThrough marks the sources of cur's address that are pointers to the object there.
func (r *runner) wentThrough(addr uint64) {
	from := r.org.base
	if r.cur.base < 0 {
		from = r.org.inputs // [2*reg + disp], see fault
	}
	for n := range r.tr.Sources {
		s := &r.tr.Sources[n]
		width := 8
		if s.At.Kind == mem.MemSlot {
			width = s.At.Width
		}
		if p := r.pointer(s.Word, width); from>>n&1 == 1 && p&sdk.HeapObjectTag == 1 && addr-(p-1) < mem.PageSize {
			s.Address = true
		}
	}
}

// decideAlone is a decision of an instruction with a condition of its own.
func (r *runner) decideAlone(i *insn, c evaluated) {
	if i.flow == branch { // CBZ, CBNZ, TBZ, TBNZ
		held := (c.l.Bits == 0) == (i.raw>>24&1 == 0)
		if c.kind == Bits {
			held = (c.l.Bits&c.r.Bits == 0) == (i.raw>>24&1 == 0)
		}
		r.decide(i, held, c)
		r.goTo(i, held)
		return
	}
	a, b := math.Float64frombits(c.l.Bits), math.Float64frombits(c.r.Bits)
	if a < b || a > b { // else it is the same whichever it takes
		r.decide(i, (a < b) == r.isMinimum(i), c)
	}
}

// goTo says where the branch i has to go on.
func (r *runner) goTo(i *insn, held bool) {
	if r.org.goesTo = i.end(); held {
		r.org.goesTo = i.target
	}
}

// isEquality reports whether a condition is that both operands are equal, or that they are
// not. CBZ and CBNZ ask that too.
func (r *runner) isEquality(cond condition) bool {
	switch {
	case cond.on == onOperands:
		return true
	case r.isARM64():
		return cond.code>>1 == 0
	}
	return cond.code>>1 == 2
}

// isAbove reports whether an unsigned condition is one of HI and LS, or A and BE.
func (r *runner) isAbove(cond condition) bool {
	if r.isARM64() {
		return cond.code>>1 == 4
	}
	return cond.code>>1 == 3
}

// decide notes an outcome, unless there is one with operands in the same relation.
func (r *runner) decide(i *insn, held bool, c evaluated) {
	cond := r.conditionOf(i)
	d := Decision{
		Outcome: Outcome{i.va, held}, Kind: c.kind, Width: c.width, Unsigned: r.isUnsigned(cond), Equality: c.kind == Integers && r.isEquality(cond),
		Left: c.l, Right: c.r, Via: r.org.via,
	}
	d.Above = d.Unsigned && r.isAbove(cond)
	r.org.last = d.Outcome
	key := relation{d.Outcome, d.Via, 0}
	switch c.kind {
	case Table:
		key.order = int(c.l.Bits)
	case Integers:
		unused := 64 - 8*c.width
		// The order is one with sign, so that a negative operand has another one without sign.
		key.order = compareNear(int64(c.l.Bits<<unused)>>unused, int64(c.r.Bits<<unused)>>unused)
	case Doubles:
		a, b := math.Float64frombits(c.l.Bits), math.Float64frombits(c.r.Bits)
		switch {
		case a < b:
			key.order = -1
		case a > b:
			key.order = 1
		case a != b:
			key.order = 2
		}
	}
	if !r.org.decided[key] {
		r.org.decided[key] = true
		r.tr.Decisions = append(r.tr.Decisions, d)
	}
}

// compareNear is a - b if that is between -2 and 2, else -3 or 3.
func compareNear(a, b int64) int {
	if d := uint64(a) - uint64(b); d+2 <= 4 {
		return int(int64(d))
	}
	if a < b {
		return -3
	}
	return 3
}
