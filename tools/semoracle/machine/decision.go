package machine

import (
	"maps"
	"slices"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/mem"
)

// Outcome is one of the two things that an instruction with a condition can do. Such an
// instruction is a conditional branch, select, set or comparison, or a minimum or maximum
// of two doubles. Held says that it branches, or that it takes its first operand, sets one,
// or compares.
type Outcome struct {
	PC   uint64
	Held bool
}

// Comparison is what a condition is about.
type Comparison uint8

const (
	Other    Comparison = iota // the flags of another operation than those below
	Integers                   // Left against Right
	Doubles                    // the same, both as 64 bits
	Bits                       // whether any bit of Right is set in Left
	Table                      // no comparison: a jump through a table to Left
)

// Operand is one side of a comparison. Bit n of From is set if Trace.Sources[n] had a part
// in it, as far as the oracle follows values.
type Operand struct {
	Bits uint64
	From uint64
}

// Decision is an outcome that a run has had, with the first operands that led to it in one
// of the ways that a search for inputs tells apart: less, less by one, equal, and so on. A
// jump through a table is a decision too, one for each target, but its Outcome is none that
// Outcomes lists: the targets are blocks.
type Decision struct {
	Outcome
	Kind        Comparison
	Width       int  // of integers and bits, in bytes
	Unsigned    bool // the order is that of numbers without sign
	Above       bool // of an unsigned order: whether Left is above Right, and not whether it is at least that
	Equality    bool // the condition is whether both are equal, and not their order
	Left, Right Operand
	// Via is the way into the block, one of those that Ways lists, 0 if there is only one.
	Via uint64
}

// Source is a word that the run has got from outside of the function and has read: an
// argument, a word of memory that the function has not written, or the result of a call.
type Source struct {
	At   mem.Loc
	Word uint64
	FP   bool // read into, or passed in, an FP register
	// PC is the first instruction that has loaded a word of memory, 0 for any other word.
	PC uint64
	// Address says that memory was accessed through the word, Number that it was an operand
	// of arithmetic. A test of the tag, or a comparison with null or a bool, is no
	// arithmetic. Computed is Number without what is only compared: an object can be that.
	Address, Number, Computed bool
	// With are the other sources, by number, that an instruction has computed or compared this
	// one with, where no third one had a part in it, and WithAsDouble those with which one for
	// doubles has done so. The sources of that can be integers that have been converted.
	With, WithAsDouble uint64
}

// Outcomes lists what the code in these blocks can decide, in their order. An outcome that
// leads to another block is left out: the caller has left that one out too, because it is
// only a slow path (see Blocks).
func Outcomes(img *facts.Image, fn facts.Func, blocks []uint64) ([]Outcome, error) {
	c, err := decode(img, fn)
	if err != nil {
		return nil, err
	}
	var out []Outcome
	for _, va := range blocks {
		for _, i := range c.block(va) {
			if c.conditionOf(i).on == nothing {
				continue
			}
			for _, held := range []bool{false, true} {
				to := i.end()
				if held {
					to = i.target
				}
				if i.flow != branch || !c.leaders[to] || slices.Contains(blocks, to) {
					out = append(out, Outcome{i.va, held})
				}
			}
		}
	}
	return out, nil
}

// Ways lists, for each instruction with a condition whose block can be entered from several
// other ones, those blocks, by their start. A block that is only a slow path is none, and the
// code comes from the one in front of it. The outside of the function is FromOutside.
func Ways(img *facts.Image, fn facts.Func) (map[uint64][]uint64, error) {
	c, err := decode(img, fn)
	if err != nil {
		return nil, err
	}
	out := map[uint64][]uint64{}
	for va := range c.leaders {
		from := c.waysInto(va)
		if len(from) < 2 {
			continue
		}
		for _, i := range c.block(va) {
			if c.conditionOf(i).on != nothing || i.flow == indirect {
				out[i.va] = from
			}
		}
	}
	return out, nil
}

// FromOutside is the way into the first block from the function's caller.
const FromOutside = 1

// waysInto lists the blocks that lead to the one at va, in order, see Ways.
func (c *code) waysInto(va uint64) []uint64 {
	if c.before == nil {
		c.before = map[uint64][]uint64{}
		d := Decoded{c: c}
		for from := range c.leaders {
			line := c.block(from)
			if len(line) == 0 {
				continue
			}
			last, _ := d.At(line[len(line)-1].va)
			for _, to := range last.Next {
				c.before[to] = append(c.before[to], from)
			}
		}
	}
	found, seen := map[uint64]bool{}, map[uint64]bool{}
	var collect func(va uint64)
	collect = func(va uint64) {
		if seen[va] {
			return
		}
		seen[va] = true
		if va == c.entry {
			found[FromOutside] = true
		}
		for _, from := range c.before[va] {
			if c.isSlowPath(from) {
				collect(from)
			} else {
				found[from] = true
			}
		}
	}
	collect(va)
	return slices.Sorted(maps.Keys(found))
}

// condition is what the behaviour of an instruction depends on.
type condition struct {
	on   dependence
	code uint8 // of the flags, as the instruction set numbers its conditions
}

type dependence uint8

const (
	nothing    dependence = iota
	onFlags               // left by a comparison in front of it
	onOperands            // of its own, see comparisonOf
)

func (c *code) conditionOf(i *insn) condition {
	if c.isARM64() {
		return conditionARM64(i.raw)
	}
	return conditionX64(i.x)
}

// comparison is what an instruction compares.
type comparison struct {
	kind        Comparison
	width       int
	left, right operand
}

// operand is where one side of a comparison is.
type operand struct {
	in     operandKind
	reg    int
	imm    uint64
	extend func(uint64) uint64 // of a register, or nil
}

type operandKind uint8

const (
	immediate operandKind = iota
	inGPR
	inFPR
	inMemory
)

// comparisonOf is what i compares, ok is false when it sets no flags and has no condition of
// its own.
func (c *code) comparisonOf(i *insn) (comparison, bool) {
	if c.isARM64() {
		return comparisonARM64(i.raw)
	}
	return comparisonX64(i.x)
}

// The encodings are those of the Arm ARM, C4.1.
func conditionARM64(raw uint32) condition {
	rn, rm := raw>>5&31, raw>>16&31
	flags := func(code uint32) condition {
		if code >= 14 { // always
			return condition{}
		}
		return condition{onFlags, uint8(code)}
	}
	switch {
	case raw&0xFF000010 == 0x54000000: // B.cond
		return flags(raw & 15)
	case raw&0x3FE00000 == 0x1A800000: // CSEL, CSINC, CSINV, CSNEG
		if rn == rm && raw&0x40000400 == 0 {
			return condition{}
		}
		return flags(raw >> 12 & 15)
	case raw&0x3FE00410 == 0x3A400000: // CCMN, CCMP
		return flags(raw >> 12 & 15)
	case raw&0xFF200C00 == 0x1E200C00: // FCSEL
		if rn == rm {
			return condition{}
		}
		return flags(raw >> 12 & 15)
	case raw&0xFF200C00 == 0x1E200400: // FCCMP
		return flags(raw >> 12 & 15)
	case raw>>26&31 == 13, isMinMaxARM64(raw): // CBZ, CBNZ, TBZ, TBNZ
		return condition{on: onOperands}
	}
	return condition{}
}

// isMinMaxARM64 knows FMAX, FMIN, FMAXNM and FMINNM of doubles, and the vector forms of the
// first two.
func isMinMaxARM64(raw uint32) bool {
	return raw&0xFFE0CC00 == 0x1E604800 || raw&0xFF60FC00 == 0x4E60F400
}

// isMinimum tells a minimum from a maximum.
func (c *code) isMinimum(i *insn) bool {
	if !c.isARM64() {
		return i.x.Op == x86asm.MINSD
	}
	if i.raw>>28&15 == 1 {
		return i.raw>>12&1 == 1
	}
	return i.raw>>23&1 == 1
}

func comparisonARM64(raw uint32) (comparison, bool) {
	width := 4 << (raw >> 31)
	reg := func(n uint32) operand {
		if n&31 == 31 {
			return operand{} // the zero register
		}
		return operand{in: inGPR, reg: int(n & 31)}
	}
	fpr := func(n uint32) operand { return operand{in: inFPR, reg: int(n & 31)} }
	negated := func(o operand) operand {
		inner := o.extend
		if o.in == immediate {
			return operand{imm: -o.imm}
		}
		o.extend = func(v uint64) uint64 {
			if inner != nil {
				v = inner(v)
			}
			return -v
		}
		return o
	}
	shifted := func() operand {
		o := reg(raw >> 16)
		amount := raw >> 10 & 63
		o.extend = func(v uint64) uint64 {
			switch raw >> 22 & 3 {
			case 0:
				return v << amount
			case 1:
				if width == 4 {
					v = uint64(uint32(v))
				}
				return v >> amount
			case 2:
				if width == 4 {
					v = uint64(int64(int32(v)))
				}
				return uint64(int64(v) >> amount)
			}
			return v // ROR, of which nobody compares
		}
		return o
	}
	extended := func() operand {
		o := reg(raw >> 16)
		option, amount := raw>>13&7, raw>>10&7
		o.extend = func(v uint64) uint64 {
			unused := 64 - 8<<(option&3)
			if option&4 != 0 {
				return uint64(int64(v<<unused)>>unused) << amount
			}
			return v << unused >> unused << amount
		}
		return o
	}
	sets, subtracts := raw>>29&1 == 1, raw>>30&1 == 1
	addsub := func(right operand) (comparison, bool) {
		if !subtracts {
			right = negated(right)
		}
		return comparison{Integers, width, reg(raw >> 5), right}, true
	}
	isExtended := raw>>24&31 == 0x0B && raw>>21&1 == 1
	switch {
	case (raw>>24&31 == 0x11 || isExtended) && sets && raw>>5&31 == 31: // of the stack pointer
		return comparison{kind: Other, width: width}, true
	case raw>>24&31 == 0x11 && sets: // SUBS, ADDS, immediate
		return addsub(operand{imm: uint64(raw>>10&0xFFF) << (12 * (raw >> 22 & 1))})
	case raw>>24&31 == 0x0B && sets && raw>>21&1 == 0:
		return addsub(shifted())
	case raw>>24&31 == 0x0B && sets:
		return addsub(extended())
	case raw&0x3FE00010 == 0x3A400000: // CCMN, CCMP
		if raw>>11&1 == 1 {
			return addsub(operand{imm: uint64(raw >> 16 & 31)})
		}
		return addsub(reg(raw >> 16))
	case raw>>23&0x3F == 0x24 && raw>>29&3 == 3: // ANDS, immediate
		_, mask, ok := arm64.ORR64ImmediateFromZR(0xB2000000 | raw&0x7FFC00 | 31<<5)
		if width == 4 {
			mask = uint64(uint32(mask))
		}
		return comparison{Bits, width, reg(raw >> 5), operand{imm: mask}}, ok
	case raw>>24&31 == 0x0A && raw>>29&3 == 3: // ANDS, BICS
		if raw>>5&31 == raw>>16&31 && raw>>21&7 == 0 && raw>>10&63 == 0 {
			return comparison{Integers, width, reg(raw >> 5), operand{}}, true
		}
		right := shifted()
		if raw>>21&1 == 1 {
			inner := right.extend
			right.extend = func(v uint64) uint64 { return ^inner(v) }
		}
		return comparison{Bits, width, reg(raw >> 5), right}, true
	case raw>>25&0x3F == 0x1A: // CBZ, CBNZ
		return comparison{Integers, width, reg(raw), operand{}}, true
	case raw>>25&0x3F == 0x1B: // TBZ, TBNZ
		return comparison{Bits, 8, reg(raw), operand{imm: 1 << (raw>>31<<5 | raw>>19&31)}}, true
	case raw&0xFFE0FC07 == 0x1E602000: // FCMP of doubles, bit 3 for one with zero
		right := fpr(raw >> 16)
		if raw>>3&1 == 1 {
			right = operand{}
		}
		return comparison{Doubles, 8, fpr(raw >> 5), right}, true
	case raw&0xFFE00C00 == 0x1E600400, isMinMaxARM64(raw):
		return comparison{Doubles, 8, fpr(raw >> 5), fpr(raw >> 16)}, true
	}
	return comparison{}, false
}

// conditionX64 takes the number of the condition from the opcode, in which it is the low
// half of the last byte.
func conditionX64(x x86asm.Inst) condition {
	name := x.Op.String()
	switch {
	case x.Op == x86asm.MINSD, x.Op == x86asm.MAXSD:
		return condition{on: onOperands}
	case x86.IsCondJump(x.Op) && x.Op != x86asm.JCXZ && x.Op != x86asm.JECXZ && x.Op != x86asm.JRCXZ,
		len(name) > 4 && name[:4] == "CMOV", len(name) > 3 && name[:3] == "SET":
		code := x.Opcode >> 24
		if code == 0x0F {
			code = x.Opcode >> 16
		}
		return condition{onFlags, uint8(code & 15)}
	}
	return condition{}
}

func comparisonX64(x x86asm.Inst) (comparison, bool) {
	width := 8
	at := func(a x86asm.Arg) operand {
		switch a := a.(type) {
		case x86asm.Imm:
			return operand{imm: uint64(int64(a))}
		case x86asm.Mem:
			return operand{in: inMemory}
		case x86asm.Reg:
			if a >= x86asm.X0 && a <= x86asm.X15 {
				return operand{in: inFPR, reg: int(a - x86asm.X0)}
			}
			o := operand{in: inGPR, reg: x86.CanonReg(a)}
			if a >= x86asm.AH && a <= x86asm.BH {
				o.reg = int(a - x86asm.AH)
				o.extend = func(v uint64) uint64 { return v >> 8 }
			}
			return o
		}
		return operand{}
	}
	switch a := x.Args[0].(type) {
	case x86asm.Mem:
		width = x.MemBytes
	case x86asm.Reg:
		switch {
		case a <= x86asm.R15B:
			width = 1
		case a <= x86asm.R15W:
			width = 2
		case a <= x86asm.R15L:
			width = 4
		}
	}
	left, right := at(x.Args[0]), at(x.Args[1])
	switch x.Op {
	case x86asm.CMP, x86asm.SUB:
		return comparison{Integers, width, left, right}, true
	case x86asm.TEST, x86asm.AND:
		if x.Args[0] == x.Args[1] {
			return comparison{Integers, width, left, operand{}}, true
		}
		return comparison{Bits, width, left, right}, true
	case x86asm.SHR, x86asm.SAR: // the carry flag has the last bit that is shifted out
		if n, ok := x.Args[1].(x86asm.Imm); ok && n > 0 {
			return comparison{Bits, width, left, operand{imm: 1 << (n - 1)}}, true
		}
	case x86asm.BT:
		if n, ok := x.Args[1].(x86asm.Imm); ok {
			return comparison{Bits, width, left, operand{imm: 1 << (n & 63)}}, true
		}
	case x86asm.COMISD, x86asm.UCOMISD, x86asm.MINSD, x86asm.MAXSD:
		return comparison{Doubles, 8, left, right}, true
	case x86asm.ADD, x86asm.OR, x86asm.XOR, x86asm.NEG, x86asm.INC, x86asm.DEC, x86asm.SHL, x86asm.IMUL, x86asm.MUL,
		x86asm.ADC, x86asm.SBB:
	default:
		return comparison{}, false
	}
	return comparison{Other, width, left, right}, true
}

// isUnsigned reports whether a condition is one of the order of unsigned integers.
func (c *code) isUnsigned(cond condition) bool {
	if cond.on != onFlags {
		return false
	}
	if c.isARM64() {
		return slices.Contains([]uint8{2, 3, 8, 9}, cond.code) // CS, CC, HI, LS
	}
	return slices.Contains([]uint8{2, 3, 6, 7}, cond.code) // B, AE, BE, A
}

// holds evaluates a condition on the flags NZCV of ARM64, or EFLAGS.
func (c *code) holds(code uint8, flags uint64) bool {
	bit := func(n int) bool { return flags>>n&1 == 1 }
	var yes bool
	if c.isARM64() {
		n, z, carry, v := bit(31), bit(30), bit(29), bit(28)
		switch code >> 1 {
		case 0:
			yes = z
		case 1:
			yes = carry
		case 2:
			yes = n
		case 3:
			yes = v
		case 4:
			yes = carry && !z
		case 5:
			yes = n == v
		case 6:
			yes = n == v && !z
		}
	} else {
		carry, parity, z, s, o := bit(0), bit(2), bit(6), bit(7), bit(11)
		switch code >> 1 {
		case 0:
			yes = o
		case 1:
			yes = carry
		case 2:
			yes = z
		case 3:
			yes = carry || z
		case 4:
			yes = s
		case 5:
			yes = parity
		case 6:
			yes = s != o
		case 7:
			yes = z || s != o
		}
	}
	return yes != (code&1 == 1)
}
