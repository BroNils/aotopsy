//go:build semoracle

package machine

import (
	"slices"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/x86"
	"aotopsy/tools/semoracle/mem"
)

// inner is an address inside a latent object, as the code has computed it: the tagged
// address of the object, plus off, plus an index if indexed says so. object is 0 for any
// other word.
type inner struct {
	object  uint64
	off     int64
	indexed bool
}

// plus is the address after something has been added that is no address.
func (a inner) plus() inner {
	a.indexed = a.object != 0
	return a
}

// innerIn is the address that a register holds.
func (r *runner) innerIn(n int) inner {
	if n < 0 || n >= len(r.e.gprs) {
		return inner{}
	}
	if known := r.org.inner[n]; known.object != 0 {
		return known
	}
	if v := r.e.reg(n); v == latentStart(v)+1 {
		return inner{object: v}
	}
	return inner{}
}

// latentStart is where the latent object begins that an address lies in, and a value that
// no address has if it lies in none.
func latentStart(addr uint64) uint64 {
	if addr < mem.HeapBase+mem.ImageSize || addr >= mem.HeapBase+1<<32 {
		return 1 << 63
	}
	return addr &^ (mem.PageSize - 1)
}

// sum is the address in the register of one of two operands, plus the other one.
func (r *runner) sum(a, b int, scaled bool) inner {
	x, y := r.innerIn(a), r.innerIn(b)
	switch {
	case x.object != 0 && y.object == 0:
		return x.plus()
	case y.object != 0 && x.object == 0 && !scaled:
		return y.plus()
	}
	return inner{}
}

// makesInner is the address that the instruction i leaves in the register that it writes.
func (r *runner) makesInner(i *insn) inner {
	if r.isARM64() {
		rn, rm := int(i.raw>>5&31), int(i.raw>>16&31)
		switch {
		case i.raw&0xBF800000 == 0x91000000: // ADD and SUB of an immediate
			at := r.innerIn(rn)
			imm := int64(i.raw>>10&0xFFF) << (12 * (i.raw >> 22 & 1))
			if i.raw>>30&1 == 1 {
				imm = -imm
			}
			at.off += imm
			return at
		case i.raw&0xFF200000 == 0x8B000000, i.raw&0xFFE00000 == 0x8B200000: // ADD of a shifted or extended register
			return r.sum(rn, rm, i.raw&0xFFE0FC00 != 0x8B000000)
		case i.raw&0xFFE0FFE0 == 0xAA0003E0: // MOV
			return r.innerIn(rm)
		}
		return inner{}
	}
	reg := func(a x86asm.Arg) int {
		if a, ok := a.(x86asm.Reg); ok && a >= x86asm.RAX && a <= x86asm.R15 {
			return x86.CanonReg(a)
		}
		return -1
	}
	switch to, from := i.x.Args[0], i.x.Args[1]; i.x.Op {
	case x86asm.MOV:
		return r.innerIn(reg(from))
	case x86asm.ADD, x86asm.SUB:
		if imm, ok := from.(x86asm.Imm); ok && reg(to) >= 0 {
			at := r.innerIn(reg(to))
			if at.off += int64(imm); i.x.Op == x86asm.SUB {
				at.off -= 2 * int64(imm)
			}
			return at
		}
		if i.x.Op == x86asm.ADD && reg(to) >= 0 && reg(from) >= 0 {
			return r.sum(reg(to), reg(from), false)
		}
	case x86asm.LEA:
		if m, ok := from.(x86asm.Mem); ok {
			return r.operandX64(m)
		}
	}
	return inner{}
}

// operandX64 is the address of a memory operand.
func (r *runner) operandX64(m x86asm.Mem) inner {
	base, index := x86.CanonReg(m.Base), x86.CanonReg(m.Index)
	at := r.innerIn(base)
	if m.Index != 0 {
		at = r.sum(base, index, m.Scale != 1)
	}
	at.off += m.Disp
	return at
}

// destination is the address that an instruction is about to go to: without the displacement
// of ARM64, which only the access shows.
func (r *runner) destination(i *insn) inner {
	if !i.accesses {
		return inner{}
	}
	if !r.isARM64() {
		for _, a := range i.x.Args {
			if m, ok := a.(x86asm.Mem); ok {
				return r.operandX64(m)
			}
		}
		return inner{}
	}
	if i.raw>>24&0x3B == 0x38 && i.raw>>21&1 == 1 && i.raw>>10&3 == 2 { // [Xn, Xm]
		return r.sum(i.base, int(i.raw>>16&31), i.raw>>12&1 == 1)
	}
	at := r.innerIn(i.base)
	if at.object != 0 {
		at.off -= int64(r.e.reg(i.base)) // completed by the address
	}
	return at
}

// noteElements notes an access of cur if it is one to an element.
func (r *runner) noteElements(addr uint64, size int, load bool) {
	at := r.org.goes
	if at.object == 0 || !at.indexed || latentStart(addr)+1 != at.object {
		return
	}
	if raw := r.cur.raw; r.isARM64() && !(raw>>24&0x3B == 0x38 && raw>>21&1 == 1 && raw>>10&3 == 2) {
		at.off += int64(addr)
	}
	e := Elements{Start: at.off + 1, Width: size, FP: r.cur.fp, Loaded: load}
	// 16 bytes come as two halves.
	if raw := r.cur.raw; r.isARM64() && r.cur.fp && raw>>30 == 0 && raw>>23&1 == 1 || !r.isARM64() && r.cur.x.MemBytes == 16 {
		if e.Width = 16; r.org.accesses > 1 {
			return
		}
	}
	if load && !r.cur.fp {
		if r.isARM64() {
			e.Signed = r.cur.raw>>23&1 == 1
		} else {
			e.Signed = r.cur.x.Op == x86asm.MOVSX || r.cur.x.Op == x86asm.MOVSXD
		}
	}
	if r.tr.Elements == nil {
		r.tr.Elements = map[uint64][]Elements{}
	}
	if !slices.Contains(r.tr.Elements[at.object], e) {
		r.tr.Elements[at.object] = append(r.tr.Elements[at.object], e)
	}
}

// payload is the address that a load has put into a register if that is the untagged
// pointer of a typed list to its elements.
func (r *runner) payload(addr uint64, size int, word uint64) inner {
	if start := latentStart(addr); size == 8 && !r.cur.fp && addr == start+uint64(r.core.PointerBaseDataOff) {
		if object := latentStart(word) + 1; word < 1<<63 && object < 1<<63 && word != object {
			return inner{object: object, off: int64(word - object)}
		}
	}
	return inner{}
}
