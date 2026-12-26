package machine

import (
	"slices"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/sdk"
)

// PoolLoads are the entries of the object pool that the function reads, by index, in order
// and each once. They are those of all its code, so also of the exception handlers, which no
// path from the entry leads to.
func (d *Decoded) PoolLoads() []int {
	c := d.c
	// Behind bytes that are no known instruction the next one starts here.
	skip := uint64(1)
	if c.isARM64() {
		skip = 4
	}
	var offsets []int // from the untagged pool pointer
	var line []*insn
	for va := c.fn.VA; c.inside(va); {
		i, ok := c.decodeAt(va)
		if !ok {
			va, line = va+skip, nil
			continue
		}
		line = append(line, i)
		if c.isARM64() {
			offsets = append(offsets, poolReadsARM64(line)...)
		} else {
			offsets = append(offsets, poolReadsX64(i.x)...)
		}
		va = i.end()
	}
	var out []int
	for _, off := range offsets {
		if off -= c.img.PoolOffset(0); off >= 0 && off%sdk.PoolElementSize == 0 {
			out = append(out, off/sdk.PoolElementSize)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// poolReadsARM64 are the offsets in the pool that the last instruction of line reads. PP is
// untagged. An entry that the offset of the instruction does not reach is addressed by one
// or two ADDs to PP, or by a register that holds the offset, added to PP first or as the
// index of the load (SDK @3.9.2 runtime/vm/compiler/assembler/assembler_arm64.cc:439-531,
// :950-976).
func poolReadsARM64(line []*insn) []int {
	raw := line[len(line)-1].raw
	before := line[:len(line)-1]
	var base int
	var offsets []int
	if b, off, ok := arm64.LDR64UnsignedOffset(raw); ok {
		base, offsets = b, []int{off}
	} else if p, ok := arm64.LoadPair64(raw); ok && p.Mode == arm64.PairOffset {
		base, offsets = p.BaseReg, []int{p.ByteOffset, p.ByteOffset + 8}
	} else if b, _, off, width, ok := arm64.FPLoadUnsignedOffset(raw); ok {
		base, offsets = b, []int{off}
		if width == 16 { // a 128-bit constant takes two entries
			offsets = append(offsets, off+8)
		}
	} else if b, rm, _, scaled, ok := arm64.LDR64RegisterOffset(raw); ok && b == sdk.ARM64PP && !scaled {
		return constantReads(before, rm)
	} else if b, rm, _, _, scaled, ok := arm64.FPLoadRegisterOffset(raw); ok && b == sdk.ARM64PP && !scaled {
		return constantReads(before, rm)
	} else {
		return nil
	}
	for n := len(before) - 1; base != sdk.ARM64PP; n-- {
		if n < 0 {
			return nil
		}
		add := 0
		if rd, rn, imm, ok := arm64.ADD64Immediate(before[n].raw); ok && rd == base {
			base, add = rn, imm
		} else if rd, rn, rm, _, amount, ok := arm64.ADD64Register(before[n].raw); ok && rd == base && rn == sdk.ARM64PP && amount == 0 {
			// Up to 2.17.6 an offset that no ADD takes as it stands is loaded first (SDK
			// @2.17.6 runtime/vm/compiler/assembler/assembler_arm64.cc:717-740, :857-868).
			value, ok := constantIn(before[:n], rm)
			if !ok {
				return nil
			}
			base, add = rn, value
		} else {
			return nil
		}
		for k := range offsets {
			offsets[k] += add
		}
	}
	return offsets
}

// constantIn is the value that the MOVZ, MOVZ and MOVK, or ORR at the end of line leave in
// reg.
func constantIn(line []*insn, reg int) (int, bool) {
	n, high := len(line)-1, 0
	if n >= 0 {
		if rd, imm, shift, ok := arm64.MOVK64(line[n].raw); ok && rd == reg {
			high, n = imm<<shift, n-1
		}
	}
	if n >= 0 {
		if rd, imm, shift, ok := arm64.MOVZ64Shifted(line[n].raw); ok && rd == reg {
			return imm<<shift + high, true
		}
		if rd, imm, ok := arm64.ORR64ImmediateFromZR(line[n].raw); ok && rd == reg {
			return int(imm), true
		}
	}
	return 0, false
}

// constantReads is the one offset that the constant in reg at the end of line is, if any.
func constantReads(line []*insn, reg int) []int {
	if value, ok := constantIn(line, reg); ok {
		return []int{value}
	}
	return nil
}

// poolReadsX64 are the offsets in the pool that an instruction reads: any memory operand on
// PP, which is tagged, except the one that a move writes to (SDK @3.9.2
// runtime/vm/compiler/assembler/assembler_x64.cc:1422-1427, :1574-1649).
func poolReadsX64(x x86asm.Inst) []int {
	var offsets []int
	for n, a := range x.Args {
		m, ok := a.(x86asm.Mem)
		if !ok || x.Op == x86asm.LEA || x.Op == x86asm.MOV && n == 0 {
			continue
		}
		if disp, ok := x86.StaticBaseDisp(m, sdk.X86PP); ok {
			offsets = append(offsets, int(disp)+sdk.HeapObjectTag)
			if x.Op == x86asm.MOVUPS { // a 128-bit constant takes two entries
				offsets = append(offsets, int(disp)+sdk.HeapObjectTag+8)
			}
		}
	}
	return offsets
}
