package machine

import (
	"slices"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
)

// Decoded is the part of a function that its normal entry leads to, for a reader that
// follows values through it instead of running it.
type Decoded struct {
	Entry uint64
	c     *code
}

// Instruction is one decoded instruction. Reads and Writes are bit masks of
// general-purpose registers by number; what a call does to registers is not in them.
type Instruction struct {
	VA, End       uint64
	Raw           uint32      // ARM64
	X             x86asm.Inst // x86-64
	Reads, Writes uint32
	// Next are the instructions of the function that can come behind it, none behind a
	// return, a throwing stub, a jump out of the function, or a jump nobody knows.
	Next []uint64
	// Call marks a call, and a jump out of the function, which is a call and a return.
	Call, Return, Closure bool
	Target                uint64 // of a direct call or jump
	Stub                  string // the stub or runtime entry a call leads to, where the code shows it
}

// Decode follows the code of fn from its normal entry.
func Decode(img *facts.Image, fn facts.Func) (*Decoded, error) {
	c, err := decode(img, fn)
	if err != nil {
		return nil, err
	}
	return &Decoded{Entry: c.entry, c: c}, nil
}

// All are the addresses of the decoded instructions, in no particular order.
func (d *Decoded) All() []uint64 {
	out := make([]uint64, 0, len(d.c.insns))
	for va := range d.c.insns {
		out = append(out, va)
	}
	return out
}

// At is the instruction at va, false when no path from the entry leads there.
func (d *Decoded) At(va uint64) (Instruction, bool) {
	i := d.c.insns[va]
	if i == nil {
		return Instruction{}, false
	}
	out := Instruction{
		VA: va, End: i.end(), Raw: i.raw, X: i.x, Reads: i.reads, Writes: i.writes,
		Closure: i.closure, Target: i.target, Stub: d.c.stubCalls[va],
	}
	follow := func(to uint64) {
		if d.c.insns[to] != nil {
			out.Next = append(out.Next, to)
		}
	}
	switch i.flow {
	case next:
		follow(i.end())
	case branch, jump:
		if i.flow == branch {
			follow(i.end())
		}
		if d.c.inside(i.target) {
			follow(i.target)
		} else {
			out.Call = true
			out.Return = i.flow == jump
			if s, ok := d.c.img.StubAt(i.target); ok {
				out.Stub = s.Name
			}
		}
	case call:
		out.Call = true
		if m, ok := Model(d.c.img.Version, d.c.img.Arch, out.Stub); !ok || m.Effect != Throws {
			follow(i.end())
		}
		if to, ok := d.c.resumes(i, out.Stub); ok {
			follow(to)
		}
	case indirect:
		for _, to := range d.c.jumps[va] {
			follow(to)
		}
	case ret:
		out.Return = true
	}
	return out, true
}

// Selector is the selector offset of a call through the dispatch table, as in Target.Slot.
// dispatches is false for any other call, known when the code does not show the offset. The
// table entry is loaded right in front of the call, on x86-64 the table (SDK @3.13.0
// runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:618-642, _x64.cc:600-615).
func (d *Decoded) Selector(i Instruction) (offset int64, dispatches, known bool) {
	if d.c.isARM64() {
		reg, isBLR := arm64.BLR(i.Raw)
		load := d.c.insns[i.VA-4]
		if !isBLR || load == nil {
			return 0, isBLR, false
		}
		base, rm, rt, scaled, isLoad := arm64.LDR64RegisterOffset(load.raw)
		if !isLoad || !scaled || base != sdk.ARM64DT || rt != reg {
			return 0, false, false
		}
		offset, known = d.c.selectorOffset(load.va, rm)
		return offset, true, known
	}
	m, isMem := i.X.Args[0].(x86asm.Mem)
	if i.X.Op != x86asm.CALL || !isMem || m.Index == 0 || m.Scale != 8 {
		return 0, false, false
	}
	for back := uint64(1); back < 16; back++ {
		load := d.c.insns[i.VA-back]
		if load == nil || load.end() != i.VA {
			continue
		}
		field, isMem := load.x.Args[1].(x86asm.Mem)
		off, inThread := x86.StaticBaseDisp(field, sdk.X86THR)
		if !isMem || !inThread || load.writes != 1<<max(0, x86.CanonReg(m.Base)) || d.c.thread[int(off)] != "dispatch_table_array" {
			break
		}
		origin, _ := sdk.DispatchTableOriginElement(d.c.img.Version, sdk.ArchX86)
		return m.Disp/8 + int64(origin), true, true
	}
	return 0, true, false
}

// Descriptor is the entry of the object pool from which the arguments descriptor of the
// call i comes, false if the code in front of it loads none. A static call loads it right
// in front of the call, of a callee that needs it (SDK @3.13.0
// runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:594-616, @2.10.0 :1177-1199).
func (d *Decoded) Descriptor(i Instruction) (pool int, ok bool) {
	reg := sdk.X86ArgsDesc
	if d.c.isARM64() {
		reg = sdk.ARM64ArgsDesc
	}
	var line []*insn // backwards
	for at := d.c.insns[i.VA]; at != nil && len(line) < 8; {
		var before *insn
		for back := uint64(1); back < 16 && before == nil; back++ {
			if p := d.c.insns[at.va-back]; p != nil && p.end() == at.va && p.flow == next {
				before = p
			}
		}
		if at = before; at != nil {
			line = append(line, at)
		}
	}
	for n, p := range line {
		if p.writes>>reg&1 == 1 {
			line = line[n:]
			slices.Reverse(line)
			return d.c.poolLoad(line)
		}
	}
	return 0, false
}

// ThreadField names the field of the Thread at an offset.
func (d *Decoded) ThreadField(off int) string { return d.c.thread[off] }

// Operands are the general-purpose registers that a call of a modelled stub reads. ok is
// false for any other call. The allocation stub of a class takes type arguments only if
// the class has some.
func (d *Decoded) Operands(i Instruction) (gprs uint32, ok bool) {
	m, ok := Model(d.c.img.Version, d.c.img.Arch, i.Stub)
	if s, isStub := d.c.img.StubAt(i.Target); isStub && s.Class >= 0 {
		if c, _ := d.c.img.Class(s.Class); c.TypeArgs == 0 {
			return 0, ok
		}
	}
	for _, r := range m.Args {
		gprs |= 1 << r
	}
	return gprs, ok
}

// Clobbers are the general-purpose registers that a call of i may change, and whether it
// may change the FP registers. result is the register that a modelled stub answers in,
// sdk.AbsentRegister for none.
func (d *Decoded) Clobbers(i Instruction) (gprs uint32, fp bool, result int) {
	regs, _ := callClobbers(d.c.img.Version, d.c.img.Arch)
	fp, result = true, sdk.AbsentRegister
	if m, ok := Model(d.c.img.Version, d.c.img.Arch, i.Stub); ok && m.Effect != Opaque {
		regs, fp, result = m.Clobbers, m.ClobbersFP, m.Result
	}
	for _, r := range regs {
		gprs |= 1 << r
	}
	if result >= 0 {
		gprs |= 1 << result
	}
	return gprs, fp, result
}

// TouchesFP says whether the instruction reads and writes FP register n. known is false for
// an instruction with FP operands that this does not know.
func (i Instruction) TouchesFP(arch binfmt.Arch, n int) (reads, writes, known bool) {
	if arch == binfmt.ArchARM64 {
		return fpARM64(i.Raw, uint32(n))
	}
	return fpX64(i.X, x86asm.X0+x86asm.Reg(n))
}

// fpARM64 knows the scalar FP instructions, FP loads and stores, and the vector moves
// that the VM's assembler emits (Arm ARM C4.1.96, SDK @3.13.0
// runtime/vm/compiler/assembler/assembler_arm64.h, the FP and SIMD section).
func fpARM64(raw, n uint32) (reads, writes, known bool) {
	rd, rn, rm, ra := raw&31 == n, raw>>5&31 == n, raw>>16&31 == n, raw>>10&31 == n
	switch op := raw >> 25 & 15; {
	case op&5 == 4: // loads and stores
		if raw>>26&1 == 0 {
			return false, false, true
		}
		load := raw>>22&1 == 1
		touched := rd
		if raw>>27&7 == 5 { // pair
			touched = rd || ra
		}
		return touched && !load, touched && load, true
	case op&7 != 7:
		return false, false, true
	}
	switch {
	case raw>>24&0x5F == 0x1F: // FMADD and its relatives
		return rn || rm || ra, rd, true
	case raw&0x5F20FC00 == 0x1E200000: // between FP and general-purpose registers
		if opcode := raw >> 16 & 7; opcode == 2 || opcode == 3 || opcode == 7 {
			return false, rd, true
		}
		return rn, false, true
	case raw&0x5F20FC00 == 0x1E202000: // FCMP; bit 3 compares with zero
		return rn || rm && raw>>3&1 == 0, false, true
	case raw&0x5F201C00 == 0x1E201000: // FMOV, immediate
		return false, rd, true
	case raw&0x5F207C00 == 0x1E204000: // one source
		return rn, rd, true
	case raw&0x5F200C00 == 0x1E200800, raw&0x5F200C00 == 0x1E200C00: // two sources, FCSEL
		return rn || rm, rd, true
	case raw&0xBF20FC00 == 0x0E201C00 && raw>>29&1 == 0 && raw>>22&3 == 2: // ORR, and MOV of a register
		return rn || rm, rd, true
	case raw&0xFFE0FC00 == 0x6E201C00: // EOR, which makes 0.0 of a register with itself
		return (rn || rm) && raw>>16&31 != raw>>5&31, rd, true
	case raw&0xBFE0FC00 == 0x0E003C00: // UMOV, an element into a general-purpose register
		return rn, false, true
	case raw&0x9F200000 == 0x0E200000: // three vectors of the same shape
		switch raw >> 10 & 63 {
		case 0x21, 0x35, 0x37, 0x3D: // ADD and SUB, FADD and FSUB, FMUL, FMAX and FMIN
			return rn || rm, rd, true
		}
	}
	return false, false, false
}

func fpX64(x x86asm.Inst, r x86asm.Reg) (reads, writes, known bool) {
	is := func(n int) bool { return n < len(x.Args) && x.Args[n] != nil && x.Args[n] == x86asm.Arg(r) }
	uses := false
	for n := range x.Args {
		uses = uses || is(n)
	}
	if !uses {
		return false, false, true
	}
	switch x.Op {
	case x86asm.MOVSD_XMM, x86asm.MOVSS, x86asm.MOVAPS, x86asm.MOVAPD, x86asm.MOVUPS, x86asm.MOVUPD, x86asm.MOVQ, x86asm.MOVD,
		x86asm.CVTSI2SD, x86asm.CVTSI2SS, x86asm.CVTTSD2SI, x86asm.CVTSD2SI, x86asm.CVTSS2SD, x86asm.CVTSD2SS, x86asm.SQRTSD,
		x86asm.SQRTSS, x86asm.ROUNDSD:
		// The upper half that a scalar move between registers leaves alone is no double.
		return is(1), is(0), true
	case x86asm.XORPS, x86asm.XORPD, x86asm.PXOR:
		if x.Args[0] == x.Args[1] {
			return false, true, true
		}
		return true, is(0), true
	case x86asm.ADDSD, x86asm.SUBSD, x86asm.MULSD, x86asm.DIVSD, x86asm.MINSD, x86asm.MAXSD, x86asm.ANDPS, x86asm.ANDPD,
		x86asm.ADDPS, x86asm.ADDPD, x86asm.SUBPS, x86asm.SUBPD, x86asm.MULPS, x86asm.MULPD, x86asm.PADDD, x86asm.PSUBD:
		return true, is(0), true
	case x86asm.COMISD, x86asm.UCOMISD, x86asm.MOVMSKPD, x86asm.PMOVMSKB:
		return is(0) || is(1), false, true // the first operand of the last two is no FP register
	}
	return false, false, false
}
