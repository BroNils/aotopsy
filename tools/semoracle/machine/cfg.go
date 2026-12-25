package machine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
	"aotopsy/tools/semoracle/facts"
)

// ErrIndirectJump says that the targets of a jump through a register are not
// known, so neither are the blocks behind it.
var ErrIndirectJump = errors.New("indirect jump without a jump table")

// ErrUndecodable says that a path leads to bytes that are no known instruction, so
// what lies behind them is not known.
var ErrUndecodable = errors.New("undecodable instruction")

// Blocks lists the basic blocks of a function by start address, in order. A block
// is reachable when a path leads to it from the function's normal entry, so the
// code of exception handlers is not. A call does not end a block, unless it is to a
// stub that never returns.
//
// slowPathOnly are the reachable blocks that do nothing but call a stub that the
// text leaves out: a stack overflow check, a write barrier, the box of an integer
// or a double, a shared range, null, late initialisation or division error (R4,
// R21).
func Blocks(img *facts.Image, fn facts.Func) (reachable, slowPathOnly []uint64, err error) {
	c, err := decode(img, fn)
	if err != nil {
		return nil, nil, err
	}
	if c.unresolved != 0 {
		return nil, nil, fmt.Errorf("%w at %#x", ErrIndirectJump, c.unresolved)
	}
	if c.undecodable != 0 {
		return nil, nil, fmt.Errorf("%w at %#x", ErrUndecodable, c.undecodable)
	}
	reachable = slices.Sorted(maps.Keys(c.leaders))
	for _, va := range reachable {
		if c.isSlowPath(va) {
			slowPathOnly = append(slowPathOnly, va)
		}
	}
	return reachable, slowPathOnly, nil
}

// flow is how an instruction continues.
type flow uint8

const (
	next     flow = iota
	branch        // to target or the next instruction
	jump          // to target
	call          // to target, or through a register or memory if that is 0
	indirect      // a jump through a register or memory
	ret
	trap // BRK, INT3
)

// insn is one instruction. Register sets are bit masks by register number.
type insn struct {
	va            uint64
	size          int
	raw           uint32      // ARM64
	x             x86asm.Inst // x86-64
	flow          flow
	target        uint64
	reads, writes uint32
	accesses      bool // memory, other than the stack slot of PUSH, POP, CALL and RET
	base          int  // register of the memory operand, -1 when it has none
	fp            bool // the memory operand is loaded into or stored from an FP register
	closure       bool // a call of a closure
}

func (i *insn) end() uint64 { return i.va + uint64(i.size) }

// code is the part of a function that its entry leads to.
type code struct {
	img     *facts.Image
	fn      facts.Func
	entry   uint64
	thread  map[int]string   // fields by offset
	stubs   map[int64]string // the stubs whose entries the Thread holds
	insns   map[uint64]*insn
	leaders map[uint64]bool
	// jumps are the possible targets of each indirect jump, stubCalls the name of
	// the stub or runtime entry that a call leads to, where the code shows it.
	jumps       map[uint64][]uint64
	stubCalls   map[uint64]string
	unresolved  uint64              // an indirect jump without a table
	undecodable uint64              // bytes that are no known instruction
	before      map[uint64][]uint64 // the blocks in front of each block, see waysInto
}

// decode follows the code from the entry. A path ends at an unresolved jump and at
// undecodable bytes.
func decode(img *facts.Image, fn facts.Func) (*code, error) {
	c := &code{
		img: img, fn: fn, entry: fn.VA + fn.Entry,
		insns: map[uint64]*insn{}, leaders: map[uint64]bool{},
		jumps: map[uint64][]uint64{}, stubCalls: map[uint64]string{},
	}
	if !c.inside(c.entry) {
		return nil, fmt.Errorf("the entry of %s at %#x lies outside its %d bytes", fn.Name, fn.VA, fn.Size)
	}
	target, err := threadProfile(img)
	if err != nil {
		return nil, err
	}
	c.thread, c.stubs = vmtables.THRFields(target), vmtables.ThreadStubOffsets(target)

	work := []uint64{c.entry}
	for len(work) > 0 {
		va := work[len(work)-1]
		work = work[:len(work)-1]
		if c.leaders[va] {
			continue
		}
		c.leaders[va] = true
		work = append(work, c.run(va)...)
	}
	return c, nil
}

// threadProfile selects the layout of the Thread.
func threadProfile(img *facts.Image) (vmtables.TargetProfile, error) {
	p := snapshot.ProfileForVersion(img.Version)
	if p == nil {
		return vmtables.TargetProfile{}, fmt.Errorf("no snapshot profile for Dart %s", img.Version)
	}
	profile := *p
	profile.CompressedPointers, profile.BuildMode = img.Compressed, snapshot.BuildProduct
	target, ok := vmtables.TargetProfileFromVersion(&profile, img.Arch == binfmt.ArchARM64)
	if !ok || vmtables.THRFields(target) == nil {
		return vmtables.TargetProfile{}, fmt.Errorf("no Thread layout for Dart %s", img.Version)
	}
	return target, nil
}

func (c *code) isARM64() bool { return c.img.Arch == binfmt.ArchARM64 }

func (c *code) inside(va uint64) bool { return va-c.fn.VA < uint64(len(c.fn.Code)) }

// run decodes the straight line of code from va on and returns where it leads.
func (c *code) run(va uint64) []uint64 {
	var line []*insn
	for c.inside(va) && c.insns[va] == nil {
		i, ok := c.decodeAt(va)
		if !ok {
			c.undecodable = va
			return nil
		}
		c.insns[va] = i
		line = append(line, i)
		switch i.flow {
		case branch:
			if c.inside(i.target) {
				return []uint64{i.end(), i.target}
			}
			return []uint64{i.end()}
		case jump:
			if c.inside(i.target) {
				return []uint64{i.target}
			}
			return nil
		case indirect:
			targets := c.jumpTable(line)
			if targets == nil {
				c.unresolved = i.va
			}
			c.jumps[i.va] = targets
			return targets
		case ret, trap:
			return nil
		case call:
			i.closure = c.closureCall(line)
			if name := c.stubCall(line); name != "" {
				c.stubCalls[i.va] = name
				if m, ok := Model(c.img.Version, c.img.Arch, name); ok && m.Effect == Throws {
					return nil
				}
				if to, ok := c.resumes(i, name); ok {
					return []uint64{i.end(), to}
				}
			}
		}
		va = i.end()
	}
	return nil
}

// resumes is where a function goes on after it was suspended at the call i. On x86-64 an
// epilogue lies in between, SuspendStubABI::kResumePcDistance bytes long, which hands the
// caller the future (SDK @2.18.0 runtime/vm/constants_x64.h:352-354, @3.13.0 :398-401,
// runtime/vm/compiler/backend/il.cc:9000-9015). On ARM64 the code goes on at once.
func (c *code) resumes(i *insn, stub string) (uint64, bool) {
	if c.isARM64() {
		return 0, false
	}
	switch sdk.ClassifyStubRole(c.img.Version, stub) {
	case sdk.StubRoleAsyncAwait, sdk.StubRoleAsyncStarYield, sdk.StubRoleSyncStarSuspend:
		return i.end() + 5, true
	}
	return 0, false
}

func (c *code) decodeAt(va uint64) (*insn, bool) {
	b := c.fn.Code[va-c.fn.VA:]
	if !c.isARM64() {
		return decodeX64(b, va)
	}
	if len(b) < 4 {
		return nil, false
	}
	return decodeARM64(binary.LittleEndian.Uint32(b), va), true
}

// stubCall names what the call at the end of line leads to when that is a stub, ""
// when it is not or when the code does not show it. A call of CallToRuntime has the
// name of the runtime entry, which the caller puts into R5 or RBX (SDK @3.13.0
// runtime/vm/compiler/stub_code_compiler_arm64.cc:167-173, _x64.cc:167-173).
func (c *code) stubCall(line []*insn) string {
	last := line[len(line)-1]
	name := ""
	switch {
	case last.target != 0:
		s, _ := c.img.StubAt(last.target)
		name = s.Name
	case c.isARM64():
		reg, _ := arm64.BLR(last.raw)
		name = c.stubs[int64(c.threadLoad(line, reg))]
	default:
		if m, ok := last.x.Args[0].(x86asm.Mem); ok {
			if off, ok := x86.StaticBaseDisp(m, sdk.X86THR); ok {
				name = c.stubs[off]
			}
		}
	}
	if name != "CallToRuntime" {
		return name
	}
	entry := sdk.X86ICData
	if c.isARM64() {
		entry = sdk.ARM64ICData
	}
	return strings.TrimSuffix(c.thread[c.threadLoad(line, entry)], "_entry_point")
}

// closureCall reports whether the call at the end of line calls a closure.
// ClosureCallInstr is emitted in one piece: it loads an arguments descriptor from
// the pool, the entry point from the object in R0 or RAX, and calls that (SDK
// @3.13.0 runtime/vm/compiler/backend/il_arm64.cc:643-680, il_x64.cc:6570-6610;
// @2.14.0 il_arm64.cc:518-549, il_x64.cc:6888-6920). Before 2.14.0 the object is
// the closure's Function, called at its normal or its unchecked entry (SDK @2.10.0
// il_arm64.cc:507-533, il_x64.cc:6926-6954, and AOT_Function_entry_point_offset in
// runtime/vm/compiler/runtime_offsets_extracted.h:4736).
func (c *code) closureCall(line []*insn) bool {
	if len(line) < 3 {
		return false
	}
	last, load := line[len(line)-1], line[len(line)-2]
	entry, ok := sdk.ClosureCallEntryReg(c.img.Version, c.isARM64())
	if !ok {
		return false
	}
	argsDesc, from, to, off := sdk.X86ArgsDesc, -1, -1, 0
	if c.isARM64() {
		argsDesc = sdk.ARM64ArgsDesc
		if reg, ok := arm64.BLR(last.raw); !ok || reg != entry {
			return false
		}
		if from, to, off, ok = arm64.LDUR64(load.raw); !ok {
			return false
		}
	} else {
		m, ok := load.x.Args[1].(x86asm.Mem)
		if !ok || load.x.Op != x86asm.MOV || m.Index != 0 || x86.CanonReg(regArg(last.x.Args[0])) != entry {
			return false
		}
		from, to, off = x86.CanonReg(m.Base), x86.CanonReg(regArg(load.x.Args[0])), int(m.Disp)
	}
	if from != 0 || to != entry {
		return false
	}
	if disp, ok := sdk.ClosureEntryPointDisp(c.img.Version, c.img.Compressed); ok && off != disp || !ok && off != 7 && off != 15 {
		return false
	}
	if line[len(line)-3].writes != 1<<argsDesc {
		return false
	}
	idx, ok := c.poolLoad(line[:len(line)-2])
	if !ok {
		return false
	}
	s, _ := c.img.Pool(idx)
	return s.ArgsDesc != nil
}

// selectorOffset is what the ARM64 code in front of a dispatch table load adds to the
// class id to get the index in reg, plus the table's origin. The load comes right
// behind Assembler::AddImmediate, which emits nothing for 0 in place, one ADD or
// SUB, or a constant and an ADD (SDK @2.10.0
// runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:1201, @3.13.0 :618-642,
// @3.13.0 assembler/assembler_arm64.cc:866-894).
func (c *code) selectorOffset(load uint64, reg int) (int64, bool) {
	origin, _ := sdk.DispatchTableOriginElement(c.img.Version, sdk.ArchARM64)
	offset := int64(origin)
	raw := func(va uint64) uint32 {
		if i := c.insns[va]; i != nil {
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
		return offset, !snapshot.VersionAtLeast(c.img.Version, "2.13.0")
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

// threadLoad is the offset of the Thread field that the line loads into reg last,
// -1 when it is something else.
func (c *code) threadLoad(line []*insn, reg int) int {
	for _, i := range slices.Backward(line[:len(line)-1]) {
		if i.writes>>reg&1 == 0 {
			continue
		}
		if c.isARM64() {
			if base, off, ok := arm64.LDR64UnsignedOffset(i.raw); ok && base == sdk.ARM64THR {
				return off
			}
			return -1
		}
		if m, ok := i.x.Args[1].(x86asm.Mem); ok && i.x.Op == x86asm.MOV {
			if off, ok := x86.StaticBaseDisp(m, sdk.X86THR); ok {
				return int(off)
			}
		}
		return -1
	}
	return -1
}

// jumpTable is where the indirect jump at the end of line can go, nil when that is
// not known. IndirectGotoInstr is emitted in one piece: it loads the Int32Array of
// offsets from the pool, an element of it, the start of the code, and jumps to
// their sum (SDK @3.13.0 runtime/vm/compiler/backend/il_arm64.cc:6147-6173,
// il_x64.cc:6502-6528, il.cc:4527-4539).
func (c *code) jumpTable(line []*insn) []uint64 {
	const longest = 10 // instructions, with a pool offset that needs two of them
	for n := len(line) - 2; n >= max(0, len(line)-longest); n-- {
		idx, ok := c.poolLoad(line[:n+1])
		if !ok {
			continue
		}
		s, _ := c.img.Pool(idx)
		if len(s.Data) == 0 || len(s.Data)%4 != 0 {
			return nil
		}
		var out []uint64
		for at := 0; at < len(s.Data); at += 4 {
			to := c.fn.VA + uint64(binary.LittleEndian.Uint32(s.Data[at:]))
			if !c.inside(to) || c.isARM64() && to%4 != 0 {
				return nil
			}
			out = append(out, to)
		}
		return out
	}
	return nil
}

// poolLoad is the pool entry that the last instruction of line loads into one
// register. Behind the first 32 KiB the ARM64 code adds the high part of the offset
// to PP first (SDK @3.13.0 runtime/vm/compiler/assembler/assembler_arm64.cc:509-560).
func (c *code) poolLoad(line []*insn) (int, bool) {
	last := line[len(line)-1]
	off := 0
	if c.isARM64() {
		base, imm, ok := arm64.LDR64UnsignedOffset(last.raw)
		if !ok {
			return 0, false
		}
		off = imm
		for _, i := range slices.Backward(line[:len(line)-1]) {
			if base == sdk.ARM64PP {
				break
			}
			if i.writes>>base&1 == 0 {
				continue
			}
			rd, rn, imm, ok := arm64.ADD64Immediate(i.raw)
			if !ok || rd != base {
				return 0, false
			}
			base, off = rn, off+imm
		}
		if base != sdk.ARM64PP {
			return 0, false
		}
	} else {
		m, ok := last.x.Args[1].(x86asm.Mem)
		if !ok || last.x.Op != x86asm.MOV {
			return 0, false
		}
		disp, ok := x86.StaticBaseDisp(m, sdk.X86PP)
		if !ok {
			return 0, false
		}
		off = int(disp) + sdk.HeapObjectTag
	}
	off -= c.img.PoolOffset(0)
	return off / sdk.PoolElementSize, off >= 0 && off%sdk.PoolElementSize == 0
}

// block is the straight line of code from a leader to the next.
func (c *code) block(va uint64) []*insn {
	var out []*insn
	for i := c.insns[va]; i != nil; i = c.insns[i.end()] {
		if len(out) > 0 && c.leaders[i.va] {
			break
		}
		out = append(out, i)
		if i.flow != next && i.flow != call {
			break
		}
	}
	return out
}

// isSlowPath reports whether the block at va only calls stubs that the text leaves
// out, with what goes around such a call: saving registers on the stack, a frame,
// moves, operands from the pool or the Thread, the value of a box.
func (c *code) isSlowPath(va uint64) bool {
	calls := 0
	for _, i := range c.block(va) {
		switch i.flow {
		case call:
			m, ok := Model(c.img.Version, c.img.Arch, c.stubCalls[i.va])
			if !ok || m.Effect != Omitted && m.Effect != Box && !(m.Effect == Throws && m.Implicit) {
				return false
			}
			calls++
		case jump, trap:
		case next:
			if c.isARM64() && !aroundCallARM64(i.raw) || !c.isARM64() && !aroundCallX64(i.x) {
				return false
			}
		default:
			return false
		}
	}
	return calls > 0
}

func aroundCallARM64(raw uint32) bool {
	rd, rn := int(raw&31), int(raw>>5&31)
	if raw>>25&5 == 4 { // loads and stores
		load := raw>>22&1 == 1
		switch rn {
		case sdk.ARM64SPReg, sdk.ARM64FrameReg:
			return true
		case sdk.ARM64THR, sdk.ARM64PP, sdk.ARM64TMP:
			return load
		}
		// STUR Xn or Dn, [X0, #7]: the value of the box in X0.
		return raw&0xFBFFFFE0 == 0xF8007000
	}
	if _, _, ok := arm64.MOVOrr(raw); ok {
		return true
	}
	if _, _, ok := arm64.ORR64ImmediateFromZR(raw); ok {
		return true
	}
	if _, _, _, ok := arm64.ADD64Immediate(raw); ok {
		return rd == sdk.ARM64SPReg || rd == sdk.ARM64FrameReg || rn == sdk.ARM64PP
	}
	if _, _, _, ok := arm64.SUB64Immediate(raw); ok {
		return rd == sdk.ARM64SPReg
	}
	switch {
	case raw&0x1F800000 == 0x12800000: // MOVN, MOVZ, MOVK
		return true
	case raw&0xFFE0FC00 == 0x4EA01C00: // MOV Vd.16B, Vn.16B is ORR with both sources equal
		return raw>>16&31 == raw>>5&31
	case raw&0xFFFFFC00 == 0x1E604000: // FMOV Dd, Dn
		return true
	}
	return false
}

func aroundCallX64(x x86asm.Inst) bool {
	stack := func(a x86asm.Arg) bool {
		m, ok := a.(x86asm.Mem)
		return ok && (m.Base == x86asm.RSP || m.Base == x86asm.RBP)
	}
	_, toReg := x.Args[0].(x86asm.Reg)
	_, fromReg := x.Args[1].(x86asm.Reg)
	switch x.Op {
	case x86asm.PUSH, x86asm.POP, x86asm.NOP:
		return true
	case x86asm.MOV, x86asm.MOVSD_XMM, x86asm.MOVUPS, x86asm.MOVAPS, x86asm.MOVQ:
		if stack(x.Args[0]) || stack(x.Args[1]) || toReg && fromReg {
			return true
		}
		if m, ok := x.Args[1].(x86asm.Mem); ok {
			return m.Base == x86asm.R14 || m.Base == x86asm.R15
		}
		if m, ok := x.Args[0].(x86asm.Mem); ok { // the value of the box in RAX
			return m.Base == x86asm.RAX && m.Index == 0 && m.Disp == 7
		}
		return true // an immediate
	case x86asm.ADD, x86asm.SUB, x86asm.LEA:
		return x.Args[0] == x86asm.RSP
	case x86asm.XOR:
		return x.Args[0] == x.Args[1]
	}
	return false
}

// gpr is the bit of a register number. ARM64 number 31 is the zero register or the
// C stack pointer, neither of which Dart code uses as a register.
func gpr(n uint32) uint32 {
	if n &= 31; n < 31 {
		return 1 << n
	}
	return 0
}

func decodeARM64(raw uint32, va uint64) *insn {
	i := &insn{va: va, size: 4, raw: raw, base: -1, reads: readsARM64(raw)}
	for _, r := range arm64.DstRegsOfInst(raw) {
		i.writes |= gpr(uint32(r))
	}
	if raw>>25&5 == 4 && raw&0x3B000000 != 0x18000000 { // not a literal load
		i.accesses, i.base, i.fp = true, int(raw>>5&31), raw>>26&1 == 1
	}
	if t, ok := arm64.BL(raw, va); ok {
		i.flow, i.target = call, t
	} else if t, ok := arm64.B(raw, va); ok {
		i.flow, i.target = jump, t
	} else if _, ok := arm64.BLR(raw); ok {
		i.flow = call
	} else if _, ok := arm64.IsBR(raw); ok {
		i.flow = indirect
	} else if arm64.IsRet(raw) {
		i.flow = ret
	} else if t, ok := arm64.CondBranch(raw, va); ok {
		i.flow, i.target = branch, t
	} else if t, _, kind, ok := arm64.BCond(raw, va); ok && kind == arm64.BCondAlways {
		i.flow, i.target = jump, t // how Dart 2 spells B
	} else if raw&0xFFE0001F == 0xD4200000 || raw>>16 == 0 { // BRK, UDF
		i.flow = trap
	}
	return i
}

// readsARM64 is the set of general-purpose registers an instruction reads, by the
// major encoding classes of the Arm ARM (C4.1).
func readsARM64(raw uint32) uint32 {
	rd, rn, rm, ra := gpr(raw), gpr(raw>>5), gpr(raw>>16), gpr(raw>>10)
	switch op := raw >> 25 & 15; {
	case op&14 == 8: // data processing, immediate
		switch raw >> 23 & 7 {
		case 0, 1: // ADR, ADRP
			return 0
		case 5: // MOVN, MOVZ, MOVK
			if raw>>29&3 == 3 {
				return rd
			}
			return 0
		case 6: // SBFM, BFM, UBFM
			if raw>>29&3 == 1 {
				return rd | rn
			}
			return rn
		case 7: // EXTR
			return rn | rm
		}
		return rn
	case op&14 == 10: // branches, system
		switch {
		case raw>>25&0x3F == 0x1A, raw>>25&0x3F == 0x1B: // CBZ, CBNZ, TBZ, TBNZ
			return rd
		case raw>>25 == 0x6B: // BR, BLR, RET
			return rn
		case raw>>20 == 0xD51: // MSR
			return rd
		}
		return 0
	case op&5 == 4: // loads and stores
		vector, load := raw>>26&1 == 1, raw>>22&3 != 0
		switch raw >> 27 & 7 {
		case 3: // literal
			return 0
		case 5: // pair
			if raw>>22&1 == 0 && !vector {
				return rd | ra | rn
			}
			return rn
		case 1: // exclusive, and SIMD structures
			if vector {
				return rn
			}
			return rd | rn | rm | ra
		}
		reads := rn
		if raw>>21&1 == 1 && raw>>24&1 == 0 { // register offset, or an atomic
			reads |= rm
			if raw>>10&3 == 0 {
				return reads
			}
		}
		if !load && !vector {
			reads |= rd
		}
		return reads
	case op&7 == 5: // data processing, register
		switch {
		case raw>>24&31 == 0x1B: // three sources
			return rn | rm | ra
		case raw>>21&0xFF == 0xD2 && raw>>11&1 == 1: // CCMN, CCMP with an immediate
			return rn
		case raw>>21&0xFF == 0xD6 && raw>>30&1 == 1: // one source
			return rn
		}
		return rn | rm
	}
	// SIMD and FP: only moves and conversions from a general-purpose register.
	switch {
	case raw&0x5F20FC00 == 0x1E200000: // between FP and integer
		if op := raw >> 16 & 7; op == 2 || op == 3 || op == 7 {
			return rn
		}
	case raw&0x5F200000 == 0x1E000000: // the same, fixed point
		return rn
	case raw&0x9FE0FC00 == 0x0E000C00, raw&0xFFE0FC00 == 0x4E001C00: // DUP, INS
		return rn
	}
	return 0
}

func decodeX64(b []byte, va uint64) (*insn, bool) {
	x, err := x86asm.Decode(b, 64)
	// x86asm knows few VEX instructions. It takes the prefix of the others for an
	// instruction without Op, or reads their opcode as that of another one.
	if err != nil || x.Op == 0 || slices.ContainsFunc(x.Prefix[:], x86asm.Prefix.IsVEX) {
		return nil, false
	}
	i := &insn{va: va, size: x.Len, x: x, base: -1, reads: readsX64(x)}
	for _, r := range x86.DstRegsOfInst(x) {
		i.writes |= 1 << r
	}
	for _, a := range x.Args {
		switch a := a.(type) {
		case x86asm.Mem:
			if x.Op != x86asm.LEA && x.Op != x86asm.NOP {
				i.accesses, i.base = true, x86.CanonReg(a.Base)
			}
		case x86asm.Reg:
			i.fp = i.fp || a >= x86asm.X0 && a <= x86asm.X15
		}
	}
	target, direct := x86.RelTarget(x, va, x.Len)
	switch {
	case x.Op == x86asm.CALL:
		i.flow, i.target = call, target
	case x.Op == x86asm.JMP && direct:
		i.flow, i.target = jump, target
	case x.Op == x86asm.JMP:
		i.flow = indirect
	case x.Op == x86asm.RET:
		i.flow = ret
	case x86.IsCondJump(x.Op):
		i.flow, i.target = branch, target
	case x86.IsSemanticBarrier(x):
		i.flow = trap
	}
	return i, true
}

// readsX64 is the set of general-purpose registers an instruction reads.
func readsX64(x x86asm.Inst) uint32 {
	var reads uint32
	add := func(r x86asm.Reg) {
		if n := x86.CanonReg(r); n >= 0 {
			reads |= 1 << n
		}
	}
	if (x.Op == x86asm.XOR || x.Op == x86asm.SUB) && x.Args[0] == x.Args[1] {
		return 0 // sets it to zero
	}
	for n, a := range x.Args {
		switch a := a.(type) {
		case x86asm.Mem:
			add(a.Base)
			add(a.Index)
		case x86asm.Reg:
			if n > 0 || !onlyWritesX64(x.Op) {
				add(a)
			}
		}
	}
	switch x.Op {
	case x86asm.CDQ, x86asm.CQO:
		reads |= 1 << 0
	case x86asm.MUL, x86asm.DIV, x86asm.IDIV:
		reads |= 1<<0 | 1<<2
	case x86asm.IMUL:
		if x.Args[1] == nil {
			reads |= 1 << 0
		}
		if x.Args[2] != nil { // the first of three operands is only written
			reads &^= 1 << max(0, x86.CanonReg(regArg(x.Args[0])))
			add(regArg(x.Args[1]))
		}
	case x86asm.MOVSB, x86asm.MOVSW, x86asm.MOVSD, x86asm.MOVSQ:
		for _, r := range x86.DstRegsOfInst(x) { // RSI, RDI, and RCX with a REP prefix
			reads |= 1 << r
		}
	}
	return reads
}

func regArg(a x86asm.Arg) x86asm.Reg {
	r, _ := a.(x86asm.Reg)
	return r
}

// onlyWritesX64 reports whether an operation does not read its first operand when
// that is a register.
func onlyWritesX64(op x86asm.Op) bool {
	switch op {
	case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD, x86asm.MOVQ, x86asm.MOVD, x86asm.LEA, x86asm.POP,
		x86asm.CVTTSD2SI, x86asm.CVTSD2SI, x86asm.MOVMSKPD, x86asm.MOVMSKPS, x86asm.PMOVMSKB,
		x86asm.POPCNT, x86asm.LZCNT, x86asm.TZCNT,
		x86asm.SETA, x86asm.SETAE, x86asm.SETB, x86asm.SETBE, x86asm.SETE, x86asm.SETNE, x86asm.SETG, x86asm.SETGE,
		x86asm.SETL, x86asm.SETLE, x86asm.SETO, x86asm.SETNO, x86asm.SETP, x86asm.SETNP, x86asm.SETS, x86asm.SETNS:
		return true
	}
	return false
}
