package judge

import (
	"slices"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
)

// Whether a word is a tagged value or an untagged integer cannot be seen in the word
// if it is even. The code says it by what it does with the word: signs collects that.
type signs uint8

const (
	signTagged signs = 1 << iota
	signRaw
	signReturned // the function returns the word, or a call's result that nobody has read
)

// tag is what the signs prove. Signs that contradict each other prove nothing.
func (s signs) tag() uint8 {
	switch s & (signTagged | signRaw) {
	case signTagged:
		return Yes
	case signRaw:
		return No
	}
	return Unknown
}

// reader follows values through code. It decodes every function once.
type reader struct {
	img     *facts.Image
	arm     bool
	small   bool // tagged fields are half a word wide
	cc      sdk.RegisterCallingConvention
	decoded map[uint64]*machine.Decoded
	params  map[param]signs
	inputs  map[uint64]inputs
}

func newReader(img *facts.Image) *reader {
	cc, _ := sdk.DartRegisterCallingConvention(img.Version, img.Arch == binfmt.ArchARM64)
	core, _ := sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	return &reader{
		img: img, arm: img.Arch == binfmt.ArchARM64, small: core.ArrayLengthOff-core.ArrayTypeArgsOff == 4, cc: cc,
		decoded: map[uint64]*machine.Decoded{}, params: map[param]signs{}, inputs: map[uint64]inputs{},
	}
}

// decode is the function at va, nil when it cannot be decoded or is not one.
func (r *reader) decode(va uint64) *machine.Decoded {
	f, ok := r.img.Func(va)
	if !ok {
		return nil
	}
	d, seen := r.decoded[f.VA]
	if !seen {
		d, _ = machine.Decode(r.img, f)
		r.decoded[f.VA] = d
	}
	return d
}

// holders are the places that hold the value a walk follows: registers, and stack slots
// by their distance from the stack pointer at the start of the walk or, as long as the
// frame pointer has not been set in it, from the frame pointer.
type holders struct {
	regs     uint32
	slots    [6]slot // sorted, unused ones zero
	sp, fp   int64
	spLost   bool // the stack pointer has been set to something else
	fpSet    bool // fp is the frame pointer's distance from the stack pointer at the start
	overflow bool // more slots than there is room for; the rest is not followed
}

type slot struct {
	used    bool
	byFrame bool
	off     int64
}

func (h *holders) has(s slot) bool { return slices.Contains(h.slots[:], s) }

func (h *holders) put(s slot, held bool) {
	n := slices.Index(h.slots[:], s)
	switch {
	case held && n < 0:
		if n = slices.Index(h.slots[:], slot{}); n < 0 {
			h.overflow = true
			return
		}
		h.slots[n] = s
	case !held && n >= 0:
		h.slots[n] = slot{}
	default:
		return
	}
	slices.SortFunc(h.slots[:], func(a, b slot) int {
		key := func(s slot) int64 {
			switch {
			case !s.used:
				return 1 << 40
			case s.byFrame:
				return s.off + 1<<30
			}
			return s.off
		}
		return int(key(a) - key(b))
	})
}

// slotAt is the slot at an offset from the stack or the frame pointer.
func (h *holders) slotAt(frame bool, off int64) (slot, bool) {
	switch {
	case frame && h.fpSet:
		return slot{used: true, off: h.fp + off}, true
	case frame:
		return slot{used: true, byFrame: true, off: off}, true
	}
	return slot{used: true, off: h.sp + off}, !h.spLost
}

func (h *holders) empty() bool { return h.regs == 0 && h.slots == [6]slot{} }

// maxWalk bounds the instructions of one walk, maxDepth the calls it follows into.
const (
	maxWalk  = 600
	maxDepth = 3
)

// follow collects what the code from va on does with the value in h.
func (r *reader) follow(d *machine.Decoded, va uint64, h holders, depth int) signs {
	type at struct {
		va uint64
		h  holders
	}
	var out signs
	seen := map[at]bool{}
	work := []at{{va, h}}
	for len(work) > 0 && len(seen) < maxWalk {
		x := work[len(work)-1]
		work = work[:len(work)-1]
		i, ok := d.At(x.va)
		if !ok || seen[x] || x.h.empty() {
			continue
		}
		seen[x] = true
		for reg := range 32 {
			if x.h.regs>>reg&1 == 1 && !i.Call {
				out |= r.sign(d, i, reg)
			}
		}
		if i.Call {
			out |= r.passed(d, i, &x.h, depth)
		} else if i.Return && x.h.regs&1 == 1 {
			out |= signReturned
		}
		r.move(d, i, &x.h)
		for _, next := range i.Next {
			work = append(work, at{next, x.h})
		}
	}
	return out
}

// passed is what a call does with the value, if it gets it.
func (r *reader) passed(d *machine.Decoded, i machine.Instruction, h *holders, depth int) signs {
	stack := h.sp
	if i.Closure {
		// Every argument of a closure is tagged: its code is compiled without the types
		// that let a function take unboxed ones (SDK @3.13.0
		// pkg/vm/lib/transformations/type_flow/unboxing_info.dart:86-133 covers members only).
		if s, ok := h.slotAt(false, 0); ok && h.has(s) {
			return signTagged
		}
		return 0
	}
	if m, ok := machine.Model(r.img.Version, r.img.Arch, i.Stub); ok {
		if (m.Effect == machine.TypeTest || m.Effect == machine.Throws) && len(m.Args) > 0 && h.regs>>m.Args[0]&1 == 1 {
			return signTagged
		}
		return 0
	}
	if i.Target == 0 || i.Stub != "" || depth == 0 {
		return 0
	}
	if _, isStub := r.img.StubAt(i.Target); isStub {
		return 0
	}
	var out signs
	for _, reg := range r.cc.GPR {
		if h.regs>>reg&1 == 1 {
			out |= r.param(i.Target, param{reg: reg}, depth-1)
		}
	}
	for _, s := range h.slots {
		if off := s.off - stack; s.used && !s.byFrame && !h.spLost && off >= 0 && off < 8*16 {
			out |= r.param(i.Target, param{stack: true, n: int(off / 8)}, depth-1)
		}
	}
	return out &^ signReturned // the callee's result is not the value's
}

// param is a location of an argument: a register, or stack argument n, 0 being the last
// argument.
type param struct {
	callee uint64
	stack  bool
	reg, n int
}

// param is what a function does with one of its arguments.
func (r *reader) param(callee uint64, p param, depth int) signs {
	d := r.decode(callee)
	if d == nil {
		return 0
	}
	p.callee = d.Entry
	if s, ok := r.params[p]; ok {
		return s
	}
	r.params[p] = 0 // of a function that passes its argument on to itself
	h := holders{}
	if p.stack {
		h.slots[0] = slot{used: true, off: r.incoming(p.n)}
	} else {
		h.regs = 1 << p.reg
	}
	r.params[p] = r.follow(d, d.Entry, h, depth)
	return r.params[p]
}

// incoming is where stack argument n lies when a function starts: x86-64 has the return
// address in front of them.
func (r *reader) incoming(n int) int64 {
	if r.arm {
		return 8 * int64(n)
	}
	return 8*int64(n) + 8
}

// sign is what instruction i proves about the word in a register that it reads.
func (r *reader) sign(d *machine.Decoded, i machine.Instruction, reg int) signs {
	if i.Reads>>reg&1 == 0 {
		return 0
	}
	if r.arm {
		return r.signARM64(i.Raw, uint32(reg))
	}
	return r.signX64(d, i.X, reg)
}

// signARM64 knows how the VM's compiler tags and untags integers, and what it only does
// with one of the two:
//
//   - boxing an integer: SBFIZ #1, #31 with compressed pointers, else ADDS of the
//     register with itself, and a plain LSL #1 or SBFIZ/UBFIZ #1, #32 where the value fits
//     (SDK @3.13.0 runtime/vm/compiler/backend/il_arm64.cc:3692-3825). A tagged integer
//     cannot be doubled like that without a check, for it could have any value of a Smi;
//   - SBFX #1, #31 untags (SDK @3.13.0
//     runtime/vm/compiler/assembler/assembler_arm64.h, SmiUntag), ASR #1 does too but is
//     also x >> 1;
//   - only a pointer is dereferenced or compared with null;
//   - division, conversion to a double and a multiplication with itself take untagged
//     operands, and an odd constant is no Smi. A mask of 1 is a test of the tag.
func (r *reader) signARM64(raw, n uint32) signs {
	rd, rn, rm := raw&31, raw>>5&31, raw>>16&31
	if raw>>25&5 == 4 { // loads and stores
		if rn == n {
			return signTagged
		}
		if mem, ok := arm64.Store64Immediate(raw); ok && r.small && uint32(mem.Reg) == n && mem.ByteOffset&1 == 1 && !isFrame(mem.BaseReg) {
			return signRaw // an unboxed field or a box
		}
		if base, rt, off, ok := arm64.STUR32(raw); ok && r.small && uint32(rt) == n && r.isTaggedField(off) && !isFrame(base) {
			return signTagged
		}
		return 0
	}
	switch {
	case raw&0x7F20001F == 0x6B00001F: // CMP of two registers
		if rn == sdk.ARM64NullReg || rm == sdk.ARM64NullReg {
			return signTagged
		}
	case raw&0xFFFFFC00 == 0x937F7800, raw&0xFFFFFC00 == 0x937F7C00, raw&0xFFFFFC00 == 0xD37F7C00, // SBFIZ, UBFIZ
		raw&0xFFFFFC00 == 0xD37FF800, raw&0xFFFFFC00 == 0x531F7800, // LSL #1
		raw&0xFFE0FC00 == 0xAB000000 && rn == rm, // ADDS
		raw&0xFFFFFC00 == 0x9E620000,             // SCVTF
		raw&0xFFE0FC00 == 0x9AC00C00,             // SDIV
		raw&0xFFE08000 == 0x9B000000 && rn == rm: // MADD
		return signRaw
	case raw&0xFFFFFC00 == 0x93417C00: // SBFX #1, #31
		return signTagged
	case raw&0x7F800000 == 0x71000000 && rd == 31, raw&0x7F800000 == 0x31000000 && rd == 31: // CMP, CMN with a constant
		if raw>>10&1 == 1 && raw>>22&1 == 0 {
			return signRaw
		}
	case raw&0x1F800000 == 0x12000000: // AND, ORR, EOR, ANDS with a constant
		if _, mask, ok := arm64.ORR64ImmediateFromZR(raw&0x007FFC00 | 0xB20003E0); ok && mask&1 == 1 && mask != 1 && mask != 1<<32|1 {
			return signRaw
		}
	}
	return 0
}

// isTaggedField reports whether a 4-byte store at an offset from a tagged pointer goes to
// a tagged field, and not to an element of a list of 32-bit numbers.
func (r *reader) isTaggedField(off int) bool {
	return off >= 7 && off+sdk.HeapObjectTag < int(r.img.TypedDataPayload()) && off&1 == 1
}

func isFrame(reg int) bool {
	return reg == sdk.ARM64SPReg || reg == sdk.ARM64FrameReg || reg == sdk.ARM64THR
}

// signX64 is signARM64 for x86-64. Boxing is LEA r, [x+x] or an ADD of the register with
// itself (SDK @3.13.0 runtime/vm/compiler/backend/il_x64.cc:3954-4095).
func (r *reader) signX64(d *machine.Decoded, x x86asm.Inst, reg int) signs {
	is := func(a x86asm.Arg) bool {
		g, ok := a.(x86asm.Reg)
		return ok && x86.CanonReg(g) == reg
	}
	for _, a := range x.Args {
		m, ok := a.(x86asm.Mem)
		if !ok {
			continue
		}
		base := x86.CanonReg(m.Base)
		switch {
		case x.Op == x86asm.LEA:
			if m.Base == m.Index && m.Scale == 1 && m.Disp == 0 {
				return signRaw
			}
			return 0
		case x.Op == x86asm.NOP:
			return 0
		case base == reg:
			return signTagged
		case x.Op == x86asm.CMP && base == sdk.X86THR && d.ThreadField(int(m.Disp)) == "object_null":
			return signTagged
		case x.Op == x86asm.MOV && x.Args[0] == a && is(x.Args[1]) && r.small && !isFrameX64(base):
			switch g := x.Args[1].(x86asm.Reg); {
			case g >= x86asm.EAX && g <= x86asm.R15L && r.isTaggedField(int(m.Disp)) && m.Index == 0:
				return signTagged
			case g >= x86asm.RAX && g <= x86asm.R15 && m.Disp&1 == 1 && m.Index == 0:
				return signRaw
			}
		}
	}
	constant, hasConstant := x.Args[1].(x86asm.Imm)
	switch x.Op {
	case x86asm.ADD, x86asm.IMUL:
		if x.Args[0] == x.Args[1] {
			return signRaw
		}
	case x86asm.SHL:
		if hasConstant && constant == 1 {
			return signRaw
		}
	case x86asm.CVTSI2SD, x86asm.IDIV:
		return signRaw
	case x86asm.CMP, x86asm.XOR, x86asm.OR:
		if hasConstant && constant&1 == 1 {
			return signRaw
		}
	case x86asm.TEST, x86asm.AND:
		if hasConstant && constant&1 == 1 && constant != 1 {
			return signRaw
		}
	}
	return 0
}

func isFrameX64(reg int) bool {
	return reg == sdk.X86SPReg || reg == sdk.X86FrameReg || reg == sdk.X86THR
}

// move updates the holders for what instruction i copies and overwrites.
func (r *reader) move(d *machine.Decoded, i machine.Instruction, h *holders) {
	if i.Call {
		gprs, _, _ := d.Clobbers(i)
		h.regs &^= gprs
		return
	}
	before := *h
	h.regs &^= i.Writes
	to := func(reg int, held bool) {
		if held && reg < 31 {
			h.regs |= 1 << reg
		}
	}
	from := func(reg int) bool { return reg < 31 && before.regs>>reg&1 == 1 }
	save := func(frame bool, off int64, held bool) {
		if s, ok := h.slotAt(frame, off); ok {
			h.put(s, held)
		}
	}
	load := func(frame bool, off int64) bool {
		s, ok := before.slotAt(frame, off)
		return ok && before.has(s)
	}
	if r.arm {
		r.moveARM64(i.Raw, h, to, from, save, load)
	} else {
		r.moveX64(i.X, h, to, from, save, load)
	}
}

func (r *reader) moveARM64(raw uint32, h *holders, to func(int, bool), from func(int) bool, save func(bool, int64, bool), load func(bool, int64) bool) {
	inFrame := func(base int) bool { return base == sdk.ARM64SPReg || base == sdk.ARM64FrameReg }
	if rd, rm, ok := arm64.MOVOrr(raw); ok {
		switch {
		case rd == sdk.ARM64FrameReg && rm == sdk.ARM64SPReg:
			h.fp, h.fpSet = h.sp, !h.spLost
		case rd == sdk.ARM64SPReg:
			h.sp, h.spLost = h.fp, !h.fpSet || rm != sdk.ARM64FrameReg
		}
		to(rd, from(rm))
		return
	}
	if rd, rn, imm, ok := arm64.ADD64Immediate(raw); ok && rd == sdk.ARM64SPReg {
		h.sp, h.spLost = h.sp+int64(imm), h.spLost || rn != rd
		return
	}
	if rd, rn, imm, ok := arm64.SUB64Immediate(raw); ok && rd == sdk.ARM64SPReg {
		h.sp, h.spLost = h.sp-int64(imm), h.spLost || rn != rd
		return
	}
	if m, ok := arm64.Store64Immediate(raw); ok && inFrame(m.BaseReg) {
		off := int64(m.ByteOffset)
		if m.BaseReg == sdk.ARM64SPReg && m.Mode == arm64.AddressPreIndex {
			h.sp, off = h.sp+off, 0
		}
		save(m.BaseReg == sdk.ARM64FrameReg, off, from(m.Reg))
		return
	}
	if m, ok := arm64.StorePair64(raw); ok && inFrame(m.BaseReg) {
		off := int64(m.ByteOffset)
		if m.BaseReg == sdk.ARM64SPReg && m.Mode == arm64.PairPreIndex {
			h.sp, off = h.sp+off, 0
		}
		save(m.BaseReg == sdk.ARM64FrameReg, off, from(m.Reg1))
		save(m.BaseReg == sdk.ARM64FrameReg, off+8, from(m.Reg2))
		return
	}
	if m, ok := arm64.Load64Immediate(raw); ok && inFrame(m.BaseReg) {
		off := int64(m.ByteOffset)
		if m.Mode == arm64.AddressPostIndex {
			h.sp, off = h.sp+off, 0
		}
		to(m.Reg, load(m.BaseReg == sdk.ARM64FrameReg, off))
		return
	}
	if m, ok := arm64.LoadPair64(raw); ok && inFrame(m.BaseReg) {
		off := int64(m.ByteOffset)
		if m.Mode == arm64.PairPostIndex {
			h.sp, off = h.sp+off, 0
		}
		to(m.Reg1, load(m.BaseReg == sdk.ARM64FrameReg, off))
		to(m.Reg2, load(m.BaseReg == sdk.ARM64FrameReg, off+8))
	}
}

func (r *reader) moveX64(x x86asm.Inst, h *holders, to func(int, bool), from func(int) bool, save func(bool, int64, bool), load func(bool, int64) bool) {
	const wide = 8
	dst, dstReg := x.Args[0].(x86asm.Reg)
	src, srcReg := x.Args[1].(x86asm.Reg)
	full := func(g x86asm.Reg) bool { return g >= x86asm.RAX && g <= x86asm.R15 }
	slotOf := func(a x86asm.Arg) (frame bool, off int64, ok bool) {
		m, isMem := a.(x86asm.Mem)
		return m.Base == x86asm.RBP, m.Disp, isMem && m.Index == 0 && (m.Base == x86asm.RBP || m.Base == x86asm.RSP)
	}
	switch x.Op {
	case x86asm.PUSH:
		held := dstReg && from(x86.CanonReg(dst))
		if frame, off, ok := slotOf(x.Args[0]); ok {
			held = load(frame, off)
		}
		h.sp -= wide
		save(false, 0, held)
	case x86asm.POP:
		if dstReg {
			to(x86.CanonReg(dst), load(false, 0))
		}
		h.sp += wide
	case x86asm.ADD, x86asm.SUB:
		if imm, ok := x.Args[1].(x86asm.Imm); dstReg && dst == x86asm.RSP {
			if x.Op == x86asm.SUB {
				imm = -imm
			}
			h.sp, h.spLost = h.sp+int64(imm), h.spLost || !ok
		}
	case x86asm.LEA:
		h.spLost = h.spLost || dst == x86asm.RSP
	case x86asm.XCHG:
		if dstReg && srcReg {
			to(x86.CanonReg(dst), from(x86.CanonReg(src)))
			to(x86.CanonReg(src), from(x86.CanonReg(dst)))
		}
	case x86asm.MOV:
		switch frame, off, ok := slotOf(x.Args[0]); {
		case ok:
			save(frame, off, srcReg && full(src) && from(x86.CanonReg(src)))
			return
		case dstReg && srcReg && dst == x86asm.RBP && src == x86asm.RSP:
			h.fp, h.fpSet = h.sp, !h.spLost
		case dstReg && dst == x86asm.RSP:
			h.sp, h.spLost = h.fp, !h.fpSet || src != x86asm.RBP
		case dstReg && srcReg && full(dst):
			to(x86.CanonReg(dst), from(x86.CanonReg(src)))
		}
		if frame, off, ok := slotOf(x.Args[1]); ok && dstReg && full(dst) {
			to(x86.CanonReg(dst), load(frame, off))
		}
	}
}
