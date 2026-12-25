package judge

import (
	"encoding/binary"
	"math/bits"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
)

// The places of a result.
const (
	NoPlace uint8 = iota // not known
	X0                   // X0 or RAX
	D0                   // D0 or XMM0
	Pair                 // X0 and X1, or RAX and RDX: the two fields of a record
)

// Whether a word is tagged.
const (
	Unknown uint8 = iota
	Yes
	No
)

// ReturnLoc is where the callers of a function find its result, and whether an integer
// there is a tagged one.
type ReturnLoc struct {
	Where  uint8 // NoPlace, X0, D0 or Pair
	Tagged uint8 // Yes, No or Unknown; of X0
}

// maxCallers bounds the callers that ReturnOf decodes.
const maxCallers = 64

// ReturnOf finds out where a function returns its result (R3). The snapshot does not say:
// the unboxing information of a Function is not part of an AOT snapshot. So:
//
//   - where the code writes only one of the registers and calls nothing that could, that
//     is it;
//   - otherwise it is the one that the direct callers read behind the call. A caller that
//     returns without reading either hands the result on, so its own callers decide. Both
//     registers are undefined behind a call unless they hold the result, so code reads
//     none that is not one;
//   - a closure and a dynamic invocation forwarder return a tagged value in X0: only
//     members of classes and libraries can return an unboxed one (SDK @3.13.0
//     pkg/vm/lib/transformations/type_flow/unboxing_info.dart:86-133, @2.10.0 :60-116),
//     and dynamic calls always use boxed values (@3.13.0 :253-258).
//
// Whether an integer in X0 is tagged comes from what the callers do with it (see
// reader.signARM64) and from how the function makes it: an odd constant and a word that
// was just untagged are no tagged integers. A record is a pair of tagged values (SDK
// @3.13.0 runtime/vm/compiler/backend/flow_graph.cc:121-135).
//
// Callers that contradict each other, or a function that nobody calls directly, leave the
// answer open.
func ReturnOf(img *facts.Image, fn facts.Func) ReturnLoc {
	return newReader(img).returnOf(fn)
}

func (r *reader) returnOf(fn facts.Func) ReturnLoc {
	d := r.decode(fn.VA)
	if d == nil {
		return ReturnLoc{}
	}
	if isTagged(fn.Name) {
		return ReturnLoc{Where: X0, Tagged: Yes}
	}
	own := r.writes(d)
	use := usage{}
	r.callersUse(fn, &use, map[uint64]bool{})
	var where uint8
	switch {
	case use.read == readSecond, use.read == readX0|readSecond:
		return ReturnLoc{Where: Pair, Tagged: Yes}
	case use.read == readX0 && own&readX0 != 0, use.read == 0 && own == readX0:
		where = X0
	case use.read == readD0 && own&readD0 != 0, use.read == 0 && own == readD0:
		return ReturnLoc{Where: D0}
	default:
		return ReturnLoc{}
	}
	return ReturnLoc{Where: where, Tagged: (use.signs | r.makes(d)).tag()}
}

// isTagged reports whether a function takes and returns tagged values only, because it is
// a closure or a dynamic invocation forwarder.
func isTagged(name string) bool {
	return strings.Contains(name, "<anonymous closure>") || strings.HasPrefix(memberOf(name), "dyn:")
}

// The result registers.
const (
	readX0 uint8 = 1 << iota
	readD0
	readSecond
)

// usage is what callers do with a result.
type usage struct {
	read  uint8
	signs signs
}

// callersUse adds what the direct callers of fn do with its result.
func (r *reader) callersUse(fn facts.Func, use *usage, visited map[uint64]bool) {
	if visited[fn.VA] {
		return
	}
	visited[fn.VA] = true
	for n, c := range r.callers(fn) {
		if n == maxCallers {
			return
		}
		d := r.decode(c.fn.VA)
		if d == nil {
			continue
		}
		i, ok := d.At(c.at)
		if !ok || !i.Call {
			continue // no instruction, only bytes that look like one
		}
		if i.Return {
			r.callersUse(c.fn, use, visited)
			continue
		}
		read, returned := r.reads(d, i.End)
		use.read |= read
		if returned && read == 0 {
			r.callersUse(c.fn, use, visited)
		}
		if read&readX0 != 0 || returned {
			s := r.follow(d, i.End, holders{regs: 1}, maxDepth)
			use.signs |= s &^ signReturned
			if s&signReturned != 0 && read&readX0 != 0 {
				// The value goes back to the caller's callers, through other places.
				r.callersUse(c.fn, use, visited)
			}
		}
	}
}

type caller struct {
	fn facts.Func
	at uint64
}

// callers are the places in the code that look like a direct call of fn or a jump to it.
func (r *reader) callers(fn facts.Func) []caller {
	var out []caller
	leads := func(to uint64) bool { return to-fn.VA < uint64(fn.Size) }
	for _, f := range r.img.Funcs() {
		if f.VA == fn.VA {
			continue
		}
		if r.arm {
			for off := 0; off+4 <= len(f.Code); off += 4 {
				raw := binary.LittleEndian.Uint32(f.Code[off:])
				if raw>>26&31 != 5 {
					continue // neither B nor BL
				}
				at := f.VA + uint64(off)
				to, ok := arm64.BL(raw, at)
				if !ok {
					to, ok = arm64.B(raw, at)
				}
				if ok && leads(to) {
					out = append(out, caller{f, at})
				}
			}
			continue
		}
		for off := 0; off+5 <= len(f.Code); off++ {
			if op := f.Code[off]; op != 0xE8 && op != 0xE9 {
				continue
			}
			at := f.VA + uint64(off)
			if leads(at + 5 + uint64(int64(int32(binary.LittleEndian.Uint32(f.Code[off+1:]))))) {
				out = append(out, caller{f, at})
			}
		}
	}
	return out
}

// second is the register of the second field of a record.
func (r *reader) second() int {
	if r.arm {
		return 1
	}
	return 2
}

// reads says which result registers the code from va on reads before it writes them, and
// whether it returns on a path where it has read none.
func (r *reader) reads(d *machine.Decoded, va uint64) (read uint8, returned bool) {
	type at struct {
		va   uint64
		live uint8
		seen uint8 // read on this path
	}
	done := map[at]bool{}
	work := []at{{va, readX0 | readD0 | readSecond, 0}}
	for len(work) > 0 && len(done) < maxWalk {
		x := work[len(work)-1]
		work = work[:len(work)-1]
		i, ok := d.At(x.va)
		if !ok || done[x] || x.live == 0 {
			continue
		}
		done[x] = true
		if i.Return && !i.Call {
			returned = returned || x.seen == 0 && x.live&(readX0|readD0) == readX0|readD0
			continue
		}
		reads, writes, known := i.TouchesFP(r.img.Arch, 0)
		if !known && x.live&readD0 != 0 {
			return readX0 | readD0, false // nobody knows
		}
		var gprsRead, gprsWritten uint32 = i.Reads, i.Writes
		if i.Call {
			reads, writes = false, false
			gprsRead = 0
			var fp bool
			gprsWritten, fp, _ = d.Clobbers(i)
			if operands, ok := d.Operands(i); ok {
				gprsRead = operands
			} else if in, ok := r.inputsOf([]uint64{i.Target}, 0); ok {
				// A garbage register is no argument, so what the callee takes is the result.
				gprsRead, reads = in.gprs, in.fprs&1 == 1
			}
			writes = fp
		}
		for _, reg := range []struct {
			bit          uint8
			read, writes bool
		}{
			{readX0, gprsRead&1 == 1, gprsWritten&1 == 1},
			{readSecond, gprsRead>>r.second()&1 == 1, gprsWritten>>r.second()&1 == 1},
			{readD0, reads, writes},
		} {
			if reg.read {
				x.seen |= x.live & reg.bit
			}
			if reg.read || reg.writes {
				x.live &^= reg.bit
			}
		}
		read |= x.seen
		if i.Return {
			continue
		}
		for _, next := range i.Next {
			work = append(work, at{next, x.live, x.seen})
		}
	}
	return read, returned
}

// inputs are the places that a function reads before it writes them.
type inputs struct {
	gprs, fprs uint32 // argument registers, by number and by FP register number
	stack      uint32 // stack arguments, the last one first
	argsDesc   bool   // it looks at the arguments descriptor
	// passed and passedFP are the registers that still hold what they held at the start
	// when the function calls somebody that the code does not name.
	passed, passedFP uint32
}

// inputsOf finds what any of these functions reads. ok is false when there is none, or one
// that cannot be decoded.
func (r *reader) inputsOf(functions []uint64, depth int) (all inputs, ok bool) {
	for _, va := range functions {
		d := r.decode(va)
		if d == nil {
			return inputs{}, false
		}
		in, ok := r.inputsFrom(d, depth)
		if !ok {
			return inputs{}, false
		}
		all.gprs |= in.gprs
		all.fprs |= in.fprs
		all.stack |= in.stack
		all.argsDesc = all.argsDesc || in.argsDesc
		all.passed |= in.passed
		all.passedFP |= in.passedFP
	}
	return all, len(functions) > 0
}

func (r *reader) inputsFrom(d *machine.Decoded, depth int) (in inputs, ok bool) {
	if in, ok := r.inputs[d.Entry]; ok {
		return in, true
	}
	if depth > maxDepth {
		return inputs{}, false
	}
	r.inputs[d.Entry] = inputs{passed: ^uint32(0), passedFP: ^uint32(0)} // for those that it calls
	desc := sdk.X86ArgsDesc
	if r.arm {
		desc = sdk.ARM64ArgsDesc
	}
	gprs := uint32(1) << desc
	for _, n := range r.cc.GPR {
		gprs |= 1 << n
	}
	fprs := uint32(1)<<len(r.cc.FPUName) - 1
	if !r.arm {
		fprs <<= 1 // XMM1 is the first
	}

	type state struct {
		gprs, fprs uint32 // not yet written
		sp, fp     int64
		spLost     bool
		fpSet      bool
	}
	live := map[uint64]state{}
	var read inputs
	type at struct {
		va uint64
		s  state
	}
	work := []at{{d.Entry, state{gprs: gprs, fprs: fprs}}}
	for len(work) > 0 {
		x := work[len(work)-1]
		work = work[:len(work)-1]
		if old, seen := live[x.va]; seen {
			if x.s.gprs&^old.gprs == 0 && x.s.fprs&^old.fprs == 0 {
				continue
			}
			x.s.gprs, x.s.fprs = x.s.gprs|old.gprs, x.s.fprs|old.fprs
		}
		live[x.va] = x.s
		i, ok := d.At(x.va)
		if !ok {
			continue
		}
		s := x.s
		if i.Call {
			if operands, isStub := d.Operands(i); isStub {
				read.gprs |= s.gprs & operands
			} else if r.decode(i.Target) == d {
				// What it reads is found on the other paths.
			} else if in, ok := r.inputsOf([]uint64{i.Target}, depth+1); ok {
				read.gprs |= s.gprs & in.gprs
				read.fprs |= s.fprs & in.fprs
				read.passed |= s.gprs & in.passed
				read.passedFP |= s.fprs & in.passedFP
			} else if in, ok := r.selectorInputs(d, i, depth+1); ok {
				// These can include functions that this is no call of, so they prove nothing.
				read.passed |= s.gprs & (in.gprs | in.passed)
				read.passedFP |= s.fprs & (in.fprs | in.passedFP)
			} else if _, dispatches, _ := d.Selector(i); dispatches || i.Target != 0 {
				// Only a direct call and one through the dispatch table can lead to a function
				// that takes arguments in registers.
				read.passed |= s.gprs
				read.passedFP |= s.fprs
			}
			written, fp, _ := d.Clobbers(i)
			s.gprs &^= written
			if fp {
				s.fprs = 0
			}
		} else {
			read.gprs |= s.gprs & i.Reads
			for left := s.fprs; left != 0; left &= left - 1 {
				n := bits.TrailingZeros32(left)
				reads, writes, known := i.TouchesFP(r.img.Arch, n)
				if reads {
					read.fprs |= 1 << n
				}
				if !known {
					read.passedFP |= 1 << n // it may take the argument
				}
				if writes || !known {
					s.fprs &^= 1 << n
				}
			}
			h := holders{sp: s.sp, fp: s.fp, spLost: s.spLost, fpSet: s.fpSet}
			frame, off, words := r.stackLoad(i)
			for n := range int64(words) {
				where, ok := h.slotAt(frame, off+8*n)
				if arg := (where.off - r.incoming(0)) / 8; ok && !where.byFrame && where.off >= r.incoming(0) && arg < 32 {
					read.stack |= 1 << arg
				}
			}
			r.move(d, i, &h)
			s.sp, s.fp, s.spLost, s.fpSet = h.sp, h.fp, h.spLost, h.fpSet
			s.gprs &^= i.Writes
		}
		for _, next := range i.Next {
			work = append(work, at{next, s})
		}
	}
	read.argsDesc = read.gprs>>desc&1 == 1
	read.gprs &^= 1 << desc
	r.inputs[d.Entry] = read
	return read, true
}

// maxTargets bounds the targets of a selector that are decoded to find what they take.
const maxTargets = 64

// selectorInputs is what the functions read that a call through the dispatch table can
// lead to. ok is false for another call, and when one of them is not known.
func (r *reader) selectorInputs(d *machine.Decoded, i machine.Instruction, depth int) (inputs, bool) {
	selector, _, known := d.Selector(i)
	if !known {
		return inputs{}, false
	}
	targets := r.img.DispatchTargets(int(selector))
	if len(targets) > maxTargets {
		return inputs{}, false
	}
	return r.inputsOf(targets, depth)
}

// stackLoad is what an instruction loads from the stack: a number of words, 0 when it is
// no such load, at an offset from the frame or the stack pointer.
func (r *reader) stackLoad(i machine.Instruction) (frame bool, off int64, words int) {
	if r.arm {
		base := int(i.Raw >> 5 & 31)
		if i.Raw>>25&5 != 4 || i.Raw>>22&1 == 0 || base != sdk.ARM64SPReg && base != sdk.ARM64FrameReg {
			return false, 0, 0
		}
		frame = base == sdk.ARM64FrameReg
		if m, ok := arm64.Load64Immediate(i.Raw); ok && m.Mode != arm64.AddressPostIndex {
			return frame, int64(m.ByteOffset), 1
		}
		if m, ok := arm64.LoadPair64(i.Raw); ok && m.Mode == arm64.PairOffset {
			return frame, int64(m.ByteOffset), 2
		}
		switch {
		case i.Raw&0xFFC00000 == 0xFD400000: // LDR Dt, unsigned offset
			return frame, int64(i.Raw>>10&0xFFF) * 8, 1
		case i.Raw&0xFFE00C00 == 0xFC400000: // LDUR Dt
			return frame, int64(int32(i.Raw<<11) >> 23), 1
		case i.Raw&0xFFC00000 == 0x6D400000: // LDP Dt, Dt2
			return frame, int64(int32(i.Raw<<10)>>25) * 8, 2
		}
		return false, 0, 0
	}
	for n, a := range i.X.Args {
		m, isMem := a.(x86asm.Mem)
		base := x86.CanonReg(m.Base)
		isLoad := n > 0 || i.X.Op == x86asm.CMP || i.X.Op == x86asm.TEST || i.X.Op == x86asm.PUSH
		if isMem && m.Index == 0 && isLoad && i.X.Op != x86asm.LEA && (base == sdk.X86FrameReg || base == sdk.X86SPReg) {
			return base == sdk.X86FrameReg, m.Disp, 1
		}
	}
	return false, 0, 0
}

// writes says which result registers the function can have written when it returns. A call
// may have written both.
func (r *reader) writes(d *machine.Decoded) uint8 {
	var out uint8
	for _, va := range d.All() {
		i, _ := d.At(va)
		if i.Call {
			gprs, fp, _ := d.Clobbers(i)
			if m, ok := machine.Model(r.img.Version, r.img.Arch, i.Stub); ok && m.Effect == machine.Throws {
				continue
			}
			if gprs&1 == 1 {
				out |= readX0
			}
			if fp {
				out |= readD0
			}
			continue
		}
		if i.Writes&1 == 1 {
			out |= readX0
		}
		if _, writes, known := i.TouchesFP(r.img.Arch, 0); writes || !known {
			out |= readD0
		}
	}
	return out
}

// makes is what the instructions prove about the result that make it: from every return
// back to what wrote X0 last, on all paths and through moves between registers.
func (r *reader) makes(d *machine.Decoded) signs {
	before := map[uint64][]uint64{}
	type at struct {
		va  uint64 // the instruction behind the ones to look at
		reg int
	}
	var work []at
	for _, va := range d.All() {
		i, _ := d.At(va)
		for _, next := range i.Next {
			before[next] = append(before[next], va)
		}
		if i.Return && !i.Call {
			work = append(work, at{va, 0})
		}
	}
	var out signs
	seen := map[at]bool{}
	for len(work) > 0 && len(seen) < maxWalk {
		x := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[x] {
			continue
		}
		seen[x] = true
		for _, va := range before[x.va] {
			i, _ := d.At(va)
			if i.Call {
				gprs, _, answer := d.Clobbers(i)
				if m, ok := machine.Model(r.img.Version, r.img.Arch, i.Stub); ok && answer == x.reg && (m.Effect == machine.Allocates || m.Effect == machine.Box) {
					out |= signTagged
				}
				if gprs>>x.reg&1 == 1 {
					continue
				}
			}
			if i.Writes>>x.reg&1 == 0 {
				work = append(work, at{va, x.reg})
				continue
			}
			if from, ok := r.copied(i); ok {
				work = append(work, at{va, from})
				continue
			}
			out |= r.made(d, i)
		}
	}
	return out
}

// copied is the source of a move between registers.
func (r *reader) copied(i machine.Instruction) (int, bool) {
	if r.arm {
		_, from, ok := arm64.MOVOrr(i.Raw)
		return from, ok && from != sdk.ARM64NullReg
	}
	from, ok := i.X.Args[1].(x86asm.Reg)
	return x86.CanonReg(from), ok && i.X.Op == x86asm.MOV && from >= x86asm.RAX && from <= x86asm.R15
}

// made is what an instruction makes of the register that it writes.
func (r *reader) made(d *machine.Decoded, i machine.Instruction) signs {
	if r.arm {
		if _, imm, shift, ok := arm64.MOVZ64Shifted(i.Raw); ok {
			return odd(int64(imm) << shift)
		}
		if _, imm, ok := arm64.ORR64ImmediateFromZR(i.Raw); ok {
			return odd(int64(imm))
		}
		if _, rn, _, ok := arm64.ADD64Immediate(i.Raw); ok && rn == sdk.ARM64NullReg {
			return signTagged // a bool
		}
		switch {
		case i.Raw&0x7F800000 == 0x12800000: // MOVN
			return odd(^(int64(i.Raw>>5&0xFFFF) << (16 * (i.Raw >> 21 & 3))))
		case i.Raw&0xFFFFFC00 == 0x93417C00: // SBFX #1, #31
			return signRaw
		case i.Raw&0xFFFFFC00 == 0x937F7800: // SBFIZ #1, #31, the start of boxing
			return signTagged
		case i.Raw&0xFFE0FC00 == 0xAB000000 && i.Raw>>16&31 == i.Raw>>5&31: // ADDS, the same
			return signTagged
		case i.Raw&0xFFFFFFE0 == 0xAA1603E0: // MOV Xd, X22
			return signTagged
		case i.Raw&0xFFFFFC00 == 0x8B1C8000: // ADD Xd, Xn, X28, LSL #32 decompresses a pointer
			return signTagged
		}
		return 0
	}
	switch a := i.X.Args[1].(type) {
	case x86asm.Imm:
		if i.X.Op == x86asm.MOV {
			return odd(int64(a))
		}
	case x86asm.Mem:
		if x86.CanonReg(a.Base) != sdk.X86THR || a.Index != 0 {
			return 0
		}
		switch d.ThreadField(int(a.Disp)) {
		case "object_null", "bool_true", "bool_false", "heap_base":
			return signTagged // loaded, or added to a compressed pointer
		}
	}
	return 0
}

func odd(v int64) signs {
	if v&1 == 1 {
		return signRaw
	}
	return 0
}
