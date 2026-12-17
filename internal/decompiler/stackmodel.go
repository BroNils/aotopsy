package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/sdk"
)

// The Dart stack pointer as a stack of values (F-030).
//
// Values are pushed for three different reasons, and the code that pushes them
// is the same instruction in every case:
//
//   - arguments of a call (PushArgument, <= 2.19.0), dropped after the call by
//     `add SP, SP, #8*argc` -- the call consumes them (takePushedArgs);
//   - a register saved around a slow-path stub call (SaveLiveRegisters /
//     PushRegisters around the stub, e.g. BoxAllocationSlowPath) and popped
//     back into the same register;
//   - a scratch register spilled by the parallel-move resolver
//     (ParallelMoveResolver::SpillScratch = `pushq reg` / RestoreScratch =
//     `popq reg`, flow_graph_compiler_x64.cc; arm64 Push/Pop,
//     flow_graph_compiler_arm64.cc) and restored after the move.
//
// Treating every pop as an unknown value printed the saved register as
// `push(stack_p8)` / `SP - 304`; treating every push as an argument printed
// saves as arguments. A pop takes the value the matching push recorded, so a
// save/restore is the identity and the `push(...)` statement goes away; only
// pushes that are never popped remain, which are exactly the arguments.
//
// Encodings (assembler_arm64.h Push/Pop/PushPair/PopPair/PushQuad/PopQuad,
// 3.9.2): `str r, [SP, #-8]!`, `ldr r, [SP], #8`, `stp lo, hi, [SP, #-16]!`
// (lo at the lower address, i.e. pushed last), `ldp lo, hi, [SP], #16`,
// `str q, [SP, #-16]!`. x64: push/pop, `add/sub rsp, n`.

// stackEntry is one pushed value. opaque entries are space reserved without a
// known value (`sub SP, #n`) or what is left of one after a partial drop;
// saved holds the registers stored into a reservation by x64 PushRegisters
// (`movups [rsp+off], xmm`), by offset.
type stackEntry struct {
	val      string // the pushed value's expression
	reg      string // canonical register it was pushed from, "" for a non-register
	bytes    int64
	line     string // the statement rendered for the push, "" when none
	opaque   bool
	regClass int
	vmObj    vmObjKind
	isBool   bool
	saved    map[int64]stackEntry
}

type stackOpKind int

const (
	stackNone stackOpKind = iota
	stackPush
	stackPop
	stackDrop    // add SP, n: release n bytes
	stackReserve // sub SP, n: n bytes of no known value
	stackReset   // SP := FP (LeaveFrame): nothing below the frame is known
	stackSave    // x64 PushRegisters: movups [SP+off], xmm into the reservation
	stackRestore // x64 PopRegisters: movups xmm, [SP+off]
)

// stackOp is an instruction's effect on the Dart stack pointer. For a push,
// regs are in push order (the first one ends deepest); for a pop, in pop
// order (the first one is the top). bytes is per register for push/pop and
// the total for drop/reserve; off is the SP-relative offset of a save/restore.
type stackOp struct {
	kind  stackOpKind
	regs  []string
	bytes int64
	off   int64
}

// classifyStackOp decodes the stack-pointer effect of one instruction.
func classifyStackOp(fir *FuncIR, src string) stackOp {
	if fir.StackReg == "" {
		return stackOp{}
	}
	mn, ops := splitOperands(strings.ToLower(src))
	sp := fir.StackReg
	trim := func(i int) string { return strings.TrimSpace(ops[i]) }
	switch mn {
	case "str", "stur":
		if len(ops) == 2 {
			if n, ok := preIndexPush(sp, trim(1)); ok {
				return stackOp{kind: stackPush, regs: []string{trim(0)}, bytes: n}
			}
		}
	case "stp":
		if len(ops) == 3 {
			if n, ok := preIndexPush(sp, trim(2)); ok && n%2 == 0 {
				// lo is stored at the new SP, hi above it: hi is the deeper one.
				return stackOp{kind: stackPush, regs: []string{trim(1), trim(0)}, bytes: n / 2}
			}
		}
	case "ldr":
		if len(ops) == 3 && trim(1) == "["+sp+"]" {
			if n, ok := parseImm(trim(2)); ok && n > 0 {
				return stackOp{kind: stackPop, regs: []string{trim(0)}, bytes: n}
			}
		}
	case "ldp":
		if len(ops) == 4 && trim(2) == "["+sp+"]" {
			if n, ok := parseImm(trim(3)); ok && n > 0 && n%2 == 0 {
				return stackOp{kind: stackPop, regs: []string{trim(0), trim(1)}, bytes: n / 2}
			}
		}
	case "push":
		if len(ops) == 1 {
			return stackOp{kind: stackPush, regs: []string{trim(0)}, bytes: 8}
		}
	case "pop":
		if len(ops) == 1 {
			return stackOp{kind: stackPop, regs: []string{trim(0)}, bytes: 8}
		}
	case "add", "sub":
		var n int64
		var ok bool
		switch {
		case len(ops) == 3 && trim(0) == sp && trim(1) == sp:
			n, ok = parseImm(trim(2))
		case len(ops) == 2 && trim(0) == sp:
			n, ok = parseImm(trim(1))
		}
		if !ok || n <= 0 {
			return stackOp{}
		}
		if mn == "add" {
			return stackOp{kind: stackDrop, bytes: n}
		}
		return stackOp{kind: stackReserve, bytes: n}
	case "mov":
		if len(ops) == 2 && trim(0) == sp && trim(1) == fir.FrameReg {
			return stackOp{kind: stackReset}
		}
	case "leave":
		return stackOp{kind: stackReset}
	case "movups":
		// Assembler::PushRegisters / PopRegisters (assembler_x64.cc) move XMM
		// registers to and from the space they reserved with
		// AddImmediate(RSP, -n*16), by movups; nothing else in compiled Dart
		// code moves a full XMM register through [RSP].
		if len(ops) == 2 {
			if m := parseOperand(trim(0)); m.isMem && strings.ToLower(m.memBase) == sp {
				return stackOp{kind: stackSave, regs: []string{trim(1)}, bytes: 16, off: m.memDisp}
			}
			if m := parseOperand(trim(1)); m.isMem && strings.ToLower(m.memBase) == sp {
				return stackOp{kind: stackRestore, regs: []string{trim(0)}, bytes: 16, off: m.memDisp}
			}
		}
	}
	return stackOp{}
}

// preIndexPush reports `[SP, #-n]!` and n.
func preIndexPush(sp, mem string) (int64, bool) {
	if !strings.HasSuffix(mem, "!") {
		return 0, false
	}
	op := parseOperand(mem)
	if !op.isMem || !op.hasDisp || op.memDisp >= 0 || strings.ToLower(op.memBase) != sp {
		return 0, false
	}
	return -op.memDisp, true
}

// isFrameLinkPair reports an ARM64 FP, LR register pair (EnterFrame's
// `stp fp, lr`).
func isFrameLinkPair(a, b string) bool {
	return (a == "x29" || a == "fp" || a == sdk.ARM64FrameRegStr) && (b == "x30" || b == "lr" || b == sdk.ARM64LinkRegStr)
}

// isNativeStackOperand reports a memory operand based on the native (C)
// stack pointer rather than the Dart one.
func isNativeStackOperand(tok string) bool {
	op := parseOperand(tok)
	return op.isMem && (op.memBase == "sp" || op.memBase == "csp")
}

// isFrameLinkReg reports the registers EnterFrame saves and LeaveFrame
// restores: they are not values of the function.
func isFrameLinkReg(fir *FuncIR, reg string) bool {
	c := canonReg(reg)
	return c == canonReg(fir.FrameReg) || (fir.LinkReg != "" && c == canonReg(fir.LinkReg))
}

// applyStackOp updates s for a push, pop or stack-pointer adjustment. handled
// is true for pushes and pops, which have no other effect worth lifting; an
// adjustment still goes through the ordinary arithmetic (it renders slots).
func applyStackOp(fir *FuncIR, s *LiftState, ins Instr) (line string, hasLine, handled bool) {
	op := classifyStackOp(fir, ins.Src)
	switch op.kind {
	case stackPush:
		var lines []string
		for _, r := range op.regs {
			e := stackEntry{bytes: op.bytes}
			if !isFrameLinkReg(fir, r) {
				e.val = operandExpr(fir, s, r)
				if isRegisterToken(r) {
					e.reg = canonReg(r)
					e.regClass = s.RegClass[e.reg]
					e.vmObj = s.VMObj[e.reg]
					e.isBool = s.BoolRegs[e.reg]
				}
				e.line = fmt.Sprintf("push(%s);", e.val)
				lines = append(lines, e.line)
			} else {
				e.opaque = true
			}
			s.Pushed = append(s.Pushed, e)
		}
		return strings.Join(lines, "\n"), len(lines) > 0, true
	case stackPop:
		for _, r := range op.regs {
			e, ok := s.popEntry(op.bytes)
			switch {
			case isFrameLinkReg(fir, r):
			case ok && !e.opaque:
				s.setReg(r, e.val)
				cr := canonReg(r)
				if _, bound := s.Regs[cr]; bound {
					if e.regClass > 0 {
						s.RegClass[cr] = e.regClass
					}
					if e.vmObj != vmObjNone {
						s.setVMObj(cr, e.vmObj)
					}
					if e.isBool {
						s.setBoolReg(cr)
					}
				}
				if e.line != "" {
					s.Restored = append(s.Restored, e.line)
				}
			default:
				s.clobberReg(r)
			}
		}
		return "", false, true
	case stackDrop:
		s.dropStack(op.bytes)
	case stackReserve:
		s.Pushed = append(s.Pushed, stackEntry{bytes: op.bytes, opaque: true, saved: map[int64]stackEntry{}})
	case stackReset:
		s.Pushed = nil
	case stackSave:
		if top := s.topReservation(op.off); top != nil {
			r := op.regs[0]
			top.saved[op.off] = stackEntry{val: operandExpr(fir, s, r), reg: canonReg(r), bytes: op.bytes}
			return "", false, true
		}
	case stackRestore:
		if top := s.topReservation(op.off); top != nil {
			if e, ok := top.saved[op.off]; ok {
				s.setReg(op.regs[0], e.val)
				return "", false, true
			}
		}
	}
	return "", false, false
}

// topReservation returns the top entry when it is space reserved by `sub SP`
// that a 16-byte save at off fits in.
func (s *LiftState) topReservation(off int64) *stackEntry {
	if len(s.Pushed) == 0 {
		return nil
	}
	top := &s.Pushed[len(s.Pushed)-1]
	if top.saved == nil || off < 0 || off+16 > top.bytes {
		return nil
	}
	return top
}

// cloneStack copies a stack model, reservations' saves included.
func cloneStack(in []stackEntry) []stackEntry {
	out := append([]stackEntry(nil), in...)
	for i := range out {
		if out[i].saved != nil {
			m := make(map[int64]stackEntry, len(out[i].saved))
			for k, v := range out[i].saved {
				m[k] = v
			}
			out[i].saved = m
		}
	}
	return out
}

// popEntry removes the top entry when it is exactly n bytes wide.
func (s *LiftState) popEntry(n int64) (stackEntry, bool) {
	if len(s.Pushed) == 0 {
		return stackEntry{}, false
	}
	top := s.Pushed[len(s.Pushed)-1]
	if top.bytes != n {
		s.dropStack(n)
		return stackEntry{}, false
	}
	s.Pushed = s.Pushed[:len(s.Pushed)-1]
	return top, true
}

// dropStack releases n bytes from the top.
func (s *LiftState) dropStack(n int64) {
	for n > 0 && len(s.Pushed) > 0 {
		top := &s.Pushed[len(s.Pushed)-1]
		if top.bytes > n {
			top.bytes -= n
			top.opaque = true
			return
		}
		n -= top.bytes
		s.Pushed = s.Pushed[:len(s.Pushed)-1]
	}
}
