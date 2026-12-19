package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// The Dart stack pointer as a stack of values (F-030).
//
// stackEntry is one pushed value. val carries both the AST expression and its
// ValType provenance (ClassID, VMKind, IsBool, IsClassID), so pushing and
// popping a register preserves every type proof automatically without side maps.
type stackEntry struct {
	val    ir.Expr // pushed value's typed AST expression
	reg    string  // canonical register it was pushed from, "" for a non-register
	bytes  int64
	line   string // exact rendered push(...) statement for dropEmittedLine
	opaque bool
	saved  map[int64]stackEntry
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

type stackOp struct {
	kind  stackOpKind
	regs  []string
	bytes int64
	off   int64
}

func classifyStackOp(fir *FuncIR, src string) stackOp {
	if fir.StackReg == "" || src == "" {
		return stackOp{}
	}
	sp := fir.StackReg
	// Fast path: 95%+ of instructions neither touch StackReg nor are push/pop/leave.
	// Only skip when src is already trimmed lowercase and lacks sp/push/pop/leave.
	if src[0] != ' ' && src[0] != '\t' &&
		!strings.Contains(src, sp) &&
		!strings.HasPrefix(src, "push") &&
		!strings.HasPrefix(src, "pop") &&
		!strings.HasPrefix(src, "leave") {
		hasUpper := false
		for i := 0; i < len(src); i++ {
			if src[i] >= 'A' && src[i] <= 'Z' {
				hasUpper = true
				break
			}
		}
		if !hasUpper {
			return stackOp{}
		}
	}
	mn, ops := splitOperands(strings.ToLower(src))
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

func isFrameLinkPair(a, b string) bool {
	return (a == "x29" || a == "fp" || a == sdk.ARM64FrameRegStr) && (b == "x30" || b == "lr" || b == sdk.ARM64LinkRegStr)
}

func isNativeStackOperand(tok string) bool {
	op := parseOperand(tok)
	return op.isMem && (op.memBase == "sp" || op.memBase == "csp")
}

func isFrameLinkReg(fir *FuncIR, reg string) bool {
	c := canonReg(reg)
	return c == canonReg(fir.FrameReg) || (fir.LinkReg != "" && c == canonReg(fir.LinkReg))
}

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
				}
				e.line = fmt.Sprintf("push(%s);", ir.Render(e.val))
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
				prevLastFpu := s.LastReturnIsFpu
				s.setReg(r, e.val)
				s.LastReturnIsFpu = prevLastFpu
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
				prevLastFpu := s.LastReturnIsFpu
				s.setReg(op.regs[0], e.val)
				s.LastReturnIsFpu = prevLastFpu
				return "", false, true
			}
		}
	}
	return "", false, false
}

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

func (s *LiftState) dropStack(n int64) {
	for n > 0 && len(s.Pushed) > 0 {
		top := &s.Pushed[len(s.Pushed)-1]
		if top.bytes <= n {
			n -= top.bytes
			s.Pushed = s.Pushed[:len(s.Pushed)-1]
			continue
		}
		top.bytes -= n
		top.opaque = true
		top.val = nil
		top.line = ""
		top.saved = nil
		return
	}
}
