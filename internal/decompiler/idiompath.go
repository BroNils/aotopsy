package decompiler

import (
	"strings"

	"aotopsy/internal/decompiler/ir"
)

// Compiler-generated paths the walk does not print.
//
// Several operations compile to a branch that is not a choice in the source:
// both arms leave the same Dart value, or the other arm is a check the
// operator itself implies.
//
//   - Smi/Mint boxing and unboxing, LoadClassIdMayBeSmi (smislow.go);
//   - Dart's Euclidean `%` fix-up, x64's 32-bit division fast path, its
//     division by -1 and the division-by-zero throw (divpaths.go).
//
// For a branch block A, an idiomPath names the successor the walk continues
// into (fast) and the blocks that are machinery (skip): they are never
// emitted and their edges are not definitions at any join, like unreachable
// blocks. When the fast path does not already hold the value, reg is bound to
// it at the end of A (idiomValue).
//
// Matching is on instructions, never on rendered text.
type idiomPath struct {
	fast int
	skip []int
	reg  string
	// copyFrom binds reg to the live value of another register at the end of A
	// (used by BoxInt64Instr and LoadInt64FromBoxOrSmi so the Dart int value
	// replaces its Smi-tagged / Smi-untagged machine representation).
	copyFrom string
	// unwrapSmiUntag unwraps a leading `>> 1` / `.toSigned(32) >> 1` from reg's
	// value at the end of A (in-place LoadInt64FromBoxOrSmi where src == dst).
	unwrapSmiUntag bool
	// mod is the Euclidean fix-up (euclidPath): reg holds the truncating
	// remainder at the end of A and `x % d` after the path.
	mod *euclidFixup
}

// idiomPaths returns, per branching block A, its idiom path. Division
// structure is matched first: the Euclidean fix-up reads its remainder
// through the 32-bit fast path that one skips.
func (e *emitter) idiomPaths() map[int]idiomPath {
	out := map[int]idiomPath{}
	skipped := map[int]bool{}
	add := func(a int, p idiomPath) {
		out[a] = p
		for _, s := range p.skip {
			skipped[s] = true
		}
	}
	for _, match := range []func(fir *FuncIR, a int) (idiomPath, bool){x64DivisionFastPath, x64DivisionByMinusOne, divisionByZeroCheck} {
		for a := range e.fir.Blocks {
			if _, done := out[a]; done || !endsInTwoWayBranch(&e.fir.Blocks[a]) {
				continue
			}
			if p, ok := match(e.fir, a); ok {
				add(a, p)
			}
		}
	}
	e.matchImplicitErrorChecks(out, skipped)
	for a := range e.fir.Blocks {
		if _, done := out[a]; done || !endsInTwoWayBranch(&e.fir.Blocks[a]) {
			continue
		}
		if p, ok := e.smiTriangle(a); ok {
			add(a, p)
		} else if p, ok := e.inlineAllocDiamond(a); ok {
			add(a, p)
		} else if p, ok := e.writeBarrierTriangle(a); ok {
			add(a, p)
		} else if p, ok := euclidPath(e.fir, e.pool, a, skipped); ok {
			add(a, p)
		}
	}
	return out
}

func endsInTwoWayBranch(blk *Block) bool {
	return len(blk.Instrs) > 0 && blk.Instrs[len(blk.Instrs)-1].Op == OpBranch && len(blk.Succs) == 2
}

// idiomSkipSet is the union of every idiom path's skipped blocks.
func idiomSkipSet(paths map[int]idiomPath) map[int]bool {
	out := map[int]bool{}
	for _, p := range paths {
		for _, s := range p.skip {
			out[s] = true
		}
	}
	return out
}

// idiomValue returns the value p.reg holds after the path, lifted on the
// state at the end of A.
func idiomValue(fir *FuncIR, s *LiftState, p idiomPath) ir.Expr {
	if p.mod != nil {
		return p.mod.value(fir, s, p.reg)
	}
	if p.copyFrom != "" {
		return s.lookupRegExpr(p.copyFrom)
	}
	if p.unwrapSmiUntag {
		return unwrapSmiUntagExpr(s.lookupRegExpr(p.reg))
	}
	c := s.Clone()
	c.spillSeq = nil
	for _, ins := range slowPathCode(fir, &fir.Blocks[p.skip[0]]) {
		ApplyOther(fir, c, ins)
	}
	return c.lookupRegExpr(p.reg)
}

func unwrapSmiUntagExpr(e ir.Expr) ir.Expr {
	b, ok := e.(*ir.Binary)
	if !ok || b.Op != ir.BinShr {
		return e
	}
	amt, okA := ir.IntValOf(b.R)
	if !okA || amt != 1 {
		return e
	}
	inner := b.L
	if u, okU := inner.(*ir.Unary); okU && u.Op == ir.UnToSigned && u.Bits == 32 {
		return u.X
	}
	return inner
}

// branchTargets returns A's taken and fall-through successors.
func branchTargets(a *Block) (taken, fall int) {
	taken, fall = -1, -1
	for _, s := range a.Succs {
		switch s.Cond {
		case "T":
			taken = s.BlockID
		case "F":
			fall = s.BlockID
		}
	}
	return taken, fall
}

// onlyPred reports whether b's only predecessor is p.
func onlyPred(b *Block, p int) bool { return len(b.Preds) == 1 && b.Preds[0] == p }

// onlySucc returns b's single successor.
func onlySucc(b *Block) (int, bool) {
	if len(b.Succs) != 1 {
		return -1, false
	}
	return b.Succs[0].BlockID, true
}

// slowPathCode returns a block's instructions without the frame set-up and
// tear-down around a stub call and without its closing jump.
func slowPathCode(fir *FuncIR, sb *Block) []Instr {
	var code []Instr
	for _, ins := range sb.Instrs {
		if ins.Op == OpJump || isFrameBookkeeping(fir, ins) {
			continue
		}
		code = append(code, ins)
	}
	return code
}

// isFrameBookkeeping reports EnterDartFrame / LeaveDartFrame instructions:
// saving or restoring FP/LR (push rbp / pop rbp on x64) and moving the stack
// pointer to or from the frame pointer.
func isFrameBookkeeping(fir *FuncIR, ins Instr) bool {
	mn, ops := splitOperands(strings.ToLower(ins.Src))
	switch mn {
	case "stp", "ldp":
		return len(ops) >= 2 && strings.TrimSpace(ops[0]) == canonReg(fir.FrameReg) && strings.TrimSpace(ops[1]) == canonReg(fir.LinkReg)
	case "push", "pop":
		return len(ops) == 1 && strings.TrimSpace(ops[0]) == fir.FrameReg
	case "mov":
		if len(ops) != 2 {
			return false
		}
		a, b := strings.TrimSpace(ops[0]), strings.TrimSpace(ops[1])
		return (a == fir.FrameReg && b == fir.StackReg) || (a == fir.StackReg && b == fir.FrameReg)
	}
	return false
}

// instrText is one instruction's mnemonic and trimmed operands.
func instrText(ins Instr) (string, []string) {
	mn, ops := splitOperands(strings.ToLower(ins.Src))
	for i := range ops {
		ops[i] = strings.TrimSpace(ops[i])
	}
	return mn, ops
}

// isInstr reports an instruction with exactly this mnemonic and operands.
func isInstr(ins Instr, mn string, ops ...string) bool {
	gm, gops := instrText(ins)
	if gm != mn || len(gops) != len(ops) {
		return false
	}
	for i := range ops {
		if gops[i] != ops[i] {
			return false
		}
	}
	return true
}
