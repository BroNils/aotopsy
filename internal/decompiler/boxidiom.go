package decompiler

import "strings"

// Smi-or-Mint slow paths.
//
// Boxing and unboxing an int64 are compiled as a triangle: the fast path
// handles a Smi and branches straight to the continuation J, and the slow path
// S handles a Mint and falls into J. Both leave the same Dart int in the same
// register, so S is machinery, not source:
//
//	BoxInt64Instr::EmitNativeCode (il_arm64.cc / il_x64.cc, 3.9.2 Read):
//	  out = SmiTag(in)                 adds / sbfiz+cmp (arm64), add / lea+range (x64)
//	  b(&done, NO_OVERFLOW | EQ | BELOW)
//	  out = <AllocateMint stub>        the shared slow-path stub in AOT
//	  StoreToOffset(in, out, Mint::value_offset() - kHeapObjectTag)
//	done:
//
//	Assembler::LoadInt64FromBoxOrSmi (assembler_x64.cc; il_arm64.cc inline):
//	  result = SmiUntag(value)
//	  j(NOT_CARRY | Smi, &done)
//	  result = [value + Mint::value_offset() - kHeapObjectTag]
//	done:
//
// Mint::value_offset() is 8 on every 64-bit target, so the field is at +7 from
// the tagged pointer. The walk follows the fast path like an elided
// stack-overflow check, and S takes no part in join-variable placement: a join
// of "the Smi" and "the same value as a Mint" is not a choice between values.
//
// Matching is on instructions, never on rendered text: S has A as its only
// predecessor and J as its only successor, A branches to exactly S and J, and
// S's code is exactly the Mint allocation and value store, or exactly the Mint
// value load, around nothing but the frame the stub call may need when the
// function has none (EnterDartFrame/LeaveDartFrame, BoxInt64Instr).

const mintValueFieldDisp = 7 // Mint::value_offset() (8) - kHeapObjectTag (1)

// smiMintSlowPaths returns, per branching block A, the slow-path block S of its
// Smi-or-Mint triangle.
func (e *emitter) smiMintSlowPaths() map[int]int {
	out := map[int]int{}
	n := len(e.fir.Blocks)
	for a := range e.fir.Blocks {
		blk := &e.fir.Blocks[a]
		if len(blk.Instrs) == 0 || blk.Instrs[len(blk.Instrs)-1].Op != OpBranch || len(blk.Succs) != 2 {
			continue
		}
		s0, s1 := blk.Succs[0].BlockID, blk.Succs[1].BlockID
		for _, pair := range [][2]int{{s0, s1}, {s1, s0}} {
			s, j := pair[0], pair[1]
			if s < 0 || s >= n || j < 0 || j >= n || s == j {
				continue
			}
			sb := &e.fir.Blocks[s]
			if len(sb.Preds) != 1 || sb.Preds[0] != a || len(sb.Succs) != 1 || sb.Succs[0].BlockID != j {
				continue
			}
			if e.isMintBoxSlowPath(sb) || isMintUnboxSlowPath(e.fir, blk, sb) {
				out[a] = s
				break
			}
		}
	}
	return out
}

// isSmiMintSlowPath reports whether block s is the slow path of a Smi-or-Mint
// triangle. Its guard may be in a block emitted as a helper after the orphan
// scan, so the walk has not marked it elided yet.
func (e *emitter) isSmiMintSlowPath(s int) bool {
	for _, slow := range e.smiMintSlow {
		if slow == s {
			return true
		}
	}
	return false
}

// slowPathCode returns S's instructions without the frame set-up and tear-down
// around a stub call and without its closing jump.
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

// isMintBoxSlowPath: a call to an AllocateMint stub, then the value stored at
// +7 of the stub's result.
func (e *emitter) isMintBoxSlowPath(sb *Block) bool {
	code := slowPathCode(e.fir, sb)
	if len(code) != 2 || code[0].Op != OpCall || code[1].Op != OpOther {
		return false
	}
	name := e.slowPathCalleeName(code[0], nil)
	if !strings.Contains(strings.ToLower(strings.ReplaceAll(name, "_", "")), "allocatemint") {
		return false
	}
	mn, ops := splitOperands(strings.ToLower(code[1].Src))
	if len(ops) != 2 {
		return false
	}
	memTok, valTok := ops[1], ops[0] // arm64 str/stur value, [mem]
	if mn == "mov" {
		memTok, valTok = ops[0], ops[1] // x64 mov [mem], value
	} else if mn != "str" && mn != "stur" {
		return false
	}
	mem, val := parseOperand(memTok), parseOperand(valTok)
	return mem.isMem && !val.isMem && mem.hasDisp && mem.memDisp == mintValueFieldDisp &&
		canonReg(mem.memBase) == canonReg(e.fir.ReturnReg)
}

// isMintUnboxSlowPath: one load of a register from +7 of a Mint, behind the
// Smi test of LoadInt64FromBoxOrSmi: on arm64 a TBZ/TBNZ of bit 0 of the very
// object loaded from; on x64 the carry of the `sar r, 1` that untagged into the
// register the load rewrites (non-compressed SmiUntag(result, value), and the
// compressed SmiUntagAndSignExtend).
func isMintUnboxSlowPath(fir *FuncIR, a, sb *Block) bool {
	code := slowPathCode(fir, sb)
	if len(code) != 1 || code[0].Op != OpOther {
		return false
	}
	mn, ops := splitOperands(strings.ToLower(code[0].Src))
	switch mn {
	case "ldr", "ldur", "mov", "movsxd", "movsxw":
	default:
		return false
	}
	if len(ops) != 2 {
		return false
	}
	dst, mem := parseOperand(ops[0]), parseOperand(ops[1])
	if dst.isMem || !isRegisterToken(dst.raw) || !mem.isMem || !mem.hasDisp {
		return false
	}
	// Tagged pointer + 7, or -- non-compressed x64, where SmiUntag(value) has
	// already halved the register -- Address(value, TIMES_2,
	// Mint::value_offset()) (il_x64.cc @2.12.0), printed `[2*r+0x8]`.
	base := strings.ReplaceAll(mem.memBase, " ", "")
	untaggedForm := mem.memDisp == mintValueFieldDisp+1 && (base == "2*"+dst.raw || base == dst.raw+"*2")
	if mem.memDisp != mintValueFieldDisp && !untaggedForm {
		return false
	}
	br := a.Instrs[len(a.Instrs)-1]
	if br.CondKind == "bittest0" || br.CondKind == "bittest1" {
		return br.CondBit == 0 && canonReg(br.CondReg) == canonReg(mem.memBase)
	}
	if len(a.Instrs) < 2 {
		return false
	}
	jmn, _ := splitOperands(strings.ToLower(br.Src))
	switch jmn {
	case "jae", "jnb", "jnc", "jb", "jc", "jnae":
	default:
		return false
	}
	smn, sops := splitOperands(strings.ToLower(a.Instrs[len(a.Instrs)-2].Src))
	if smn != "sar" || len(sops) != 2 {
		return false
	}
	amount, ok := parseImm(strings.TrimSpace(sops[1]))
	return ok && amount == 1 && canonReg(strings.TrimSpace(sops[0])) == canonReg(dst.raw)
}
