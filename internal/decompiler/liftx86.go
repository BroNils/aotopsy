package decompiler

import (
	"aotopsy/internal/arch/x86"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
)

// x86_64 Dart AOT reserved-register roles are now defined in internal/sdk,
// verified against runtime/vm/constants_x64.h @3.12.2.

// DecodeX86Range decodes every instruction in the ENTIRE given byte range
// starting at baseVA, stopping only at a decode error or end of data --
// matching internal/disasm.Disassemble's ARM64 convention exactly.
//
// This function used to stop at the first RET, on the mistaken
// assumption that RET always means "end of function." That is wrong for
// any function with more than one return statement (e.g. an early-return
// guard clause followed by more logic, like MathTools.factorial's `if (n
// <= 1) return 1;` early exit followed by the real recursive-multiply
// case) -- confirmed as a real bug by testing this decompiler against a
// from-scratch-compiled sample app and comparing the pseudocode against
// the known Dart source: the early-RET-stop caused everything after the
// first return to be silently missing, making the recursive call/branch
// resolve as "unresolved branch target" even though the bytes were right
// there in the CodeRange the caller already sized correctly.
func DecodeX86Range(data []byte, baseVA uint64) ([]x86.Decoded, error) {
	var out []x86.Decoded
	var decodeErr error
	x86.Walk(data, baseVA, func(d x86.Decoded) bool {
		if d.Bad {
			decodeErr = fmt.Errorf("x86 decode failed at 0x%x inside declared CodeRange", d.VA)
			return false
		}
		out = append(out, d)
		return true
	})
	return out, decodeErr
}

// BuildX86IR lifts a decoded x86_64 instruction range into FuncIR, using
// the same leader/partition/successor algorithm as
// internal/disasm.BuildCFG (kept as a local, simpler implementation since
// x86 instructions are variable-length and carry structured Args, unlike
// ARM64's fixed 4-byte raw-encoding approach).
func BuildX86IR(name, dartVersion string, compressedPointers bool, insts []x86.Decoded, cc sdk.RegisterCallingConvention) *FuncIR {
	if len(insts) == 0 {
		fir := newFuncIR(name, 0)
		fir.DartVersion = dartVersion
		return fir
	}
	fir := newFuncIR(name, insts[0].VA)
	fir.DartVersion = dartVersion
	fir.CompressedPointers = compressedPointers
	fir.SmiStoreReg, _ = sdk.SmiConstantStoreReg(dartVersion, sdk.ArchX86)
	fir.ArgRegs = append([]string(nil), cc.GPRNames...)
	if callCC, ok := sdk.DartRegisterCallingConvention(dartVersion, false); ok {
		fir.CallArgRegs = callCC.GPRNames
	}
	fir.FrameReg = sdk.X86FrameRegStr
	fir.ReturnReg = sdk.X86ReturnRegStr
	fir.SecondReturnReg, _ = sdk.PairReturnSecondReg(dartVersion, sdk.ArchX86)
	fir.PoolReg = sdk.X86PoolRegStr
	// PP is tagged on x86_64, so FieldAddress has already subtracted the
	// heap-object tag and the displacement is 16+8*index-1.
	fir.PoolIndexOf = disasm.X64PoolIndex
	fir.ThreadReg = sdk.X86ThreadRegStr
	fir.StackReg = sdk.X86StackRegStr
	fir.CodeReg = sdk.X86CodeRegStr
	fir.ArgsDescReg = sdk.X86ArgsDescStr
	fir.ICDataReg = sdk.X86ICDataStr
	fir.RuntimeEntryReg = sdk.X86RuntimeEntryStr
	fir.RuntimeArgcReg = sdk.X86RuntimeArgcStr
	fir.FpuArgRegs = append([]string(nil), cc.FPUName...)
	fir.FpuReturnReg = sdk.X86FpuReturnRegStr
	fir.TypeTestABIRegs = sdk.TypeTestRegNames(dartVersion, false)
	fir.SubtypeTestCacheReg, fir.SubtypeTestCacheResultReg, _ = sdk.SubtypeTestCacheRegs(dartVersion, false)
	fir.FirstFramedParamOff, fir.HasFramedParamOff = sdk.FirstFramedParamByteOffset(dartVersion, sdk.ArchX86)
	fir.FirstFramelessParamOff, fir.HasFramelessParamOff = sdk.FirstFramelessParamByteOffset(dartVersion, sdk.ArchX86)

	addrToIdx := make(map[uint64]int, len(insts))
	for i, in := range insts {
		addrToIdx[in.VA] = i
	}

	leaders := map[int]bool{0: true}
	kind := make([]branchKind, len(insts)) // classification per instruction
	target := make([]uint64, len(insts))
	hasTarget := make([]bool, len(insts))

	for i, in := range insts {
		k, tgt, ok := classifyX86Branch(in)
		kind[i] = k
		if ok {
			target[i] = tgt
			hasTarget[i] = true
		}
		if k == branchNone {
			continue
		}
		if i+1 < len(insts) {
			leaders[i+1] = true
		}
		if ok {
			if idx, exists := addrToIdx[tgt]; exists {
				leaders[idx] = true
			}
		}
	}

	sorted := make([]int, 0, len(leaders))
	for idx := range leaders {
		sorted = append(sorted, idx)
	}
	sort.Ints(sorted)

	leaderToBlock := make(map[int]int, len(sorted))
	blocks := make([]Block, len(sorted))
	for i, start := range sorted {
		end := len(insts)
		if i+1 < len(sorted) {
			end = sorted[i+1]
		}
		blocks[i] = Block{ID: i, StartVA: insts[start].VA}
		for j := start; j < end; j++ {
			var prev *x86.Decoded
			if j > start {
				prev = &insts[j-1]
			}
			blocks[i].Instrs = append(blocks[i].Instrs, liftX86Instr(insts[j], kind[j], target[j], hasTarget[j], prev))
		}
		leaderToBlock[start] = i
	}

	for i, start := range sorted {
		end := len(insts)
		if i+1 < len(sorted) {
			end = sorted[i+1]
		}
		if end <= start {
			continue
		}
		lastIdx := end - 1
		k := kind[lastIdx]
		switch k {
		case branchNone:
			if nb, ok := leaderToBlock[end]; ok {
				blocks[i].Succs = append(blocks[i].Succs, Succ{BlockID: nb})
			}
		case branchRet:
			blocks[i].IsTerm = true
		case branchJmpDirect:
			if hasTarget[lastIdx] {
				if idx, ok := addrToIdx[target[lastIdx]]; ok {
					if bid, ok := leaderToBlock[idx]; ok {
						blocks[i].Succs = append(blocks[i].Succs, Succ{BlockID: bid})
						break
					}
				}
			}
			blocks[i].IsTerm = true
		case branchJmpIndirect, branchTrap:
			blocks[i].IsTerm = true
		case branchCond:
			if hasTarget[lastIdx] {
				if idx, ok := addrToIdx[target[lastIdx]]; ok {
					if bid, ok := leaderToBlock[idx]; ok {
						blocks[i].Succs = append(blocks[i].Succs, Succ{BlockID: bid, Cond: "T"})
					}
				}
			}
			if nb, ok := leaderToBlock[end]; ok {
				blocks[i].Succs = append(blocks[i].Succs, Succ{BlockID: nb, Cond: "F"})
			}
		}
	}

	for _, b := range blocks {
		fir.addBlock(b)
	}
	return fir
}

type branchKind int

const (
	branchNone branchKind = iota
	branchRet
	branchJmpDirect
	branchJmpIndirect
	branchCond
	// branchTrap ends the block with no successor: `int3` after a call that
	// does not return (a throw), or undecodable bytes. The same barrier the
	// disassembler's CFG uses (x86.IsSemanticBarrier); arm64's is BRK.
	branchTrap
)

func classifyX86Branch(in x86.Decoded) (branchKind, uint64, bool) {
	op := in.Inst.Op
	if in.Bad || x86.IsSemanticBarrier(in.Inst) {
		return branchTrap, 0, false
	}
	if op == x86asm.RET {
		return branchRet, 0, false
	}
	if x86.IsCondJump(op) {
		if tgt, ok := x86.RelTarget(in.Inst, in.VA, in.Len); ok {
			return branchCond, tgt, true
		}
		return branchCond, 0, false
	}
	if op == x86asm.JMP {
		if tgt, ok := x86.RelTarget(in.Inst, in.VA, in.Len); ok {
			return branchJmpDirect, tgt, true
		}
		return branchJmpIndirect, 0, false
	}
	return branchNone, 0, false
}

// x86JccCondCode normalizes a Jcc opcode to the shared condition code
// (cond.go); JCXZ/JECXZ/JRCXZ test a register, not the flags, and have none.
func x86JccCondCode(op x86asm.Op) string {
	name := strings.ToLower(op.String())
	if !strings.HasPrefix(name, "j") || strings.HasSuffix(name, "cxz") {
		return ""
	}
	return x86CondCodeFromSuffix(name[1:])
}

func liftX86Instr(in x86.Decoded, k branchKind, tgt uint64, hasTgt bool, prev *x86.Decoded) Instr {
	src := strings.ToLower(x86.InstText(in.Inst))
	// The operand text of MOVZX/MOVSX does not carry the source width
	// (`movzx eax, [rdi+0x1]` is both the byte and the halfword form), so the
	// width is folded into the mnemonic the way ARM64 spells LDRB/LDRH.
	if w := x86ExtendSourceWidth(in.Inst); w != "" {
		if mn, rest, ok := strings.Cut(src, " "); ok {
			src = mn + w + " " + rest
		}
	}
	ir := Instr{Addr: in.VA, Src: src, PoolIndex: -1}
	for _, arg := range in.Inst.Args {
		if _, isMem := arg.(x86asm.Mem); isMem {
			ir.MemBytes = in.Inst.MemBytes
			break
		}
	}
	for _, reg := range x86.DstRegsOfInst(in.Inst) {
		if name := sdk.X86RegName(reg); name != "" {
			ir.DefRegs = append(ir.DefRegs, name)
		}
	}

	switch {
	case k == branchRet:
		ir.Op = OpReturn
	case in.Inst.Op == x86asm.CALL:
		ir.Op = OpCall
		if r, ok := x86.RelTarget(in.Inst, in.VA, in.Len); ok {
			ir.Target = fmt.Sprintf("0x%x", r)
		} else {
			ir.Target = x86IndirectTargetText(in)
		}
	case k == branchJmpDirect:
		ir.Op = OpJump
		ir.Target = fmt.Sprintf("0x%x", tgt)
	case k == branchJmpIndirect:
		ir.Op = OpJump
		ir.Target = x86IndirectTargetText(in)
	case k == branchCond:
		ir.Op = OpBranch
		ir.CondCode = x86JccCondCode(in.Inst.Op)
		if hasTgt {
			ir.Target = fmt.Sprintf("0x%x", tgt)
		}
		// Classify the condition based on what instruction set the
		// flags. x86 doesn't have separate branch instructions for
		// eqz/nez/bittest — it uses Jcc after CMP, TEST, or BT. The
		// condition kind depends on the flag-setting instruction,
		// not just the Jcc opcode.
		//
		// SDK reference (assembler_x64.h @3.9.2):
		//   btl/btq: BT instruction, sets CF to the tested bit.
		//   testq reg, 1<<N: TEST with power-of-two immediate, sets
		//     ZF to NOT(bit).
		//   testq reg, reg: self-test, sets ZF to (reg == 0).
		//
		// After BT:  JC = bit is 1 (bittest1), JNC = bit is 0 (bittest0)
		// After TEST reg, 1<<N:  JE = bit is 0 (bittest0), JNE = bit is 1 (bittest1)
		// After TEST reg, reg:  JE = reg == 0 (eqz), JNE = reg != 0 (nez)
		// After CMP:  JE/JNE/JL/etc = comparison (cmp)
		ir.CondKind = classifyX86Condition(in.Inst, prev)
		if ir.CondKind == "eqz" || ir.CondKind == "nez" {
			ir.CondReg = x86CondRegFromTest(prev)
		} else if ir.CondKind == "bittest0" || ir.CondKind == "bittest1" {
			ir.CondReg, ir.CondBit = x86CondRegBitFromTest(prev, in.Inst.Op)
		}
	case in.Inst.Op == x86asm.MOV && isX86PoolLoad(in):
		ir.Op = OpLoadPool
		ir.PoolIndex = x86PoolIndex(in)
		if len(in.Inst.Args) > 0 {
			if reg, ok := in.Inst.Args[0].(x86asm.Reg); ok {
				ir.Target = strings.ToLower(reg.String())
			}
		}
	}
	return ir
}

// x86ExtendSourceWidth returns "b" or "w" for a MOVZX/MOVSX whose source is
// 8 or 16 bits wide, "" for anything else.
func x86ExtendSourceWidth(inst x86asm.Inst) string {
	if inst.Op != x86asm.MOVZX && inst.Op != x86asm.MOVSX {
		return ""
	}
	if len(inst.Args) < 2 || inst.Args[1] == nil {
		return ""
	}
	bytes := 0
	switch a := inst.Args[1].(type) {
	case x86asm.Mem:
		bytes = inst.MemBytes
	case x86asm.Reg:
		if v, ok := gprView(strings.ToLower(a.String())); ok {
			bytes = int(v.width / 8)
		}
	}
	switch bytes {
	case 1:
		return "b"
	case 2:
		return "w"
	}
	return ""
}

// x86IndirectTargetText renders an indirect call/jump target operand as
// readable text (register name, or a "[base+disp]" memory description)
// for the emitter's call-intent resolution to inspect.
func x86IndirectTargetText(in x86.Decoded) string {
	for _, arg := range in.Inst.Args {
		if arg == nil {
			continue
		}
		if reg, ok := arg.(x86asm.Reg); ok {
			return strings.ToLower(reg.String())
		}
		if mem, ok := arg.(x86asm.Mem); ok {
			return strings.ToLower(mem.String())
		}
	}
	return ""
}

// isX86PoolLoad recognizes "mov reg, [r15+disp]" -- a load from the
// object pool register.
func isX86PoolLoad(in x86.Decoded) bool {
	for _, arg := range in.Inst.Args {
		mem, ok := arg.(x86asm.Mem)
		if !ok {
			continue
		}
		if _, static := x86.StaticBaseDisp(mem, sdk.X86PP); static {
			return true
		}
	}
	return false
}

// x86PoolIndex converts a static "[r15+disp]" displacement to a pool slot
// using disasm.X64PoolIndex, the SDK-derived tagged-PP arithmetic shared by all
// consumers. Indexed addressing is not a constant pool slot and is rejected.
func x86PoolIndex(in x86.Decoded) int {
	for _, arg := range in.Inst.Args {
		mem, ok := arg.(x86asm.Mem)
		if !ok {
			continue
		}
		if _, static := x86.StaticBaseDisp(mem, sdk.X86PP); !static {
			continue
		}
		idx, idxOK := disasm.X64PoolIndex(mem.Disp)
		if !idxOK {
			return -1
		}
		return idx
	}
	return -1
}

// classifyX86Condition determines the CondKind for a Jcc instruction
// based on what instruction set the flags. x86 doesn't have separate
// branch instructions for eqz/nez/bittest — it uses Jcc after CMP,
// TEST, or BT. The condition kind depends on the flag-setting
// instruction, not just the Jcc opcode.
//
// SDK reference (assembler_x64.h @3.9.2):
//
//	btl/btq: BT instruction, sets CF to the tested bit value.
//	testq reg, 1<<N: TEST with power-of-two immediate, sets ZF to
//	  NOT(bit).
//	testq reg, reg: self-test, sets ZF to (reg == 0).
//
// After BT:        JC = bit is 1 (bittest1), JNC = bit is 0 (bittest0)
// After TEST 1<<N: JE = bit is 0 (bittest0), JNE = bit is 1 (bittest1)
// After TEST reg:  JE = reg == 0 (eqz), JNE = reg != 0 (nez)
// After CMP:       JE/JNE/JL/etc = comparison (cmp)
//
// If we can't identify the flag-setting instruction (prev is nil or
// not CMP/TEST/BT), fall back to "cmp" — the emitter will use
// LastCmp if available, or print a placeholder if not.
func classifyX86Condition(jcc x86asm.Inst, prev *x86.Decoded) string {
	if prev == nil {
		return "cmp"
	}
	prevOp := prev.Inst.Op

	// BT instruction: sets CF to the tested bit.
	// JC (carry set) → bit is 1; JNC (carry clear) → bit is 0.
	if prevOp == x86asm.BT {
		switch jcc.Op {
		case x86asm.JB: // JC
			return "bittest1"
		case x86asm.JAE: // JNC
			return "bittest0"
		}
		return "cmp" // BT with other Jcc — unusual, fall back
	}

	// TEST instruction: sets ZF and SF based on AND result.
	if prevOp == x86asm.TEST && len(prev.Inst.Args) >= 2 {
		// TEST reg, reg (self-test): ZF = (reg == 0).
		// JE → eqz, JNE → nez.
		if isX86SelfTest(prev.Inst) {
			switch jcc.Op {
			case x86asm.JE:
				return "eqz"
			case x86asm.JNE:
				return "nez"
			}
		}

		// TEST reg, 1<<N (power-of-two immediate): ZF = NOT(bit N).
		// JE → bit is 0 (bittest0), JNE → bit is 1 (bittest1).
		if bit := x86TestPowerOfTwoBit(prev.Inst); bit >= 0 {
			switch jcc.Op {
			case x86asm.JE:
				return "bittest0"
			case x86asm.JNE:
				return "bittest1"
			}
		}
	}

	// Default: CMP or unrecognized flag-setter → use "cmp" kind.
	// The emitter will use LastCmp if available, or print a
	// placeholder "/* cond */" if not.
	return "cmp"
}

// isX86SelfTest reports whether inst is `TEST reg, reg` (same
// register in both operands), which tests whether reg == 0.
func isX86SelfTest(inst x86asm.Inst) bool {
	if inst.Op != x86asm.TEST || len(inst.Args) < 2 {
		return false
	}
	r1, ok1 := inst.Args[0].(x86asm.Reg)
	r2, ok2 := inst.Args[1].(x86asm.Reg)
	return ok1 && ok2 && r1 == r2
}

// x86TestPowerOfTwoBit returns the bit number N if inst is
// `TEST reg, (1 << N)`, or -1 if not.
func x86TestPowerOfTwoBit(inst x86asm.Inst) int {
	if inst.Op != x86asm.TEST || len(inst.Args) < 2 {
		return -1
	}
	if _, isReg := inst.Args[0].(x86asm.Reg); !isReg {
		return -1
	}
	imm, ok := inst.Args[1].(x86asm.Imm)
	if !ok {
		return -1
	}
	v := uint64(imm)
	if v == 0 || v&(v-1) != 0 {
		return -1 // not a power of two
	}
	// Find the bit position.
	for bit := range 64 {
		if v&(1<<uint(bit)) != 0 {
			return bit
		}
	}
	return -1
}

// x86CondRegFromTest extracts the register name from a `TEST reg, reg`
// instruction (the register being tested for zero/nonzero).
func x86CondRegFromTest(prev *x86.Decoded) string {
	if prev == nil || prev.Inst.Op != x86asm.TEST || len(prev.Inst.Args) < 1 {
		return ""
	}
	if reg, ok := prev.Inst.Args[0].(x86asm.Reg); ok {
		return strings.ToLower(reg.String())
	}
	return ""
}

// x86CondRegBitFromTest extracts the register name and bit number from
// a `TEST reg, (1 << N)` or `BT reg, N` instruction.
// For TEST: JE means bit is 0, JNE means bit is 1.
// For BT:   JB (JC) means bit is 1, JAE (JNC) means bit is 0.
func x86CondRegBitFromTest(prev *x86.Decoded, jccOp x86asm.Op) (string, int) {
	if prev == nil {
		return "", 0
	}

	if prev.Inst.Op == x86asm.TEST && len(prev.Inst.Args) >= 2 {
		reg, ok := prev.Inst.Args[0].(x86asm.Reg)
		if !ok {
			return "", 0
		}
		bit := x86TestPowerOfTwoBit(prev.Inst)
		if bit < 0 {
			return "", 0
		}
		return strings.ToLower(reg.String()), bit
	}

	if prev.Inst.Op == x86asm.BT && len(prev.Inst.Args) >= 2 {
		reg, ok := prev.Inst.Args[0].(x86asm.Reg)
		if !ok {
			return "", 0
		}
		// BT's second operand can be a register or an immediate.
		if imm, ok := prev.Inst.Args[1].(x86asm.Imm); ok {
			return strings.ToLower(reg.String()), int(imm)
		}
	}

	return "", 0
}

// applyOtherX86 handles x86_64-only mnemonics in ApplyOther's switch.
// Returns (line, hasLine, handled=true) if the mnemonic was consumed,
// (handled=false) if it should fall through to the shared/ARM64 cases.
func applyOtherX86(fir *FuncIR, s *LiftState, mnemonic string, ops []string) (line string, hasLine, handled bool) {
	switch mnemonic {
	case "movzxb", "movzxw":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			// The zero-extended 8/16-bit value fits any 32/64-bit destination.
			if v, ok := gprView(dst); ok && v.zeroExtendWrite {
				dst = canonReg(dst)
			}
			if mnemonic == "movzxw" {
				if obj, ok := halfwordClassIDLoad(fir, s, ops[1]); ok {
					s.setReg(dst, fmt.Sprintf("classId(%s)", obj))
					return "", false, true
				}
			}
			s.setReg(dst, operandExpr(fir, s, ops[1]))
		}
		return "", false, true
	case "movsxd", "movsxb", "movsxw":
		// Sign extension of a 32/8/16-bit source: int.toSigned. A memory source
		// already has its declared width (as for ARM64 LDRSW), so only a
		// register source is converted.
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			src := operandExpr(fir, s, ops[1])
			if parseOperand(ops[1]).isMem {
				s.setReg(dst, src)
				return "", false, true
			}
			bits := map[string]int64{"movsxd": 32, "movsxb": 8, "movsxw": 16}[mnemonic]
			s.setReg(dst, signExtendExpr(src, bits))
		}
		return "", false, true
	case "imul", "mul":
		if len(ops) != 1 {
			return "", false, false // two/three-operand IMUL: an ordinary product
		}
		// One-operand form: RDX:RAX = RAX * src. With RAX a constant this is
		// the magic multiplication of a division by a constant (magicdiv.go);
		// the low half is the wrapping product Dart's `*` computes.
		x := operandExpr(fir, s, ops[0])
		if m, ok := parseImm(s.lookupReg("rax")); ok && mnemonic == "imul" && regBits(ops[0]) == 64 {
			s.setReg("rdx", mulHighExpr(x, m))
			s.setReg("rax", fmt.Sprintf("(%s * %d)", x, m))
			return "", false, true
		}
		s.clobberReg("rax")
		s.clobberReg("rdx")
		return "", false, true
	case "cqo", "cdq":
		// RDX:RAX (EDX:EAX) = sign extension of RAX (EAX): the dividend set-up
		// the SDK emits before every IDIV (EmitInt64ModTruncDiv,
		// BinarySmiOp `~/`/`%`, il_x64.cc).
		ax, dx, bits := "rax", "rdx", int64(64)
		if mnemonic == "cdq" {
			ax, dx, bits = "eax", "edx", 32
		}
		v := s.lookupReg(ax)
		sign := fmt.Sprintf("(%s >> %d)", signExtendExpr(v, bits), bits-1)
		s.setReg(dx, sign)
		s.DivDividend = [2]string{v, s.lookupReg(dx)}
		return "", false, true
	case "idiv":
		// Signed RDX:RAX / src -> RAX quotient, RDX remainder. Only lifted when
		// RDX still holds the sign extension of RAX from CQO/CDQ, which makes the
		// dividend just RAX: then it is Dart `~/` and int.remainder (truncating,
		// like IDIV). Anything else is not a Dart operation and is dropped.
		if len(ops) == 1 {
			src := operandExpr(fir, s, ops[0])
			ax, dx, bits := "rax", "rdx", int64(64)
			if regBits(ops[0]) == 32 {
				ax, dx, bits = "eax", "edx", 32
			}
			v := s.lookupReg(ax)
			if s.DivDividend != [2]string{v, s.lookupReg(dx)} {
				s.clobberReg(ax)
				s.clobberReg(dx)
				return "", false, true
			}
			a, d := signExtendExpr(v, bits), signExtendExpr(src, bits)
			s.setReg(ax, fmt.Sprintf("(%s ~/ %s)", a, d))
			s.setReg(dx, fmt.Sprintf("%s.remainder(%s)", receiver(a), d))
			s.DivDividend = [2]string{}
		}
		return "", false, true
	case "xchg":
		// The register-register swap the SDK's parallel move emits to break a
		// cycle (ParallelMoveEmitter::EmitSwap, flow_graph_compiler_x64.cc:
		// `xchgq(destination.reg(), source.reg())`). Stack-slot swaps are
		// emitted as moves through TMP (Exchange), so a memory operand is not
		// a parallel move and is dropped.
		if len(ops) == 2 && !parseOperand(ops[0]).isMem && !parseOperand(ops[1]).isMem {
			a, b := strings.ToLower(ops[0]), strings.ToLower(ops[1])
			va, vb := s.lookupReg(a), s.lookupReg(b)
			s.setReg(a, vb)
			s.setReg(b, va)
			return "", false, true
		}
		for _, op := range ops {
			if !parseOperand(op).isMem {
				s.clobberReg(strings.ToLower(op))
			}
		}
		return "", false, true
		// push/pop are the stack model's (stackmodel.go).
		//
		// SIMD&FP mnemonics are handled by applyFloat, shared with ARM64.
		//
		// The `movsd`/`movss` case that used to live here never fired:
		// x86asm spells the SSE form MOVSD_XMM (bare MOVSD is the string
		// instruction), so 11,875 of them on the 3.12.2 x64 sample fell
		// through to raw text with a handler sitting right there.
	}

	if strings.HasPrefix(mnemonic, "cmov") {
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			src := operandExpr(fir, s, ops[1])
			dstVal := s.lookupReg(dst)
			bothBool := ((isRegisterToken(ops[1]) && s.isBoolReg(ops[1])) || isBoolLiteral(src)) &&
				(s.isBoolReg(dst) || isBoolLiteral(dstVal))
			suf := strings.TrimPrefix(mnemonic, "cmov")
			s.setReg(dst, conditionalSelect(fir != nil && fir.CompressedPointers, s, x86CondCodeFromSuffix(suf), suf, src, dstVal))
			if bothBool {
				s.setBoolReg(dst)
			}
		}
		return "", false, true
	}

	if strings.HasPrefix(mnemonic, "set") && len(mnemonic) > 3 {
		if len(ops) >= 1 {
			dst := strings.ToLower(ops[0])
			suf := strings.TrimPrefix(mnemonic, "set")
			s.setReg(dst, conditionalSelect(fir != nil && fir.CompressedPointers, s, x86CondCodeFromSuffix(suf), suf, "1", "0"))
		}
		return "", false, true
	}

	return "", false, false
}
