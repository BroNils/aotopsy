package decompiler

import (
	"fmt"
	"strconv"
	"strings"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
)

// ARM64 Dart AOT reserved-register roles are now defined in internal/sdk,
// verified against runtime/vm/constants_arm64.h @3.12.2. This file wires
// them into the FuncIR; the constants themselves are shared with disasm,
// typetrack, and signal.

// BuildARM64IR lifts a disassembled ARM64 function (as produced by
// aotopsy's existing internal/disasm.Disassemble+BuildCFG) into the
// arch-neutral FuncIR the pseudocode emitter consumes. cc is deliberately a
// per-function input: a global SDK register table does not prove that this
// particular Function uses it.
func BuildARM64IR(name, dartVersion string, compressedPointers bool, insts []disasm.Inst, cc sdk.RegisterCallingConvention) *FuncIR {
	if len(insts) == 0 {
		fir := newFuncIR(name, 0)
		fir.DartVersion = dartVersion
		return fir
	}
	cfg := disasm.BuildCFG(name, insts)
	poolLoadsByPC := make(map[uint64][]disasm.ARM64PoolAccess)
	for _, access := range disasm.ExtractARM64PoolAccesses(insts, nil) {
		if access.Kind != disasm.ARM64PoolAccessLoad || access.RegClass != disasm.ARM64PoolRegGPR {
			continue
		}
		poolLoadsByPC[access.PC] = append(poolLoadsByPC[access.PC], access)
	}
	fir := newFuncIR(name, insts[0].Addr)
	fir.DartVersion = dartVersion
	fir.ArgRegs = append([]string(nil), cc.GPRNames...)
	if callCC, ok := sdk.DartRegisterCallingConvention(dartVersion, true); ok {
		fir.CallArgRegs = callCC.GPRNames
	}
	fir.FrameReg = sdk.ARM64FrameRegStr
	fir.ReturnReg = sdk.ARM64ReturnRegStr
	fir.SecondReturnReg, _ = sdk.PairReturnSecondReg(dartVersion, sdk.ArchARM64)
	fir.LinkReg = sdk.ARM64LinkRegStr
	fir.PoolReg = sdk.ARM64PoolRegStr
	// PP is untagged on ARM64, so the displacement is a plain 16+8*index.
	fir.PoolIndexOf = func(disp int64) (int, bool) { return disasm.ARM64PoolIndex(int(disp)) }
	fir.ThreadReg = sdk.ARM64ThreadRegStr
	fir.NullReg = sdk.ARM64NullRegStr
	fir.HeapBitsReg, fir.HeapBaseReg, fir.BarrierMaskReg = sdk.ARM64HeapRegisterRoles(dartVersion, compressedPointers)
	fir.CompressedPointers = compressedPointers
	fir.SmiStoreReg, _ = sdk.SmiConstantStoreReg(dartVersion, sdk.ArchARM64)
	fir.StackReg = sdk.ARM64StackRegStr
	fir.CodeReg = sdk.ARM64CodeRegStr
	fir.ArgsDescReg = sdk.ARM64ArgsDescStr
	fir.ICDataReg = sdk.ARM64ICDataStr
	fir.RuntimeEntryReg = sdk.ARM64RuntimeEntryStr
	fir.RuntimeArgcReg = sdk.ARM64RuntimeArgcStr
	fir.FpuArgRegs = append([]string(nil), cc.FPUName...)
	fir.FpuReturnReg = sdk.ARM64FpuReturnRegStr
	fir.TypeTestABIRegs = sdk.TypeTestRegNames(dartVersion, true)
	fir.SubtypeTestCacheReg, fir.SubtypeTestCacheResultReg, _ = sdk.SubtypeTestCacheRegs(dartVersion, true)
	fir.FirstFramedParamOff, fir.HasFramedParamOff = sdk.FirstFramedParamByteOffset(dartVersion, sdk.ArchARM64)
	fir.FirstFramelessParamOff, fir.HasFramelessParamOff = sdk.FirstFramelessParamByteOffset(dartVersion, sdk.ArchARM64)

	for _, bb := range cfg.Blocks {
		blk := Block{ID: bb.ID, IsTerm: bb.IsTerm}
		if bb.Start < len(insts) {
			blk.StartVA = insts[bb.Start].Addr
		}
		for i := bb.Start; i < bb.End && i < len(insts); i++ {
			var scalarPoolLoad *disasm.ARM64PoolAccess
			loads := poolLoadsByPC[insts[i].Addr]
			// FuncIR has one Op/Target per machine instruction. A scalar LDR
			// therefore maps exactly; an LDP has two independent destinations
			// and remains OpOther until the IR grows a multi-result operation.
			if len(loads) == 1 {
				scalarPoolLoad = &loads[0]
			}
			lifted := liftARM64Instr(insts[i], scalarPoolLoad)
			if len(loads) == 2 && strings.EqualFold(insts[i].Mnemonic, "ldp") {
				for _, l := range loads {
					lifted.PoolLoads = append(lifted.PoolLoads, PoolLoad{Reg: sdk.ARM64RegName(l.Reg), Index: l.PoolIndex})
				}
			}
			blk.Instrs = append(blk.Instrs, lifted)
		}
		for _, s := range bb.Succs {
			blk.Succs = append(blk.Succs, Succ{BlockID: s.BlockID, Cond: s.Cond})
		}
		fir.addBlock(blk)
	}
	return fir
}

// liftARM64Instr lifts one instruction. scalarPoolLoad is supplied by the same
// canonical SDK-shape extractor used by disassembly/dataflow and strxref, so
// pool provenance cannot drift between those consumers.
func liftARM64Instr(inst disasm.Inst, scalarPoolLoad *disasm.ARM64PoolAccess) Instr {
	mnemonic := strings.ToLower(inst.Mnemonic)
	src := strings.ToLower(inst.Text)
	ir := Instr{Addr: inst.Addr, Src: src, PoolIndex: -1}
	for _, reg := range arm64.DstRegsOfInst(inst.Raw) {
		if name := sdk.ARM64RegName(reg); name != "" {
			ir.DefRegs = append(ir.DefRegs, name)
		}
	}

	if scalarPoolLoad != nil {
		ir.Op = OpLoadPool
		ir.PoolIndex = scalarPoolLoad.PoolIndex
		ir.Target = sdk.ARM64RegName(scalarPoolLoad.Reg)
		return ir
	}

	switch {
	case mnemonic == "ret":
		ir.Op = OpReturn
	case mnemonic == "bl":
		ir.Op = OpCall
		if target, ok := arm64.BL(inst.Raw, inst.Addr); ok {
			ir.Target = fmt.Sprintf("0x%x", target)
		}
	case mnemonic == "blr":
		ir.Op = OpCall
		ir.Target = firstOperandReg(inst.Operands)
	case mnemonic == "b":
		// This project's ARM64 disassembler (internal/disasm, backed by
		// golang.org/x/arch/arm64/arm64asm) renders a conditional branch
		// as Mnemonic="b" with the condition code as the FIRST token of
		// Operands (e.g. "LS, .+0x3c"), NOT as a dotted mnemonic suffix
		// like "b.ls" -- confirmed by dumping real decoded instructions
		// from a from-scratch-compiled sample app while debugging why
		// every conditional branch in a real function (MathTools.
		// factorial) was silently falling through as OpOther, truncating
		// the whole function's pseudocode after its first instruction.
		// bi.Cond (from raw-encoding-level DecodeBranch, the same
		// decoder BuildCFG itself trusts) is the authoritative signal
		// for conditional-vs-unconditional, not any text-based mnemonic
		// shape.
		bi := disasm.DecodeBranch(inst.Raw, inst.Addr)
		if bi == nil {
			break
		}
		if !bi.Cond {
			ir.Op = OpJump
			ir.Target = fmt.Sprintf("0x%x", bi.Target)
			break
		}
		ir.Op = OpBranch
		ir.Target = fmt.Sprintf("0x%x", bi.Target)
		ir.CondKind = "cmp"
		ir.CondCode = arm64CondCode(firstOperandToken(inst.Operands))
	case mnemonic == "br":
		// P6: br xN — indirect branch (jump table, tail call, or computed goto).
		// Mark as OpJump with the register as target so the emitter can
		// render it as a tail call or switch dispatch.
		ir.Op = OpJump
		ir.Target = firstOperandReg(inst.Operands)
	case mnemonic == "cbz" || mnemonic == "cbnz":
		if bi := disasm.DecodeBranch(inst.Raw, inst.Addr); bi != nil {
			ir.Op = OpBranch
			ir.Target = fmt.Sprintf("0x%x", bi.Target)
			if mnemonic == "cbz" {
				ir.CondKind = "eqz"
			} else {
				ir.CondKind = "nez"
			}
			ir.CondReg = firstOperandReg(inst.Operands)
		}
	case mnemonic == "tbz" || mnemonic == "tbnz":
		if bi := disasm.DecodeBranch(inst.Raw, inst.Addr); bi != nil {
			ir.Op = OpBranch
			ir.Target = fmt.Sprintf("0x%x", bi.Target)
			if mnemonic == "tbz" {
				ir.CondKind = "bittest0"
			} else {
				ir.CondKind = "bittest1"
			}
			parts := splitARM64Operands(inst.Operands)
			if len(parts) >= 1 {
				ir.CondReg = strings.ToLower(parts[0])
			}
			if len(parts) >= 2 {
				if v, ok := parseImm(parts[1]); ok {
					ir.CondBit = int(v)
				}
			}
		}
	}
	return ir
}

// firstOperandReg extracts the first register token from an ARM64
// operand string like "x2" or "x2, #0x8".
func firstOperandReg(operands string) string {
	parts := splitARM64Operands(operands)
	if len(parts) == 0 {
		return ""
	}
	return strings.ToLower(parts[0])
}

// splitARM64Operands splits a top-level comma list.
func splitARM64Operands(operands string) []string {
	return splitTopLevelCommas(strings.TrimSpace(operands))
}

// firstOperandToken extracts the first comma-separated token from an
// operand string, e.g. "LS, .+0x3c" -> "LS" (the condition-code token
// this disassembler's "b" mnemonic rendering puts first).
func firstOperandToken(operands string) string {
	parts := splitARM64Operands(operands)
	if len(parts) == 0 {
		return ""
	}
	return strings.TrimSpace(parts[0])
}

// applyOtherARM64 handles ARM64-only mnemonics in ApplyOther's switch.
// Returns (line, hasLine, handled=true) if the mnemonic was consumed,
// (handled=false) if it should fall through to the shared/x86 cases.
// Mnemonics are arch-disjoint: an ARM64 mnemonic never appears in an
// x86 binary and vice versa, so the handled flag is sufficient.
// applyFlagSettingARM64 lifts ADDS/SUBS/ANDS/BICS/NEGS: the flags are taken
// from the operands before the destination is written (it may be one of them).
func applyFlagSettingARM64(fir *FuncIR, s *LiftState, mnemonic string, ops []string) (string, bool, bool) {
	if mnemonic == "negs" {
		if len(ops) < 2 {
			return "", false, true
		}
		o, ok := shiftedOperand(fir, s, ops, 1)
		line, hasLine := applyOther(fir, s, Instr{Op: OpOther, Src: "neg " + strings.Join(ops, ", ")})
		s.setCmp("0", o, ok, cmpBitWidthFromOperand(ops[0]), cmpInt)
		return line, hasLine, true
	}
	if len(ops) < 3 {
		return "", false, true
	}
	n := operandExpr(fir, s, ops[1])
	o, ok := shiftedOperand(fir, s, ops, 2)
	bits := cmpBitWidthFromOperand(ops[0])
	var lhs, rhs string
	switch mnemonic {
	case "subs":
		lhs, rhs = n, o
	case "adds":
		lhs, rhs = n, negateExpr(o)
	case "ands":
		lhs, rhs = fmt.Sprintf("(%s & %s)", n, o), "0"
	case "bics":
		lhs, rhs = fmt.Sprintf("(%s & ~%s)", n, o), "0"
	}
	line, hasLine := "", false
	// A ZR destination is the compare alias itself: only the flags change.
	if !isZeroReg(strings.ToLower(strings.TrimSpace(ops[0]))) {
		line, hasLine = applyOther(fir, s, Instr{Op: OpOther, Src: strings.TrimSuffix(mnemonic, "s") + " " + strings.Join(ops, ", ")})
	}
	s.setCmp(lhs, rhs, ok, bits, cmpInt)
	return line, hasLine, true
}

func applyOtherARM64(fir *FuncIR, s *LiftState, mnemonic string, ops []string) (line string, hasLine, handled bool) {
	switch mnemonic {
	case "adds", "subs", "ands", "bics", "negs":
		// The flag-setting forms are the plain operation that also sets the
		// flags the ZR-destination aliases are defined by (assembler_arm64.h:
		// cmp = subs ZR, cmn = adds ZR, tst = ands ZR). With a real destination
		// they were left unlifted, so it kept a stale value: BoxInt64 on
		// uncompressed arm64 is `adds out, in, in` (SmiTag), and the Smi
		// arithmetic with an overflow check is `adds/subs` + `b.vs` (F-011).
		return applyFlagSettingARM64(fir, s, mnemonic, ops)
	case "movk":
		// MOVK inserts a 16-bit immediate at a shifted position and keeps the
		// other bits: `movz x0, #0x79b9; movk x0, #0x9e37, lsl #16` is how
		// LoadImmediate builds 0x9e3779b9. With both halves known the result is
		// computed, not printed as the insertion arithmetic.
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			imm := operandExpr(fir, s, ops[1])
			shift := int64(0)
			if len(ops) >= 3 {
				if v, ok := shiftAmount(ops[2]); ok {
					shift = v
				}
			}
			old := s.lookupReg(dst)
			oldV, okOld := parseImm(old)
			immV, okImm := parseImm(imm)
			if okOld && okImm {
				mask := uint64(0xffff) << uint(shift)
				u := (uint64(oldV) &^ mask) | ((uint64(immV) & 0xffff) << uint(shift))
				s.setReg(dst, strconv.FormatInt(int64(u), 10))
			} else {
				s.setReg(dst, fmt.Sprintf("((%s & ~(0xffff << %d)) | ((%s & 0xffff) << %d))", old, shift, imm, shift))
			}
		}
		return "", false, true
	case "ubfx", "ubfiz", "sbfx", "sbfiz", "bfi", "bfxil":
		if len(ops) >= 4 {
			dst := strings.ToLower(ops[0])
			lsb, ok1 := parseImm(ops[2])
			width, ok2 := parseImm(ops[3])
			if !ok1 || !ok2 || width <= 0 || lsb < 0 || lsb+width > 64 {
				delete(s.Regs, canonReg(dst))
				delete(s.ClassIDRegs, canonReg(dst))
				delete(s.BoolRegs, canonReg(dst))
				delete(s.VMObj, canonReg(dst))
				return "", false, true
			}
			src := operandExpr(fir, s, ops[1])
			if mnemonic == "ubfx" {
				// The object class-id bitfield (kClassIdTagPos/Size of this
				// version) read out of the header word is classId(obj).
				if pos, size, ok := snapshot.ClassIdTagLayout(fir.DartVersion); ok && lsb == int64(pos) && width == int64(size) {
					if base, isTag := strings.CutSuffix(src, "._tag"); isTag {
						s.setReg(dst, fmt.Sprintf("classId(%s)", base))
						return "", false, true
					}
				}
			}
			if (mnemonic == "sbfx" || mnemonic == "ubfx") && lsb == 1 && width >= 21 {
				if cidExpr, ok := untagClassIDExpr(src); ok {
					s.setReg(dst, cidExpr)
					return "", false, true
				}
			}
			s.setReg(dst, bitfieldExpr(mnemonic, s.lookupReg(dst), src, lsb, width, regBits(dst)))
		}
		return "", false, true
	case "sxtb", "sxth", "sxtw", "uxtb", "uxth", "uxtw":
		if len(ops) >= 2 {
			bits := map[byte]int64{'b': 8, 'h': 16, 'w': 32}[mnemonic[3]]
			src := operandExpr(fir, s, ops[1])
			if mnemonic[0] == 's' {
				s.setReg(strings.ToLower(ops[0]), signExtendExpr(src, bits))
			} else {
				s.setReg(strings.ToLower(ops[0]), fmt.Sprintf("(%s & 0x%x)", src, uint64(1)<<uint(bits)-1))
			}
		}
		return "", false, true
	case "ror":
		if len(ops) >= 3 {
			dst := strings.ToLower(ops[0])
			src := operandExpr(fir, s, ops[1])
			n := operandExpr(fir, s, ops[2])
			bits := regBits(dst)
			s.setReg(dst, fmt.Sprintf("((%s >>> %s) | (%s << (%d - %s)))", src, n, src, bits, n))
		}
		return "", false, true
	case "extr":
		if len(ops) >= 4 {
			dst := strings.ToLower(ops[0])
			lsb, ok := parseImm(ops[3])
			if !ok {
				delete(s.Regs, canonReg(dst))
				delete(s.ClassIDRegs, canonReg(dst))
				delete(s.BoolRegs, canonReg(dst))
				delete(s.VMObj, canonReg(dst))
				return "", false, true
			}
			hi, lo := operandExpr(fir, s, ops[1]), operandExpr(fir, s, ops[2])
			s.setReg(dst, fmt.Sprintf("((%s << %d) | (%s >>> %d))", hi, regBits(dst)-lsb, lo, lsb))
		}
		return "", false, true
	case "madd", "msub":
		// Rd = Ra +/- Rn*Rm. After SDIV of the same operands, MSUB is the
		// remainder the SDK computes for `%` and TruncDivMod (Ra - (Ra ~/ Rm)*Rm).
		if len(ops) >= 4 {
			dst := strings.ToLower(ops[0])
			n, m, a := operandExpr(fir, s, ops[1]), operandExpr(fir, s, ops[2]), operandExpr(fir, s, ops[3])
			if mnemonic == "msub" && n == fmt.Sprintf("(%s ~/ %s)", a, m) {
				s.setReg(dst, fmt.Sprintf("%s.remainder(%s)", receiver(a), m))
				return "", false, true
			}
			op := "+"
			if mnemonic == "msub" {
				op = "-"
			}
			s.setReg(dst, fmt.Sprintf("(%s %s %s * %s)", a, op, n, m))
		}
		return "", false, true
	case "mneg":
		if len(ops) >= 3 {
			s.setReg(strings.ToLower(ops[0]), fmt.Sprintf("(-(%s * %s))", operandExpr(fir, s, ops[1]), operandExpr(fir, s, ops[2])))
		}
		return "", false, true
	case "sdiv":
		// Truncating division, which is Dart's `~/` (the SDK guards the zero
		// divisor and MIN/-1 before reaching it).
		if len(ops) >= 3 {
			s.setReg(strings.ToLower(ops[0]), fmt.Sprintf("(%s ~/ %s)", operandExpr(fir, s, ops[1]), operandExpr(fir, s, ops[2])))
		}
		return "", false, true
	case "ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldrsb", "ldursb", "ldrsh", "ldursh", "ldrsw", "ldursw",
		"ldar", "ldarb", "ldarh", "ldapr":
		// Sized loads read the field/element at that address; its width and
		// signedness are the declared type of what is stored there, so the
		// value is the memory operand itself (as x86 MOVZX already is).
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			if fir.ThreadStubOffsets != nil {
				if memOp := parseOperand(ops[1]); memOp.isMem && memOp.hasDisp && strings.ToLower(memOp.memBase) == fir.ThreadReg {
					if name, ok := fir.ThreadStubOffsets[memOp.memDisp]; ok {
						s.setReg(dst, thrStubSentinelPrefix+name)
						return "", false, true
					}
				}
			}
			// A load into Wn zero-extends to Xn, and the value it zero-extends
			// is a field of exactly the loaded width: writing it to the 64-bit
			// register directly avoids re-masking it with `& 0xffffffff`
			// (compressed pointers, int32/uint8 fields -- F-022).
			full := canonReg(dst)
			if strings.HasSuffix(mnemonic, "h") && !strings.Contains(mnemonic, "s") {
				if obj, ok := halfwordClassIDLoad(fir, s, ops[1]); ok {
					s.setReg(full, fmt.Sprintf("classId(%s)", obj))
					return "", false, true
				}
			}
			baseVMObj := memBaseVMObj(s, ops[1])
			s.setReg(full, operandExpr(fir, s, ops[1]))
			propagateLoadedFieldClass(fir, s, dst, ops[1], baseVMObj)
		}
		return "", false, true
	case "cmn":
		// Flags come from rn + o, so equality means rn == -o. Sharing the
		// cmp path, as this used to, reported the wrong sign.
		if len(ops) >= 2 {
			rhs, ok := shiftedOperand(fir, s, ops, 1)
			s.setCmp(operandExpr(fir, s, ops[0]), negateExpr(rhs), ok, cmpBitWidthFromOperand(ops[0]), cmpInt)
		}
		return "", false, true
	case "str", "stur", "stlr", "stlrb", "stlrh":
		// A pre-index push to the Dart SP is the stack model's (stackmodel.go).
		if len(ops) >= 2 {
			line, hasLine := applyStore(fir, s, ops[1], ops[0], 0)
			return line, hasLine, true
		}
		return "", false, true
	case "adr", "adrp":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			s.setReg(dst, operandExpr(fir, s, ops[1]))
		}
		return "", false, true
	case "ldp":
		// A post-index pop from the Dart SP -- the epilogue's FP/LR restore
		// included -- is the stack model's (stackmodel.go). The native-stack
		// (CSP) frame restore of a C frame is elided here.
		if len(ops) >= 3 {
			dst1 := strings.ToLower(strings.TrimSpace(ops[0]))
			dst2 := strings.ToLower(strings.TrimSpace(ops[1]))
			if isFrameLinkPair(dst1, dst2) && isNativeStackOperand(ops[2]) {
				return "", false, true
			}
			stride := int64(8)
			if regBits(dst1) == 32 {
				stride = 4
			}
			// Compute both operand expressions and the pre-write base VMObj
			// BEFORE mutating s for dst1 so `ldp x1, x2, [x1, #disp]` does
			// not clobber the base register read by dst2.
			baseVMObj := memBaseVMObj(s, ops[2])
			expr1 := operandExpr(fir, s, ops[2])
			var memPlus string
			var expr2 string
			if op := parseOperand(ops[2]); op.isMem {
				memPlus = fmt.Sprintf("[%s, #%d]", op.memBase, op.memDisp+stride)
				expr2 = operandExpr(fir, s, memPlus)
			} else {
				expr2 = fmt.Sprintf("*(%s + %d)", expr1, stride)
			}
			s.setReg(dst1, expr1)
			propagateLoadedFieldClass(fir, s, dst1, ops[2], baseVMObj)
			s.setReg(dst2, expr2)
			if memPlus != "" {
				propagateLoadedFieldClass(fir, s, dst2, memPlus, baseVMObj)
			}
		}
		return "", false, true
	case "stp":
		if len(ops) >= 3 {
			src1 := strings.ToLower(strings.TrimSpace(ops[0]))
			src2 := strings.ToLower(strings.TrimSpace(ops[1]))
			// Dart-SP pushes are the stack model's; a C frame's FP/LR save on
			// the native stack is elided.
			if isFrameLinkPair(src1, src2) && isNativeStackOperand(ops[2]) {
				return "", false, true
			}
			stride := int64(8)
			if regBits(src1) == 32 {
				stride = 4
			}
			// Store pair: stp src1, src2, [mem] — emit as two stores.
			line1, handled := applyStore(fir, s, ops[2], ops[0], 0)
			op := parseOperand(ops[2])
			if op.isMem {
				memPlus := fmt.Sprintf("[%s, #%d]", op.memBase, op.memDisp+stride)
				line2, _ := applyStore(fir, s, memPlus, ops[1], 0)
				if line2 != "" {
					if line1 != "" {
						return line1 + "\n" + line2, true, true
					}
					return line2, true, true
				}
			}
			return line1, handled, true
		}
		return "", false, true
	case "csel", "csinc", "csinv", "csneg":
		if len(ops) >= 4 {
			dst := strings.ToLower(ops[0])
			src1 := operandExpr(fir, s, ops[1])
			src2 := operandExpr(fir, s, ops[2])
			bothBool := mnemonic == "csel" &&
				((isRegisterToken(ops[1]) && s.isBoolReg(ops[1])) || isBoolLiteral(src1)) &&
				((isRegisterToken(ops[2]) && s.isBoolReg(ops[2])) || isBoolLiteral(src2))
			var elseExpr string
			switch mnemonic {
			case "csel":
				elseExpr = src2
			case "csinc":
				elseExpr = fmt.Sprintf("(%s + 1)", src2)
			case "csinv":
				elseExpr = fmt.Sprintf("(~%s)", src2)
			case "csneg":
				elseExpr = fmt.Sprintf("(-%s)", src2)
			}
			s.setReg(dst, conditionalSelect(fir != nil && fir.CompressedPointers, s, arm64CondCode(ops[3]), ops[3], src1, elseExpr))
			if bothBool {
				s.setBoolReg(dst)
			}
		}
		return "", false, true
	case "cset", "csetm":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			one := "1"
			if mnemonic == "csetm" {
				one = "-1"
			}
			s.setReg(dst, conditionalSelect(fir != nil && fir.CompressedPointers, s, arm64CondCode(ops[1]), ops[1], one, "0"))
		}
		return "", false, true
		// SIMD&FP mnemonics are handled by applyFloat, shared with x86_64.
	}
	return "", false, false
}
