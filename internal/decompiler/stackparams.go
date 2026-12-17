package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/sdk"
)

// StackParamAt returns the recovered Dart parameter name for an incoming stack
// parameter at [baseReg + disp] (framed FP-relative or frameless entry-SP-
// relative), or ("", false) when the access is not a recovered stack parameter.
func (fir *FuncIR) StackParamAt(baseReg string, disp int64) (string, bool) {
	if fir == nil || fir.stackParamBase == "" || len(fir.stackParamSlots) == 0 {
		return "", false
	}
	if strings.ToLower(baseReg) != fir.stackParamBase {
		return "", false
	}
	name, ok := fir.stackParamSlots[disp]
	return name, ok
}

// stackParamSpec describes one recovered incoming stack parameter in
// source-declaration order (first parameter first, i.e. highest stack slot
// first).
type stackParamSpec struct {
	Off      int64
	Name     string
	TypeName string // empty when dynamic / untrusted
	IsBool   bool   // true only for non-nullable dart:core.bool
}

const maxRecoveredStackParams = 64

// resolveStackParams recovers incoming stack parameters for:
//   - all Dart <= 3.3.0 functions (no register calling convention),
//   - Dart >= 3.4.3 stack-CC functions (closures, generics, dispatchers,
//     forwarders, tear-offs, functions forced to stack CC), and
//   - Dart >= 3.4.3 mixed register+stack functions that spill overflow args.
//
// In both framed (`[FP + (kParamEndSlotFromFp + 1 + s)*8]`, s >= 0) and
// frameless (`[SP + (kLastParamSlotFromEntrySp + s)*8]`, s >= 0) Dart AOT
// functions without optional parameters, incoming stack parameters are laid out
// last-parameter-first (slot 0 = last stack parameter, highest slot = first
// stack parameter; verified against SDK 2.10.0..3.13.0).
func resolveStackParams(fir *FuncIR, regArgCount int) (base string, slots map[int64]string, params []stackParamSpec, recvSlot int64, hasRecvSlot bool) {
	if fir == nil || fir.IsStub || fir.IsFfiTrampoline || fir.HasOptionalParams || len(fir.Blocks) == 0 || fir.IsTypeTestStub() {
		return "", nil, nil, 0, false
	}

	var firstOff int64
	var spCleanBlock []bool
	hasFrame := blockWritesReg(&fir.Blocks[0], fir.FrameReg)
	switch {
	case hasFrame && fir.HasFramedParamOff && fir.FrameReg != "":
		base = strings.ToLower(fir.FrameReg)
		firstOff = fir.FirstFramedParamOff
	case !hasFrame && fir.HasFramelessParamOff && fir.StackReg != "":
		// Frameless functions read incoming stack parameters directly from
		// entry SP. Out-of-line slow paths (e.g. BoxInt64 AllocateMint) may
		// enter/leave a temporary stub frame in a later block, so we require
		// block 0 itself to leave FP and SP untouched, forbid any [FP+>=16]
		// parameter load anywhere, and only accept [SP+disp] loads in blocks
		// guaranteed to hold the entry SP.
		if blockWritesReg(&fir.Blocks[0], fir.StackReg) || funcReadsFramedParam(fir) {
			return "", nil, nil, 0, false
		}
		spCleanBlock = computeEntrySPCleanBlocks(fir)
		base = strings.ToLower(fir.StackReg)
		firstOff = fir.FirstFramelessParamOff
	default:
		return "", nil, nil, 0, false
	}

	// Functions with optional parameters (including dropped-signature ones on
	// 2.14+) compute a dynamic FP/SP-relative offset from ArgumentsDescriptor
	// (`LoadFpRelativeSlot` with non-zero index). Bail out if any instruction
	// indexes dynamically off `base` or computes `base + dynReg`.
	if hasDynamicBaseIndexing(fir, base) {
		return "", nil, nil, 0, false
	}

	observed := make(map[int]bool)
	maxSlot := -1
	for bi := range fir.Blocks {
		blk := &fir.Blocks[bi]
		spModified := !hasFrame && !spCleanBlock[bi]
		zeroRegs := make(map[string]bool)
		for _, ins := range blk.Instrs {
			if !hasFrame {
				// Only skip instructions that actually adjust SP (push/pop/
				// drop/reserve/reset) so slow-path frame setup does not abort
				// recovery; do NOT skip stackSave/stackRestore (`movups
				// [rsp+disp]`), which fall through to stackSlotExpr when
				// Pushed is nil and must fail closed on dirty blocks.
				switch classifyStackOp(fir, ins.Src).kind {
				case stackPush, stackPop, stackDrop, stackReserve, stackReset:
					spModified = true
					updateZeroRegs(ins, zeroRegs)
					continue
				}
				if instrWritesNonReturnReg(ins, fir.StackReg) || instrWritesNonReturnReg(ins, fir.FrameReg) {
					spModified = true
				}
			}
			mn, ops := splitOperands(ins.Src)
			mn = normalizeMnemonic(mn)
			if mn == "lea" {
				updateZeroRegs(ins, zeroRegs)
				continue
			}
			// For frameless functions, reject if any block writes to an
			// entry-SP parameter slot (outgoing arg store vs incoming param).
			isStore := isStoreMnemonic(mn, ops)
			for opIdx, tok := range ops {
				op := parseOperand(tok)
				if !op.isMem {
					continue
				}
				if strings.ToLower(op.memBase) != base {
					continue
				}
				if idx, indexed := parseMemIndex(tok); indexed {
					// x64 async/async*/sync* PrologueBuilder emits
					// `xor eax, eax; movsxd rax, eax; mov rcx, [rbp+4*rax+0x10]`
					// for LoadFpRelativeSlot(IntConstant(0), offset).
					if idx.noBase || !zeroRegs[canonReg(idx.reg)] {
						return "", nil, nil, 0, false
					}
				}
				disp := int64(0)
				if op.hasDisp {
					disp = op.memDisp
				}
				if disp < firstOff || (disp-firstOff)%sdk.StackSlotBytes != 0 {
					continue
				}
				if !hasFrame {
					if spModified || (isStore && isStoreMemOperand(mn, opIdx)) {
						return "", nil, nil, 0, false
					}
				}
				slot := int((disp - firstOff) / sdk.StackSlotBytes)
				if slot < 0 || slot >= maxRecoveredStackParams {
					continue
				}
				observed[slot] = true
				if slot > maxSlot {
					maxSlot = slot
				}
				// ARM64 `ldp xA, xB, [base, #disp]` / `stp xA, xB, [base, #disp]`
				// accesses both [base+disp] and [base+disp+8] for 64-bit pairs.
				if (mn == "ldp" || mn == "stp") && len(ops) >= 3 && is64BitPairReg(ops[0]) {
					slot2 := slot + 1
					if slot2 < maxRecoveredStackParams {
						observed[slot2] = true
						if slot2 > maxSlot {
							maxSlot = slot2
						}
					}
				}
			}
			updateZeroRegs(ins, zeroRegs)
		}
	}

	if len(observed) == 0 || maxSlot < 0 {
		return "", nil, nil, 0, false
	}

	numStack := maxSlot + 1
	trustKnownCount := regArgCount == 0 && fir.KnownFixedParams > 0 && numStack <= fir.KnownFixedParams
	if trustKnownCount {
		numStack = fir.KnownFixedParams
	}

	slots = make(map[int64]string, numStack)
	params = make([]stackParamSpec, numStack)

	// Type alignment requires exact snapshot arity agreement:
	//   - non-implicit: ParamTypeNames has length == numStack
	//   - implicit:     ParamTypeNames dropped slot 0, so length == numStack - 1
	trustTypes := false
	typeShift := 0
	if trustKnownCount && len(fir.ParamTypeNames) > 0 {
		switch {
		case !fir.ParamTypesDroppedImplicit && len(fir.ParamTypeNames) == numStack:
			trustTypes = true
			typeShift = 0
		case fir.ParamTypesDroppedImplicit && len(fir.ParamTypeNames) == numStack-1:
			trustTypes = true
			typeShift = 1
		}
	}
	// NamedParamNames never drops the implicit slot (see naming.TypeParamResolver.NamedParamNames).
	trustNames := trustKnownCount && len(fir.NamedParamNames) == numStack

	for i := 0; i < numStack; i++ {
		// Parameter i (0 = first stack param) sits at slot (numStack - 1 - i).
		slotIdx := numStack - 1 - i
		off := firstOff + int64(slotIdx)*sdk.StackSlotBytes
		argName := fmt.Sprintf("arg%d", regArgCount+i)
		if trustNames {
			if nm := fir.NamedParamNames[i]; nm != "" && nm != "?" {
				argName = nm
			}
		}
		typeName := ""
		isBool := false
		if trustTypes && i >= typeShift {
			if tn := fir.ParamTypeNames[i-typeShift]; tn != "" && tn != "?" {
				typeName = tn
				isBool = paramIsNonNullBool(fir, i-typeShift, tn)
			}
		}
		slots[off] = argName
		params[i] = stackParamSpec{Off: off, Name: argName, TypeName: typeName, IsBool: isBool}
	}

	// For a pure stack-CC instance method with a known receiver class, slot 0
	// (highest stack offset = params[0].Off) is `this`.
	if fir.ReceiverClassID > 0 && regArgCount == 0 && numStack > 0 && fir.HasImplicitReceiver {
		recvSlot = params[0].Off
		hasRecvSlot = true
	}

	return base, slots, params, recvSlot, hasRecvSlot
}

// instrWritesNonReturnReg reports whether ins writes reg, ignoring OpReturn
// (x86_64 RET pops the return address and lists rsp in DefRegs, but exits the
// function so it never mutates SP for any following instruction).
func instrWritesNonReturnReg(ins Instr, reg string) bool {
	if ins.Op == OpReturn {
		return false
	}
	return instrWritesReg(ins, reg)
}

func blockWritesReg(blk *Block, reg string) bool {
	if blk == nil || reg == "" {
		return false
	}
	for _, ins := range blk.Instrs {
		if instrWritesNonReturnReg(ins, reg) {
			return true
		}
	}
	return false
}

func funcReadsFramedParam(fir *FuncIR) bool {
	if fir == nil || !fir.HasFramedParamOff || fir.FrameReg == "" {
		return false
	}
	frameBase := strings.ToLower(fir.FrameReg)
	for bi := range fir.Blocks {
		for _, ins := range fir.Blocks[bi].Instrs {
			for _, tok := range splitTopLevelCommas(ins.Src) {
				op := parseOperand(tok)
				if op.isMem && strings.ToLower(op.memBase) == frameBase && op.hasDisp && op.memDisp >= fir.FirstFramedParamOff {
					return true
				}
			}
		}
	}
	return false
}

// computeEntrySPCleanBlocks returns a per-block bool slice where clean[bi] is
// true iff block bi is reachable from block 0 and NO block along any path from
// block 0 to bi (excluding bi itself) writes StackReg or FrameReg.
func computeEntrySPCleanBlocks(fir *FuncIR) []bool {
	n := len(fir.Blocks)
	reachable := make([]bool, n)
	modifies := make([]bool, n)
	for i := range fir.Blocks {
		modifies[i] = blockWritesReg(&fir.Blocks[i], fir.StackReg) || blockWritesReg(&fir.Blocks[i], fir.FrameReg)
	}
	// Reachability from block 0.
	q := []int{0}
	reachable[0] = true
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		for _, s := range fir.Blocks[cur].Succs {
			if s.BlockID >= 0 && s.BlockID < n && !reachable[s.BlockID] {
				reachable[s.BlockID] = true
				q = append(q, s.BlockID)
			}
		}
	}
	// Forward taint propagation: any block reachable after a SP/FP modification
	// is dirty on entry.
	dirty := make([]bool, n)
	dq := make([]int, 0, n)
	for i := 0; i < n; i++ {
		if reachable[i] && modifies[i] {
			for _, s := range fir.Blocks[i].Succs {
				if s.BlockID >= 0 && s.BlockID < n && !dirty[s.BlockID] {
					dirty[s.BlockID] = true
					dq = append(dq, s.BlockID)
				}
			}
		}
	}
	for len(dq) > 0 {
		cur := dq[0]
		dq = dq[1:]
		for _, s := range fir.Blocks[cur].Succs {
			if s.BlockID >= 0 && s.BlockID < n && !dirty[s.BlockID] {
				dirty[s.BlockID] = true
				dq = append(dq, s.BlockID)
			}
		}
	}
	clean := make([]bool, n)
	for i := 0; i < n; i++ {
		clean[i] = reachable[i] && !dirty[i]
	}
	return clean
}

// hasDynamicBaseIndexing detects instructions that compute a dynamic register
// offset off base (e.g. ARM64 `add x2, x29, x1, lsl #2` or x64 `[rbp+rax*8+16]`),
// which Dart's PrologueBuilder emits for optional-parameter functions.
// Constant-zero index registers (x64 `xor eax, eax; movsxd rax, eax;
// [rbp+4*rax+0x10]` emitted by async/async*/sync* PrologueBuilder) are allowed.
func hasDynamicBaseIndexing(fir *FuncIR, base string) bool {
	baseCanon := canonReg(base)
	for bi := range fir.Blocks {
		zeroRegs := make(map[string]bool)
		for _, ins := range fir.Blocks[bi].Instrs {
			mn, ops := splitOperands(ins.Src)
			mn = normalizeMnemonic(mn)
			// ARM64: `add/sub dst, base, idxReg{, shift}` where idxReg is not an immediate or known zero.
			if (mn == "add" || mn == "sub") && len(ops) >= 3 {
				if canonReg(ops[1]) == baseCanon {
					if _, isImm := parseImm(ops[2]); !isImm && isRegisterToken(ops[2]) && !zeroRegs[canonReg(ops[2])] {
						return true
					}
				}
			}
			// Indexed memory operand off base: `[base + idx*scale + disp]`.
			for _, tok := range ops {
				op := parseOperand(tok)
				if !op.isMem || canonReg(op.memBase) != baseCanon {
					continue
				}
				if idx, indexed := parseMemIndex(tok); indexed {
					if idx.noBase || !zeroRegs[canonReg(idx.reg)] {
						return true
					}
				}
			}
			updateZeroRegs(ins, zeroRegs)
		}
	}
	return false
}

// updateZeroRegs maintains per-block tracking of canonical registers known to
// hold constant zero (used to recognize x64 PrologueBuilder's
// `xor eax, eax; movsxd rax, eax; mov rcx, [rbp+4*rax+0x10]` for fixed params
// in suspendable functions).
func updateZeroRegs(ins Instr, zeroRegs map[string]bool) {
	if ins.Op == OpCall {
		clear(zeroRegs)
		return
	}
	mn, ops := splitOperands(ins.Src)
	mn = normalizeMnemonic(mn)
	if _, ok := selfOperand(mn, ops); ok && (mn == "xor" || mn == "eor") && len(ops) >= 2 && isRegisterToken(ops[0]) {
		zeroRegs[canonReg(ops[0])] = true
		return
	}
	if mn == "sub" {
		if len(ops) == 2 && isRegisterToken(ops[0]) && canonReg(ops[0]) == canonReg(ops[1]) {
			zeroRegs[canonReg(ops[0])] = true
			return
		}
		if len(ops) >= 3 && isRegisterToken(ops[0]) && isRegisterToken(ops[1]) && canonReg(ops[1]) == canonReg(ops[2]) {
			zeroRegs[canonReg(ops[0])] = true
			return
		}
	}
	switch mn {
	case "mov", "movz", "movsxd", "movsxb", "movsxw", "movsx", "movzxb", "movzxw", "movzx", "sxtw", "uxtw":
		if len(ops) >= 2 && isRegisterToken(ops[0]) {
			dst := canonReg(ops[0])
			if v, ok := parseImm(ops[1]); ok {
				if v == 0 {
					zeroRegs[dst] = true
				} else {
					delete(zeroRegs, dst)
				}
				return
			}
			if isZeroReg(strings.ToLower(strings.TrimSpace(ops[1]))) {
				zeroRegs[dst] = true
				return
			}
			if isRegisterToken(ops[1]) && zeroRegs[canonReg(ops[1])] {
				zeroRegs[dst] = true
				return
			}
			delete(zeroRegs, dst)
			return
		}
	}
	for _, d := range ins.DefRegs {
		delete(zeroRegs, canonReg(d))
	}
}

func isStoreMnemonic(mn string, ops []string) bool {
	switch mn {
	case "str", "stur", "strb", "sturb", "strh", "sturh", "stp", "stlr", "stlrb", "stlrh":
		return true
	case "mov", "movq", "movd", "movsd_xmm", "movss", "movapd", "movaps", "movupd", "movups":
		return len(ops) >= 2 && strings.HasPrefix(strings.TrimSpace(ops[0]), "[")
	}
	return false
}

func isStoreMemOperand(mn string, opIdx int) bool {
	switch mn {
	case "stp":
		return opIdx == 2
	case "str", "stur", "strb", "sturb", "strh", "sturh", "stlr", "stlrb", "stlrh":
		return opIdx == 1
	default:
		return opIdx == 0
	}
}

func is64BitPairReg(tok string) bool {
	t := strings.ToLower(strings.TrimSpace(tok))
	return strings.HasPrefix(t, "x") || strings.HasPrefix(t, "d")
}
