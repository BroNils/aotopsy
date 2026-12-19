package decompiler

import (
	"strings"
)

// LiveInArgIndices deduces a function's incoming argument registers
// by analyzing which argument registers (fir.ArgRegs) are read before being
// written across the function's basic blocks.
//
// When cross-function call-site evidence (fir.ArgRegIndices) is unavailable,
// this replaces the blind 8-argument (arg0..arg7) fallback with real
// intraprocedural liveness, cutting false parameter declarations by >90%.
//
// It is exported because typetrack uses the same callee-side evidence to
// distinguish a real incoming receiver register from a stack-called function.
// Keeping one liveness implementation prevents the decompiler and typetrack
// from making contradictory calling-convention claims.
func LiveInArgIndices(fir *FuncIR) []int {
	if fir == nil || len(fir.ArgRegs) == 0 {
		return nil
	}

	numArgs := len(fir.ArgRegs)
	if numArgs > 8 {
		numArgs = 8
	}

	// Build register alias map for fast lookup:
	// alias -> arg index
	aliasMap := make(map[string]int)
	for i := 0; i < numArgs; i++ {
		reg := strings.ToLower(fir.ArgRegs[i])
		aliasMap[reg] = i
		// ARM64 aliases (x0..x7 -> w0..w7)
		if strings.HasPrefix(reg, "x") {
			wReg := "w" + reg[1:]
			aliasMap[wReg] = i
		}
		// x86_64 aliases (rdi -> edi/di/dil, rsi -> esi/si/sil, etc.)
		switch reg {
		case "rdi":
			aliasMap["edi"] = i
			aliasMap["di"] = i
			aliasMap["dil"] = i
		case "rsi":
			aliasMap["esi"] = i
			aliasMap["si"] = i
			aliasMap["sil"] = i
		case "rdx":
			aliasMap["edx"] = i
			aliasMap["dx"] = i
			aliasMap["dl"] = i
			aliasMap["dh"] = i
		case "rbx":
			aliasMap["ebx"] = i
			aliasMap["bx"] = i
			aliasMap["bl"] = i
			aliasMap["bh"] = i
		case "rcx":
			aliasMap["ecx"] = i
			aliasMap["cx"] = i
			aliasMap["cl"] = i
			aliasMap["ch"] = i
		case "r8":
			aliasMap["r8d"] = i
			aliasMap["r8l"] = i
			aliasMap["r8w"] = i
			aliasMap["r8b"] = i
		case "r9":
			aliasMap["r9d"] = i
			aliasMap["r9l"] = i
			aliasMap["r9w"] = i
			aliasMap["r9b"] = i
		}
	}

	return liveInIndicesForAliasMap(fir, aliasMap, numArgs, fir.ReturnReg)
}

// LiveInFpuArgIndices deduces which unboxed-double argument registers
// (fir.FpuArgRegs: ARM64 v0..v5, x64 xmm1..xmm6; SDK DartCallingConvention::
// kFpuRegistersForArgs) are read before being written on entry to fir.
func LiveInFpuArgIndices(fir *FuncIR) []int {
	if fir == nil || len(fir.FpuArgRegs) == 0 {
		return nil
	}
	numArgs := len(fir.FpuArgRegs)
	if numArgs > 8 {
		numArgs = 8
	}
	aliasMap := make(map[string]int, numArgs*6)
	for i := 0; i < numArgs; i++ {
		reg := strings.ToLower(fir.FpuArgRegs[i])
		aliasMap[reg] = i
		if len(reg) >= 2 && (reg[0] == 'v' || reg[0] == 'd' || reg[0] == 's' || reg[0] == 'q') && isAllDigits(reg[1:]) {
			num := reg[1:]
			for _, p := range []string{"v", "d", "s", "q", "h", "b"} {
				aliasMap[p+num] = i
			}
		}
	}
	// On ARM64, FpuArgRegs[0] and FpuReturnReg are both v0: for a proven
	// `double`-returning passthrough function (`double id(double x) => x;`),
	// OpReturn itself reads v0. Leave empty for non-double functions so void/int
	// functions never fabricate an unused farg0.
	retReg := ""
	if fir.ReturnType == "double" {
		retReg = fir.FpuReturnReg
	}
	return liveInIndicesForAliasMap(fir, aliasMap, numArgs, retReg)
}

func liveInIndicesForAliasMap(fir *FuncIR, aliasMap map[string]int, numArgs int, retReg string) []int {
	// Compute block-local upward-exposed uses and defs, then solve argument
	// liveness over the CFG. The old global scan let a write in one block/path
	// suppress a read in an unrelated block simply because that block appeared
	// later in the slice. It also returned every slot 0..max(read), inventing
	// dense parameters when only sparse registers were live on entry.
	use := make([]uint16, len(fir.Blocks))
	def := make([]uint16, len(fir.Blocks))
	for bi := range fir.Blocks {
		var seenDef uint16
		for _, ins := range fir.Blocks[bi].Instrs {
			reads, writes := inspectInstrRegUsage(ins, retReg)
			for _, r := range reads {
				if idx, ok := aliasMap[r]; ok && idx < 16 {
					bit := uint16(1) << idx
					if seenDef&bit == 0 {
						use[bi] |= bit
					}
				}
			}
			for _, w := range writes {
				if idx, ok := aliasMap[w]; ok && idx < 16 {
					seenDef |= uint16(1) << idx
				}
			}
		}
		def[bi] = seenDef
	}

	liveIn := make([]uint16, len(fir.Blocks))
	liveOut := make([]uint16, len(fir.Blocks))
	for changed := true; changed; {
		changed = false
		for bi := len(fir.Blocks) - 1; bi >= 0; bi-- {
			var out uint16
			for _, succ := range fir.Blocks[bi].Succs {
				if succ.BlockID >= 0 && succ.BlockID < len(liveIn) {
					out |= liveIn[succ.BlockID]
				}
			}
			in := use[bi] | (out &^ def[bi])
			if in != liveIn[bi] || out != liveOut[bi] {
				liveIn[bi], liveOut[bi] = in, out
				changed = true
			}
		}
	}

	entryID := 0
	if id, ok := fir.BlockByVA(fir.EntryVA); ok {
		entryID = id
	}
	if entryID < 0 || entryID >= len(liveIn) {
		return nil
	}
	var idx []int
	for i := 0; i < numArgs; i++ {
		if liveIn[entryID]&(uint16(1)<<i) != 0 {
			idx = append(idx, i)
		}
	}
	return idx
}

// inspectInstrRegUsage extracts the set of registers read and written by an instruction.
func inspectInstrRegUsage(ins Instr, returnReg string) (reads []string, writes []string) {
	if ins.Op == OpReturn {
		if returnReg != "" {
			reads = append(reads, strings.ToLower(returnReg))
		}
		return reads, writes
	}
	if ins.regUsageCached {
		return ins.cachedReads, ins.cachedWrites
	}

	src := strings.TrimSpace(ins.Src)
	if src == "" {
		return reads, writes
	}

	// Strip comments
	if idx := strings.Index(src, "//"); idx >= 0 {
		src = strings.TrimSpace(src[:idx])
	}
	if idx := strings.Index(src, "/*"); idx >= 0 {
		src = strings.TrimSpace(src[:idx])
	}
	if src == "" {
		return reads, writes
	}

	// Split mnemonic and operands
	fields := strings.SplitN(src, " ", 2)
	mnemonic := strings.ToLower(fields[0])
	var opsText string
	if len(fields) > 1 {
		opsText = strings.TrimSpace(fields[1])
	}

	tokens := tokenizeOperands(opsText)
	dstIsMem := len(tokens) > 0 && strings.Contains(tokens[0], "[")

	switch {
	case mnemonic == "call" || mnemonic == "blr" || mnemonic == "br":
		// Indirect call/branch targets are operands that are READ to obtain the
		// destination. Treating operand 0 as the generic destination register
		// erases a legitimate incoming function-pointer argument from liveness.
		for _, t := range tokens {
			reads = append(reads, extractRegsFromToken(t)...)
		}
	case mnemonic == "cmp" || mnemonic == "cmn" || mnemonic == "tst" || mnemonic == "test" ||
		mnemonic == "fcmp" || mnemonic == "fcmpe" ||
		mnemonic == "ucomisd" || mnemonic == "comisd" || mnemonic == "ucomiss" || mnemonic == "comiss":
		for _, t := range tokens {
			reads = append(reads, extractRegsFromToken(t)...)
		}
	case mnemonic == "cbz" || mnemonic == "cbnz" || mnemonic == "tbz" || mnemonic == "tbnz":
		if len(tokens) > 0 {
			reads = append(reads, extractRegsFromToken(tokens[0])...)
		}
	case strings.HasPrefix(mnemonic, "str") || strings.HasPrefix(mnemonic, "stur") || strings.HasPrefix(mnemonic, "stp") ||
		mnemonic == "push" || mnemonic == "pushq":
		// Stores and pushes read all registers (value and address).
		for _, t := range tokens {
			reads = append(reads, extractRegsFromToken(t)...)
		}
	case strings.HasPrefix(mnemonic, "ldr") || strings.HasPrefix(mnemonic, "ldur"):
		if len(tokens) > 0 {
			writes = append(writes, extractRegsFromToken(tokens[0])...)
		}
		if len(tokens) > 1 {
			for _, t := range tokens[1:] {
				reads = append(reads, extractRegsFromToken(t)...)
			}
		}
	case strings.HasPrefix(mnemonic, "ldp"):
		if len(tokens) >= 2 {
			writes = append(writes, extractRegsFromToken(tokens[0])...)
			writes = append(writes, extractRegsFromToken(tokens[1])...)
			for _, t := range tokens[2:] {
				reads = append(reads, extractRegsFromToken(t)...)
			}
		}
	case mnemonic == "bfi" || mnemonic == "bfxil" || strings.HasPrefix(mnemonic, "cmov"):
		// Bitfield insert keeps the destination's other bits, and CMOVcc keeps
		// the destination when the condition is false: both read it.
		if len(tokens) > 0 {
			regs := extractRegsFromToken(tokens[0])
			reads = append(reads, regs...)
			if !dstIsMem {
				writes = append(writes, regs...)
			}
		}
		for _, t := range tokens[1:] {
			reads = append(reads, extractRegsFromToken(t)...)
		}
	case mnemonic == "xchg":
		// x86 XCHG swaps its operands: each is read and written.
		for _, t := range tokens {
			regs := extractRegsFromToken(t)
			reads = append(reads, regs...)
			if !strings.Contains(t, "[") {
				writes = append(writes, regs...)
			}
		}
	case mnemonic == "cqo" || mnemonic == "cdq":
		// Sign-extends RAX into RDX (the IDIV dividend set-up).
		reads = append(reads, "rax")
		writes = append(writes, "rdx")
	case mnemonic == "movk":
		// ARM64 MOVK replaces one 16-bit lane and preserves every other bit of
		// the destination. The old destination is therefore both read and
		// written. Treating it as a pure write can hide a genuine live-in arg.
		if len(tokens) > 0 {
			regs := extractRegsFromToken(tokens[0])
			reads = append(reads, regs...)
			writes = append(writes, regs...)
		}
		for _, t := range tokens[1:] {
			reads = append(reads, extractRegsFromToken(t)...)
		}
	case mnemonic == "mov" || mnemonic == "movz" || mnemonic == "movn" || mnemonic == "fmov" ||
		mnemonic == "movsd" || mnemonic == "movss" || mnemonic == "movaps" || mnemonic == "movups" ||
		mnemonic == "movapd" || mnemonic == "movupd" || mnemonic == "movd" || mnemonic == "movq" ||
		mnemonic == "movzx" || mnemonic == "movsx" || mnemonic == "movsxd":
		if len(tokens) > 0 {
			regs := extractRegsFromToken(tokens[0])
			if dstIsMem {
				// x86 store `mov [rdi+7], rax`: base/index registers in dst are READ, not written.
				reads = append(reads, regs...)
			} else {
				writes = append(writes, regs...)
			}
		}
		if len(tokens) > 1 {
			reads = append(reads, extractRegsFromToken(tokens[1])...)
		}
	case mnemonic == "sub" && len(tokens) >= 3:
		// ARM64 SUB is three-address: sub Rd, Rn, Operand. Rd is a pure
		// destination; only Rn/Operand are read. The x86 form below is
		// two-address and therefore has different liveness.
		writes = append(writes, extractRegsFromToken(tokens[0])...)
		for _, t := range tokens[1:] {
			reads = append(reads, extractRegsFromToken(t)...)
		}
	case mnemonic == "xor" || mnemonic == "sub" ||
		mnemonic == "xorps" || mnemonic == "xorpd" || mnemonic == "pxor" ||
		(len(tokens) == 2 && isX86TwoOperandRMW(mnemonic)):
		// Check for x86 zeroing idiom: xor reg, reg / sub reg, reg / xorpd xmm, xmm
		if !dstIsMem && len(tokens) >= 2 && strings.EqualFold(tokens[0], tokens[1]) {
			writes = append(writes, extractRegsFromToken(tokens[0])...)
			return reads, writes
		}
		if len(tokens) > 0 {
			regs := extractRegsFromToken(tokens[0])
			reads = append(reads, regs...)
			if !dstIsMem {
				writes = append(writes, regs...)
			}
		}
		if len(tokens) > 1 {
			reads = append(reads, extractRegsFromToken(tokens[1])...)
		}
	case len(tokens) == 1 && isX86UnaryRMW(mnemonic):
		// x86 INC/DEC/NEG/NOT update their sole operand in place.
		regs := extractRegsFromToken(tokens[0])
		reads = append(reads, regs...)
		if !dstIsMem {
			writes = append(writes, regs...)
		}
	case len(tokens) == 1 && (mnemonic == "mul" || mnemonic == "imul"):
		// One-operand x86 MUL/IMUL multiply the explicit source by RAX and
		// write RDX:RAX. The explicit source is not a destination.
		reads = append(reads, extractRegsFromToken(tokens[0])...)
		reads = append(reads, "rax")
		writes = append(writes, "rax", "rdx")
	case len(tokens) == 1 && (mnemonic == "div" || mnemonic == "idiv"):
		// DIV/IDIV consume RDX:RAX and the explicit divisor, then replace
		// RDX:RAX with remainder/quotient.
		reads = append(reads, extractRegsFromToken(tokens[0])...)
		reads = append(reads, "rax", "rdx")
		writes = append(writes, "rax", "rdx")
	case mnemonic == "lea":
		if len(tokens) > 0 {
			writes = append(writes, extractRegsFromToken(tokens[0])...)
		}
		if len(tokens) > 1 {
			reads = append(reads, extractRegsFromToken(tokens[1])...)
		}
	default:
		// General 3-operand ALU (add Rd, Rn, Rm) on ARM64 or 2-operand on x86
		if len(tokens) > 0 {
			regs := extractRegsFromToken(tokens[0])
			if dstIsMem {
				reads = append(reads, regs...)
			} else {
				writes = append(writes, regs...)
			}
		}
		if len(tokens) > 1 {
			for _, t := range tokens[1:] {
				reads = append(reads, extractRegsFromToken(t)...)
			}
		}
	}

	return reads, writes
}

func isX86TwoOperandRMW(mnemonic string) bool {
	switch mnemonic {
	case "add", "adc", "sbb", "and", "or", "imul",
		"shl", "sal", "shr", "sar", "rol", "ror",
		// SSE scalar arithmetic is two-operand and destructive too:
		// `mulsd xmm0, xmm1` is xmm0 = xmm0 * xmm1.
		"addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd",
		"addss", "subss", "mulss", "divss", "minss", "maxss",
		"xorps", "xorpd", "pxor", "andps", "andpd", "orps", "orpd":
		return true
	}
	return false
}

func isX86UnaryRMW(mnemonic string) bool {
	switch mnemonic {
	case "inc", "dec", "neg", "not":
		return true
	}
	return false
}

func tokenizeOperands(ops string) []string {
	if ops == "" {
		return nil
	}
	var tokens []string
	var cur strings.Builder
	inBracket := false
	for i := 0; i < len(ops); i++ {
		c := ops[i]
		switch c {
		case '[':
			inBracket = true
			cur.WriteByte(c)
		case ']':
			inBracket = false
			cur.WriteByte(c)
		case ',':
			if !inBracket {
				tokens = append(tokens, strings.TrimSpace(cur.String()))
				cur.Reset()
			} else {
				cur.WriteByte(c)
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, strings.TrimSpace(cur.String()))
	}
	return tokens
}

func extractRegsFromToken(token string) []string {
	token = strings.TrimSpace(strings.ToLower(token))
	token = strings.Trim(token, "[]#")
	var regs []string
	parts := strings.FieldsFunc(token, func(r rune) bool {
		return r == ' ' || r == ',' || r == '+' || r == '-' || r == '*' || r == ':' || r == '!'
	})
	for _, p := range parts {
		p = strings.TrimPrefix(p, "#")
		if isRegisterToken(p) {
			regs = append(regs, p)
		}
	}
	return regs
}

func isRegisterToken(tok string) bool {
	if tok == "" {
		return false
	}
	// ARM64 registers: x0..x30, w0..w30, sp, xzr, wzr, ip0, ip1, lr, fp, and
	// the SIMD&FP views b/h/s/d/q/v 0..31 -- a double lives in d0 and is
	// returned in v0, so FP registers carry values like any other.
	if len(tok) >= 2 && strings.IndexByte("xwbhsdqv", tok[0]) >= 0 {
		num := tok[1:]
		if len(num) <= 2 && isAllDigits(num) {
			return true
		}
	}
	// x86-64 SSE registers.
	if strings.HasPrefix(tok, "xmm") && len(tok) > 3 && len(tok) <= 5 && isAllDigits(tok[3:]) {
		return true
	}
	switch tok {
	case "sp", "xzr", "wzr", "lr", "fp", "ip0", "ip1",
		"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
		"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
		"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
		"r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
		"r8l", "r9l", "r10l", "r11l", "r12l", "r13l", "r14l", "r15l",
		"ax", "bx", "cx", "dx", "si", "di", "bp",
		"al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl",
		"r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
		"r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b":
		return true
	}
	return false
}
