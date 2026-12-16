package decompiler

import (
	"regexp"
	"strings"
)

// Smi slow paths.
//
// Several value operations are compiled as a triangle: the fast path handles a
// Smi and branches straight to the continuation J, and the slow path S handles
// a heap object and falls into J. Both leave the same Dart value in the same
// register, so S is machinery, not source.
//
// Boxing and unboxing an int64 (the Smi and the Mint are the same int):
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
// the tagged pointer.
//
// The class id of a value that may be a Smi (F-035):
//
//	Assembler::LoadClassIdMayBeSmi / LoadTaggedClassIdMayBeSmi
//	(assembler_arm64.cc:1305-1326, assembler_x64.cc:2737-2779 @3.9.2 Read):
//	  result = kSmiCid                 ToRawSmi(kSmiCid) for the tagged form
//	  BranchIfSmi(object, &done)       tbz object, #0 / testq object, 1; je
//	  result = LoadClassId(object)     + SmiTag for the tagged form
//	done:
//
// kSmiCid is the class id of a Smi, so result is classId(object) on both
// paths. Here the fast path is not the value: the walk binds result to what S
// computes, lifted on the fast path's state. kSmiCid moves between SDK
// versions, so the immediate is only accepted when the binary's own class
// table names it `_Smi` (FuncIR.ClassNameForCID).
//
// Each is an idiom path (idiompath.go): the walk follows the fast path, and S
// takes no part in join-variable placement: a join of two forms of one value
// is not a choice between values.
//
// Matching is on instructions, never on rendered text: S has A as its only
// predecessor and J as its only successor, A branches to exactly S and J, and
// S's code is exactly the Mint allocation and value store, the Mint value
// load, or the class-id load, around nothing but the frame the stub call may
// need when the function has none (EnterDartFrame/LeaveDartFrame,
// BoxInt64Instr).

const mintValueFieldDisp = 7 // Mint::value_offset() (8) - kHeapObjectTag (1)

// smiTriangle recognises the triangle at A: S has A as its only predecessor
// and J as its only successor, and A branches to exactly S and J.
func (e *emitter) smiTriangle(a int) (idiomPath, bool) {
	blk := &e.fir.Blocks[a]
	n := len(e.fir.Blocks)
	s0, s1 := blk.Succs[0].BlockID, blk.Succs[1].BlockID
	for _, pair := range [][2]int{{s0, s1}, {s1, s0}} {
		s, j := pair[0], pair[1]
		if s < 0 || s >= n || j < 0 || j >= n || s == j {
			continue
		}
		sb := &e.fir.Blocks[s]
		if next, ok := onlySucc(sb); !ok || next != j || !onlyPred(sb, a) {
			continue
		}
		if e.isMintBoxSlowPath(sb) || isMintUnboxSlowPath(e.fir, blk, sb) {
			return idiomPath{fast: j, skip: []int{s}}, true
		}
		if reg, ok := classIDSlowPath(e.fir, blk, sb, j); ok {
			return idiomPath{fast: j, skip: []int{s}, reg: reg}, true
		}
	}
	return idiomPath{}, false
}

// classIDValueRe matches the lifted LoadClassId (classId(o)) and its SmiTag:
// `<< 1` (arm64 lsl / sbfiz) or, x64 SmiTag being addq(reg, reg), the value
// added to itself.
var classIDValueRe = regexp.MustCompile(`^\(?classId\(([^()]+)\)(?:( << 1)| \+ classId\(([^()]+)\))?\)?$`)

// classIDSlowPath recognises LoadClassIdMayBeSmi's triangle: S loads the class
// id of the object A's Smi test branches on, and A set the same register to
// (the tagged) kSmiCid on the way to j. It returns that register.
func classIDSlowPath(fir *FuncIR, a, sb *Block, j int) (string, bool) {
	if fir.ClassNameForCID == nil {
		return "", false
	}
	code := slowPathCode(fir, sb)
	if len(code) == 0 || len(code) > 3 {
		return "", false
	}
	reg := ""
	for _, ins := range code {
		if ins.Op != OpOther {
			return "", false
		}
		_, writes := inspectInstrRegUsage(ins, "")
		for _, w := range writes {
			c := canonReg(w)
			if reg == "" {
				reg = c
			} else if c != reg {
				return "", false
			}
		}
	}
	if reg == "" {
		return "", false
	}
	s := newLiftState(fir.NullReg)
	for _, ins := range code {
		ApplyOther(fir, s, ins)
	}
	raw := s.lookupReg(reg)
	tagged := false
	if untagged, wasSmi := untagSmiExpr(raw); wasSmi {
		raw, tagged = untagged, true
	} else {
		raw, _ = stripMask32(raw)
	}
	m := classIDValueRe.FindStringSubmatch(raw)
	if m == nil {
		return "", false
	}
	if m[3] != "" && m[3] != m[1] {
		return "", false
	}
	if m[2] != "" || m[3] != "" {
		tagged = true
	}
	object := canonReg(m[1])
	if !isRegisterToken(m[1]) || !smiTestBranchesTo(a, object, j) {
		return "", false
	}
	imm, ok := lastImmediateWrite(a, reg)
	if !ok {
		return "", false
	}
	if tagged {
		if imm%2 != 0 {
			return "", false
		}
		imm /= 2
	}
	// Private names carry their library's key: `_Smi@0150898`.
	name, _, _ := strings.Cut(fir.ClassNameForCID(int(imm)), "@")
	return reg, name == "_Smi"
}

// smiTestBranchesTo reports whether A ends in BranchIfSmi(object) whose Smi
// edge goes to j: arm64 TBZ/TBNZ of bit 0, x64 `test object, 1` + JE/JNE.
func smiTestBranchesTo(a *Block, object string, j int) bool {
	br := a.Instrs[len(a.Instrs)-1]
	takenIsJ := false
	for _, s := range a.Succs {
		if s.Cond == "T" {
			takenIsJ = s.BlockID == j
		}
	}
	if br.CondKind == "bittest0" || br.CondKind == "bittest1" {
		// bittest0 (TBZ) is taken for a Smi; bittest1 (TBNZ) for a heap object.
		return br.CondBit == 0 && canonReg(br.CondReg) == object && takenIsJ == (br.CondKind == "bittest0")
	}
	jmn, _ := splitOperands(strings.ToLower(br.Src))
	var takenIsSmi bool
	switch jmn {
	case "je", "jz":
		takenIsSmi = true
	case "jne", "jnz":
	default:
		return false
	}
	for k := len(a.Instrs) - 2; k >= 0; k-- {
		mn, ops := splitOperands(strings.ToLower(a.Instrs[k].Src))
		if mn == "test" && len(ops) == 2 {
			v, ok := parseImm(strings.TrimSpace(ops[1]))
			return ok && v == 1 && canonReg(strings.TrimSpace(ops[0])) == object && takenIsJ == takenIsSmi
		}
		if instrWritesFlags(mn) {
			return false
		}
	}
	return false
}

// instrWritesFlags reports x64 mnemonics between the Smi test and its branch
// that would change the flags (the SDK puts only a `mov` there).
func instrWritesFlags(mn string) bool { return mn != "mov" && mn != "movl" && mn != "movq" }

// lastImmediateWrite returns the immediate of the last instruction in a that
// writes reg, when it is a move of an immediate.
func lastImmediateWrite(a *Block, reg string) (int64, bool) {
	for k := len(a.Instrs) - 1; k >= 0; k-- {
		ins := a.Instrs[k]
		_, writes := inspectInstrRegUsage(ins, "")
		wrote := false
		for _, w := range writes {
			if canonReg(w) == reg {
				wrote = true
			}
		}
		if !wrote {
			continue
		}
		mn, ops := splitOperands(strings.ToLower(ins.Src))
		if (mn == "mov" || mn == "movz") && len(ops) == 2 {
			return parseImm(strings.TrimSpace(ops[1]))
		}
		return 0, false
	}
	return 0, false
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
