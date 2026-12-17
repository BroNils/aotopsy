package decompiler

import (
	"strings"

	"aotopsy/internal/decompiler/ir"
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
		if dstReg, srcReg, ok := e.isMintBoxSlowPath(blk, sb, j); ok {
			p := idiomPath{fast: j, skip: []int{s}}
			if dstReg != "" && srcReg != "" && dstReg != srcReg {
				p.reg = dstReg
				p.copyFrom = srcReg
			}
			return p, true
		}
		if dstReg, objReg, inPlace, ok := isMintUnboxSlowPath(e.fir, blk, sb, j); ok {
			p := idiomPath{fast: j, skip: []int{s}}
			if dstReg != "" {
				p.reg = dstReg
				if !inPlace && objReg != "" && objReg != dstReg {
					p.copyFrom = objReg
				} else {
					p.unwrapSmiUntag = true
				}
			}
			return p, true
		}
		if reg, ok := classIDSlowPath(e.fir, blk, sb, j); ok {
			return idiomPath{fast: j, skip: []int{s}, reg: reg}, true
		}
	}
	return idiomPath{}, false
}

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
	raw := s.lookupRegExpr(reg)
	tagged := false
	var cid *ir.ClassID
	if u, wasTagged := ir.UntagClassID(raw); wasTagged {
		cid, tagged = u, true
	} else {
		unmasked, _ := ir.StripUint32Mask(raw)
		var okC bool
		cid, okC = unmasked.(*ir.ClassID)
		if !okC {
			return "", false
		}
	}
	v, okV := cid.X.(*ir.Var)
	if !okV || !isRegisterToken(v.Name) {
		return "", false
	}
	object := canonReg(v.Name)
	if !smiTestBranchesTo(a, object, j) {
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
	name, _, _ := strings.Cut(fir.ClassNameForCID(int(imm)), "@")
	return reg, name == "_Smi"
}

func takenEdgeGoesTo(a *Block, target int) bool {
	for _, s := range a.Succs {
		if s.Cond == "T" {
			return s.BlockID == target
		}
	}
	return false
}

// smiTestBranchesTo reports whether A ends in BranchIfSmi(object) whose Smi
// edge goes to j: arm64 TBZ/TBNZ of bit 0, x64 `test object, 1` + JE/JNE.
func smiTestBranchesTo(a *Block, object string, j int) bool {
	br := a.Instrs[len(a.Instrs)-1]
	takenIsJ := takenEdgeGoesTo(a, j)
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

// smiFitBranchToJoin verifies that predecessor block a ends with a Smi-fit
// branch from BoxInt64Instr / BoxInteger32Instr whose fast-path edge goes to j
// (SDK il_arm64.cc / il_x64.cc: b.eq/b.vc/jno/jb/je -> done, or inverted -> slow).
func smiFitBranchToJoin(a *Block, j int) bool {
	if len(a.Instrs) == 0 {
		return false
	}
	br := a.Instrs[len(a.Instrs)-1]
	takenIsJ := takenEdgeGoesTo(a, j)
	if br.CondKind == "cmp" && br.CondCode != "" {
		switch strings.ToLower(br.CondCode) {
		case "eq", "vc", "lo", "cc":
			return takenIsJ
		case "ne", "vs", "hs", "cs":
			return !takenIsJ
		default:
			return false
		}
	}
	jmn, _ := splitOperands(strings.ToLower(br.Src))
	switch jmn {
	case "je", "jz", "jno", "jb", "jc", "jnae", "b.eq", "b.vc", "b.lo", "b.cc":
		return takenIsJ
	case "jne", "jnz", "jo", "jae", "jnb", "jnc", "b.ne", "b.vs", "b.hs", "b.cs":
		return !takenIsJ
	default:
		return false
	}
}

// blockSmiTagsInto verifies that the last write to dstReg in block a is a
// SmiTag of srcReg (SDK BoxInt64Instr / BoxInteger32Instr).
func blockSmiTagsInto(a *Block, dstReg, srcReg string) bool {
	for k := len(a.Instrs) - 2; k >= 0; k-- {
		ins := a.Instrs[k]
		_, writes := inspectInstrRegUsage(ins, "")
		wrote := false
		for _, w := range writes {
			if canonReg(w) == dstReg {
				wrote = true
				break
			}
		}
		if !wrote {
			continue
		}
		mn, ops := splitOperands(strings.ToLower(ins.Src))
		// x64 BoxInteger32 emits `movsxd out, out` after `addl out, out`.
		if (mn == "movsxd" || mn == "sxtw") && len(ops) == 2 &&
			canonReg(strings.TrimSpace(ops[0])) == dstReg && canonReg(strings.TrimSpace(ops[1])) == dstReg {
			continue
		}
		switch mn {
		case "sbfiz", "ubfiz":
			// sbfiz out, in, #1, #31 (or #32)
			if len(ops) == 4 && canonReg(strings.TrimSpace(ops[0])) == dstReg &&
				canonReg(strings.TrimSpace(ops[1])) == srcReg {
				shift, okS := parseImm(strings.TrimSpace(ops[2]))
				return okS && shift == 1
			}
			return false
		case "lsl":
			// lsl out, in, #1
			if len(ops) == 3 && canonReg(strings.TrimSpace(ops[0])) == dstReg &&
				canonReg(strings.TrimSpace(ops[1])) == srcReg {
				shift, okS := parseImm(strings.TrimSpace(ops[2]))
				return okS && shift == 1
			}
			return false
		case "adds", "add", "addl", "addq":
			// arm64 `adds out, in, in` or x64 `add out, out` (preceded by `mov out, in` or out==in)
			if len(ops) == 3 {
				return canonReg(strings.TrimSpace(ops[0])) == dstReg &&
					canonReg(strings.TrimSpace(ops[1])) == srcReg &&
					canonReg(strings.TrimSpace(ops[2])) == srcReg
			}
			if len(ops) == 2 && canonReg(strings.TrimSpace(ops[0])) == dstReg &&
				canonReg(strings.TrimSpace(ops[1])) == dstReg {
				if dstReg == srcReg {
					return true
				}
				return prevWriteCopiesReg(a, k-1, dstReg, srcReg)
			}
			return false
		case "shl", "shll", "shlq":
			if len(ops) == 2 && canonReg(strings.TrimSpace(ops[0])) == dstReg {
				shift, okS := parseImm(strings.TrimSpace(ops[1]))
				if !okS || shift != 1 {
					return false
				}
				if dstReg == srcReg {
					return true
				}
				return prevWriteCopiesReg(a, k-1, dstReg, srcReg)
			}
			return false
		case "lea", "leaq":
			// x64 `lea out, [value+value]` or `lea out, [value*2]`
			if len(ops) == 2 && canonReg(strings.TrimSpace(ops[0])) == dstReg {
				m := strings.ReplaceAll(strings.TrimSpace(ops[1]), " ", "")
				m = strings.TrimPrefix(strings.TrimSuffix(m, "]"), "[")
				if strings.Contains(m, "+") {
					parts := strings.Split(m, "+")
					return len(parts) == 2 && canonReg(parts[0]) == srcReg && canonReg(parts[1]) == srcReg
				}
				if strings.Contains(m, "*") {
					parts := strings.Split(m, "*")
					return len(parts) == 2 &&
						((canonReg(parts[0]) == srcReg && parts[1] == "2") ||
							(parts[0] == "2" && canonReg(parts[1]) == srcReg))
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

func prevWriteCopiesReg(a *Block, fromIdx int, dstReg, srcReg string) bool {
	for k := fromIdx; k >= 0; k-- {
		ins := a.Instrs[k]
		_, writes := inspectInstrRegUsage(ins, "")
		wrote := false
		for _, w := range writes {
			if canonReg(w) == dstReg {
				wrote = true
				break
			}
		}
		if !wrote {
			continue
		}
		mn, ops := splitOperands(strings.ToLower(ins.Src))
		if (mn == "mov" || mn == "movq" || mn == "movl" || mn == "movsxd") && len(ops) == 2 {
			return canonReg(strings.TrimSpace(ops[0])) == dstReg && canonReg(strings.TrimSpace(ops[1])) == srcReg
		}
		return false
	}
	return false
}

// blockSmiUntagsInto verifies that the last write to dstReg in block a before
// the branch is an ARM64 SmiUntag (`sbfx dst, obj, #1, #31`, `asr dst, obj, #1`,
// or `sbfm dst, obj, #1, ...`).
func blockSmiUntagsIntoA64(a *Block, dstReg, objReg string) bool {
	for k := len(a.Instrs) - 2; k >= 0; k-- {
		ins := a.Instrs[k]
		_, writes := inspectInstrRegUsage(ins, "")
		wrote := false
		for _, w := range writes {
			if canonReg(w) == dstReg {
				wrote = true
				break
			}
		}
		if !wrote {
			continue
		}
		mn, ops := splitOperands(strings.ToLower(ins.Src))
		switch mn {
		case "sbfx", "sbfm":
			if len(ops) == 4 && canonReg(strings.TrimSpace(ops[0])) == dstReg &&
				canonReg(strings.TrimSpace(ops[1])) == objReg {
				lsb, okL := parseImm(strings.TrimSpace(ops[2]))
				return okL && lsb == 1
			}
			return false
		case "asr":
			if len(ops) == 3 && canonReg(strings.TrimSpace(ops[0])) == dstReg &&
				canonReg(strings.TrimSpace(ops[1])) == objReg {
				shift, okS := parseImm(strings.TrimSpace(ops[2]))
				return okS && shift == 1
			}
			return false
		default:
			return false
		}
	}
	return false
}

// isMintBoxSlowPath: a call to an AllocateMint stub, then the unboxed int64
// value stored at +7 of the stub's result, behind a Smi-fit branch in a whose
// fast-path edge goes to j and whose SmiTag writes dstReg from srcReg.
// Returns (boxDstReg, unboxedValReg, ok).
func (e *emitter) isMintBoxSlowPath(a, sb *Block, j int) (dstReg, srcReg string, ok bool) {
	code := slowPathCode(e.fir, sb)
	if len(code) != 2 || code[0].Op != OpCall || code[1].Op != OpOther {
		return "", "", false
	}
	name := e.slowPathCalleeName(code[0], nil)
	if !strings.Contains(strings.ToLower(strings.ReplaceAll(name, "_", "")), "allocatemint") {
		return "", "", false
	}
	mn, ops := splitOperands(strings.ToLower(code[1].Src))
	if len(ops) != 2 {
		return "", "", false
	}
	memTok, valTok := ops[1], ops[0] // arm64 str/stur value, [mem]
	if mn == "mov" {
		memTok, valTok = ops[0], ops[1] // x64 mov [mem], value
	} else if mn != "str" && mn != "stur" {
		return "", "", false
	}
	mem, val := parseOperand(memTok), parseOperand(valTok)
	if !mem.isMem || val.isMem || !mem.hasDisp || mem.memDisp != mintValueFieldDisp ||
		canonReg(mem.memBase) != canonReg(e.fir.ReturnReg) {
		return "", "", false
	}
	if !isRegisterToken(val.raw) {
		return "", "", false
	}
	dst, src := canonReg(mem.memBase), canonReg(val.raw)
	if !smiFitBranchToJoin(a, j) || !blockSmiTagsInto(a, dst, src) {
		return "", "", false
	}
	return dst, src, true
}

// isMintUnboxSlowPath: one load of a register from +7 of a Mint, behind the
// Smi test of LoadInt64FromBoxOrSmi: on arm64 a TBZ/TBNZ of bit 0 of the very
// object loaded from (with fast-path SmiUntag into dst); on x64 the carry of
// the `sar r, 1` that untagged into the register the load rewrites (with
// NOT_CARRY jumping to j). Returns (dstReg, objReg, inPlace, ok).
func isMintUnboxSlowPath(fir *FuncIR, a, sb *Block, j int) (dstReg, objReg string, inPlace, ok bool) {
	code := slowPathCode(fir, sb)
	if len(code) != 1 || code[0].Op != OpOther {
		return "", "", false, false
	}
	mn, ops := splitOperands(strings.ToLower(code[0].Src))
	switch mn {
	case "ldr", "ldur", "mov", "movsxd", "movsxw":
	default:
		return "", "", false, false
	}
	if len(ops) != 2 {
		return "", "", false, false
	}
	dst, mem := parseOperand(ops[0]), parseOperand(ops[1])
	if dst.isMem || !isRegisterToken(dst.raw) || !mem.isMem || !mem.hasDisp {
		return "", "", false, false
	}
	// Tagged pointer + 7, or -- non-compressed x64, where SmiUntag(value) has
	// already halved the register -- Address(value, TIMES_2, Mint::value_offset())
	// or Address(value, value, TIMES_1, Mint::value_offset()), printed `[2*r+0x8]`
	// or `[r+r+0x8]`.
	base := strings.ReplaceAll(mem.memBase, " ", "")
	untaggedForm := mem.memDisp == mintValueFieldDisp+1 &&
		(base == "2*"+dst.raw || base == dst.raw+"*2" || base == dst.raw+"+"+dst.raw)
	if mem.memDisp != mintValueFieldDisp && !untaggedForm {
		return "", "", false, false
	}
	br := a.Instrs[len(a.Instrs)-1]
	takenIsJ := takenEdgeGoesTo(a, j)
	if br.CondKind == "bittest0" || br.CondKind == "bittest1" {
		if br.CondBit == 0 && canonReg(br.CondReg) == canonReg(mem.memBase) &&
			takenIsJ == (br.CondKind == "bittest0") {
			d, o := canonReg(dst.raw), canonReg(mem.memBase)
			if !blockSmiUntagsIntoA64(a, d, o) {
				return "", "", false, false
			}
			return d, o, d == o, true
		}
		return "", "", false, false
	}
	if len(a.Instrs) < 2 {
		return "", "", false, false
	}
	jmn, _ := splitOperands(strings.ToLower(br.Src))
	var takenIsSmi bool
	switch jmn {
	case "jae", "jnb", "jnc":
		takenIsSmi = true
	case "jb", "jc", "jnae":
	default:
		return "", "", false, false
	}
	if takenIsJ != takenIsSmi {
		return "", "", false, false
	}
	smn, sops := splitOperands(strings.ToLower(a.Instrs[len(a.Instrs)-2].Src))
	if smn != "sar" || len(sops) != 2 {
		return "", "", false, false
	}
	amount, okImm := parseImm(strings.TrimSpace(sops[1]))
	if !okImm || amount != 1 || canonReg(strings.TrimSpace(sops[0])) != canonReg(dst.raw) {
		return "", "", false, false
	}
	d := canonReg(dst.raw)
	if untaggedForm {
		return d, "", true, true
	}
	o := canonReg(mem.memBase)
	if d != o && !prevWriteCopiesReg(a, len(a.Instrs)-3, d, o) {
		return "", "", false, false
	}
	return d, o, d == o, true
}
