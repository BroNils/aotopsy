package disasm

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
)

// ARM32ScanResult carries decoded A32 instructions, call edges, and ObjectPool
// string references extracted in a single pass over one ARM32 function.
type ARM32ScanResult struct {
	Insts      []Inst
	Edges      []CallEdge
	StringRefs []StringRefRecord
}

var arm32CondSuffix = [16]string{
	"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
	"hi", "ls", "ge", "lt", "gt", "le", "", "nv",
}

var arm32RegNames = [16]string{
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
	"r8", "r9", "r10", "fp", "ip", "sp", "lr", "pc",
}

var arm32DPOps = [16]string{
	"and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc",
	"tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn",
}

var arm32ShiftNames = [4]string{"lsl", "lsr", "asr", "ror"}

// DisassembleARM32 decodes ARMv7 A32 (32-bit fixed-width) instructions from
// data, optionally annotating direct branch targets via opts.Symbols.
func DisassembleARM32(data []byte, opts Options) []Inst {
	maxSteps := opts.effectiveMax()
	full := len(data) / 4
	n := full
	if len(data)%4 != 0 {
		n++
	}
	if n > maxSteps {
		n = maxSteps
	}
	out := make([]Inst, 0, n)
	for i := 0; i < full && len(out) < maxSteps; i++ {
		off := i * 4
		addr := opts.BaseAddr + uint64(off)
		raw := binary.LittleEndian.Uint32(data[off : off+4])
		out = append(out, decodeARM32Inst(raw, addr, opts.Symbols))
	}
	if rem := len(data) % 4; rem != 0 && len(out) < maxSteps {
		off := full * 4
		addr := opts.BaseAddr + uint64(off)
		var b strings.Builder
		for i := 0; i < rem; i++ {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "0x%02x", data[off+i])
		}
		ops := b.String()
		out = append(out, Inst{
			Addr:     addr,
			Size:     rem,
			Mnemonic: ".byte",
			Operands: ops,
			Text:     ".byte " + ops,
			Bad:      true,
		})
	}
	return out
}

// ARM32PoolLoadCallback is called for each resolved ARM32 ObjectPool load.
// Returning false stops scanning early.
type ARM32PoolLoadCallback func(pc uint64, poolIdx int) bool

// ScanARM32PoolLoads walks an ARM32 A32 instruction slice and invokes cb for
// every statically-resolved ObjectPool access:
//   - direct pre-indexed non-writeback `ldr rt, [r5, #imm12]`
//   - split high-index load `add rd, r5, #imm_hi` followed by `ldr rt, [rd, #imm_lo]`
//     (SDK runtime/vm/compiler/assembler/assembler_arm.cc:1575-1587 for indices >= 1023)
func ScanARM32PoolLoads(data []byte, baseAddr uint64, cb ARM32PoolLoadCallback) {
	if cb == nil {
		return
	}
	// Pre-scan intra-function branch targets so split ADD+LDR pool bases never
	// bleed across control-flow joins.
	fnEnd := baseAddr + uint64(len(data))
	joinTargets := make(map[uint64]bool)
	for off := 0; off+4 <= len(data); off += 4 {
		raw := binary.LittleEndian.Uint32(data[off : off+4])
		pc := baseAddr + uint64(off)
		fi := arm32FlowInfo(raw, pc)
		if fi.HasTarget && fi.Target >= baseAddr && fi.Target < fnEnd {
			joinTargets[fi.Target] = true
		}
	}

	var ppBase [16]int32
	var ppValid [16]bool
	clearBases := func() {
		ppValid = [16]bool{}
	}

	for off := 0; off+4 <= len(data); off += 4 {
		raw := binary.LittleEndian.Uint32(data[off : off+4])
		pc := baseAddr + uint64(off)
		if joinTargets[pc] {
			clearBases()
		}
		cond := (raw >> 28) & 0xf
		if cond == 0xf {
			if ((raw >> 25) & 0x7) == 0x5 {
				clearBases() // BLX imm clobbers caller-saved temps
			}
			continue
		}
		// Calls and branches reset local base tracking.
		if ((raw >> 25) & 0x7) == 0x5 {
			clearBases()
			continue
		}
		if (raw&0x0ffffff0) == 0x012fff10 || (raw&0x0ffffff0) == 0x012fff30 {
			clearBases()
			continue
		}

		// Split pool base: `add rd, r5, #imm` (unconditional DP imm, opcode=4 ADD, Rn=R5).
		if cond == 0xe && ((raw>>26)&0x3) == 0x0 && ((raw>>25)&1) == 1 && ((raw>>21)&0xf) == 4 {
			rn := int((raw >> 16) & 0xf)
			rd := int((raw >> 12) & 0xf)
			rot := int((raw>>8)&0xf) * 2
			imm := int32(bits.RotateLeft32(raw&0xff, -rot))
			if rn == sdk.ARM32PoolReg && rd != sdk.ARM32PoolReg && rd != sdk.ARM32PCReg {
				ppBase[rd] = imm
				ppValid[rd] = true
				continue
			}
			ppValid[rd] = false
			continue
		}

		// Pre-indexed non-writeback LDR word: bits[27:26]=01, I=0, P=1, B=0, W=0, L=1.
		if ((raw>>26)&0x3) == 0x1 && ((raw>>25)&1) == 0 && ((raw>>24)&1) == 1 &&
			((raw>>22)&1) == 0 && ((raw>>21)&1) == 0 && ((raw>>20)&1) == 1 {
			rn := int((raw >> 16) & 0xf)
			rt := int((raw >> 12) & 0xf)
			imm12 := int32(raw & 0xfff)
			if ((raw >> 23) & 1) == 0 {
				imm12 = -imm12
			}
			var totalOff int32
			matched := false
			if rn == sdk.ARM32PoolReg {
				totalOff = imm12
				matched = true
			} else if ppValid[rn] {
				totalOff = ppBase[rn] + imm12
				matched = true
			}
			// Loading into rt overwrites any base held in rt.
			ppValid[rt] = false
			if matched {
				if poolIdx, ok := sdk.ARM32PoolIndexFromOffset(totalOff); ok {
					if !cb(pc, poolIdx) {
						return
					}
				}
			}
			continue
		}

		// Any other instruction that writes a GPR invalidates its tracked base.
		if dst := arm32WrittenReg(raw); dst >= 0 && dst < 16 {
			ppValid[dst] = false
		}
	}
}

func arm32WrittenReg(raw uint32) int {
	cond := (raw >> 28) & 0xf
	if cond == 0xf {
		return -1
	}
	// MOVW / MOVT
	if (raw & 0x0fb00000) == 0x03000000 {
		return int((raw >> 12) & 0xf)
	}
	// Data processing (non-test)
	if ((raw >> 26) & 0x3) == 0x0 {
		isImm := ((raw >> 25) & 1) != 0
		if !isImm && (raw&0x90) == 0x90 {
			return int((raw >> 16) & 0xf)
		}
		op := (raw >> 21) & 0xf
		if op < 8 || op > 11 {
			return int((raw >> 12) & 0xf)
		}
	}
	// Load
	if ((raw>>26)&0x3) == 0x1 && ((raw>>20)&1) == 1 {
		return int((raw >> 12) & 0xf)
	}
	return -1
}

// ScanARM32Function decodes one ARM32 A32 function and extracts direct/indirect
// call edges (BL/BLX) and ObjectPool string references (direct `[r5, #off]` and
// split `add rd, r5, #hi; ldr rt, [rd, #lo]` loads).
func ScanARM32Function(data []byte, baseAddr uint64, funcName string, lookup SymbolLookup, poolDisplay map[int]string) ARM32ScanResult {
	insts := DisassembleARM32(data, Options{BaseAddr: baseAddr, Symbols: lookup})
	var res ARM32ScanResult
	res.Insts = insts

	// Map PC -> resolved pool index using the CFG-join-aware pool scanner.
	poolByPC := make(map[uint64]int)
	ScanARM32PoolLoads(data, baseAddr, func(pc uint64, poolIdx int) bool {
		poolByPC[pc] = poolIdx
		return true
	})

	for i := range insts {
		inst := &insts[i]
		if inst.Bad {
			continue
		}
		raw := inst.Raw
		cond := (raw >> 28) & 0xf

		if target, ok := ARM32CallTarget(raw, inst.Addr); ok {
			tname := ""
			if lookup != nil {
				tname, _ = lookup(target)
			}
			res.Edges = append(res.Edges, CallEdge{
				FromPC:      inst.Addr,
				Kind:        "bl",
				TargetPC:    target,
				TargetValid: true,
				TargetName:  tname,
			})
			continue
		}
		// Indirect BLX reg: cond != 0xf, bits 27..4 == 0x12fff3
		if cond != 0xf && (raw&0x0ffffff0) == 0x012fff30 {
			rm := int(raw & 0xf)
			res.Edges = append(res.Edges, CallEdge{
				FromPC: inst.Addr,
				Kind:   "blx",
				Reg:    arm32RegNames[rm],
			})
			continue
		}

		// ObjectPool load annotation (two spaces before `;` to match strutil.AsmCommentRe).
		if poolIdx, ok := poolByPC[inst.Addr]; ok {
			if disp, okD := poolDisplay[poolIdx]; okD && disp != "" {
				inst.Text = fmt.Sprintf("%s  ; PP[%d] = %s", inst.Text, poolIdx, disp)
				if unq, err := strconv.Unquote(disp); err == nil {
					res.StringRefs = append(res.StringRefs, StringRefRecord{
						Func:    funcName,
						PC:      fmt.Sprintf("0x%x", inst.Addr),
						Kind:    "PP",
						PoolIdx: poolIdx,
						Value:   unq,
					})
				}
			}
		}
	}
	return res
}

// BuildARM32CFG builds a FuncCFG from decoded ARM32 A32 instructions.
func BuildARM32CFG(name string, insts []Inst) FuncCFG {
	if len(insts) == 0 {
		return FuncCFG{Name: name, Insts: insts}
	}
	blocks := PartitionBlocks(
		len(insts),
		func(i int) uint64 { return insts[i].Addr },
		func(i int) FlowInfo {
			if insts[i].Bad {
				return FlowInfo{Kind: FlowIndirect}
			}
			return arm32FlowInfo(insts[i].Raw, insts[i].Addr)
		},
	)
	return FuncCFG{
		Name:   name,
		Blocks: blocks,
		Insts:  insts,
	}
}

func arm32FlowInfo(raw uint32, addr uint64) FlowInfo {
	cond := (raw >> 28) & 0xf
	if cond == 0xf {
		// Unconditional instructions (BLX imm, DMB/DSB/ISB, NEON) fall through.
		return FlowInfo{Kind: FlowNormal}
	}
	// B (bits 27..24 == 1010)
	if ((raw >> 24) & 0xf) == 0xa {
		target := arm32BranchTarget(addr, raw)
		if cond == 0xe {
			return FlowInfo{Kind: FlowJump, Target: target, HasTarget: true}
		}
		return FlowInfo{Kind: FlowCondJump, Target: target, HasTarget: true}
	}
	// BX reg (bits 27..4 == 0x12fff1)
	if (raw & 0x0ffffff0) == 0x012fff10 {
		rm := raw & 0xf
		if cond == 0xe {
			if rm == sdk.ARM32LinkReg {
				return FlowInfo{Kind: FlowRet}
			}
			return FlowInfo{Kind: FlowIndirect}
		}
		return FlowInfo{Kind: FlowNormal}
	}
	// POP {..., pc} / LDMIA ..., {..., pc}: bits 27..25=100, L=1(bit20), bit15(pc)=1
	if ((raw>>25)&0x7) == 0x4 && ((raw>>20)&1) == 1 && ((raw>>15)&1) == 1 {
		if cond == 0xe {
			return FlowInfo{Kind: FlowRet}
		}
		return FlowInfo{Kind: FlowNormal}
	}
	// Unconditional MOV pc, rm: cond=0xe, bits[27:12]=0x01a0f, bit[4]=0
	if cond == 0xe && (raw&0x0ffffff0) == 0x01a0f000 {
		if (raw & 0xf) == sdk.ARM32LinkReg {
			return FlowInfo{Kind: FlowRet}
		}
		return FlowInfo{Kind: FlowIndirect}
	}
	// Unconditional LDR pc, [...] (includes single-reg `pop {pc}` = `ldr pc, [sp], #4` = 0xe49df004)
	if cond == 0xe && ((raw>>26)&0x3) == 0x1 && ((raw>>20)&1) == 1 && ((raw>>12)&0xf) == sdk.ARM32PCReg {
		if raw == 0xe49df004 {
			return FlowInfo{Kind: FlowRet}
		}
		return FlowInfo{Kind: FlowIndirect}
	}
	// BKPT is only architecturally defined with cond == 0xe.
	if cond == 0xe && (raw&0x0ff000f0) == 0x01200070 {
		return FlowInfo{Kind: FlowIndirect}
	}
	return FlowInfo{Kind: FlowNormal}
}

// ARM32CallTarget decodes a direct call at pc: BL (cond != 0xf, bits 27..24 ==
// 1011) or the unconditional BLX imm (cond == 0xf, bits 27..25 == 101).
func ARM32CallTarget(raw uint32, pc uint64) (uint64, bool) {
	cond := (raw >> 28) & 0xf
	switch {
	case cond != 0xf && ((raw>>24)&0xf) == 0xb:
		return arm32BranchTarget(pc, raw), true
	case cond == 0xf && ((raw>>25)&0x7) == 0x5:
		return arm32BLXImmTarget(pc, raw), true
	}
	return 0, false
}

// ARM32BranchTarget decodes a plain B imm at pc (cond != 0xf, bits 27..24 ==
// 1010), the encoding of a tail call when the target lies outside the function.
func ARM32BranchTarget(raw uint32, pc uint64) (uint64, bool) {
	if (raw>>28)&0xf != 0xf && ((raw>>24)&0xf) == 0xa {
		return arm32BranchTarget(pc, raw), true
	}
	return 0, false
}

func arm32BranchTarget(addr uint64, raw uint32) uint64 {
	imm24 := int32(raw&0x00ffffff) << 8 >> 8 // sign-extend 24-bit
	return uint64(uint32(int32(addr) + 8 + imm24*4))
}

func arm32BLXImmTarget(addr uint64, raw uint32) uint64 {
	imm24 := int32(raw&0x00ffffff) << 8 >> 8
	h := int32((raw >> 24) & 1)
	return uint64(uint32(int32(addr) + 8 + imm24*4 + h*2))
}

func decodeARM32Inst(raw uint32, addr uint64, lookup SymbolLookup) Inst {
	cond := (raw >> 28) & 0xf
	cs := arm32CondSuffix[cond]

	makeInst := func(mnem, ops string) Inst {
		text := mnem
		if ops != "" {
			text = mnem + " " + ops
		}
		return Inst{Addr: addr, Raw: raw, Size: 4, Mnemonic: mnem, Operands: ops, Text: text}
	}
	badWord := func() Inst {
		ops := fmt.Sprintf("0x%08x", raw)
		return Inst{Addr: addr, Raw: raw, Size: 4, Mnemonic: ".word", Operands: ops, Text: ".word " + ops, Bad: true}
	}

	// Unconditional (0xF) encodings
	if cond == 0xf {
		// BLX imm
		if ((raw >> 25) & 0x7) == 0x5 {
			target := arm32BLXImmTarget(addr, raw)
			ops := fmt.Sprintf("0x%x", target)
			if lookup != nil {
				if sym, ok := lookup(target); ok && sym != "" {
					ops = fmt.Sprintf("0x%x <%s>", target, sym)
				}
			}
			return makeInst("blx", ops)
		}
		// Memory barriers: DSB (0xf57ff04x), DMB (0xf57ff05x), ISB (0xf57ff06x)
		switch raw & 0xfffffff0 {
		case 0xf57ff040:
			return makeInst("dsb", fmt.Sprintf("#0x%x", raw&0xf))
		case 0xf57ff050:
			return makeInst("dmb", fmt.Sprintf("#0x%x", raw&0xf))
		case 0xf57ff060:
			return makeInst("isb", fmt.Sprintf("#0x%x", raw&0xf))
		}
		// Non-branching Advanced SIMD (NEON) / PLD / PLI: keep Bad=false so CFG doesn't shatter.
		if ((raw>>25)&0x7) == 0x1 || ((raw>>24)&0xf) == 0x4 || ((raw>>24)&0xf) == 0x5 || ((raw>>25)&0x7) == 0x6 {
			return makeInst("neon.word", fmt.Sprintf("0x%08x", raw))
		}
		return badWord()
	}

	// NOP hint: cond 00110010 0000 1111 0000 0000 0000
	if (raw & 0x0fffffff) == 0x0320f000 {
		return makeInst("nop"+cs, "")
	}

	// BKPT: cond==0xe 00010010 imm12 0111 imm4
	if cond == 0xe && (raw&0x0ff000f0) == 0x01200070 {
		imm := ((raw >> 4) & 0xfff0) | (raw & 0xf)
		return makeInst("bkpt", fmt.Sprintf("#0x%x", imm))
	}

	// SVC / SWI: cond 1111 imm24
	if ((raw >> 24) & 0xf) == 0xf {
		return makeInst("svc"+cs, fmt.Sprintf("#0x%x", raw&0xffffff))
	}

	// VFP / Coprocessor non-branching instructions: bits[27:25] == 110 (LDC/STC/VLDR/VSTR/VPUSH/VPOP)
	// or bits[27:24] == 1110 (CDP/MCR/MRC/VFP ALU). Keep Bad=false so CFG stays intact.
	if ((raw>>25)&0x7) == 0x6 || ((raw>>24)&0xf) == 0xe {
		return makeInst("vfp.word", fmt.Sprintf("0x%08x", raw))
	}

	// B / BL: cond 101 L imm24
	if ((raw >> 25) & 0x7) == 0x5 {
		isLink := ((raw >> 24) & 1) != 0
		mnem := "b" + cs
		if isLink {
			mnem = "bl" + cs
		}
		target := arm32BranchTarget(addr, raw)
		ops := fmt.Sprintf("0x%x", target)
		if lookup != nil {
			if sym, ok := lookup(target); ok && sym != "" {
				ops = fmt.Sprintf("0x%x <%s>", target, sym)
			}
		}
		return makeInst(mnem, ops)
	}

	// BX / BLX register: cond 0001 0010 1111 1111 1111 00 L1 Rm
	if (raw & 0x0ffffff0) == 0x012fff10 {
		return makeInst("bx"+cs, arm32RegNames[raw&0xf])
	}
	if (raw & 0x0ffffff0) == 0x012fff30 {
		return makeInst("blx"+cs, arm32RegNames[raw&0xf])
	}

	// CLZ: cond 0001 0110 1111 Rd 1111 0001 Rm
	if (raw & 0x0fff0ff0) == 0x016f0f10 {
		rd := (raw >> 12) & 0xf
		rm := raw & 0xf
		return makeInst("clz"+cs, fmt.Sprintf("%s, %s", arm32RegNames[rd], arm32RegNames[rm]))
	}

	// MOVW / MOVT (ARMv7): cond 0011 0 T 00 imm4 Rd imm12
	if (raw & 0x0fb00000) == 0x03000000 {
		rd := (raw >> 12) & 0xf
		imm16 := ((raw >> 4) & 0xf000) | (raw & 0xfff)
		mnem := "movw" + cs
		if ((raw >> 22) & 1) != 0 {
			mnem = "movt" + cs
		}
		return makeInst(mnem, fmt.Sprintf("%s, #0x%x", arm32RegNames[rd], imm16))
	}

	// Multiply & Synchronization space: bits[27:25] == 000 and bits[7:4] == 1001 (0x9).
	if ((raw>>25)&0x7) == 0x0 && ((raw>>4)&0xf) == 0x9 {
		op := (raw >> 20) & 0x1f
		switch {
		case op <= 0x3: // MUL / MLA
			acc := ((raw >> 21) & 1) != 0
			sBit := ""
			if ((raw >> 20) & 1) != 0 {
				sBit = "s"
			}
			rd := (raw >> 16) & 0xf
			rn := (raw >> 12) & 0xf
			rs := (raw >> 8) & 0xf
			rm := raw & 0xf
			if acc {
				return makeInst("mla"+sBit+cs, fmt.Sprintf("%s, %s, %s, %s", arm32RegNames[rd], arm32RegNames[rm], arm32RegNames[rs], arm32RegNames[rn]))
			}
			return makeInst("mul"+sBit+cs, fmt.Sprintf("%s, %s, %s", arm32RegNames[rd], arm32RegNames[rm], arm32RegNames[rs]))
		case op == 0x6: // MLS
			rd := (raw >> 16) & 0xf
			ra := (raw >> 12) & 0xf
			rm := (raw >> 8) & 0xf
			rn := raw & 0xf
			return makeInst("mls"+cs, fmt.Sprintf("%s, %s, %s, %s", arm32RegNames[rd], arm32RegNames[rn], arm32RegNames[rm], arm32RegNames[ra]))
		case op >= 0x8 && op <= 0xf: // UMULL / UMLAL / SMULL / SMLAL
			names := [4]string{"umull", "umlal", "smull", "smlal"}
			base := names[(op-0x8)>>1]
			sBit := ""
			if (op & 1) != 0 {
				sBit = "s"
			}
			rdHi := (raw >> 16) & 0xf
			rdLo := (raw >> 12) & 0xf
			rm := (raw >> 8) & 0xf
			rn := raw & 0xf
			return makeInst(base+sBit+cs, fmt.Sprintf("%s, %s, %s, %s", arm32RegNames[rdLo], arm32RegNames[rdHi], arm32RegNames[rn], arm32RegNames[rm]))
		case (op & 0x18) == 0x18: // LDREX / STREX / LDREXB / STREXB / LDREXH / STREXH / LDREXD / STREXD
			rn := (raw >> 16) & 0xf
			rt := (raw >> 12) & 0xf
			isLoad := (op & 1) != 0
			sizeCode := (op >> 1) & 0x3
			suffixes := [4]string{"", "d", "b", "h"}
			suf := suffixes[sizeCode]
			if isLoad {
				return makeInst("ldrex"+suf+cs, fmt.Sprintf("%s, [%s]", arm32RegNames[rt], arm32RegNames[rn]))
			}
			rm := raw & 0xf
			return makeInst("strex"+suf+cs, fmt.Sprintf("%s, %s, [%s]", arm32RegNames[rt], arm32RegNames[rm], arm32RegNames[rn]))
		default:
			return makeInst("mul.word", fmt.Sprintf("0x%08x", raw))
		}
	}

	// Extra load/store (halfword / signed byte / doubleword): bits[27:25]=000, bit[7]=1, bit[4]=1, bits[7:4] != 1001.
	if ((raw>>25)&0x7) == 0x0 && (raw&0x90) == 0x90 {
		p := ((raw >> 24) & 1) != 0
		u := ((raw >> 23) & 1) != 0
		imm := ((raw >> 22) & 1) != 0
		w := ((raw >> 21) & 1) != 0
		l := ((raw >> 20) & 1) != 0
		s := ((raw >> 6) & 1) != 0
		h := ((raw >> 5) & 1) != 0
		rn := (raw >> 16) & 0xf
		rt := (raw >> 12) & 0xf
		var mnem string
		switch {
		case l && !s && h:
			mnem = "ldrh" + cs
		case !l && !s && h:
			mnem = "strh" + cs
		case l && s && !h:
			mnem = "ldrsb" + cs
		case l && s && h:
			mnem = "ldrsh" + cs
		case !l && s && !h:
			mnem = "ldrd" + cs
		case !l && s && h:
			mnem = "strd" + cs
		}
		if mnem != "" {
			var offStr string
			sign := ""
			if !u {
				sign = "-"
			}
			if imm {
				off := ((raw >> 4) & 0xf0) | (raw & 0xf)
				if off != 0 {
					offStr = fmt.Sprintf("#%s0x%x", sign, off)
				}
			} else {
				offStr = sign + arm32RegNames[raw&0xf]
			}
			addrStr := formatARM32Addr(arm32RegNames[rn], offStr, p, w)
			return makeInst(mnem, fmt.Sprintf("%s, %s", arm32RegNames[rt], addrStr))
		}
		return badWord()
	}

	// Single Data Transfer (LDR/STR/LDRB/STRB) & Media instructions: cond 01 I P U B W L Rn Rt offset12
	if ((raw >> 26) & 0x3) == 0x1 {
		isReg := ((raw >> 25) & 1) != 0
		// Media instructions share bits 27..25=011 and bit 4=1.
		if isReg && ((raw>>4)&1) != 0 {
			// UBFX / SBFX: cond 0111 1 U 1 widthm1[4:0] Rd lsb[4:0] 101 Rn
			// Note: bit 20 is the MSB of widthm1 (so width >= 17 sets bit 20 = 1).
			if (raw & 0x0fa00070) == 0x07a00050 {
				rd := (raw >> 12) & 0xf
				rn := raw & 0xf
				lsb := (raw >> 7) & 0x1f
				width := ((raw >> 16) & 0x1f) + 1
				mnem := "sbfx" + cs
				if ((raw >> 22) & 1) != 0 {
					mnem = "ubfx" + cs
				}
				return makeInst(mnem, fmt.Sprintf("%s, %s, #%d, #%d", arm32RegNames[rd], arm32RegNames[rn], lsb, width))
			}
			// Non-branching media op (UXTB/UXTH/SXTB/SXTH/BFI/BFC/SDIV/UDIV/etc.): keep Bad=false.
			return makeInst("media.word", fmt.Sprintf("0x%08x", raw))
		}
		p := ((raw >> 24) & 1) != 0
		u := ((raw >> 23) & 1) != 0
		b := ((raw >> 22) & 1) != 0
		w := ((raw >> 21) & 1) != 0
		l := ((raw >> 20) & 1) != 0
		rn := (raw >> 16) & 0xf
		rt := (raw >> 12) & 0xf
		mnem := "str"
		if l {
			mnem = "ldr"
		}
		if b {
			mnem += "b"
		}
		mnem += cs
		sign := ""
		if !u {
			sign = "-"
		}
		var offStr string
		if !isReg {
			off := raw & 0xfff
			if off != 0 {
				offStr = fmt.Sprintf("#%s0x%x", sign, off)
			}
		} else {
			offStr = sign + formatARM32ShiftedReg(raw&0xfff)
		}
		addrStr := formatARM32Addr(arm32RegNames[rn], offStr, p, w)
		return makeInst(mnem, fmt.Sprintf("%s, %s", arm32RegNames[rt], addrStr))
	}

	// Block Data Transfer (LDM/STM/PUSH/POP): cond 100 P U S W L Rn reglist16
	if ((raw >> 25) & 0x7) == 0x4 {
		p := ((raw >> 24) & 1) != 0
		u := ((raw >> 23) & 1) != 0
		w := ((raw >> 21) & 1) != 0
		l := ((raw >> 20) & 1) != 0
		rn := (raw >> 16) & 0xf
		regList := formatARM32RegList(uint16(raw & 0xffff))
		if rn == sdk.ARM32StackPtrReg && w && l && !p && u {
			return makeInst("pop"+cs, regList)
		}
		if rn == sdk.ARM32StackPtrReg && w && !l && p && !u {
			return makeInst("push"+cs, regList)
		}
		base := "stm"
		if l {
			base = "ldm"
		}
		mode := ""
		switch {
		case !p && u:
			mode = "ia"
		case p && u:
			mode = "ib"
		case !p && !u:
			mode = "da"
		case p && !u:
			mode = "db"
		}
		wb := ""
		if w {
			wb = "!"
		}
		return makeInst(base+mode+cs, fmt.Sprintf("%s%s, %s", arm32RegNames[rn], wb, regList))
	}

	// Data Processing: cond 00 I opcode S Rn Rd operand2
	// Register-shifted-register DP requires bit[7] == 0 (already ensured because
	// bit[7]=1 && bit[4]=1 was intercepted above).
	if ((raw >> 26) & 0x3) == 0x0 {
		isImm := ((raw >> 25) & 1) != 0
		if !isImm && (raw&0x90) == 0x90 {
			return badWord()
		}
		op := (raw >> 21) & 0xf
		s := ((raw >> 20) & 1) != 0
		rn := (raw >> 16) & 0xf
		rd := (raw >> 12) & 0xf
		isTest := op >= 8 && op <= 11
		isUnary := op == 13 || op == 15
		if isTest && !s {
			return badWord()
		}
		mnem := arm32DPOps[op]
		if s && !isTest {
			mnem += "s"
		}
		mnem += cs
		var op2 string
		if isImm {
			rot := int((raw>>8)&0xf) * 2
			val := bits.RotateLeft32(raw&0xff, -rot)
			op2 = fmt.Sprintf("#0x%x", val)
		} else {
			op2 = formatARM32ShiftedReg(raw & 0xfff)
		}
		switch {
		case isTest:
			return makeInst(mnem, fmt.Sprintf("%s, %s", arm32RegNames[rn], op2))
		case isUnary:
			return makeInst(mnem, fmt.Sprintf("%s, %s", arm32RegNames[rd], op2))
		default:
			return makeInst(mnem, fmt.Sprintf("%s, %s, %s", arm32RegNames[rd], arm32RegNames[rn], op2))
		}
	}

	return badWord()
}

func formatARM32Addr(base, off string, pre, wb bool) string {
	if pre {
		bang := ""
		if wb {
			bang = "!"
		}
		if off == "" {
			return "[" + base + "]" + bang
		}
		return fmt.Sprintf("[%s, %s]%s", base, off, bang)
	}
	if off == "" {
		return "[" + base + "]"
	}
	return fmt.Sprintf("[%s], %s", base, off)
}

func formatARM32ShiftedReg(op2 uint32) string {
	rm := arm32RegNames[op2&0xf]
	shiftType := (op2 >> 5) & 0x3
	if ((op2 >> 4) & 1) == 0 {
		imm5 := (op2 >> 7) & 0x1f
		if imm5 == 0 {
			switch shiftType {
			case 0:
				return rm
			case 1, 2:
				return fmt.Sprintf("%s, %s #32", rm, arm32ShiftNames[shiftType])
			case 3:
				return rm + ", rrx"
			}
		}
		return fmt.Sprintf("%s, %s #%d", rm, arm32ShiftNames[shiftType], imm5)
	}
	rs := arm32RegNames[(op2>>8)&0xf]
	return fmt.Sprintf("%s, %s %s", rm, arm32ShiftNames[shiftType], rs)
}

func formatARM32RegList(mask uint16) string {
	var regs []string
	for i := 0; i < 16; i++ {
		if (mask & (1 << uint(i))) != 0 {
			regs = append(regs, arm32RegNames[i])
		}
	}
	return "{" + strings.Join(regs, ", ") + "}"
}
