package disasm

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
	"aotopsy/internal/thraudit"
)

// ARM32ScanResult carries decoded A32 instructions, call edges, and ObjectPool
// string references extracted in a single pass over one ARM32 function.
type ARM32ScanResult struct {
	Insts      []Inst
	Edges      []CallEdge
	StringRefs []StringRefRecord
	PoolLoads  map[uint64]int // load PC -> ObjectPool index (ScanARM32PoolLoads)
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
// every statically-resolved ObjectPool access. It covers the three shapes of
// Assembler::LoadWordFromPoolIndex (assembler_arm.cc:1603-1628 @3.14.0; the
// same code is LoadWordFromPoolOffset @2.10.0):
//   - `ldr rt, [r5, #imm12]` (pre-indexed, no writeback)
//   - `add rd, r5, #imm_hi` then `ldr rt, [rd, #imm_lo]`
//   - `movw rd, #lo16; movt rd, #hi16; add rd, r5, rd` then `ldr rt, [rd, #imm_lo]`
//     when imm_hi is not an ARM modified immediate (pool index above ~263k)
func ScanARM32PoolLoads(data []byte, baseAddr uint64, cb ARM32PoolLoadCallback) {
	if cb == nil {
		return
	}
	// Split ADD+LDR pool bases never bleed across control-flow joins.
	joinTargets := arm32JoinTargets(data, baseAddr)

	// ppBase[r] is valid when r holds PP + ppBase[r]; imm[r] is valid when r
	// holds the constant a movw (and optional movt) loaded into it.
	var ppBase, imm [16]uint32
	var ppValid, immValid uint16
	clearAll := func() { ppValid, immValid = 0, 0 }

	for off := 0; off+4 <= len(data); off += 4 {
		raw := binary.LittleEndian.Uint32(data[off : off+4])
		pc := baseAddr + uint64(off)
		if joinTargets[pc] {
			clearAll()
		}
		cond := (raw >> 28) & 0xf
		// Calls and branches (B/BL/BLX imm/BX/BLX reg) reset local tracking.
		if ((raw>>25)&0x7) == 0x5 || (cond != 0xf && ((raw&0x0ffffff0) == 0x012fff10 || (raw&0x0ffffff0) == 0x012fff30)) {
			clearAll()
			continue
		}
		rd := (raw >> 12) & 0xf
		rdBit := uint16(1) << rd

		// The tracked forms are only followed unconditionally: a conditional
		// write leaves the register's value path-dependent, and falls through
		// to the generic invalidation below.
		if cond == 0xe {
			switch {
			case (raw & 0x0ff00000) == 0x03000000: // movw rd, #imm16
				imm[rd] = ((raw >> 4) & 0xf000) | (raw & 0xfff)
				immValid |= rdBit
				ppValid &^= rdBit
				continue
			case (raw&0x0ff00000) == 0x03400000 && immValid&rdBit != 0: // movt rd, #imm16
				imm[rd] = imm[rd]&0xffff | (((raw>>4)&0xf000)|(raw&0xfff))<<16
				ppValid &^= rdBit
				continue
			case (raw&0x0ff00000) == 0x02800000 && (raw>>16)&0xf == sdk.ARM32PoolReg &&
				rd != sdk.ARM32PoolReg && rd != sdk.ARM32PCReg: // add rd, r5, #imm
				ppBase[rd] = bits.RotateLeft32(raw&0xff, -int((raw>>8)&0xf)*2)
				ppValid |= rdBit
				immValid &^= rdBit
				continue
			case (raw&0x0ff00ff0) == 0x00800000 && (raw>>16)&0xf == sdk.ARM32PoolReg &&
				rd != sdk.ARM32PoolReg && rd != sdk.ARM32PCReg && immValid&(1<<(raw&0xf)) != 0: // add rd, r5, rm
				ppBase[rd] = imm[raw&0xf]
				ppValid |= rdBit
				immValid &^= rdBit
				continue
			}
		}

		// Pre-indexed non-writeback LDR word: bits[27:26]=01, I=0, P=1, B=0, W=0, L=1.
		if cond != 0xf && (raw&0x0f700000) == 0x05100000 {
			rn := (raw >> 16) & 0xf
			imm12 := int32(raw & 0xfff)
			if ((raw >> 23) & 1) == 0 {
				imm12 = -imm12
			}
			var totalOff int32
			matched := false
			if rn == sdk.ARM32PoolReg {
				totalOff = imm12
				matched = true
			} else if ppValid&(1<<rn) != 0 {
				totalOff = int32(ppBase[rn]) + imm12
				matched = true
			}
			if matched {
				if poolIdx, ok := sdk.ARM32PoolIndexFromOffset(totalOff); ok {
					if !cb(pc, poolIdx) {
						return
					}
				}
			}
		}

		written := arm32WrittenRegs(raw)
		ppValid &^= written
		immValid &^= written
	}
}

// arm32JoinTargets returns the in-function targets of direct branches: the
// points where a register value tracked along straight-line code may have
// been set differently on another path.
func arm32JoinTargets(data []byte, baseAddr uint64) map[uint64]bool {
	fnEnd := baseAddr + uint64(len(data))
	out := make(map[uint64]bool)
	for off := 0; off+4 <= len(data); off += 4 {
		fi := arm32FlowInfo(binary.LittleEndian.Uint32(data[off:off+4]), baseAddr+uint64(off))
		if fi.HasTarget && fi.Target >= baseAddr && fi.Target < fnEnd {
			out[fi.Target] = true
		}
	}
	return out
}

// arm32IndirectCallVia names where the target register of the `blx rX` at
// insts[call] came from, following its definitions back through
// straight-line code (no join, no branch in between):
//   - `ldr rX, [r10, #off]`: a Thread slot, "THR.<field>" from thrFields, or
//     "THR+0x<off>" for an offset the table lacks, as x86 reports it.
//   - EmitDispatchTableCall: "dispatch_table".
//
// Anything else returns "": an unproven provenance is not reported.
func arm32IndirectCallVia(insts []Inst, call int, joins map[uint64]bool, thrFields map[int]string) string {
	rx := insts[call].Raw & 0xf
	sawLoad := false
	for i := call - 1; i >= 0 && i >= call-8; i-- {
		if joins[insts[i+1].Addr] {
			return ""
		}
		in := insts[i]
		raw := in.Raw
		if in.Bad || raw>>28 == 0xf {
			return ""
		}
		if _, _, isBranch := ARM32Branch(raw, in.Addr); isBranch || raw&0x0fffffd0 == 0x012fff10 {
			return "" // B/BL/BX/BLX: a call clobbers rX, a branch leaves the path
		}
		if arm32WrittenRegs(raw)&(1<<rx) == 0 {
			continue
		}
		rn := (raw >> 16) & 0xf
		switch {
		case raw>>28 != 0xe || (raw>>12)&0xf != rx:
			return "" // conditional, or rX written as a side effect
		case raw&0x0f700000 == 0x05100000: // ldr rX, [rn, #±imm] (pre-indexed, no writeback)
			if sawLoad && rn != rx {
				return ""
			}
			switch {
			case !sawLoad && rn == sdk.ARM32ThreadReg && (raw>>23)&1 == 1:
				if name, ok := thrFields[int(raw&0xfff)]; ok {
					return "THR." + name
				}
				return fmt.Sprintf("THR+0x%x", raw&0xfff)
			case rn != rx:
				return ""
			}
			sawLoad = true // ldr lr, [lr, #off]: continue to the base
		case raw&0x0ff00ff0 == 0x07900100 && rn == sdk.ARM32DispatchTableReg: // ldr rX, [r7, rC, lsl #2]
			if sawLoad {
				return ""
			}
			return "dispatch_table"
		case !sawLoad:
			return ""
		case raw&0x0ff00ff0 == 0x00800100 && rn == sdk.ARM32DispatchTableReg: // add rX, r7, rC, lsl #2
			return "dispatch_table"
		case (raw&0x0de00000 == 0x00800000 || raw&0x0de00000 == 0x00400000) && rn == rx && (raw>>20)&1 == 0 &&
			!((raw>>25)&1 == 0 && raw&0x90 == 0x90):
			// add/sub rX, rX, op2: AddImmediate(lr, lr, adjust) on the way to the base
		default:
			return ""
		}
	}
	return ""
}

// arm32WrittenRegs returns the set of core registers an A32 instruction may
// write (branches excluded; the pool scanner resets on them). It errs towards
// too many: a spurious bit only drops a pool annotation, a missing one lets a
// clobbered base register be read as a pool pointer.
func arm32WrittenRegs(raw uint32) uint16 {
	const all = 0xffff
	cond := (raw >> 28) & 0xf
	rd := uint16(1) << ((raw >> 12) & 0xf)
	rn := uint16(1) << ((raw >> 16) & 0xf)
	pre := (raw>>24)&1 != 0
	wb := (raw>>21)&1 != 0
	load := (raw>>20)&1 != 0
	if cond == 0xf {
		switch {
		case raw&0xfffffff0 == 0xf57ff040, raw&0xfffffff0 == 0xf57ff050, raw&0xfffffff0 == 0xf57ff060:
			return 0 // DSB / DMB / ISB
		case (raw>>25)&0x7 == 0x1:
			return 0 // Advanced SIMD data processing
		case (raw>>24)&0xf == 0x4 || (raw>>24)&0xf == 0x5:
			return 0 // Advanced SIMD element load/store, PLD/PLI (no core writeback in Dart code)
		}
		return all
	}
	switch {
	case (raw & 0x0fffffff) == 0x0320f000:
		return 0 // NOP
	case (raw & 0x0fb00000) == 0x03000000:
		return rd // MOVW / MOVT
	case (raw>>25)&0x7 == 0 && (raw>>4)&0xf == 0x9:
		// Multiply (Rd at 19:16), long multiply (RdHi 19:16, RdLo 15:12),
		// LDREX[D] (Rt, Rt+1), STREX status (15:12), SWP.
		return rd | rn | rd<<1
	case (raw>>25)&0x7 == 0 && raw&0x90 == 0x90:
		// Extra load/store: LDRH/LDRSB/LDRSH write Rt, LDRD (L=0, S=1, H=0) Rt and Rt+1.
		var w uint16
		s, h := (raw>>6)&1 != 0, (raw>>5)&1 != 0
		switch {
		case load:
			w = rd
		case s && !h:
			w = rd | rd<<1
		}
		if !pre || wb {
			w |= rn
		}
		return w
	case (raw>>26)&0x3 == 0:
		// Data processing; S=0 forms of the test opcodes are the misc space
		// (MRS, CLZ, ...), which writes Rd as well.
		if op := (raw >> 21) & 0xf; op >= 8 && op <= 11 && (raw>>20)&1 != 0 {
			return 0
		}
		return rd
	case (raw>>26)&0x3 == 1:
		if (raw>>25)&1 != 0 && (raw>>4)&1 != 0 {
			return rd | rn // media: UBFX writes 15:12, SDIV/UDIV/SMMUL write 19:16
		}
		var w uint16
		if load {
			w = rd
		}
		if !pre || wb {
			w |= rn
		}
		return w
	case (raw>>25)&0x7 == 0x4: // LDM / STM
		var w uint16
		if load {
			w = uint16(raw & 0xffff)
		}
		if wb {
			w |= rn
		}
		return w
	case (raw>>25)&0x7 == 0x6:
		return rd | rn // LDC/STC, VLDR/VSTR/VLDM/VSTM (base writeback), VMOV two core regs
	case (raw>>24)&0xf == 0xe:
		if (raw>>4)&1 != 0 && load {
			return rd // MRC / VMOV core <- single / VMRS
		}
		return 0
	}
	return all
}

// ExtractARM32THRAccesses returns every immediate-offset load/store through
// THR (r10) in insts: LDR/STR{B} and LDRH/LDRSB/LDRSH/STRH, with LDRD/STRD
// split into one record per Thread word. Only the offset addressing form is
// accepted: pre/post-index writeback would redefine r10, after which a
// stateless scan could no longer claim later r10-relative accesses read the
// Thread.
func ExtractARM32THRAccesses(insts []Inst, fields map[int]string) []THRAccess {
	var out []THRAccess
	for _, inst := range insts {
		raw := inst.Raw
		if inst.Bad || raw>>28 == 0xf || (raw>>16)&0xf != sdk.ARM32ThreadReg ||
			(raw>>24)&1 == 0 || (raw>>21)&1 != 0 {
			continue
		}
		rt := int((raw >> 12) & 0xf)
		load := (raw>>20)&1 != 0
		var off int64
		width, words := 0, 1
		switch {
		case raw&0x0e000000 == 0x04000000: // LDR/STR{B} #imm12
			off = int64(raw & 0xfff)
			width = 4
			if (raw>>22)&1 != 0 {
				width = 1
			}
		case raw&0x0e400090 == 0x00400090 && raw&0x60 != 0: // extra load/store #imm8
			off = int64((raw>>4)&0xf0 | raw&0xf)
			s, h := (raw>>6)&1 != 0, (raw>>5)&1 != 0
			switch {
			case h && (!s || load): // LDRH/STRH, LDRSH
				width = 2
			case load: // LDRSB
				width = 1
			default: // LDRD (H=0) / STRD (H=1), both encoded with L=0
				if rt%2 != 0 {
					continue // UNPREDICTABLE: odd first register
				}
				width, words, load = 4, 2, !h
			}
		default:
			continue
		}
		if (raw>>23)&1 == 0 {
			off = -off
		}
		for w := 0; w < words; w++ {
			reg := rt + w
			wOff := off + int64(w*4)
			name, resolved := resolveTHRField(fields, wOff)
			a := THRAccess{
				PC:        inst.Addr,
				InsnText:  inst.Text,
				THROffset: wOff,
				Access:    thraudit.AccessWrite,
				Width:     width,
				Resolved:  resolved,
				FieldName: name,
			}
			if load {
				a.Access, a.DstReg = thraudit.AccessRead, &reg
			} else {
				a.SrcReg = &reg
			}
			out = append(out, a)
		}
	}
	return out
}

// ScanARM32Function decodes one ARM32 A32 function and extracts direct/indirect
// call edges (BL/BLX) and ObjectPool string references (direct `[r5, #off]` and
// split `add rd, r5, #hi; ldr rt, [rd, #lo]` loads). thrFields names Thread
// slots in indirect-call provenance; nil leaves them as raw offsets.
func ScanARM32Function(data []byte, baseAddr uint64, funcName string, lookup SymbolLookup, poolDisplay map[int]string, thrFields map[int]string) ARM32ScanResult {
	insts := DisassembleARM32(data, Options{BaseAddr: baseAddr, Symbols: lookup})
	var res ARM32ScanResult
	res.Insts = insts

	// Map PC -> resolved pool index using the CFG-join-aware pool scanner.
	poolByPC := make(map[uint64]int)
	ScanARM32PoolLoads(data, baseAddr, func(pc uint64, poolIdx int) bool {
		poolByPC[pc] = poolIdx
		return true
	})
	res.PoolLoads = poolByPC

	var joins map[uint64]bool // computed on the first indirect call
	for i := range insts {
		inst := &insts[i]
		if inst.Bad {
			continue
		}
		raw := inst.Raw
		cond := (raw >> 28) & 0xf

		// Direct BL / BLX imm.
		if target, link, ok := ARM32Branch(raw, inst.Addr); ok && link {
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
		// Indirect BLX reg: cond != 0xf, bits 27..4 == 0x12fff3. Kind is the
		// shared indirect-call class ("blr"), not the A32 mnemonic: render,
		// signal and evidence accept only bl/blr/call/call_indirect.
		if cond != 0xf && (raw&0x0ffffff0) == 0x012fff30 {
			if joins == nil {
				joins = arm32JoinTargets(data, baseAddr)
			}
			res.Edges = append(res.Edges, CallEdge{
				FromPC: inst.Addr,
				Kind:   "blr",
				Reg:    arm32RegNames[raw&0xf],
				Via:    arm32IndirectCallVia(insts, i, joins, thrFields),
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

// WireARM32JumpTables gives each IndirectGotoInstr dispatch block in cfg the
// blocks of its switch cases as successors. The dispatch tail is
// `mov rT, pc; AddImmediate(rT, -(CodeSize()+8)); add rT, rT, rO; bx rT`
// (il_arm.cc:7231-7253 @3.14.0, the same tail since 2.10.0), so rT is the
// payload start plus offsets_[index], and offsets_ is a pool-loaded
// Int32Array: case i starts at payload start + offsets_[i].
//
// poolLoads is ARM32ScanResult.PoolLoads; int32Array returns the captured
// payload of the Int32Array at a pool index. A table with any offset that is
// not a block start is ignored as a whole: a partially wired switch would
// renumber the cases after the gap.
func WireARM32JumpTables(cfg *FuncCFG, poolLoads map[uint64]int, int32Array func(poolIdx int) ([]byte, bool)) {
	if len(cfg.Insts) == 0 || len(poolLoads) == 0 || int32Array == nil {
		return
	}
	payloadStart := cfg.Insts[0].Addr
	blockAt := make(map[uint64]int, len(cfg.Blocks))
	for _, b := range cfg.Blocks {
		blockAt[cfg.Insts[b.Start].Addr] = b.ID
	}
	for bi := range cfg.Blocks {
		blk := &cfg.Blocks[bi]
		last := blk.End - 1
		raw := cfg.Insts[last].Raw
		if cfg.Insts[last].Bad || raw&0xfffffff0 != 0xe12fff10 || raw&0xf == sdk.ARM32LinkReg {
			continue // not an unconditional `bx rT`
		}
		movPC := uint32(0xe1a0000f) | (raw&0xf)<<12 // mov rT, pc
		movIdx := -1
		// AddImmediate takes one to three instructions, then the add.
		for i := last - 1; i >= blk.Start && i >= last-5; i-- {
			if cfg.Insts[i].Raw == movPC {
				movIdx = i
				break
			}
		}
		if movIdx < 0 {
			continue
		}
		// offsets_ is the nearest Int32Array pool load before the PC read:
		// from 2.14.0 IndirectGotoInstr loads it itself, in 2.10-2.13 a
		// separate Constant(offsets) may sit in an earlier block.
		var table []byte
		for i := movIdx - 1; i >= 0 && table == nil; i-- {
			if idx, ok := poolLoads[cfg.Insts[i].Addr]; ok {
				if t, ok := int32Array(idx); ok && len(t) >= 8 && len(t)%4 == 0 {
					table = t
				}
			}
		}
		var succs []Succ
		seen := make(map[int]bool)
		for i := 0; i+4 <= len(table); i += 4 {
			target := payloadStart + uint64(int64(int32(binary.LittleEndian.Uint32(table[i:]))))
			id, ok := blockAt[target]
			if !ok {
				succs = nil
				break
			}
			if !seen[id] {
				seen[id] = true
				succs = append(succs, Succ{BlockID: id, Cond: fmt.Sprintf("case %d", i/4)})
			}
		}
		if len(succs) > 0 {
			blk.Succs = succs
			blk.IsTerm = false
		}
	}
}

func arm32FlowInfo(raw uint32, addr uint64) FlowInfo {
	cond := (raw >> 28) & 0xf
	if cond == 0xf {
		// Unconditional instructions (BLX imm, DMB/DSB/ISB, NEON) fall through.
		return FlowInfo{Kind: FlowNormal}
	}
	if target, link, ok := ARM32Branch(raw, addr); ok && !link {
		if cond == 0xe {
			return FlowInfo{Kind: FlowJump, Target: target, HasTarget: true}
		}
		return FlowInfo{Kind: FlowCondJump, Target: target, HasTarget: true}
	}
	// A conditional exit (`bx<cc> lr` in asm intrinsics, `ldrne pc, [THR, ...]`
	// at monomorphic checked entries) ends the block but falls through when
	// the condition fails: a conditional jump with no in-function target.
	exit := func(kind FlowKind) FlowInfo {
		if cond != 0xe {
			return FlowInfo{Kind: FlowCondJump}
		}
		return FlowInfo{Kind: kind}
	}
	rd := (raw >> 12) & 0xf
	// BX reg (bits 27..4 == 0x12fff1)
	if (raw & 0x0ffffff0) == 0x012fff10 {
		if raw&0xf == sdk.ARM32LinkReg {
			return exit(FlowRet)
		}
		return exit(FlowIndirect)
	}
	// POP {..., pc} / LDM ..., {..., pc}: bits 27..25=100, L=1(bit20), bit15(pc)=1
	if ((raw>>25)&0x7) == 0x4 && ((raw>>20)&1) == 1 && ((raw>>15)&1) == 1 {
		return exit(FlowRet)
	}
	// Data processing with Rd = pc (`mov pc, lr`, `add pc, ...`). Test opcodes
	// never write Rd (S=1) or are the misc space (S=0, BX handled above);
	// bit7&bit4 with I=0 is the multiply / extra load-store space.
	if ((raw>>26)&0x3) == 0 && rd == sdk.ARM32PCReg && !((raw>>25)&1 == 0 && raw&0x90 == 0x90) {
		if op := (raw >> 21) & 0xf; op < 8 || op > 11 {
			if (raw & 0x0ffffff0) == (0x01a0f000 | sdk.ARM32LinkReg) {
				return exit(FlowRet)
			}
			return exit(FlowIndirect)
		}
	}
	// LDR pc, [...] (includes single-reg `pop {pc}` = `ldr pc, [sp], #4` = 0xe49df004)
	if ((raw>>26)&0x3) == 0x1 && ((raw>>20)&1) == 1 && rd == sdk.ARM32PCReg && !((raw>>25)&1 == 1 && (raw>>4)&1 == 1) {
		if (raw & 0x0fffffff) == 0x049df004 {
			return exit(FlowRet)
		}
		return exit(FlowIndirect)
	}
	// BKPT is only architecturally defined with cond == 0xe.
	if cond == 0xe && (raw&0x0ff000f0) == 0x01200070 {
		return FlowInfo{Kind: FlowIndirect}
	}
	return FlowInfo{Kind: FlowNormal}
}

// ARM32Branch decodes an A32 immediate branch at pc: B<cc>/BL<cc>
// (cond != 0xf, bits 27..25 = 101, L = bit 24) or BLX imm (cond = 0xf).
// The target is PC + 8 + sext(imm24) * 4, plus H * 2 for BLX imm, wrapped to
// 32 bits. link reports BL / BLX imm; ok is false for any other instruction.
// Dart's ARM assembler never emits Thumb, so a BLX imm target is reported as
// decoded and not given special meaning.
func ARM32Branch(raw uint32, pc uint64) (target uint64, link, ok bool) {
	if (raw>>25)&0x7 != 0x5 {
		return 0, false, false
	}
	imm24 := int32(raw&0x00ffffff) << 8 >> 8 // sign-extend 24-bit
	t := int32(pc) + 8 + imm24*4
	if raw>>28 == 0xf {
		return uint64(uint32(t + int32((raw>>24)&1)*2)), true, true
	}
	return uint64(uint32(t)), (raw>>24)&1 != 0, true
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
		if target, _, ok := ARM32Branch(raw, addr); ok { // BLX imm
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
	if target, isLink, ok := ARM32Branch(raw, addr); ok {
		mnem := "b" + cs
		if isLink {
			mnem = "bl" + cs
		}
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
