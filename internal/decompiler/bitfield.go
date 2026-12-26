package decompiler

import (
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/snapshot"
)

// Exact Dart AST liftings of ARM64 bitfield instructions (UBFX/UBFIZ/SBFX/
// SBFIZ/BFI/BFXIL), sign/zero extensions, and class-id loads.

func regBits(dst string) int64 {
	if v, ok := gprView(dst); ok && v.width == 32 {
		return 32
	}
	return 64
}

// signExtendExpr returns `src.toSigned(bits)` as a typed AST node.
// ir.Simplify automatically drops a redundant low-bit mask keeping >= bits.
func signExtendExpr(src ir.Expr, bits int64) ir.Expr {
	if src == nil || bits >= 64 {
		return src
	}
	return ir.Simplify(&ir.Unary{
		Op:      ir.UnToSigned,
		X:       src,
		Bits:    int(bits),
		ValType: ir.ValType{Repr: ir.ReprInt64, NonNull: true},
	})
}

// bitfieldExpr lifts one ARM64 bitfield instruction into a typed ir.Expr.
func bitfieldExpr(mnemonic string, old, src ir.Expr, lsb, width, bits int64) ir.Expr {
	mask := regBitMask(uint(width))
	intVT := ir.ValType{Repr: ir.ReprInt64, NonNull: true}
	switch mnemonic {
	case "ubfx":
		switch {
		case lsb == 0:
			return ir.Truncate(src, uint(width))
		case lsb+width == bits:
			return ir.Simplify(&ir.Binary{Op: ir.BinUshr, L: src, R: ir.IntConst(lsb), ValType: intVT})
		}
		return ir.Simplify(&ir.Binary{
			Op:      ir.BinBitAnd,
			L:       &ir.Binary{Op: ir.BinUshr, L: src, R: ir.IntConst(lsb), ValType: intVT},
			R:       ir.HexConst(mask),
			ValType: intVT,
		})
	case "ubfiz":
		base := src
		if lsb+width != bits {
			base = ir.Truncate(src, uint(width))
		}
		return ir.Simplify(&ir.Binary{Op: ir.BinShl, L: base, R: ir.IntConst(lsb), ValType: intVT})
	case "sbfx":
		if lsb+width == 64 {
			return ir.Simplify(&ir.Binary{Op: ir.BinShr, L: src, R: ir.IntConst(lsb), ValType: intVT})
		}
		ext := signExtendExpr(src, lsb+width)
		if lsb == 0 {
			return ext
		}
		return ir.Simplify(&ir.Binary{Op: ir.BinShr, L: ext, R: ir.IntConst(lsb), ValType: intVT})
	case "sbfiz":
		if lsb+width == 64 {
			return ir.Simplify(&ir.Binary{Op: ir.BinShl, L: src, R: ir.IntConst(lsb), ValType: intVT})
		}
		ext := signExtendExpr(src, width)
		if lsb == 0 {
			return ext
		}
		return ir.Simplify(&ir.Binary{Op: ir.BinShl, L: ext, R: ir.IntConst(lsb), ValType: intVT})
	case "bfi":
		keep := ^(mask << uint(lsb))
		if bits == 32 {
			keep &= 0xffffffff
		}
		return ir.Simplify(&ir.Binary{
			Op: ir.BinBitOr,
			L:  &ir.Binary{Op: ir.BinBitAnd, L: old, R: ir.HexConst(keep), ValType: intVT},
			R: &ir.Binary{
				Op:      ir.BinShl,
				L:       &ir.Binary{Op: ir.BinBitAnd, L: src, R: ir.HexConst(mask), ValType: intVT},
				R:       ir.IntConst(lsb),
				ValType: intVT,
			},
			ValType: intVT,
		})
	case "bfxil":
		keep := ^mask
		if bits == 32 {
			keep &= 0xffffffff
		}
		return ir.Simplify(&ir.Binary{
			Op: ir.BinBitOr,
			L:  &ir.Binary{Op: ir.BinBitAnd, L: old, R: ir.HexConst(keep), ValType: intVT},
			R: &ir.Binary{
				Op:      ir.BinBitAnd,
				L:       &ir.Binary{Op: ir.BinUshr, L: src, R: ir.IntConst(lsb), ValType: intVT},
				R:       ir.HexConst(mask),
				ValType: intVT,
			},
			ValType: intVT,
		})
	}
	return nil
}

// tagWordClassID recognises the 2.19+ x86_64 class-id load: `movl r, [obj-1]; shrl r, 12`
// (Assembler::LoadClassId, SDK @2.19.0 assembler_x64.cc:2462-2467).
func tagWordClassID(fir *FuncIR, mnemonic string, lhs, amount ir.Expr, bits int64) (ir.Expr, bool) {
	if mnemonic != "shr" && mnemonic != "lsr" {
		return nil, false
	}
	pos, size, ok := snapshot.ClassIdTagLayout(fir.DartVersion)
	if !ok || pos+size != 32 {
		return nil, false
	}
	if n, okN := ir.IntValOf(amount); !okN || n != int64(pos) {
		return nil, false
	}
	word := lhs
	if u, stripped := ir.StripUint32Mask(lhs); stripped {
		word = u
	} else if bits != 32 {
		return nil, false
	}
	if f, okF := word.(*ir.Field); okF && f.IsTag {
		return f.Base, true
	}
	return nil, false
}

// cpuShiftCount is the count the shift at ins, into dst by countTok, really
// applies: LSLV/ASRV/LSRV and x86 SHL/SAR/SHR take it modulo the operand width
// (x86 masks with 31 for every operand narrower than 64 bits), while Dart's
// `<<` by 64 or more is 0, `>>` is the sign and a negative count throws. The
// SDK emits a bare register shift either behind its range check or when range
// analysis proved the count in range (BinaryInt64OpInstr::EmitShiftInt64
// @3.12.2 il_arm64.cc:5782-5809, il_x64.cc:6170-6199). The second is invisible
// in machine code, so without the check the rendering carries the CPU's mask.
func cpuShiftCount(fir *FuncIR, ins Instr, dst, countTok string, amount ir.Expr) ir.Expr {
	mask := uint64(63)
	if v, ok := gprView(dst); ok && v.width < 64 {
		mask = 31
	}
	if v, ok := ir.IntValOf(amount); ok {
		return ir.IntConst(int64(uint64(v) & mask))
	}
	if ir.AlreadyMaskedWithin(amount, mask) || shiftCountChecked(fir, ins, countTok, mask) {
		return amount
	}
	// A wider low mask from the register view (`cl` reads as `rcx & 0xff`,
	// `w2` as `x2 & 0xffffffff`) is subsumed by the count mask.
	if b, ok := amount.(*ir.Binary); ok && b.Op == ir.BinBitAnd {
		if m, okM := ir.UintValOf(b.R); okM && m&mask == mask {
			amount = b.L
		}
	}
	return &ir.Binary{Op: ir.BinBitAnd, L: amount, R: ir.IntConst(int64(mask)), ValType: ir.ValType{Repr: ir.ReprInt64, NonNull: true}}
}

// shiftCountChecked reports whether the shift ins is reached only through the
// fall-through edge of the SDK's count check `cmp count, #limit; b.hi slow`
// (`cmpq RCX, limit; ja slow` on x64) with limit <= mask, and nothing in
// between writes the count: the count is then in [0, limit] and the CPU's
// mask is a no-op.
func shiftCountChecked(fir *FuncIR, ins Instr, countTok string, mask uint64) bool {
	countReg := canonReg(countTok)
	countView, ok := gprView(countTok)
	if fir == nil || !ok {
		return false
	}
	for bi := range fir.Blocks {
		blk := &fir.Blocks[bi]
		for _, prior := range blk.Instrs {
			if prior.Addr == ins.Addr {
				return len(blk.Preds) == 1 && fallsThroughCountCheck(fir, blk.Preds[0], blk.ID, countReg, countView.width, mask)
			}
			if instrWritesReg(prior, countReg) {
				break
			}
		}
	}
	return false
}

// fallsThroughCountCheck reports whether block pred ends in an unsigned
// `count > limit` branch taken away from block id, with limit <= mask and the
// compare at least as wide as the count's view.
func fallsThroughCountCheck(fir *FuncIR, pred, id int, countReg string, countWidth uint, mask uint64) bool {
	if pred < 0 || pred >= len(fir.Blocks) {
		return false
	}
	p := &fir.Blocks[pred]
	n := len(p.Instrs)
	if n < 2 {
		return false
	}
	br := p.Instrs[n-1]
	if br.Op != OpBranch || br.CondKind != "cmp" || br.CondCode != "hi" {
		return false
	}
	for _, s := range p.Succs {
		if s.BlockID == id && s.Cond != "F" {
			return false
		}
	}
	mn, ops := splitOperands(p.Instrs[n-2].Src)
	if mn != "cmp" || len(ops) != 2 || canonReg(ops[0]) != countReg {
		return false
	}
	cmpView, ok := gprView(ops[0])
	if !ok || cmpView.width < countWidth {
		return false
	}
	limit, ok := parseImm(ops[1])
	return ok && limit >= 0 && uint64(limit) <= mask
}

// shiftAmount parses an ARM64 shift suffix like "lsl #16".
func shiftAmount(spec string) (int64, bool) {
	spec = strings.TrimSpace(spec)
	i := strings.Index(spec, "#")
	if i < 0 {
		return 0, false
	}
	return parseImm(spec[i+1:])
}

// halfwordClassIDLoad recognises the pre-2.19 class-id load:
// `ldurh w, [obj, #1]` / `movzx r, word [obj+1]`
// (Assembler::LoadClassId, SDK @2.10.0 assembler_arm64.cc:1146-1154, assembler_x64.cc:2151-2158).
func halfwordClassIDLoad(fir *FuncIR, s *LiftState, memTok string) (ir.Expr, bool) {
	pos, size, ok := snapshot.ClassIdTagLayout(fir.DartVersion)
	if !ok || size != 16 || pos%8 != 0 {
		return nil, false
	}
	op := parseOperand(memTok)
	if !op.isMem || !op.hasDisp || op.memDisp != int64(pos/8)-1 {
		return nil, false
	}
	base := strings.ToLower(op.memBase)
	if base == fir.FrameReg || base == fir.StackReg || base == fir.ThreadReg || base == fir.PoolReg {
		return nil, false
	}
	return s.lookupRegExpr(base), true
}
