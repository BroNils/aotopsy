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
