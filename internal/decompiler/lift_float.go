package decompiler

import (
	"strings"

	"aotopsy/internal/decompiler/ir"
)

// applyFloat lifts SIMD&FP instructions for both ARM64 and x86_64 into typed
// ir.Expr nodes.
func applyFloat(fir *FuncIR, s *LiftState, mnemonic string, ops []string) (line string, hasLine, handled bool) {
	dblVT := ir.ValType{Repr: ir.ReprDouble, NonNull: true}
	intVT := ir.ValType{Repr: ir.ReprInt64, NonNull: true}

	if op, ok := floatBinOp(mnemonic); ok {
		switch {
		case isARM64FloatMnemonic(mnemonic) && len(ops) >= 3:
			dst := strings.ToLower(ops[0])
			s.setReg(dst, ir.Simplify(&ir.Binary{Op: op, L: operandExpr(fir, s, ops[1]), R: operandExpr(fir, s, ops[2]), ValType: dblVT}))
			return "", false, true
		case len(ops) >= 2:
			dst := strings.ToLower(ops[0])
			s.setReg(dst, ir.Simplify(&ir.Binary{Op: op, L: s.lookupRegExpr(dst), R: operandExpr(fir, s, ops[1]), ValType: dblVT}))
			return "", false, true
		}
		return "", false, true
	}

	switch mnemonic {
	case "fmov", "movsd_xmm", "movss", "movapd", "movaps", "movupd", "movups", "movq", "movd":
		if len(ops) >= 2 {
			if strings.HasPrefix(strings.TrimSpace(ops[0]), "[") {
				l, h := applyStore(fir, s, ops[0], ops[1], 0)
				return l, h, true
			}
			s.setReg(strings.ToLower(ops[0]), operandExpr(fir, s, ops[1]))
		}
		return "", false, true

	case "xorps", "xorpd", "pxor":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			if canonReg(dst) == canonReg(ops[1]) {
				s.setReg(dst, ir.DoubleConst(0.0))
			} else {
				s.clobberReg(dst)
			}
		}
		return "", false, true

	case "fneg":
		if len(ops) >= 2 {
			s.setReg(strings.ToLower(ops[0]), &ir.Unary{Op: ir.UnNeg, X: operandExpr(fir, s, ops[1]), ValType: dblVT})
		}
		return "", false, true
	case "fsqrt", "sqrtsd", "sqrtss":
		if len(ops) >= 2 {
			s.setReg(strings.ToLower(ops[0]), &ir.Unary{Op: ir.UnSqrt, X: operandExpr(fir, s, ops[1]), ValType: dblVT})
		}
		return "", false, true
	case "fabs":
		if len(ops) >= 2 {
			s.setReg(strings.ToLower(ops[0]), &ir.Unary{Op: ir.UnAbs, X: operandExpr(fir, s, ops[1]), ValType: dblVT})
		}
		return "", false, true

	case "fmax", "fmin", "fmaxnm", "fminnm", "maxsd", "minsd", "maxss", "minss", "maxps", "minps", "maxpd", "minpd":
		op := ir.BinMax
		if strings.Contains(mnemonic, "min") {
			op = ir.BinMin
		}
		switch {
		case len(ops) >= 3:
			s.setReg(strings.ToLower(ops[0]), &ir.Binary{Op: op, L: operandExpr(fir, s, ops[1]), R: operandExpr(fir, s, ops[2]), ValType: dblVT})
		case len(ops) >= 2:
			dst := strings.ToLower(ops[0])
			s.setReg(dst, &ir.Binary{Op: op, L: s.lookupRegExpr(dst), R: operandExpr(fir, s, ops[1]), ValType: dblVT})
		}
		return "", false, true

	case "fcmp", "fcmpe", "comisd", "comiss", "ucomisd", "ucomiss":
		kind := ir.CmpFloatX64
		if strings.HasPrefix(mnemonic, "fcmp") {
			kind = ir.CmpFloatA64
		}
		if len(ops) >= 2 {
			rhs := operandExpr(fir, s, ops[1])
			if v, ok := parseImm(strings.TrimSpace(ops[1])); ok && v == 0 {
				rhs = ir.DoubleConst(0.0)
			} else if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ops[1]), "#")) == "0.0" {
				rhs = ir.DoubleConst(0.0)
			}
			s.setCmp(operandExpr(fir, s, ops[0]), rhs, true, 0, kind)
		} else if len(ops) == 1 {
			s.setCmp(operandExpr(fir, s, ops[0]), ir.DoubleConst(0.0), true, 0, kind)
		}
		return "", false, true

	case "scvtf", "ucvtf", "cvtsi2sd", "cvtsi2ss":
		if len(ops) >= 2 {
			s.setReg(strings.ToLower(ops[0]), &ir.Unary{Op: ir.UnToDouble, X: operandExpr(fir, s, ops[1]), ValType: dblVT})
		}
		return "", false, true
	case "fcvtzs", "fcvtzu", "cvttsd2si", "cvttss2si":
		if len(ops) >= 2 {
			s.setReg(strings.ToLower(ops[0]), &ir.Unary{Op: ir.UnToInt, X: operandExpr(fir, s, ops[1]), ValType: intVT})
		}
		return "", false, true
	case "cvtsd2si", "cvtss2si", "frinti", "frintn":
		if len(ops) >= 2 {
			s.setReg(strings.ToLower(ops[0]), &ir.Unary{Op: ir.UnRound, X: operandExpr(fir, s, ops[1]), ValType: intVT})
		}
		return "", false, true
	case "fcvt", "cvtsd2ss", "cvtss2sd":
		if len(ops) >= 2 {
			s.setReg(strings.ToLower(ops[0]), operandExpr(fir, s, ops[1]))
		}
		return "", false, true
	}
	return "", false, false
}

func floatBinOp(mnemonic string) (ir.BinOp, bool) {
	switch mnemonic {
	case "fadd", "addsd", "addss", "addps", "addpd", "paddd":
		return ir.BinAdd, true
	case "fsub", "subsd", "subss", "subps", "subpd", "psubd":
		return ir.BinSub, true
	case "fmul", "mulsd", "mulss", "mulps", "mulpd":
		return ir.BinMul, true
	case "fdiv", "divsd", "divss", "divps", "divpd":
		return ir.BinDiv, true
	case "andps", "andpd", "pand":
		return ir.BinBitAnd, true
	case "orps", "orpd", "por":
		return ir.BinBitOr, true
	}
	return 0, false
}

func isARM64FloatMnemonic(mnemonic string) bool {
	switch mnemonic {
	case "fadd", "fsub", "fmul", "fdiv":
		return true
	}
	return false
}
