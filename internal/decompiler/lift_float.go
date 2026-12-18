package decompiler

import (
	"math"
	"strings"

	"aotopsy/internal/decompiler/ir"
)

// isFPReg reports whether reg is an ARM64 or x86_64 floating-point/SIMD
// register, and whether it is a 32-bit single-precision view (`s0..s31`).
func isFPReg(reg string) (isFP bool, is32 bool) {
	r := strings.ToLower(strings.TrimSpace(reg))
	if len(r) < 2 {
		return false, false
	}
	if strings.HasPrefix(r, "xmm") && isAllDigits(r[3:]) {
		return true, false
	}
	switch r[0] {
	case 's':
		if isAllDigits(r[1:]) {
			return true, true
		}
	case 'd', 'v', 'q':
		if isAllDigits(r[1:]) {
			return true, false
		}
	}
	return false, false
}

// reinterpretIntConstAsFloat reinterprets a raw 64-bit (or 32-bit) integer
// constant as an IEEE-754 floating-point constant when loaded or moved into an
// FP register (e.g. pool immediate `0x400921fb54442d18` -> `3.141592653589793`).
// Non-constant expressions and already-typed ConstDouble values pass through unchanged.
func reinterpretIntConstAsFloat(expr ir.Expr, is32 bool) ir.Expr {
	c, ok := expr.(*ir.Const)
	if !ok {
		return expr
	}
	var bits uint64
	switch c.Kind {
	case ir.ConstInt:
		bits = uint64(c.IntVal)
	case ir.ConstUint:
		bits = c.UintVal
	default:
		return expr
	}
	var f float64
	if is32 {
		f = float64(math.Float32frombits(uint32(bits)))
	} else {
		f = math.Float64frombits(bits)
	}
	dc := ir.DoubleConst(f)
	vt := dc.ValType
	vt.HasPoolIndex = c.ValType.HasPoolIndex
	vt.PoolIndex = c.ValType.PoolIndex
	return dc.WithType(vt)
}

// isTHRFieldNamed reports whether expr is `THR.<name>`, `*(THR.<name>)`, or
// `THR.<name>.f0` (used to detect `THR.double_nan_address`,
// `THR.double_negate_address`, and `THR.double_abs_address`).
func isTHRFieldNamed(e ir.Expr, fieldName string) bool {
	for e != nil {
		switch n := e.(type) {
		case *ir.Field:
			if n.Name == fieldName {
				if v, ok := n.Base.(*ir.Var); ok && v.Name == "THR" {
					return true
				}
			}
			if n.Offset == 0 && n.Name == "" {
				e = n.Base
				continue
			}
			return false
		case *ir.Deref:
			e = n.Addr
			continue
		default:
			return false
		}
	}
	return false
}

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
			dstExpr := s.lookupRegExpr(dst)
			rhs := operandExpr(fir, s, ops[1])
			if mnemonic == "andps" || mnemonic == "andpd" || mnemonic == "pand" {
				if isTHRFieldNamed(rhs, "double_abs_address") {
					s.setReg(dst, &ir.Unary{Op: ir.UnAbs, X: dstExpr, ValType: dblVT})
					return "", false, true
				}
				if isTHRFieldNamed(dstExpr, "double_abs_address") {
					s.setReg(dst, &ir.Unary{Op: ir.UnAbs, X: rhs, ValType: dblVT})
					return "", false, true
				}
			}
			s.setReg(dst, ir.Simplify(&ir.Binary{Op: op, L: dstExpr, R: rhs, ValType: dblVT}))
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
			dst := strings.ToLower(ops[0])
			val := operandExpr(fir, s, ops[1])
			if fp, fp32 := isFPReg(dst); fp {
				val = reinterpretIntConstAsFloat(val, fp32 || mnemonic == "movss" || mnemonic == "movd")
			}
			s.setReg(dst, val)
		}
		return "", false, true

	case "xorps", "xorpd", "pxor":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			dstExpr := s.lookupRegExpr(dst)
			if canonReg(dst) == canonReg(ops[1]) {
				s.setReg(dst, ir.DoubleConst(0.0))
			} else if rhs := operandExpr(fir, s, ops[1]); isTHRFieldNamed(rhs, "double_negate_address") {
				s.setReg(dst, &ir.Unary{Op: ir.UnNeg, X: dstExpr, ValType: dblVT})
			} else if isTHRFieldNamed(dstExpr, "double_negate_address") {
				s.setReg(dst, &ir.Unary{Op: ir.UnNeg, X: rhs, ValType: dblVT})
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
