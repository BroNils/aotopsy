package decompiler

import (
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// Boolean tests (F-009):
//
// In Dart AOT on 64-bit targets (`runtime/vm/pointer_tagging.h`):
//   kObjectAlignment      = 16 (kObjectAlignmentLog2 = 4)
//   kTrueOffsetFromNull   = 32 (bit 4 == 0)
//   kFalseOffsetFromNull  = 48 (bit 4 == 1)
//   kBoolValueBitPosition = 4
//   kBoolValueMask        = 1 << 4 = 16 (0x10)
//
// `FlowGraphCompiler::EmitBoolTest` emits `tbz/tbnz reg, #4` (ARM64) or
// `testq reg, 0x10` / `tsti reg, #0x10`, and `BooleanNegateInstr` emits
// `eori dst, src, #0x10` / `xorq dst, 0x10`.
//
// We fold bit-4 tests and `^ 16` ONLY for values with a sound boolean proof
// tracked in ir.ValType.IsBool.

func isBoolLiteralExpr(e ir.Expr) bool {
	c, ok := e.(*ir.Const)
	return ok && c.Kind == ir.ConstBool
}

// setBoolReg marks canonical physical register or frame slot key as holding a
// proven Dart `bool`.
func (s *LiftState) setBoolReg(reg string) {
	if s == nil || reg == "" {
		return
	}
	key := canonReg(reg)
	cur := s.Regs[key]
	if cur == nil {
		s.Regs[key] = ir.RawRegVar(key, ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true})
		return
	}
	vt := cur.Type()
	vt.IsBool = true
	if vt.Repr == ir.ReprUnknown {
		vt.Repr = ir.ReprBool
	}
	s.Regs[key] = cur.WithType(vt)
}

// isBoolReg reports whether reg currently holds a proven Dart `bool` in s.
func (s *LiftState) isBoolReg(reg string) bool {
	if s == nil || reg == "" {
		return false
	}
	e := s.Regs[canonReg(reg)]
	if e == nil {
		return false
	}
	return e.Type().IsBool || isBoolLiteralExpr(e)
}

// isBoolOperand reports whether opTok currently holds a proven Dart `bool` in s
// and returns the full (untruncated) AST expression for it.
func isBoolOperand(fir *FuncIR, s *LiftState, opTok string) (ir.Expr, bool) {
	if s == nil {
		return nil, false
	}
	op := parseOperand(opTok)
	if !op.isMem {
		if isRegisterToken(op.raw) && s.isBoolReg(op.raw) {
			return s.lookupRegExpr(canonReg(op.raw)), true
		}
		switch op.raw {
		case "true":
			return ir.BoolConst(true), true
		case "false":
			return ir.BoolConst(false), true
		}
		return nil, false
	}
	if fir != nil && strings.ToLower(op.memBase) == fir.FrameReg && op.hasDisp {
		if _, indexed := parseMemIndex(opTok); !indexed {
			slotKey := localName(op.memDisp)
			if se := s.Regs[slotKey]; se != nil && (se.Type().IsBool || isBoolLiteralExpr(se)) {
				return operandExpr(fir, s, opTok), true
			}
		}
	}
	return nil, false
}

// paramIsNonNullBool reports whether parameter index i is proven non-nullable
// `dart:core.bool`.
func paramIsNonNullBool(fir *FuncIR, idx int, typeName string) bool {
	if typeName != "bool" {
		return false
	}
	if fir != nil && fir.ParamIsBool != nil {
		return idx >= 0 && idx < len(fir.ParamIsBool) && fir.ParamIsBool[idx]
	}
	return true
}

// clearVolatileBoolRegs drops proven-bool tracking for every register across a
// call boundary while preserving frame spill slots (`local_*`), which reside
// in the caller's stack frame and survive calls.
func (s *LiftState) clearVolatileBoolRegs() {
	if s == nil || len(s.Regs) == 0 {
		return
	}
	for k, e := range s.Regs {
		if isFrameSlotName(k) || e == nil || !e.Type().IsBool {
			continue
		}
		vt := e.Type()
		vt.IsBool = false
		if vt.Repr == ir.ReprBool {
			vt.Repr = ir.ReprUnknown
		}
		if !isTrackedValue(k, e) && !vt.HasSemanticProof() {
			delete(s.Regs, k)
		} else {
			s.Regs[k] = e.WithType(vt)
		}
	}
}

// isBoolReturningCall reports whether a direct call instruction is proven to
// return a non-nullable Dart `bool` in ReturnReg.
func isBoolReturningCall(fir *FuncIR, ins Instr) bool {
	if fir == nil {
		return false
	}
	if va, ok := parseHexVA(ins.Target); ok {
		if fir.CalleeAt != nil {
			if ci, ok2 := fir.CalleeAt(va); ok2 && ci.ReturnsBool {
				return true
			}
		}
	}
	return false
}

// isInstanceOfStubName reports whether calleeName is the VM's InstanceOf stub
// (`StubCode::InstanceOf()`), which takes TypeTestABI inputs and always returns
// Bool::True() or Bool::False() in CallingConventions::kReturnReg.
func isInstanceOfStubName(name string) bool {
	return name == "InstanceOf"
}

// isSubtypeTestCacheCall reports whether an indirect call invokes a
// SubtypeTestCache stub (whose result in SubtypeTestCacheResultReg is
// Bool::True(), Bool::False(), or Object::null()).
func isSubtypeTestCacheCall(fir *FuncIR, s *LiftState, ins Instr) bool {
	if fir == nil || s == nil || fir.SubtypeTestCacheReg == "" || fir.SubtypeTestCacheResultReg == "" {
		return false
	}
	if _, direct := parseHexVA(ins.Target); direct {
		return false
	}
	e := s.Regs[canonReg(fir.SubtypeTestCacheReg)]
	return e != nil && e.Type().VMKind == ir.VMObjSubtypeTestCache
}

// tryBoolNegate recognizes BooleanNegateInstr (`eor dst, src, #16` /
// `xor dst, 16`) on a proven boolean operand and returns the negated bool AST.
func tryBoolNegate(fir *FuncIR, s *LiftState, mnemonic string, ops []string) (dst string, negExpr ir.Expr, ok bool) {
	if mnemonic != "eor" && mnemonic != "xor" {
		return "", nil, false
	}
	mask, hasMask := sdk.BoolValueMask(fir.DartVersion)
	if !hasMask {
		return "", nil, false
	}
	var srcTok, immTok string
	switch {
	case len(ops) >= 3:
		dst, srcTok, immTok = strings.ToLower(ops[0]), ops[1], ops[2]
	case len(ops) == 2:
		dst, srcTok, immTok = strings.ToLower(ops[0]), ops[0], ops[1]
	default:
		return "", nil, false
	}
	v, isImm := parseImm(immTok)
	if !isImm || v != mask {
		return "", nil, false
	}
	expr, isBool := isBoolOperand(fir, s, srcTok)
	if !isBool {
		return "", nil, false
	}
	return dst, ir.NegateBool(expr), true
}
