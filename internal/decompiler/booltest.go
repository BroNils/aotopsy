package decompiler

import (
	"strings"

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
// `TestIntInstr` (`(flags & 8) != 0` on a Smi or `(flags & 16) != 0` on an
// unboxed int) emits the exact same bit-4 test with the OPPOSITE polarity
// (bit set => non-zero, not false!). Therefore we fold bit-4 tests and `^ 16`
// ONLY for values with a sound boolean proof tracked in LiftState.BoolRegs:
//   - `true` / `false` literals
//   - declared `bool` parameters and `bool` instance fields (`BoolClassID`)
//   - calls with exact serialized return type `bool` or the `InstanceOf` stub
//   - `<SubtypeTestCache>` indirect calls (`SubtypeTestCacheResultReg`)
//   - frame spill slots storing a proven bool
//   - join phis whose every incoming edge is proven bool

func isBoolLiteral(expr string) bool {
	return expr == "true" || expr == "false"
}

// negateBoolExpr renders the logical negation of a boolean expression cleanly:
// `!true -> false`, `!false -> true`, `!!x -> x`, simple terms -> `!x`,
// compound expressions -> `!(expr)`.
func negateBoolExpr(expr string) string {
	s := strings.TrimSpace(expr)
	switch s {
	case "true":
		return "false"
	case "false":
		return "true"
	}
	if strings.HasPrefix(s, "!") {
		inner := strings.TrimSpace(s[1:])
		if inner != "" {
			if len(inner) >= 2 && inner[0] == '(' && matchingParen(inner) == len(inner)-1 {
				return strings.TrimSpace(inner[1 : len(inner)-1])
			}
			if isSimpleBoolAtom(inner) {
				return inner
			}
		}
	}
	if isSimpleBoolAtom(s) {
		return "!" + s
	}
	return fmtParenNeg(s)
}

func fmtParenNeg(s string) string {
	if len(s) >= 2 && s[0] == '(' && matchingParen(s) == len(s)-1 {
		return "!" + s
	}
	return "!(" + s + ")"
}

// isSimpleBoolAtom reports whether s can take a unary `!` prefix without extra
// parentheses (identifiers, dotted member chains, and call expressions).
func isSimpleBoolAtom(s string) bool {
	if s == "" {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
			if depth < 0 {
				return false
			}
		case depth == 0:
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '_' || c == '.' || c == '$') {
				return false
			}
		}
	}
	return depth == 0
}

// setBoolReg marks canonical physical register or frame slot key as holding a
// proven Dart `bool`.
func (s *LiftState) setBoolReg(reg string) {
	if reg == "" {
		return
	}
	if s.BoolRegs == nil {
		s.BoolRegs = make(map[string]bool)
	}
	s.BoolRegs[canonReg(reg)] = true
}

// isBoolReg reports whether reg currently holds a proven Dart `bool` in s.
func (s *LiftState) isBoolReg(reg string) bool {
	if s == nil || reg == "" {
		return false
	}
	key := canonReg(reg)
	if s.BoolRegs[key] {
		return true
	}
	return isBoolLiteral(s.Regs[key])
}

// isBoolOperand reports whether opTok currently holds a proven Dart `bool` in s
// and returns the full (untruncated) expression to render for it.
func isBoolOperand(fir *FuncIR, s *LiftState, opTok string) (string, bool) {
	if s == nil {
		return "", false
	}
	op := parseOperand(opTok)
	if !op.isMem {
		if isRegisterToken(op.raw) && s.isBoolReg(op.raw) {
			return s.lookupReg(canonReg(op.raw)), true
		}
		if isBoolLiteral(op.raw) {
			return op.raw, true
		}
		return "", false
	}
	if fir != nil && strings.ToLower(op.memBase) == fir.FrameReg && op.hasDisp {
		if _, indexed := parseMemIndex(opTok); !indexed {
			slotKey := localName(op.memDisp)
			if s.BoolRegs[slotKey] || isBoolLiteral(s.Regs[slotKey]) {
				return operandExpr(fir, s, opTok), true
			}
		}
	}
	return "", false
}

// paramIsNonNullBool reports whether parameter index i is proven non-nullable
// `dart:core.bool`. When fir.ParamIsBool is populated (always on real snapshots
// via analysis.FuncIRFor), it is authoritative and rejects `bool?` and legacy
// `bool*`. When nil (synthetic unit tests), it falls back to typeName == "bool".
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
	if s == nil || len(s.BoolRegs) == 0 {
		return
	}
	for k := range s.BoolRegs {
		if !isFrameSlotName(k) {
			delete(s.BoolRegs, k)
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

// isSubtypeTestCacheCall reports whether an indirect call invokes a
// SubtypeTestCache stub (whose result in SubtypeTestCacheResultReg is
// Bool::True(), Bool::False(), or Object::null() — guarded by a null check in
// FlowGraphCompiler::GenerateBoolToJump before bit-4 testing).
func isSubtypeTestCacheCall(fir *FuncIR, s *LiftState, ins Instr) bool {
	if fir == nil || s == nil || fir.SubtypeTestCacheReg == "" || fir.SubtypeTestCacheResultReg == "" {
		return false
	}
	if _, direct := parseHexVA(ins.Target); direct {
		return false
	}
	return s.Regs[canonReg(fir.SubtypeTestCacheReg)] == "<SubtypeTestCache>"
}

// tryBoolNegate recognizes BooleanNegateInstr (`eor dst, src, #16` /
// `xor dst, 16`) on a proven boolean operand and returns the negated bool expr.
func tryBoolNegate(fir *FuncIR, s *LiftState, mnemonic string, ops []string) (dst, negExpr string, ok bool) {
	if mnemonic != "eor" && mnemonic != "xor" {
		return "", "", false
	}
	mask, hasMask := sdk.BoolValueMask(fir.DartVersion)
	if !hasMask {
		return "", "", false
	}
	var srcTok, immTok string
	switch {
	case len(ops) >= 3:
		dst, srcTok, immTok = strings.ToLower(ops[0]), ops[1], ops[2]
	case len(ops) == 2:
		dst, srcTok, immTok = strings.ToLower(ops[0]), ops[0], ops[1]
	default:
		return "", "", false
	}
	v, isImm := parseImm(immTok)
	if !isImm || v != mask {
		return "", "", false
	}
	expr, isBool := isBoolOperand(fir, s, srcTok)
	if !isBool {
		return "", "", false
	}
	return dst, negateBoolExpr(expr), true
}
