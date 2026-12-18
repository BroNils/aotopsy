package ir

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Render formats an Expr as valid Dart source with minimum parentheses that
// preserve exact Dart precedence and associativity (pkg/_fe_analyzer_shared/
// lib/src/scanner/token.dart + Dart.g).
func Render(e Expr) string {
	if e == nil {
		return ""
	}
	var sb strings.Builder
	renderInto(&sb, e)
	return sb.String()
}

func renderInto(sb *strings.Builder, e Expr) {
	if e == nil {
		return
	}
	switch n := e.(type) {
	case *Const:
		renderConst(sb, n)
	case *Var:
		sb.WriteString(n.Name)
	case *Field:
		renderReceiver(sb, n.Base)
		switch {
		case n.Name != "":
			sb.WriteByte('.')
			sb.WriteString(n.Name)
		case n.IsTag:
			sb.WriteString("._tag")
		case n.Offset >= 0:
			sb.WriteString(".f")
			sb.WriteString(strconv.FormatInt(n.Offset, 10))
		default:
			sb.WriteString(".m")
			sb.WriteString(strconv.FormatInt(-n.Offset, 10))
		}
	case *Index:
		renderReceiver(sb, n.Base)
		sb.WriteByte('[')
		renderInto(sb, n.Idx)
		sb.WriteByte(']')
	case *Unary:
		renderUnary(sb, n)
	case *Binary:
		renderBinary(sb, n)
	case *Ternary:
		wrapCond := exprPrec(n.Cond) <= PrecConditional
		renderMaybeWrap(sb, n.Cond, wrapCond)
		sb.WriteString(" ? ")
		renderMaybeWrap(sb, n.Then, exprPrec(n.Then) <= PrecConditional)
		sb.WriteString(" : ")
		renderMaybeWrap(sb, n.Else, exprPrec(n.Else) < PrecConditional)
	case *Call:
		renderCall(sb, n)
	case *TypeOp:
		renderMaybeWrap(sb, n.X, exprPrec(n.X) <= PrecRelational)
		switch n.Op {
		case TypeIs:
			sb.WriteString(" is ")
		case TypeIsNot:
			sb.WriteString(" is! ")
		case TypeAs:
			sb.WriteString(" as ")
		}
		sb.WriteString(n.TypeName)
	case *ClassID:
		sb.WriteString("classId(")
		renderInto(sb, n.X)
		sb.WriteByte(')')
	case *Alloc:
		renderAlloc(sb, n)
	case *RecordField:
		renderReceiver(sb, n.Base)
		if n.Name != "" {
			sb.WriteByte('.')
			sb.WriteString(n.Name)
		} else {
			sb.WriteString(".$")
			sb.WriteString(strconv.Itoa(n.Index))
		}
	case *BitField:
		// Fallback rendering when not already lowered by Simplify to shifts/masks.
		sb.WriteString("bitField(")
		renderInto(sb, n.X)
		sb.WriteString(", ")
		sb.WriteString(strconv.Itoa(n.LSB))
		sb.WriteString(", ")
		sb.WriteString(strconv.Itoa(n.Width))
		sb.WriteByte(')')
	case *Deref:
		sb.WriteString("*(")
		renderInto(sb, n.Addr)
		sb.WriteByte(')')
	case *Raw:
		sb.WriteString(n.Text)
	}
}

func renderConst(sb *strings.Builder, c *Const) {
	switch c.Kind {
	case ConstInt, ConstSmi:
		if c.Hex {
			sb.WriteString("0x")
			sb.WriteString(strconv.FormatUint(uint64(c.IntVal), 16))
		} else {
			sb.WriteString(strconv.FormatInt(c.IntVal, 10))
		}
	case ConstUint:
		if c.Hex {
			sb.WriteString("0x")
			sb.WriteString(strconv.FormatUint(c.UintVal, 16))
		} else {
			sb.WriteString(strconv.FormatUint(c.UintVal, 10))
		}
	case ConstDouble:
		f := math.Float64frombits(c.FloatBits)
		switch {
		case math.IsNaN(f):
			sb.WriteString("double.nan")
		case math.IsInf(f, 1):
			sb.WriteString("double.infinity")
		case math.IsInf(f, -1):
			sb.WriteString("double.negativeInfinity")
		default:
			s := strconv.FormatFloat(f, 'g', -1, 64)
			if !strings.ContainsAny(s, ".eE") {
				s += ".0"
			}
			sb.WriteString(s)
		}
	case ConstBool:
		if c.BoolVal {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case ConstNull:
		sb.WriteString("null")
	case ConstString, ConstSentinel, ConstPoolObj, ConstTypeRef, ConstSymbol:
		sb.WriteString(c.StrVal)
	}
}

func exprPrec(e Expr) int {
	if e == nil {
		return PrecSelector
	}
	return e.Prec()
}

func renderUnary(sb *strings.Builder, u *Unary) {
	switch u.Op {
	case UnNeg:
		sb.WriteByte('-')
		renderMaybeWrap(sb, u.X, exprPrec(u.X) < PrecPrefix || isLeadingMinus(u.X))
	case UnBitNot:
		sb.WriteByte('~')
		renderMaybeWrap(sb, u.X, exprPrec(u.X) < PrecPrefix)
	case UnLogNot:
		sb.WriteByte('!')
		renderMaybeWrap(sb, u.X, exprPrec(u.X) < PrecPrefix)
	case UnToSigned:
		renderReceiver(sb, u.X)
		sb.WriteString(".toSigned(")
		sb.WriteString(strconv.Itoa(u.Bits))
		sb.WriteByte(')')
	case UnToUnsigned:
		renderReceiver(sb, u.X)
		sb.WriteString(".toUnsigned(")
		sb.WriteString(strconv.Itoa(u.Bits))
		sb.WriteByte(')')
	case UnSqrt:
		sb.WriteString("sqrt(")
		renderInto(sb, u.X)
		sb.WriteByte(')')
	case UnAbs:
		renderReceiver(sb, u.X)
		sb.WriteString(".abs()")
	case UnToDouble:
		renderReceiver(sb, u.X)
		sb.WriteString(".toDouble()")
	case UnToInt:
		renderReceiver(sb, u.X)
		sb.WriteString(".toInt()")
	case UnRound:
		renderReceiver(sb, u.X)
		sb.WriteString(".round()")
	case UnFloor:
		renderReceiver(sb, u.X)
		sb.WriteString(".floor()")
	case UnCeil:
		renderReceiver(sb, u.X)
		sb.WriteString(".ceil()")
	case UnIsNaN:
		renderReceiver(sb, u.X)
		sb.WriteString(".isNaN")
	case UnIsInfinite:
		renderReceiver(sb, u.X)
		sb.WriteString(".isInfinite")
	case UnIsNegative:
		renderReceiver(sb, u.X)
		sb.WriteString(".isNegative")
	case UnFromChar:
		sb.WriteString("String.fromCharCode(")
		renderInto(sb, u.X)
		sb.WriteByte(')')
	}
}

func isLeadingMinus(e Expr) bool {
	if u, ok := e.(*Unary); ok && u.Op == UnNeg {
		return true
	}
	if c, ok := e.(*Const); ok {
		if (c.Kind == ConstInt || c.Kind == ConstSmi) && !c.Hex && c.IntVal < 0 {
			return true
		}
		if c.Kind == ConstDouble && math.Signbit(math.Float64frombits(c.FloatBits)) {
			return true
		}
	}
	return false
}

func renderBinary(sb *strings.Builder, b *Binary) {
	switch b.Op {
	case BinRem:
		renderReceiver(sb, b.L)
		sb.WriteString(".remainder(")
		renderInto(sb, b.R)
		sb.WriteByte(')')
		return
	case BinMulHigh64:
		sb.WriteString("mulHigh64(")
		renderInto(sb, b.L)
		sb.WriteString(", ")
		renderInto(sb, b.R)
		sb.WriteByte(')')
		return
	case BinMin:
		sb.WriteString("min(")
		renderInto(sb, b.L)
		sb.WriteString(", ")
		renderInto(sb, b.R)
		sb.WriteByte(')')
		return
	case BinMax:
		sb.WriteString("max(")
		renderInto(sb, b.L)
		sb.WriteString(", ")
		renderInto(sb, b.R)
		sb.WriteByte(')')
		return
	}

	opStr := binOpStr(b.Op)
	p := b.Prec()
	lp, rp := exprPrec(b.L), exprPrec(b.R)
	if isNonAssociative(b.Op) {
		renderMaybeWrap(sb, b.L, lp <= p || keepForClarity(b.Op, b.L))
		sb.WriteByte(' ')
		sb.WriteString(opStr)
		sb.WriteByte(' ')
		renderMaybeWrap(sb, b.R, rp <= p || keepForClarity(b.Op, b.R))
		return
	}
	renderMaybeWrap(sb, b.L, lp < p || keepForClarity(b.Op, b.L))
	sb.WriteByte(' ')
	sb.WriteString(opStr)
	sb.WriteByte(' ')
	needRight := rp < p || (rp == p && !isMathematicallyAssociative(b.Op)) || keepForClarity(b.Op, b.R)
	renderMaybeWrap(sb, b.R, needRight)
}

func binOpStr(op BinOp) string {
	switch op {
	case BinAdd:
		return "+"
	case BinSub:
		return "-"
	case BinMul:
		return "*"
	case BinDiv:
		return "/"
	case BinTruncDiv:
		return "~/"
	case BinMod:
		return "%"
	case BinBitAnd:
		return "&"
	case BinBitOr:
		return "|"
	case BinBitXor:
		return "^"
	case BinShl:
		return "<<"
	case BinShr:
		return ">>"
	case BinUshr:
		return ">>>"
	case BinEq:
		return "=="
	case BinNe:
		return "!="
	case BinLt:
		return "<"
	case BinLe:
		return "<="
	case BinGt:
		return ">"
	case BinGe:
		return ">="
	case BinLogAnd:
		return "&&"
	case BinLogOr:
		return "||"
	case BinIfNull:
		return "??"
	}
	return "?"
}

func isNonAssociative(op BinOp) bool {
	switch op {
	case BinEq, BinNe, BinLt, BinLe, BinGt, BinGe:
		return true
	}
	return false
}

// isMathematicallyAssociative excludes + and * because IEEE-754 float ops are
// non-associative and we preserve exact grouping unless operands are folded.
func isMathematicallyAssociative(op BinOp) bool {
	switch op {
	case BinBitAnd, BinLogAnd, BinBitOr, BinLogOr, BinBitXor:
		return true
	}
	return false
}

// keepForClarity keeps parentheses around bitwise ops inside comparisons
// because Dart inverts C's relative precedence of `&|^` vs `== != < > <= >=`.
func keepForClarity(op BinOp, operand Expr) bool {
	if !isNonAssociative(op) {
		return false
	}
	b, ok := operand.(*Binary)
	if !ok {
		return false
	}
	return b.Op == BinBitAnd || b.Op == BinBitOr || b.Op == BinBitXor
}

func renderReceiver(sb *strings.Builder, e Expr) {
	if e == nil {
		return
	}
	need := e.Prec() < PrecSelector
	if c, ok := e.(*Const); ok && (c.Kind == ConstInt || c.Kind == ConstSmi || c.Kind == ConstUint || c.Kind == ConstDouble) {
		need = true
	}
	renderMaybeWrap(sb, e, need)
}

func renderMaybeWrap(sb *strings.Builder, e Expr, wrap bool) {
	if wrap {
		sb.WriteByte('(')
		renderInto(sb, e)
		sb.WriteByte(')')
		return
	}
	renderInto(sb, e)
}

func renderCall(sb *strings.Builder, c *Call) {
	if c.IsAwait {
		sb.WriteString("await ")
		if len(c.Args) == 1 && c.Target == "" && c.Receiver == nil {
			renderMaybeWrap(sb, c.Args[0].Value, exprPrec(c.Args[0].Value) < PrecPrefix)
			return
		}
	}
	if c.Kind == CallDispatch {
		sb.WriteString("dispatchCall(")
		if c.HasSelectorID {
			sb.WriteString(fmt.Sprintf("selector: %d, ", c.SelectorID))
		}
		sb.WriteByte('[')
		renderArgs(sb, c.Args)
		sb.WriteString("])")
		return
	}
	if c.Kind == CallDynamic {
		sb.WriteString("dynamicCall(")
		sb.WriteString(c.Target)
		sb.WriteString(", [")
		renderArgs(sb, c.Args)
		sb.WriteString("])")
		return
	}
	if c.Receiver != nil {
		renderReceiver(sb, c.Receiver)
		sb.WriteByte('.')
		sb.WriteString(c.Selector)
	} else {
		sb.WriteString(c.Target)
	}
	if c.TypeArgs != nil {
		sb.WriteByte('<')
		renderInto(sb, c.TypeArgs)
		sb.WriteByte('>')
	}
	sb.WriteByte('(')
	renderArgs(sb, c.Args)
	sb.WriteByte(')')
}

func renderAlloc(sb *strings.Builder, a *Alloc) {
	switch a.Kind {
	case AllocRecord:
		sb.WriteByte('(')
		renderArgs(sb, a.Args)
		sb.WriteByte(')')
	default:
		sb.WriteString("new ")
		sb.WriteString(a.ClassName)
		sb.WriteByte('(')
		renderArgs(sb, a.Args)
		sb.WriteByte(')')
	}
}

func renderArgs(sb *strings.Builder, args []CallArg) {
	for i, a := range args {
		if i > 0 {
			sb.WriteString(", ")
		}
		if a.Name != "" {
			sb.WriteString(a.Name)
			sb.WriteString(": ")
		}
		renderInto(sb, a.Value)
	}
}
