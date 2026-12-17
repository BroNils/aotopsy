package ir

import (
	"math"
	"strings"
)

// CmpKind classifies the instruction family that wrote the CPU flags.
type CmpKind uint8

const (
	CmpInt CmpKind = iota
	CmpFloatA64
	CmpFloatX64
	CmpAddOverflow
	CmpZFSF // ZF/SF-only flag setter (x86 and/or/xor/shift/inc/dec/neg): eq/ne/mi/pl only
)

// CmpState is the typed comparison carried in LiftState for flag-reading
// branches and conditional selects.
type CmpState struct {
	Valid     bool
	LHS       Expr
	RHS       Expr
	Bits      int
	Kind      CmpKind
	IsClassID bool
	BoolExpr  Expr // non-nil when `tst`/`test` tested kBoolValueMask on a proven bool
}

// Equal reports whether two CmpStates carry identical comparison facts.
func (c CmpState) Equal(other CmpState) bool {
	if c.Valid != other.Valid {
		return false
	}
	if !c.Valid {
		return true
	}
	return c.Bits == other.Bits && c.Kind == other.Kind && c.IsClassID == other.IsClassID &&
		Equal(c.LHS, other.LHS) && Equal(c.RHS, other.RHS) && Equal(c.BoolExpr, other.BoolExpr)
}

// Cond is a typed branch condition with both its exact taken expression and its
// exact negation (preserving NaN semantics for floating-point comparisons).
type Cond struct {
	Pos       Expr
	Neg       Expr
	PreferNeg bool
}

func PlainCond(pos, neg Expr) Cond {
	return Cond{Pos: pos, Neg: neg}
}

var boolValType = ValType{Repr: ReprBool, IsBool: true, NonNull: true}

// NegateBool returns the exact logical negation AST of a boolean expression.
func NegateBool(e Expr) Expr {
	if e == nil {
		return nil
	}
	if c, ok := e.(*Const); ok && c.Kind == ConstBool {
		return BoolConst(!c.BoolVal)
	}
	if u, ok := e.(*Unary); ok && u.Op == UnLogNot {
		return u.X
	}
	return &Unary{Op: UnLogNot, X: e, ValType: boolValType}
}

func cmpExpr(op BinOp, l, r Expr) *Binary {
	return &Binary{Op: op, L: l, R: r, ValType: boolValType}
}

func flipIntOp(op BinOp) BinOp {
	switch op {
	case BinEq:
		return BinNe
	case BinNe:
		return BinEq
	case BinLt:
		return BinGe
	case BinGe:
		return BinLt
	case BinGt:
		return BinLe
	case BinLe:
		return BinGt
	}
	return op
}

func isNonNaNConst(e Expr) bool {
	c, ok := e.(*Const)
	if !ok {
		return false
	}
	switch c.Kind {
	case ConstInt, ConstSmi, ConstUint:
		return true
	case ConstDouble:
		return !math.IsNaN(math.Float64frombits(c.FloatBits))
	}
	return false
}

func nanExpr(a, b Expr) Expr {
	aFinite := isNonNaNConst(a)
	bFinite := isNonNaNConst(b)
	if aFinite && bFinite {
		return BoolConst(false)
	}
	if bFinite {
		return &Unary{Op: UnIsNaN, X: a, ValType: boolValType}
	}
	if aFinite {
		return &Unary{Op: UnIsNaN, X: b, ValType: boolValType}
	}
	an := &Unary{Op: UnIsNaN, X: a, ValType: boolValType}
	if EqualValue(a, b) {
		return an
	}
	bn := &Unary{Op: UnIsNaN, X: b, ValType: boolValType}
	return &Binary{Op: BinLogOr, L: an, R: bn, ValType: boolValType}
}

// FlagCondition builds a typed Cond from CmpState and a normalized condition code.
func FlagCondition(compressed bool, cmp CmpState, code string) (Cond, bool) {
	if !cmp.Valid || code == "" {
		return Cond{}, false
	}
	if cmp.BoolExpr != nil {
		switch code {
		case "eq":
			return PlainCond(cmp.BoolExpr, NegateBool(cmp.BoolExpr)), true
		case "ne":
			return PlainCond(NegateBool(cmp.BoolExpr), cmp.BoolExpr), true
		}
	}
	switch cmp.Kind {
	case CmpFloatA64:
		return floatConditionA64(cmp.LHS, cmp.RHS, code)
	case CmpFloatX64:
		return floatConditionX64(cmp.LHS, cmp.RHS, code)
	case CmpAddOverflow:
		return addOverflowCondition(compressed, cmp, code)
	case CmpZFSF:
		switch code {
		case "eq", "ne", "mi", "pl":
			c := cmp
			c.Kind = CmpInt
			return intCondition(compressed, c, code)
		default:
			return Cond{}, false
		}
	}
	return intCondition(compressed, cmp, code)
}

func maskToBits(x Expr, bits int) (Expr, bool) {
	var maskVal uint64
	switch bits {
	case 8:
		maskVal = 0xff
	case 16:
		maskVal = 0xffff
	case 32:
		maskVal = 0xffffffff
	case 64:
		maskVal = 0xffffffffffffffff
	default:
		return nil, false
	}
	if AlreadyMaskedWithin(x, maskVal) {
		return x, true
	}
	return &Binary{Op: BinBitAnd, L: x, R: HexConst(maskVal), Width: bits, Unsigned: true, ValType: ValType{Repr: ReprUint32, NonNull: true}}, true
}

func addOverflowCondition(compressed bool, cmp CmpState, code string) (Cond, bool) {
	sum := Simplify(&Binary{Op: BinAdd, L: cmp.LHS, R: cmp.RHS, ValType: ValType{Repr: ReprInt64, NonNull: true}})
	switch code {
	case "lo", "hs": // CF == 1 / CF == 0: unsigned addition wrapped around at cmp.Bits width
		msum, ok1 := maskToBits(sum, cmp.Bits)
		mlhs, ok2 := maskToBits(cmp.LHS, cmp.Bits)
		if !ok1 || !ok2 {
			return Cond{}, false
		}
		if code == "lo" {
			pos := &Binary{Op: BinLt, L: msum, R: mlhs, Width: cmp.Bits, Unsigned: true, ValType: boolValType}
			neg := &Binary{Op: BinGe, L: msum, R: mlhs, Width: cmp.Bits, Unsigned: true, ValType: boolValType}
			return PlainCond(pos, neg), true
		}
		pos := &Binary{Op: BinGe, L: msum, R: mlhs, Width: cmp.Bits, Unsigned: true, ValType: boolValType}
		neg := &Binary{Op: BinLt, L: msum, R: mlhs, Width: cmp.Bits, Unsigned: true, ValType: boolValType}
		return PlainCond(pos, neg), true
	case "vs": // OF == 1: signed addition overflow
		pos := &Call{Kind: CallDirect, Target: "addOverflow", Args: []CallArg{{Value: cmp.LHS}, {Value: cmp.RHS}}, ValType: boolValType}
		return PlainCond(pos, NegateBool(pos)), true
	case "vc": // OF == 0: no signed addition overflow
		neg := &Call{Kind: CallDirect, Target: "addOverflow", Args: []CallArg{{Value: cmp.LHS}, {Value: cmp.RHS}}, ValType: boolValType}
		return PlainCond(NegateBool(neg), neg), true
	case "eq", "ne", "mi", "pl":
		cmpZero := cmp
		cmpZero.Kind = CmpInt
		cmpZero.LHS = sum
		cmpZero.RHS = IntConst(0)
		return intCondition(compressed, cmpZero, code)
	default:
		// hi/ls (CF||ZF) and signed lt/le/gt/ge (SF vs OF) are not simple sum vs 0.
		return Cond{}, false
	}
}

func intCondition(compressed bool, cmp CmpState, code string) (Cond, bool) {
	a, b := cmp.LHS, cmp.RHS
	if (code == "eq" || code == "ne") && cmp.Bits == 32 {
		// Under DART_COMPRESSED_POINTERS, CompareObject / CompareCompressed
		// compares 32-bit tagged object pointers (`cmp w0, w22` / `cmp eax, ecx`).
		ua, sa := StripUint32Mask(a)
		ub, sb := StripUint32Mask(b)
		if IsObjectLiteral(ua) || IsObjectLiteral(ub) ||
			ua.Type().IsObjectRef() || ub.Type().IsObjectRef() ||
			(compressed && sa && sb && !isBinaryExpr(ua) && !isBinaryExpr(ub)) {
			a, b = ua, ub
		}
	}
	signed := func(op BinOp) Cond {
		return PlainCond(cmpExpr(op, a, b), cmpExpr(flipIntOp(op), a, b))
	}
	switch code {
	case "eq":
		return signed(BinEq), true
	case "ne":
		return signed(BinNe), true
	case "lt":
		return signed(BinLt), true
	case "le":
		return signed(BinLe), true
	case "gt":
		return signed(BinGt), true
	case "ge":
		return signed(BinGe), true
	case "lo", "ls", "hi", "hs":
		var maskVal uint64
		switch cmp.Bits {
		case 8:
			maskVal = 0xff
		case 16:
			maskVal = 0xffff
		case 32:
			maskVal = 0xffffffff
		case 64:
			maskVal = 0xffffffffffffffff
		default:
			return Cond{}, false
		}
		var op BinOp
		switch code {
		case "lo":
			op = BinLt
		case "ls":
			op = BinLe
		case "hi":
			op = BinGt
		case "hs":
			op = BinGe
		}
		maskSide := func(x Expr) Expr {
			if AlreadyMaskedWithin(x, maskVal) {
				return x
			}
			return &Binary{Op: BinBitAnd, L: x, R: HexConst(maskVal), Width: cmp.Bits, Unsigned: true, ValType: ValType{Repr: ReprUint32, NonNull: true}}
		}
		ma, mb := maskSide(a), maskSide(b)
		return PlainCond(
			&Binary{Op: op, L: ma, R: mb, Width: cmp.Bits, Unsigned: true, ValType: boolValType},
			&Binary{Op: flipIntOp(op), L: ma, R: mb, Width: cmp.Bits, Unsigned: true, ValType: boolValType},
		), true
	case "mi", "pl":
		if cmp.Bits != 64 {
			return Cond{}, false
		}
		diff := a
		if v, ok := IntValOf(b); !ok || v != 0 {
			diff = &Binary{Op: BinSub, L: a, R: b, ValType: ValType{Repr: ReprInt64, NonNull: true}}
		}
		c := PlainCond(cmpExpr(BinLt, diff, IntConst(0)), cmpExpr(BinGe, diff, IntConst(0)))
		if code == "pl" {
			c.Pos, c.Neg = c.Neg, c.Pos
		}
		return c, true
	case "vs", "vc":
		ov := &Call{Kind: CallDirect, Target: "overflow", Args: []CallArg{{Value: a}, {Value: b}}, ValType: boolValType}
		if code == "vc" {
			return PlainCond(NegateBool(ov), ov), true
		}
		return PlainCond(ov, NegateBool(ov)), true
	}
	return Cond{}, false
}

func isBinaryExpr(e Expr) bool {
	_, ok := e.(*Binary)
	return ok
}

func floatConditionA64(a, b Expr, code string) (Cond, bool) {
	orNaN := func(op BinOp) Expr {
		nan := nanExpr(a, b)
		if c, ok := nan.(*Const); ok && c.Kind == ConstBool && !c.BoolVal {
			return cmpExpr(op, a, b)
		}
		return &Binary{Op: BinLogOr, L: cmpExpr(op, a, b), R: nan, ValType: boolValType}
	}
	switch code {
	case "eq":
		return PlainCond(cmpExpr(BinEq, a, b), cmpExpr(BinNe, a, b)), true
	case "ne":
		return PlainCond(cmpExpr(BinNe, a, b), cmpExpr(BinEq, a, b)), true
	case "gt":
		return PlainCond(cmpExpr(BinGt, a, b), orNaN(BinLe)), true
	case "ge":
		return PlainCond(cmpExpr(BinGe, a, b), orNaN(BinLt)), true
	case "mi", "lo":
		return PlainCond(cmpExpr(BinLt, a, b), orNaN(BinGe)), true
	case "ls":
		return PlainCond(cmpExpr(BinLe, a, b), orNaN(BinGt)), true
	case "lt":
		return Cond{Pos: orNaN(BinLt), Neg: cmpExpr(BinGe, a, b), PreferNeg: true}, true
	case "hs", "pl":
		return Cond{Pos: orNaN(BinGe), Neg: cmpExpr(BinLt, a, b), PreferNeg: true}, true
	case "le":
		return Cond{Pos: orNaN(BinLe), Neg: cmpExpr(BinGt, a, b), PreferNeg: true}, true
	case "hi":
		return Cond{Pos: orNaN(BinGt), Neg: cmpExpr(BinLe, a, b), PreferNeg: true}, true
	case "vs":
		nan := nanExpr(a, b)
		return PlainCond(nan, NegateBool(nan)), true
	case "vc":
		nan := nanExpr(a, b)
		return PlainCond(NegateBool(nan), nan), true
	}
	return Cond{}, false
}

func floatConditionX64(a, b Expr, code string) (Cond, bool) {
	orNaN := func(op BinOp) Expr {
		nan := nanExpr(a, b)
		if c, ok := nan.(*Const); ok && c.Kind == ConstBool && !c.BoolVal {
			return cmpExpr(op, a, b)
		}
		return &Binary{Op: BinLogOr, L: cmpExpr(op, a, b), R: nan, ValType: boolValType}
	}
	ordered := &Binary{Op: BinLogOr, L: cmpExpr(BinLt, a, b), R: cmpExpr(BinGt, a, b), ValType: boolValType}
	switch code {
	case "hi":
		return PlainCond(cmpExpr(BinGt, a, b), orNaN(BinLe)), true
	case "hs":
		return PlainCond(cmpExpr(BinGe, a, b), orNaN(BinLt)), true
	case "lo":
		return Cond{Pos: orNaN(BinLt), Neg: cmpExpr(BinGe, a, b), PreferNeg: true}, true
	case "ls":
		return Cond{Pos: orNaN(BinLe), Neg: cmpExpr(BinGt, a, b), PreferNeg: true}, true
	case "eq":
		return Cond{Pos: orNaN(BinEq), Neg: ordered, PreferNeg: true}, true
	case "ne":
		return PlainCond(ordered, orNaN(BinEq)), true
	case "p":
		nan := nanExpr(a, b)
		return PlainCond(nan, NegateBool(nan)), true
	case "np":
		nan := nanExpr(a, b)
		return PlainCond(NegateBool(nan), nan), true
	}
	return Cond{}, false
}

// ConditionalSelect builds a typed Ternary `cond ? onTrue : onFalse` from flags.
func ConditionalSelect(compressed bool, cmp CmpState, code, rawToken string, onTrue, onFalse Expr) Expr {
	vt := onTrue.Type().Join(onFalse.Type())
	c, ok := FlagCondition(compressed, cmp, code)
	if !ok {
		cond := RawExpr("/* "+strings.ToLower(strings.TrimSpace(rawToken))+" */", PrecSelector, boolValType)
		return &Ternary{Cond: cond, Then: onTrue, Else: onFalse, ValType: vt}
	}
	if c.PreferNeg {
		return &Ternary{Cond: c.Neg, Then: onFalse, Else: onTrue, ValType: vt}
	}
	return &Ternary{Cond: c.Pos, Then: onTrue, Else: onFalse, ValType: vt}
}
