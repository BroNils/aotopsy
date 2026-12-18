package ir

import (
	"math"
)

// Dart operator precedence levels, matching pkg/_fe_analyzer_shared/lib/src/scanner/token.dart.
const (
	PrecNone           = 0
	PrecAssign         = 1
	PrecConditional    = 3
	PrecIfNull         = 4
	PrecLogicalOr      = 5
	PrecLogicalAnd     = 6
	PrecEquality       = 7
	PrecRelational     = 8
	PrecBitwiseOr      = 9
	PrecBitwiseXor     = 10
	PrecBitwiseAnd     = 11
	PrecShift          = 12
	PrecAdditive       = 13
	PrecMultiplicative = 14
	PrecPrefix         = 15
	PrecPostfix        = 16
	PrecSelector       = 17
)

// Expr is an immutable typed SSA expression node.
type Expr interface {
	exprNode()
	Type() ValType
	WithType(ValType) Expr
	Pure() bool
	Prec() int
}

// ConstKind classifies a constant literal or pool object.
type ConstKind uint8

const (
	ConstInt ConstKind = iota
	ConstSmi
	ConstUint
	ConstDouble
	ConstBool
	ConstNull
	ConstString
	ConstSentinel
	ConstPoolObj
	ConstTypeRef
	ConstSymbol
)

// Const is a literal or resolved object-pool constant.
// Double values store IEEE-754 bits in FloatBits so equality is reflexive for
// NaN and distinguishes -0.0 from +0.0 (required for SSA fixpoint convergence).
type Const struct {
	Kind      ConstKind
	IntVal    int64
	UintVal   uint64
	FloatBits uint64
	BoolVal   bool
	StrVal    string // rendered literal/symbol/pool display text
	Hex       bool   // prefer 0x... hex formatting for masks
	ValType   ValType
}

func (*Const) exprNode()       {}
func (c *Const) Type() ValType { return c.ValType }
func (c *Const) WithType(t ValType) Expr {
	if c.ValType == t {
		return c
	}
	cp := *c
	cp.ValType = t
	return &cp
}
func (*Const) Pure() bool { return true }
func (c *Const) Prec() int {
	if (c.Kind == ConstInt || c.Kind == ConstSmi) && !c.Hex && c.IntVal < 0 {
		return PrecPrefix
	}
	if c.Kind == ConstDouble && math.Signbit(math.Float64frombits(c.FloatBits)) {
		return PrecPrefix
	}
	return PrecSelector
}

const (
	smallConstMin = -1
	smallConstMax = 64
)

var (
	nullConstSingleton  = &Const{Kind: ConstNull, ValType: ValType{Repr: ReprNull}}
	trueConstSingleton  = &Const{Kind: ConstBool, BoolVal: true, ValType: ValType{Repr: ReprBool, IsBool: true, NonNull: true}}
	falseConstSingleton = &Const{Kind: ConstBool, BoolVal: false, ValType: ValType{Repr: ReprBool, IsBool: true, NonNull: true}}
	smallIntSingletons  [smallConstMax - smallConstMin + 1]Const
	smallSmiSingletons  [smallConstMax - smallConstMin + 1]Const
)

func init() {
	for v := smallConstMin; v <= smallConstMax; v++ {
		i := v - smallConstMin
		smallIntSingletons[i] = Const{Kind: ConstInt, IntVal: int64(v), ValType: ValType{Repr: ReprInt64, NonNull: true}}
		smallSmiSingletons[i] = Const{Kind: ConstSmi, IntVal: int64(v), ValType: ValType{Repr: ReprSmi, NonNull: true}}
	}
}

func IntConst(v int64) *Const {
	if v >= smallConstMin && v <= smallConstMax {
		return &smallIntSingletons[v-smallConstMin]
	}
	return &Const{Kind: ConstInt, IntVal: v, ValType: ValType{Repr: ReprInt64, NonNull: true}}
}

func SmiConst(v int64) *Const {
	if v >= smallConstMin && v <= smallConstMax {
		return &smallSmiSingletons[v-smallConstMin]
	}
	return &Const{Kind: ConstSmi, IntVal: v, ValType: ValType{Repr: ReprSmi, NonNull: true}}
}

func HexConst(v uint64) *Const {
	return &Const{Kind: ConstUint, UintVal: v, IntVal: int64(v), Hex: true, ValType: ValType{Repr: ReprUint32, NonNull: true}}
}

func DoubleConst(v float64) *Const {
	return &Const{Kind: ConstDouble, FloatBits: math.Float64bits(v), ValType: ValType{Repr: ReprDouble, NonNull: true}}
}

func BoolConst(v bool) *Const {
	if v {
		return trueConstSingleton
	}
	return falseConstSingleton
}

func NullConst() *Const {
	return nullConstSingleton
}

func StringConst(quoted string) *Const {
	return &Const{Kind: ConstString, StrVal: quoted, ValType: ValType{Repr: ReprTaggedPtr, NonNull: true}}
}

func SentinelConst(display string) *Const {
	return &Const{Kind: ConstSentinel, StrVal: display, ValType: ValType{Repr: ReprTaggedPtr, NonNull: true}}
}

func PoolObjConst(display string, poolIdx int, vt ValType) *Const {
	if poolIdx >= 0 {
		vt.HasPoolIndex = true
		vt.PoolIndex = poolIdx
	}
	return &Const{Kind: ConstPoolObj, StrVal: display, ValType: vt}
}

func TypeRefConst(typeName string, poolIdx int) *Const {
	vt := ValType{Repr: ReprTaggedPtr, VMKind: VMObjType, NonNull: true, TTSTypeName: typeName}
	if poolIdx >= 0 {
		vt.HasPoolIndex = true
		vt.PoolIndex = poolIdx
		vt.HasTTSPool = true
		vt.TTSPoolIndex = poolIdx
	}
	return &Const{Kind: ConstTypeRef, StrVal: typeName, ValType: vt}
}

// VarKind distinguishes parameters, locals, temps, phis, globals, VM-pinned
// registers, and genuinely unresolved machine registers.
type VarKind uint8

const (
	VarParam VarKind = iota
	VarLocal
	VarTemp
	VarPhi
	VarCaptured
	VarGlobal
	VarPinned
	VarRawReg
)

// Var is a named variable, parameter, temporary, phi, global, or raw register.
type Var struct {
	Kind       VarKind
	Name       string
	SlotOffset int64
	HasSlot    bool
	ValType    ValType
}

func (*Var) exprNode()       {}
func (v *Var) Type() ValType { return v.ValType }
func (v *Var) WithType(t ValType) Expr {
	if v.ValType == t {
		return v
	}
	cp := *v
	cp.ValType = t
	return &cp
}
func (*Var) Pure() bool { return true }
func (*Var) Prec() int  { return PrecSelector }

func ParamVar(name string, vt ValType) *Var { return &Var{Kind: VarParam, Name: name, ValType: vt} }
func LocalVar(name string, off int64, vt ValType) *Var {
	return &Var{Kind: VarLocal, Name: name, SlotOffset: off, HasSlot: true, ValType: vt}
}
func TempVar(name string, vt ValType) *Var   { return &Var{Kind: VarTemp, Name: name, ValType: vt} }
func PhiVar(name string, vt ValType) *Var    { return &Var{Kind: VarPhi, Name: name, ValType: vt} }
func GlobalVar(name string, vt ValType) *Var { return &Var{Kind: VarGlobal, Name: name, ValType: vt} }
func PinnedVar(name string, vt ValType) *Var { return &Var{Kind: VarPinned, Name: name, ValType: vt} }
func RawRegVar(name string, vt ValType) *Var { return &Var{Kind: VarRawReg, Name: name, ValType: vt} }

// Field is a named or offset-addressed field read on Base (`base.name`,
// `base._tag`, `base.fNN`, `base.mNN`).
type Field struct {
	Base         Expr
	Offset       int64
	Name         string // empty => raw offset formatting (_tag / fNN / mNN)
	IsTag        bool
	IsCompressed bool
	ValType      ValType
}

func (*Field) exprNode()       {}
func (f *Field) Type() ValType { return f.ValType }
func (f *Field) WithType(t ValType) Expr {
	if f.ValType == t {
		return f
	}
	cp := *f
	cp.ValType = t
	return &cp
}
func (f *Field) Pure() bool { return f.Base != nil && f.Base.Pure() }
func (*Field) Prec() int    { return PrecSelector }

// Index is a folded subscript access `Base[Idx]`.
type Index struct {
	Base     Expr
	Idx      Expr
	Scale    int64
	DataDisp int64
	ValType  ValType
}

func (*Index) exprNode()       {}
func (x *Index) Type() ValType { return x.ValType }
func (x *Index) WithType(t ValType) Expr {
	if x.ValType == t {
		return x
	}
	cp := *x
	cp.ValType = t
	return &cp
}
func (x *Index) Pure() bool { return x.Base != nil && x.Base.Pure() && x.Idx != nil && x.Idx.Pure() }
func (*Index) Prec() int    { return PrecSelector }

// UnOp enumerates unary prefix operators and pure value conversions.
type UnOp uint8

const (
	UnNeg UnOp = iota
	UnBitNot
	UnLogNot
	UnToSigned   // x.toSigned(Bits)
	UnToUnsigned // x.toUnsigned(Bits)
	UnSqrt       // sqrt(x)
	UnAbs        // x.abs()
	UnToDouble   // x.toDouble()
	UnToInt      // x.toInt()
	UnRound      // x.round()
	UnFloor      // x.floor()
	UnCeil       // x.ceil()
	UnIsNaN      // x.isNaN
	UnIsInfinite // x.isInfinite
	UnIsNegative // x.isNegative
	UnFromChar   // String.fromCharCode(x)
)

// Unary is a prefix operator or pure single-operand conversion/intrinsic.
type Unary struct {
	Op      UnOp
	X       Expr
	Bits    int
	ValType ValType
}

func (*Unary) exprNode()       {}
func (u *Unary) Type() ValType { return u.ValType }
func (u *Unary) WithType(t ValType) Expr {
	if u.ValType == t {
		return u
	}
	cp := *u
	cp.ValType = t
	return &cp
}
func (u *Unary) Pure() bool { return u.X != nil && u.X.Pure() }
func (u *Unary) Prec() int {
	switch u.Op {
	case UnNeg, UnBitNot, UnLogNot:
		return PrecPrefix
	default:
		return PrecSelector
	}
}

// BinOp enumerates binary infix operators and pure two-operand intrinsics.
type BinOp uint8

const (
	BinAdd BinOp = iota
	BinSub
	BinMul
	BinDiv
	BinTruncDiv
	BinMod
	BinRem       // l.remainder(r)
	BinMulHigh64 // mulHigh64(l, r)
	BinBitAnd
	BinBitOr
	BinBitXor
	BinShl
	BinShr
	BinUshr
	BinEq
	BinNe
	BinLt
	BinLe
	BinGt
	BinGe
	BinLogAnd
	BinLogOr
	BinIfNull
	BinMin // min(l, r)
	BinMax // max(l, r)
)

// Binary is an infix operator or pure two-operand intrinsic.
type Binary struct {
	Op       BinOp
	L, R     Expr
	Width    int
	Unsigned bool
	ValType  ValType
}

func (*Binary) exprNode()       {}
func (b *Binary) Type() ValType { return b.ValType }
func (b *Binary) WithType(t ValType) Expr {
	if b.ValType == t {
		return b
	}
	cp := *b
	cp.ValType = t
	return &cp
}
func (b *Binary) Pure() bool { return b.L != nil && b.L.Pure() && b.R != nil && b.R.Pure() }
func (b *Binary) Prec() int  { return BinOpPrec(b.Op) }

// BinOpPrec returns Dart's exact precedence for op.
func BinOpPrec(op BinOp) int {
	switch op {
	case BinIfNull:
		return PrecIfNull
	case BinLogOr:
		return PrecLogicalOr
	case BinLogAnd:
		return PrecLogicalAnd
	case BinEq, BinNe:
		return PrecEquality
	case BinLt, BinLe, BinGt, BinGe:
		return PrecRelational
	case BinBitOr:
		return PrecBitwiseOr
	case BinBitXor:
		return PrecBitwiseXor
	case BinBitAnd:
		return PrecBitwiseAnd
	case BinShl, BinShr, BinUshr:
		return PrecShift
	case BinAdd, BinSub:
		return PrecAdditive
	case BinMul, BinDiv, BinTruncDiv, BinMod:
		return PrecMultiplicative
	default:
		return PrecSelector
	}
}

// Ternary is a conditional expression `Cond ? Then : Else`.
type Ternary struct {
	Cond, Then, Else Expr
	ValType          ValType
}

func (*Ternary) exprNode()       {}
func (t *Ternary) Type() ValType { return t.ValType }
func (t *Ternary) WithType(vt ValType) Expr {
	if t.ValType == vt {
		return t
	}
	cp := *t
	cp.ValType = vt
	return &cp
}
func (t *Ternary) Pure() bool {
	return t.Cond != nil && t.Cond.Pure() && t.Then != nil && t.Then.Pure() && t.Else != nil && t.Else.Pure()
}
func (*Ternary) Prec() int { return PrecConditional }

// CallKind classifies call targets cleanly instead of encoding call kinds in strings.
type CallKind uint8

const (
	CallDirect CallKind = iota
	CallStub
	CallDispatch
	CallSwitchable
	CallClosure
	CallRuntime
	CallDynamic
	CallFFI
	CallTTS
	CallBuiltin
)

// CallArg is one positional or named argument in a call or allocation.
type CallArg struct {
	Name  string // empty for positional args
	Value Expr
}

// Call is an invocation expression (method, function, stub, dispatch, runtime, TTS, await).
type Call struct {
	Kind          CallKind
	Target        string
	TargetVA      uint64
	Receiver      Expr
	Selector      string
	SelectorID    int
	HasSelectorID bool
	TypeArgs      Expr
	Args          []CallArg
	ReturnsPair   bool
	NoReturn      bool
	IsAwait       bool
	Comment       string
	ValType       ValType
}

func (*Call) exprNode()       {}
func (c *Call) Type() ValType { return c.ValType }
func (c *Call) WithType(vt ValType) Expr {
	if c.ValType == vt {
		return c
	}
	cp := *c
	cp.ValType = vt
	return &cp
}
func (*Call) Pure() bool { return false }
func (c *Call) Prec() int {
	if c.IsAwait {
		return PrecPrefix
	}
	return PrecSelector
}

// TypeOpKind classifies Dart `is`, `is!`, and `as` operations.
type TypeOpKind uint8

const (
	TypeIs TypeOpKind = iota
	TypeIsNot
	TypeAs
)

// TypeOp represents a Dart type test (`x is T`, `x is! T`) or cast (`x as T`).
type TypeOp struct {
	Op       TypeOpKind
	X        Expr
	TypeName string
	DstName  string // optional checked variable/parameter name from AssertAssignable pool slot
	CIDLo    int
	CIDHi    int
	ValType  ValType
}

func (*TypeOp) exprNode()       {}
func (t *TypeOp) Type() ValType { return t.ValType }
func (t *TypeOp) WithType(vt ValType) Expr {
	if t.ValType == vt {
		return t
	}
	cp := *t
	cp.ValType = vt
	return &cp
}
func (t *TypeOp) Pure() bool { return t.Op != TypeAs && t.X != nil && t.X.Pure() }
func (*TypeOp) Prec() int    { return PrecRelational }

// ClassID represents `classId(X)`.
type ClassID struct {
	X       Expr
	ValType ValType
}

func (*ClassID) exprNode()       {}
func (c *ClassID) Type() ValType { return c.ValType }
func (c *ClassID) WithType(vt ValType) Expr {
	if c.ValType == vt {
		return c
	}
	cp := *c
	cp.ValType = vt
	return &cp
}
func (c *ClassID) Pure() bool { return c.X != nil && c.X.Pure() }
func (*ClassID) Prec() int    { return PrecSelector }

func NewClassID(x Expr) *ClassID {
	return &ClassID{X: x, ValType: ValType{Repr: ReprClassID, IsClassID: true, NonNull: true}}
}

// AllocKind classifies Dart/VM allocations.
type AllocKind uint8

const (
	AllocObject AllocKind = iota
	AllocArray
	AllocList
	AllocMap
	AllocSet
	AllocClosure
	AllocContext
	AllocRecord
	AllocBox
)

// Alloc represents a structured allocation (`new C(...)`, record, array, closure, context).
type Alloc struct {
	Kind      AllocKind
	ClassName string
	Args      []CallArg
	Length    Expr
	ValType   ValType
}

func (*Alloc) exprNode()       {}
func (a *Alloc) Type() ValType { return a.ValType }
func (a *Alloc) WithType(vt ValType) Expr {
	if a.ValType == vt {
		return a
	}
	cp := *a
	cp.ValType = vt
	return &cp
}
func (*Alloc) Pure() bool { return false }
func (*Alloc) Prec() int  { return PrecSelector }

// RecordField is a positional (`r.$1`) or named (`r.x`) record field access.
type RecordField struct {
	Base    Expr
	Index   int // 1-based positional index when Name == ""
	Name    string
	ValType ValType
}

func (*RecordField) exprNode()       {}
func (r *RecordField) Type() ValType { return r.ValType }
func (r *RecordField) WithType(vt ValType) Expr {
	if r.ValType == vt {
		return r
	}
	cp := *r
	cp.ValType = vt
	return &cp
}
func (r *RecordField) Pure() bool { return r.Base != nil && r.Base.Pure() }
func (*RecordField) Prec() int    { return PrecSelector }

// BitField represents an explicit bitfield extraction when not simplified to shifts/masks.
type BitField struct {
	X       Expr
	LSB     int
	Width   int
	Signed  bool
	ValType ValType
}

func (*BitField) exprNode()       {}
func (b *BitField) Type() ValType { return b.ValType }
func (b *BitField) WithType(vt ValType) Expr {
	if b.ValType == vt {
		return b
	}
	cp := *b
	cp.ValType = vt
	return &cp
}
func (b *BitField) Pure() bool { return b.X != nil && b.X.Pure() }
func (*BitField) Prec() int    { return PrecSelector }

// Deref represents an explicit pointer dereference `*(Addr)`.
type Deref struct {
	Addr    Expr
	Bytes   int
	Signed  bool
	ValType ValType
}

func (*Deref) exprNode()       {}
func (d *Deref) Type() ValType { return d.ValType }
func (d *Deref) WithType(vt ValType) Expr {
	if d.ValType == vt {
		return d
	}
	cp := *d
	cp.ValType = vt
	return &cp
}
func (d *Deref) Pure() bool { return d.Addr != nil && d.Addr.Pure() }
func (*Deref) Prec() int    { return PrecPrefix }

// Raw is an explicit fallback for genuinely unmodeled/opaque expression fragments.
type Raw struct {
	Text    string
	P       int
	IsPure  bool
	ValType ValType
}

func (*Raw) exprNode()       {}
func (r *Raw) Type() ValType { return r.ValType }
func (r *Raw) WithType(vt ValType) Expr {
	if r.ValType == vt {
		return r
	}
	cp := *r
	cp.ValType = vt
	return &cp
}
func (r *Raw) Pure() bool { return r.IsPure }
func (r *Raw) Prec() int  { return r.P }

func RawExpr(text string, prec int, vt ValType) *Raw {
	return &Raw{Text: text, P: prec, IsPure: true, ValType: vt}
}

// Equal reports deep structural equality between two Exprs, including their
// ValType provenance. Used by SSA reaching-definition fixpoint convergence.
func Equal(a, b Expr) bool {
	return equalExpr(a, b, true)
}

// EqualValue reports structural equality ignoring ValType metadata.
func EqualValue(a, b Expr) bool {
	return equalExpr(a, b, false)
}

func equalExpr(a, b Expr, checkType bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	if checkType && a.Type() != b.Type() {
		return false
	}
	switch x := a.(type) {
	case *Const:
		y, ok := b.(*Const)
		return ok && x.Kind == y.Kind && x.IntVal == y.IntVal && x.UintVal == y.UintVal &&
			x.FloatBits == y.FloatBits && x.BoolVal == y.BoolVal && x.StrVal == y.StrVal && x.Hex == y.Hex
	case *Var:
		y, ok := b.(*Var)
		return ok && x.Kind == y.Kind && x.Name == y.Name && x.HasSlot == y.HasSlot && x.SlotOffset == y.SlotOffset
	case *Field:
		y, ok := b.(*Field)
		return ok && x.Offset == y.Offset && x.Name == y.Name && x.IsTag == y.IsTag &&
			x.IsCompressed == y.IsCompressed && equalExpr(x.Base, y.Base, checkType)
	case *Index:
		y, ok := b.(*Index)
		return ok && x.Scale == y.Scale && x.DataDisp == y.DataDisp &&
			equalExpr(x.Base, y.Base, checkType) && equalExpr(x.Idx, y.Idx, checkType)
	case *Unary:
		y, ok := b.(*Unary)
		return ok && x.Op == y.Op && x.Bits == y.Bits && equalExpr(x.X, y.X, checkType)
	case *Binary:
		y, ok := b.(*Binary)
		return ok && x.Op == y.Op && x.Width == y.Width && x.Unsigned == y.Unsigned &&
			equalExpr(x.L, y.L, checkType) && equalExpr(x.R, y.R, checkType)
	case *Ternary:
		y, ok := b.(*Ternary)
		return ok && equalExpr(x.Cond, y.Cond, checkType) && equalExpr(x.Then, y.Then, checkType) && equalExpr(x.Else, y.Else, checkType)
	case *Call:
		y, ok := b.(*Call)
		if !ok || x.Kind != y.Kind || x.Target != y.Target || x.TargetVA != y.TargetVA ||
			x.Selector != y.Selector || x.SelectorID != y.SelectorID || x.HasSelectorID != y.HasSelectorID ||
			x.ReturnsPair != y.ReturnsPair || x.NoReturn != y.NoReturn || x.IsAwait != y.IsAwait ||
			x.Comment != y.Comment || len(x.Args) != len(y.Args) ||
			!equalExpr(x.Receiver, y.Receiver, checkType) || !equalExpr(x.TypeArgs, y.TypeArgs, checkType) {
			return false
		}
		for i := range x.Args {
			if x.Args[i].Name != y.Args[i].Name || !equalExpr(x.Args[i].Value, y.Args[i].Value, checkType) {
				return false
			}
		}
		return true
	case *TypeOp:
		y, ok := b.(*TypeOp)
		return ok && x.Op == y.Op && x.TypeName == y.TypeName && x.DstName == y.DstName &&
			x.CIDLo == y.CIDLo && x.CIDHi == y.CIDHi && equalExpr(x.X, y.X, checkType)
	case *ClassID:
		y, ok := b.(*ClassID)
		return ok && equalExpr(x.X, y.X, checkType)
	case *Alloc:
		y, ok := b.(*Alloc)
		if !ok || x.Kind != y.Kind || x.ClassName != y.ClassName || len(x.Args) != len(y.Args) || !equalExpr(x.Length, y.Length, checkType) {
			return false
		}
		for i := range x.Args {
			if x.Args[i].Name != y.Args[i].Name || !equalExpr(x.Args[i].Value, y.Args[i].Value, checkType) {
				return false
			}
		}
		return true
	case *RecordField:
		y, ok := b.(*RecordField)
		return ok && x.Index == y.Index && x.Name == y.Name && equalExpr(x.Base, y.Base, checkType)
	case *BitField:
		y, ok := b.(*BitField)
		return ok && x.LSB == y.LSB && x.Width == y.Width && x.Signed == y.Signed && equalExpr(x.X, y.X, checkType)
	case *Deref:
		y, ok := b.(*Deref)
		return ok && x.Bytes == y.Bytes && x.Signed == y.Signed && equalExpr(x.Addr, y.Addr, checkType)
	case *Raw:
		y, ok := b.(*Raw)
		return ok && x.Text == y.Text && x.P == y.P && x.IsPure == y.IsPure
	}
	return false
}

// ReferencesVar reports whether e references a Var with the exact given name.
func ReferencesVar(e Expr, name string) bool {
	if e == nil || name == "" {
		return false
	}
	switch n := e.(type) {
	case *Var:
		return n.Name == name
	case *Field:
		return ReferencesVar(n.Base, name)
	case *Index:
		return ReferencesVar(n.Base, name) || ReferencesVar(n.Idx, name)
	case *Unary:
		return ReferencesVar(n.X, name)
	case *Binary:
		return ReferencesVar(n.L, name) || ReferencesVar(n.R, name)
	case *Ternary:
		return ReferencesVar(n.Cond, name) || ReferencesVar(n.Then, name) || ReferencesVar(n.Else, name)
	case *Call:
		if ReferencesVar(n.Receiver, name) || ReferencesVar(n.TypeArgs, name) {
			return true
		}
		for _, a := range n.Args {
			if ReferencesVar(a.Value, name) {
				return true
			}
		}
	case *TypeOp:
		return ReferencesVar(n.X, name)
	case *ClassID:
		return ReferencesVar(n.X, name)
	case *Alloc:
		if ReferencesVar(n.Length, name) {
			return true
		}
		for _, a := range n.Args {
			if ReferencesVar(a.Value, name) {
				return true
			}
		}
	case *RecordField:
		return ReferencesVar(n.Base, name)
	case *BitField:
		return ReferencesVar(n.X, name)
	case *Deref:
		return ReferencesVar(n.Addr, name)
	}
	return false
}

// SubstituteVar returns a new Expr with every Var named `name` replaced by `repl`.
func SubstituteVar(e Expr, name string, repl Expr) Expr {
	if e == nil || name == "" || !ReferencesVar(e, name) {
		return e
	}
	switch n := e.(type) {
	case *Var:
		if n.Name == name {
			return repl
		}
		return n
	case *Field:
		cp := *n
		cp.Base = SubstituteVar(n.Base, name, repl)
		return &cp
	case *Index:
		cp := *n
		cp.Base = SubstituteVar(n.Base, name, repl)
		cp.Idx = SubstituteVar(n.Idx, name, repl)
		return &cp
	case *Unary:
		cp := *n
		cp.X = SubstituteVar(n.X, name, repl)
		return &cp
	case *Binary:
		cp := *n
		cp.L = SubstituteVar(n.L, name, repl)
		cp.R = SubstituteVar(n.R, name, repl)
		return &cp
	case *Ternary:
		cp := *n
		cp.Cond = SubstituteVar(n.Cond, name, repl)
		cp.Then = SubstituteVar(n.Then, name, repl)
		cp.Else = SubstituteVar(n.Else, name, repl)
		return &cp
	case *Call:
		cp := *n
		cp.Receiver = SubstituteVar(n.Receiver, name, repl)
		cp.TypeArgs = SubstituteVar(n.TypeArgs, name, repl)
		if len(n.Args) > 0 {
			cp.Args = make([]CallArg, len(n.Args))
			for i, a := range n.Args {
				cp.Args[i] = CallArg{Name: a.Name, Value: SubstituteVar(a.Value, name, repl)}
			}
		}
		return &cp
	case *TypeOp:
		cp := *n
		cp.X = SubstituteVar(n.X, name, repl)
		return &cp
	case *ClassID:
		cp := *n
		cp.X = SubstituteVar(n.X, name, repl)
		return &cp
	case *Alloc:
		cp := *n
		cp.Length = SubstituteVar(n.Length, name, repl)
		if len(n.Args) > 0 {
			cp.Args = make([]CallArg, len(n.Args))
			for i, a := range n.Args {
				cp.Args[i] = CallArg{Name: a.Name, Value: SubstituteVar(a.Value, name, repl)}
			}
		}
		return &cp
	case *RecordField:
		cp := *n
		cp.Base = SubstituteVar(n.Base, name, repl)
		return &cp
	case *BitField:
		cp := *n
		cp.X = SubstituteVar(n.X, name, repl)
		return &cp
	case *Deref:
		cp := *n
		cp.Addr = SubstituteVar(n.Addr, name, repl)
		return &cp
	}
	return e
}

// NodeCost estimates AST complexity for temporary-spilling decisions.
func NodeCost(e Expr) int {
	if e == nil {
		return 0
	}
	switch n := e.(type) {
	case *Const, *Var:
		return 1
	case *Raw:
		return 1 + len(n.Text)/16
	case *Field:
		return 1 + NodeCost(n.Base)
	case *Index:
		return 1 + NodeCost(n.Base) + NodeCost(n.Idx)
	case *Unary:
		return 1 + NodeCost(n.X)
	case *Binary:
		return 1 + NodeCost(n.L) + NodeCost(n.R)
	case *Ternary:
		return 2 + NodeCost(n.Cond) + NodeCost(n.Then) + NodeCost(n.Else)
	case *Call:
		c := 2 + NodeCost(n.Receiver) + NodeCost(n.TypeArgs)
		for _, a := range n.Args {
			c += NodeCost(a.Value)
		}
		return c
	case *TypeOp:
		return 2 + NodeCost(n.X)
	case *ClassID:
		return 1 + NodeCost(n.X)
	case *Alloc:
		c := 2 + NodeCost(n.Length)
		for _, a := range n.Args {
			c += NodeCost(a.Value)
		}
		return c
	case *RecordField:
		return 1 + NodeCost(n.Base)
	case *BitField:
		return 2 + NodeCost(n.X)
	case *Deref:
		return 1 + NodeCost(n.Addr)
	}
	return 1
}
