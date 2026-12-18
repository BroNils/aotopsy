package ir

import (
	"math"
	"math/big"
)

// Simplify applies sound, pure AST algebraic simplification, constant folding,
// redundant mask elimination, and double-negation folding to e.
// Side-effecting subexpressions (e.Pure() == false) are never dropped.
func Simplify(e Expr) Expr {
	if e == nil {
		return nil
	}
	switch n := e.(type) {
	case *Unary:
		return simplifyUnary(n)
	case *Binary:
		return simplifyBinary(n)
	case *Field:
		base := Simplify(n.Base)
		if base == n.Base {
			return n
		}
		cp := *n
		cp.Base = base
		return &cp
	case *Index:
		base, idx := Simplify(n.Base), Simplify(n.Idx)
		if base == n.Base && idx == n.Idx {
			return n
		}
		cp := *n
		cp.Base, cp.Idx = base, idx
		return &cp
	case *ClassID:
		x := Simplify(n.X)
		if x == n.X {
			return n
		}
		cp := *n
		cp.X = x
		return &cp
	case *Ternary:
		c, t, f := Simplify(n.Cond), Simplify(n.Then), Simplify(n.Else)
		if cb, ok := c.(*Const); ok && cb.Kind == ConstBool {
			if cb.BoolVal {
				return t
			}
			return f
		}
		if c == n.Cond && t == n.Then && f == n.Else {
			return n
		}
		cp := *n
		cp.Cond, cp.Then, cp.Else = c, t, f
		return &cp
	}
	return e
}

func simplifyUnary(u *Unary) Expr {
	x := Simplify(u.X)
	if x == nil {
		return u
	}
	switch u.Op {
	case UnNeg:
		if v, ok := IntValOf(x); ok && v != math.MinInt64 {
			return IntConst(-v)
		}
		if inner, ok := x.(*Unary); ok && inner.Op == UnNeg {
			return inner.X
		}
	case UnBitNot:
		if v, ok := IntValOf(x); ok {
			if isHexConst(x) {
				return HexConst(^uint64(v))
			}
			return IntConst(^v)
		}
		if inner, ok := x.(*Unary); ok && inner.Op == UnBitNot {
			return inner.X
		}
	case UnLogNot:
		if c, ok := x.(*Const); ok && c.Kind == ConstBool {
			return BoolConst(!c.BoolVal)
		}
		if inner, ok := x.(*Unary); ok && inner.Op == UnLogNot {
			return inner.X
		}
	case UnToSigned:
		if u.Bits >= 64 {
			return x
		}
		// Drop a redundant low-bit mask keeping at least u.Bits bits.
		if b, ok := x.(*Binary); ok && b.Op == BinBitAnd {
			if mask, okM := UintValOf(b.R); okM {
				low := (uint64(1) << uint(u.Bits)) - 1
				if mask&low == low && mask&(mask+1) == 0 {
					x = b.L
				}
			}
		}
	}
	if x == u.X {
		return u
	}
	cp := *u
	cp.X = x
	return &cp
}

func isHexConst(e Expr) bool {
	c, ok := e.(*Const)
	return ok && c.Hex
}

func simplifyBinary(b *Binary) Expr {
	l := Simplify(b.L)
	r := Simplify(b.R)
	if l == nil || r == nil {
		return b
	}
	lv, lOK := IntValOf(l)
	rv, rOK := IntValOf(r)

	switch b.Op {
	case BinAdd:
		if lOK && rOK {
			return IntConst(lv + rv)
		}
		if rOK && rv == 0 {
			return l
		}
		if lOK && lv == 0 {
			return r
		}
		if rOK && rv < 0 && rv != math.MinInt64 {
			return &Binary{Op: BinSub, L: l, R: IntConst(-rv), ValType: b.ValType}
		}
	case BinSub:
		if lOK && rOK {
			return IntConst(lv - rv)
		}
		if rOK && rv == 0 {
			return l
		}
		if rOK && rv < 0 && rv != math.MinInt64 {
			return &Binary{Op: BinAdd, L: l, R: IntConst(-rv), ValType: b.ValType}
		}
	case BinMul:
		if lOK && rOK {
			return IntConst(lv * rv)
		}
		if rOK && rv == 1 {
			return l
		}
		if lOK && lv == 1 {
			return r
		}
		if rOK && rv == 0 && l.Pure() {
			return IntConst(0)
		}
		if lOK && lv == 0 && r.Pure() {
			return IntConst(0)
		}
	case BinBitAnd:
		if lOK && rOK {
			if isHexConst(l) || (isHexConst(r) && uint64(rv) != 0xffffffff) {
				return HexConst(uint64(lv) & uint64(rv))
			}
			return IntConst(lv & rv)
		}
		// Drop redundant outer & 0xffffffff when ANDing with a 32-bit constant.
		if rU, okRU := UintValOf(r); okRU && rU <= 0xffffffff {
			if u, stripped := StripUint32Mask(l); stripped {
				l = u
			}
			if AlreadyMaskedWithin(l, rU) {
				// If l is already strictly within rU and rU is a full low mask, keep l?
				// Only drop when rU is 0xffffffff (32-bit truncation) and l already fits!
				if rU == 0xffffffff {
					return l
				}
			}
		}
		if lU, okLU := UintValOf(l); okLU && lU <= 0xffffffff {
			if u, stripped := StripUint32Mask(r); stripped {
				r = u
			}
		}
		if EqualValue(l, r) && l.Pure() {
			return l
		}
	case BinBitOr:
		if lOK && rOK {
			if isHexConst(l) || isHexConst(r) {
				return HexConst(uint64(lv) | uint64(rv))
			}
			return IntConst(lv | rv)
		}
		if rOK && rv == 0 {
			return l
		}
		if lOK && lv == 0 {
			return r
		}
		if EqualValue(l, r) && l.Pure() {
			return l
		}
	case BinBitXor:
		if lOK && rOK {
			if isHexConst(l) || isHexConst(r) {
				return HexConst(uint64(lv) ^ uint64(rv))
			}
			return IntConst(lv ^ rv)
		}
		if rOK && rv == 0 {
			return l
		}
		if lOK && lv == 0 {
			return r
		}
		if EqualValue(l, r) && l.Pure() {
			return IntConst(0)
		}
	case BinShl:
		if lOK && rOK && rv >= 0 && rv < 64 {
			if isHexConst(l) {
				return HexConst(uint64(lv) << uint(rv))
			}
			return IntConst(lv << uint(rv))
		}
		if rOK && rv == 0 {
			return l
		}
	case BinShr:
		if lOK && rOK && rv >= 0 && rv < 64 {
			return IntConst(lv >> uint(rv))
		}
		if rOK && rv == 0 {
			return l
		}
	case BinUshr:
		if lOK && rOK && rv >= 0 && rv < 64 {
			if isHexConst(l) {
				return HexConst(uint64(lv) >> uint(rv))
			}
			return IntConst(int64(uint64(lv) >> uint(rv)))
		}
		if rOK && rv == 0 {
			return l
		}
	}

	if l == b.L && r == b.R {
		return b
	}
	cp := *b
	cp.L, cp.R = l, r
	return &cp
}

// IntValOf extracts a signed integer constant from e if it is ConstInt/ConstSmi/ConstUint.
func IntValOf(e Expr) (int64, bool) {
	c, ok := e.(*Const)
	if !ok {
		return 0, false
	}
	switch c.Kind {
	case ConstInt, ConstSmi:
		return c.IntVal, true
	case ConstUint:
		return int64(c.UintVal), true
	}
	return 0, false
}

// UintValOf extracts a non-negative uint64 constant from e.
func UintValOf(e Expr) (uint64, bool) {
	c, ok := e.(*Const)
	if !ok {
		return 0, false
	}
	switch c.Kind {
	case ConstUint:
		return c.UintVal, true
	case ConstInt, ConstSmi:
		if c.IntVal >= 0 {
			return uint64(c.IntVal), true
		}
	}
	return 0, false
}

// IsObjectLiteral reports whether e denotes a Dart object literal (null, bool,
// string, sentinel, pool object, type ref) whose 32-bit compressed view needs
// no `& 0xffffffff` integer truncation mask.
func IsObjectLiteral(e Expr) bool {
	if e == nil {
		return false
	}
	if c, ok := e.(*Const); ok {
		switch c.Kind {
		case ConstNull, ConstBool, ConstString, ConstSentinel, ConstPoolObj, ConstTypeRef:
			return true
		}
	}
	return false
}

// AlreadyMaskedWithin reports whether e is already bounded within `mask`
// (either an integer constant <= mask, a ClassID when mask >= 0xfffff, or
// a top-level `& M` with M a subset of mask).
func AlreadyMaskedWithin(e Expr, mask uint64) bool {
	if e == nil {
		return false
	}
	if u, ok := UintValOf(e); ok && (u&mask) == u {
		return true
	}
	if _, ok := e.(*ClassID); ok && mask >= 0xfffff {
		return true
	}
	if e.Type().IsClassID && mask >= 0xfffff {
		return true
	}
	if b, ok := e.(*Binary); ok && b.Op == BinBitAnd {
		if m, okM := UintValOf(b.R); okM && (m&mask) == m {
			return true
		}
		if m, okM := UintValOf(b.L); okM && (m&mask) == m {
			return true
		}
	}
	return false
}

// Truncate applies a sub-register width truncation (`e & mask`), omitting the
// mask when e is already bounded within that width or is an object/classId value.
func Truncate(e Expr, width uint) Expr {
	if e == nil || width >= 64 {
		return e
	}
	mask := (uint64(1) << width) - 1
	if v, ok := IntValOf(e); ok {
		return IntConst(int64(uint64(v) & mask))
	}
	if IsObjectLiteral(e) || AlreadyMaskedWithin(e, mask) {
		return e
	}
	if width == 32 && e.Type().IsObjectRef() {
		return e
	}
	return &Binary{
		Op:      BinBitAnd,
		L:       e,
		R:       HexConst(mask),
		Width:   int(width),
		ValType: e.Type().Narrow(width),
	}
}

// StripUint32Mask strips a single outer `& 0xffffffff` mask from e.
func StripUint32Mask(e Expr) (Expr, bool) {
	b, ok := e.(*Binary)
	if !ok || b.Op != BinBitAnd {
		return e, false
	}
	if u, okU := UintValOf(b.R); okU && u == 0xffffffff {
		return b.L, true
	}
	return e, false
}

// UntagSmi strips one layer of Smi tagging (`x << 1`, `x * 2`, `x + x`,
// `(x.toSigned(31) << 1)`, with optional outer `& 0xffffffff`).
func UntagSmi(e Expr) (Expr, bool) {
	cur, _ := StripUint32Mask(e)
	b, ok := cur.(*Binary)
	if !ok {
		return e, false
	}
	switch b.Op {
	case BinShl:
		if v, okV := IntValOf(b.R); okV && v == 1 {
			base := b.L
			if u, okU := base.(*Unary); okU && u.Op == UnToSigned && u.Bits == 31 {
				base = u.X
			}
			base, _ = StripUint32Mask(base)
			return base, true
		}
	case BinMul:
		if v, okV := IntValOf(b.R); okV && v == 2 {
			base, _ := StripUint32Mask(b.L)
			return base, true
		}
	case BinAdd:
		if EqualValue(b.L, b.R) {
			base, _ := StripUint32Mask(b.L)
			return base, true
		}
	}
	return e, false
}

// UntagClassID unwraps a Smi-tagged ClassID expression (`classId(x) << 1` or
// `classId(x) + classId(x)` with optional `.toSigned(32)` / `& 0xffffffff`).
func UntagClassID(e Expr) (*ClassID, bool) {
	cur := e
	for {
		if u, ok := StripUint32Mask(cur); ok {
			cur = u
			continue
		}
		if u, ok := cur.(*Unary); ok && u.Op == UnToSigned && u.Bits == 32 {
			cur = u.X
			continue
		}
		break
	}
	untagged, ok := UntagSmi(cur)
	if !ok {
		return nil, false
	}
	if cid, okC := untagged.(*ClassID); okC {
		return cid, true
	}
	return nil, false
}

// FoldTaggedClassIDCompare folds `classId(x) << 1 == 2k` -> `classId(x) == k`.
func FoldTaggedClassIDCompare(lhs, rhs Expr) (Expr, Expr) {
	v, ok := IntValOf(rhs)
	if !ok || v%2 != 0 {
		return lhs, rhs
	}
	cid, ok := UntagClassID(lhs)
	if !ok {
		return lhs, rhs
	}
	return cid, IntConst(v / 2)
}

// MagicQuotient folds the final `add rdx, rax` of x64 EmitInt64ModTruncDiv
// directly on the Binary AST: lhs is `t >>> 63` and rhs is `t` where `t` is
// `[ (mulHigh64(x, magic) [± x]) >> shift ]`.
func MagicQuotient(lhs, rhs Expr) (Expr, bool) {
	shift63, ok := lhs.(*Binary)
	if !ok || shift63.Op != BinUshr {
		return nil, false
	}
	if amt, okA := IntValOf(shift63.R); !okA || amt != 63 {
		return nil, false
	}
	if !EqualValue(shift63.L, rhs) {
		return nil, false
	}
	high := rhs
	shift := int64(0)
	if sb, okS := rhs.(*Binary); okS && sb.Op == BinShr {
		if amt, okA := IntValOf(sb.R); okA && amt >= 0 && amt <= 63 {
			high = sb.L
			shift = amt
		}
	}
	var x Expr
	var magic int64
	correction := ""
	switch h := high.(type) {
	case *Binary:
		if h.Op == BinMulHigh64 {
			if m, okM := IntValOf(h.R); okM {
				x, magic = h.L, m
			} else {
				return nil, false
			}
		} else if h.Op == BinAdd || h.Op == BinSub {
			mh, okMH := h.L.(*Binary)
			if !okMH || mh.Op != BinMulHigh64 || !EqualValue(mh.L, h.R) {
				return nil, false
			}
			m, okM := IntValOf(mh.R)
			if !okM {
				return nil, false
			}
			x, magic = mh.L, m
			if h.Op == BinAdd {
				correction = "+"
			} else {
				correction = "-"
			}
		} else {
			return nil, false
		}
	default:
		return nil, false
	}
	d, ok := DivisorForMagic(magic, shift, correction)
	if !ok {
		return nil, false
	}
	return &Binary{
		Op:      BinTruncDiv,
		L:       x,
		R:       IntConst(d),
		ValType: ValType{Repr: ReprInt64, NonNull: true},
	}, true
}

// CalculateMagicAndShift implements Dart SDK Utils::CalculateMagicAndShiftForDivRem.
func CalculateMagicAndShift(divisor int64) (magic, shift int64) {
	p := int64(63)
	const exp = uint64(1) << 63
	absD := uint64(divisor)
	if divisor < 0 {
		absD = -uint64(divisor)
	}
	signBit := uint64(divisor) >> 63
	tmp := exp + signBit
	absNc := tmp - 1 - tmp%absD
	q1, r1 := exp/absNc, exp%absNc
	q2, r2 := exp/absD, exp%absD
	var delta uint64
	for {
		p++
		q1, r1 = 2*q1, 2*r1
		if r1 >= absNc {
			q1++
			r1 -= absNc
		}
		q2, r2 = 2*q2, 2*r2
		if r2 >= absD {
			q2++
			r2 -= absD
		}
		delta = absD - r2
		if !(q1 < delta || (q1 == delta && r1 == 0)) {
			break
		}
	}
	if divisor > 0 {
		magic = int64(q2 + 1)
	} else {
		magic = -int64(q2) - 1
	}
	return magic, p - 64
}

// DivisorForMagic inverts CalculateMagicAndShift for the unique divisor c.
func DivisorForMagic(magic, shift int64, correction string) (int64, bool) {
	if shift < 0 || shift > 63 {
		return 0, false
	}
	num := new(big.Int).Lsh(big.NewInt(1), uint(64+shift))
	two64 := new(big.Int).Lsh(big.NewInt(1), 64)
	absMagic := new(big.Int).Abs(big.NewInt(magic))
	var found int64
	hits := 0
	for _, m := range []*big.Int{new(big.Int).SetUint64(uint64(magic)), absMagic, new(big.Int).Sub(two64, absMagic)} {
		if m.Sign() == 0 {
			continue
		}
		est := new(big.Int).Quo(num, m)
		for delta := int64(-1); delta <= 1; delta++ {
			c := new(big.Int).Add(est, big.NewInt(delta))
			if !c.IsInt64() || c.Int64() < 2 {
				continue
			}
			for _, d := range []int64{c.Int64(), -c.Int64()} {
				gm, gs := CalculateMagicAndShift(d)
				if gm != magic || gs != shift {
					continue
				}
				want := ""
				switch {
				case d > 0 && magic < 0:
					want = "+"
				case d < 0 && magic > 0:
					want = "-"
				}
				if want != correction || d == found {
					continue
				}
				found = d
				hits++
			}
		}
	}
	return found, hits == 1
}
