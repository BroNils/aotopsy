package ir

import (
	"math"
	"testing"
)

func TestValTypeJoinLattice(t *testing.T) {
	a := ValType{
		Repr:             ReprCompressedPtr,
		ClassID:          42,
		VMKind:           VMObjArray,
		PoolIndex:        7,
		HasPoolIndex:     true,
		NonNull:          true,
		IsBool:           true,
		IsClassID:        false,
		THRStub:          "WriteBarrier",
		NativeTransition: true,
		TTSTypeName:      "String",
		TTSPoolIndex:     3,
		HasTTSPool:       true,
	}
	if got := a.Join(a); got != a {
		t.Fatalf("Join not idempotent: got %+v, want %+v", got, a)
	}
	b := a
	b.ClassID = 99
	b.THRStub = "OtherStub"
	b.NativeTransition = false
	b.TTSTypeName = "int"
	b.TTSPoolIndex = 5
	ab := a.Join(b)
	ba := b.Join(a)
	if ab != ba {
		t.Fatalf("Join not commutative: %+v vs %+v", ab, ba)
	}
	if ab.ClassID != 0 || ab.THRStub != "" || ab.NativeTransition || ab.TTSTypeName != "" || ab.HasTTSPool {
		t.Fatalf("Join failed to drop disagreeing facts: %+v", ab)
	}
	if ab.Repr != ReprCompressedPtr || ab.VMKind != VMObjArray || !ab.NonNull || !ab.IsBool || !ab.HasPoolIndex || ab.PoolIndex != 7 {
		t.Fatalf("Join dropped agreeing facts: %+v", ab)
	}
}

func TestFloatEqualityNaNAndSignedZero(t *testing.T) {
	nan1 := DoubleConst(math.NaN())
	nan2 := DoubleConst(math.NaN())
	if !Equal(nan1, nan2) {
		t.Fatal("expected NaN Consts to compare Equal for SSA fixpoint convergence")
	}
	pos0 := DoubleConst(0.0)
	neg0 := DoubleConst(math.Copysign(0.0, -1))
	if Equal(pos0, neg0) {
		t.Fatal("expected +0.0 and -0.0 to be distinct by IEEE-754 bits")
	}
}

func TestRenderPrecedenceAndClarity(t *testing.T) {
	x := ParamVar("x", ValType{})
	y := ParamVar("y", ValType{})
	z := ParamVar("z", ValType{})

	cases := []struct {
		name string
		expr Expr
		want string
	}{
		{
			name: "bitwise inside equality keeps clarity parens",
			expr: &Binary{Op: BinEq, L: &Binary{Op: BinBitAnd, L: x, R: IntConst(1)}, R: IntConst(0)},
			want: "(x & 1) == 0",
		},
		{
			name: "non-associative equality keeps parens",
			expr: &Binary{Op: BinEq, L: &Binary{Op: BinEq, L: x, R: y}, R: BoolConst(true)},
			want: "(x == y) == true",
		},
		{
			name: "subtraction right associativity keeps parens",
			expr: &Binary{Op: BinSub, L: x, R: &Binary{Op: BinSub, L: y, R: z}},
			want: "x - (y - z)",
		},
		{
			name: "add/mul right operand keeps parens for IEEE-754 safety",
			expr: &Binary{Op: BinAdd, L: x, R: &Binary{Op: BinAdd, L: y, R: z}},
			want: "x + (y + z)",
		},
		{
			name: "bitwise or is associative on right",
			expr: &Binary{Op: BinBitOr, L: x, R: &Binary{Op: BinBitOr, L: y, R: z}},
			want: "x | y | z",
		},
		{
			name: "receiver parens on binary",
			expr: &Unary{Op: UnToSigned, X: &Binary{Op: BinAdd, L: x, R: IntConst(1)}, Bits: 32},
			want: "(x + 1).toSigned(32)",
		},
		{
			name: "type cast",
			expr: &TypeOp{Op: TypeAs, X: x, TypeName: "String"},
			want: "x as String",
		},
		{
			name: "named args call",
			expr: &Call{Kind: CallDirect, Target: "foo", Args: []CallArg{{Value: x}, {Name: "bar", Value: y}}},
			want: "foo(x, bar: y)",
		},
		{
			name: "record fields",
			expr: &Binary{Op: BinAdd, L: &RecordField{Base: x, Index: 1}, R: &RecordField{Base: x, Name: "label"}},
			want: "x.$1 + x.label",
		},
	}
	for _, tc := range cases {
		if got := Render(tc.expr); got != tc.want {
			t.Errorf("%s: Render = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSimplifyAndPurity(t *testing.T) {
	x := ParamVar("x", ValType{})
	// Pure identities fold.
	if got := Render(Simplify(&Binary{Op: BinAdd, L: x, R: IntConst(0)})); got != "x" {
		t.Fatalf("x + 0 => %q", got)
	}
	if got := Render(Simplify(&Binary{Op: BinMul, L: x, R: IntConst(0)})); got != "0" {
		t.Fatalf("x * 0 => %q", got)
	}
	// Impure call * 0 MUST NOT drop the call.
	call := &Call{Kind: CallDirect, Target: "sideEffect"}
	if got := Render(Simplify(&Binary{Op: BinMul, L: call, R: IntConst(0)})); got != "sideEffect() * 0" {
		t.Fatalf("sideEffect() * 0 => %q, must preserve call", got)
	}
	// Redundant 0xffffffff mask before narrower mask drops cleanly.
	masked := &Binary{
		Op: BinBitAnd,
		L:  &Binary{Op: BinBitAnd, L: x, R: HexConst(0xffffffff)},
		R:  HexConst(0xff),
	}
	if got := Render(Simplify(masked)); got != "x & 0xff" {
		t.Fatalf("redundant mask => %q, want %q", got, "x & 0xff")
	}
	// Tagged classId compare folds on AST.
	cidTagged := &Binary{Op: BinShl, L: NewClassID(x), R: IntConst(1)}
	fl, fr := FoldTaggedClassIDCompare(cidTagged, IntConst(340))
	if Render(fl) != "classId(x)" || Render(fr) != "170" {
		t.Fatalf("FoldTaggedClassIDCompare => %q, %q", Render(fl), Render(fr))
	}
}

func TestMagicQuotientAST(t *testing.T) {
	x := ParamVar("arg0", ValType{})
	for _, d := range []int64{3, 7, 10, 1000, -7} {
		magic, shift := CalculateMagicAndShift(d)
		var high Expr = &Binary{Op: BinMulHigh64, L: x, R: IntConst(magic)}
		if d > 0 && magic < 0 {
			high = &Binary{Op: BinAdd, L: high, R: x}
		} else if d < 0 && magic > 0 {
			high = &Binary{Op: BinSub, L: high, R: x}
		}
		if shift > 0 {
			high = &Binary{Op: BinShr, L: high, R: IntConst(shift)}
		}
		lhs := &Binary{Op: BinUshr, L: high, R: IntConst(63)}
		q, ok := MagicQuotient(lhs, high)
		if !ok {
			t.Fatalf("MagicQuotient failed for d=%d (magic=%d, shift=%d)", d, magic, shift)
		}
		want := Render(&Binary{Op: BinTruncDiv, L: x, R: IntConst(d)})
		if got := Render(q); got != want {
			t.Fatalf("d=%d: got %q, want %q", d, got, want)
		}
	}
}

func TestFlagConditionFloatNaN(t *testing.T) {
	a := ParamVar("d0", ValType{Repr: ReprDouble})
	b := ParamVar("d1", ValType{Repr: ReprDouble})
	cmp := CmpState{Valid: true, LHS: a, RHS: b, Kind: CmpFloatA64}
	c, ok := FlagCondition(false, cmp, "le")
	if !ok || !c.PreferNeg {
		t.Fatalf("expected PreferNeg for ARM64 fcmp le, got %+v ok=%v", c, ok)
	}
	if got := Render(c.Neg); got != "d0 > d1" {
		t.Fatalf("Neg = %q, want d0 > d1", got)
	}
	if got := Render(c.Pos); got != "d0 <= d1 || d0.isNaN || d1.isNaN" {
		t.Fatalf("Pos = %q", got)
	}
}

func TestSubstituteVar(t *testing.T) {
	phi := PhiVar("phi_b1_x0", ValType{Repr: ReprInt64})
	expr := &Binary{Op: BinAdd, L: &Field{Base: phi, Name: "phi_b1_x0"}, R: phi}
	tmp := TempVar("_tmp", ValType{Repr: ReprInt64})
	got := SubstituteVar(expr, "phi_b1_x0", tmp)
	// Field NAME `phi_b1_x0` must NOT be corrupted; only Var nodes change.
	if Render(got) != "_tmp.phi_b1_x0 + _tmp" {
		t.Fatalf("SubstituteVar corrupted field name: %q", Render(got))
	}
}

func TestSimplifyAndRenderEdgeCases(t *testing.T) {
	// Partial ASTs with nil children must not panic in Simplify or Render.
	_ = Render(Simplify(&Binary{Op: BinMul, L: nil, R: IntConst(0)}))
	_ = Render(Simplify(&Unary{Op: UnNeg, X: nil}))
	_ = Render(&Ternary{Cond: nil, Then: IntConst(1), Else: IntConst(2)})
	_ = Render(&TypeOp{Op: TypeAs, X: nil, TypeName: "int"})

	// Negating math.MinInt64 must not overflow into a double-minus expression.
	x := ParamVar("x", ValType{})
	addMin := Simplify(&Binary{Op: BinAdd, L: x, R: IntConst(math.MinInt64)})
	if got := Render(addMin); got != "x + -9223372036854775808" {
		t.Fatalf("x + MinInt64 => %q", got)
	}
	negMin := Simplify(&Unary{Op: UnNeg, X: IntConst(math.MinInt64)})
	if got := Render(negMin); got != "-(-9223372036854775808)" {
		t.Fatalf("-MinInt64 => %q", got)
	}

	// Negative ConstSmi must have PrecPrefix (wrapping under unary minus).
	if got := Render(&Unary{Op: UnNeg, X: SmiConst(-5)}); got != "-(-5)" {
		t.Fatalf("-SmiConst(-5) => %q, want -(-5)", got)
	}
}
