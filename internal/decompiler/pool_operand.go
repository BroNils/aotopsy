package decompiler

import (
	"fmt"
	"strconv"
	"strings"

	"aotopsy/internal/decompiler/ir"
)

// poolOperandExpr resolves an object-pool memory operand into a typed ir.Expr.
func poolOperandExpr(fir *FuncIR, s *LiftState, op operand) ir.Expr {
	if !op.hasDisp || fir.PoolIndexOf == nil {
		return ir.PoolObjConst("pool[?]", -1, ir.ValType{})
	}
	return poolOperandDispExpr(fir, s, op.memDisp)
}

// poolOperandDispExpr resolves a pool slot by its byte displacement off the pool register.
func poolOperandDispExpr(fir *FuncIR, s *LiftState, disp int64) ir.Expr {
	if fir.PoolIndexOf == nil {
		return ir.PoolObjConst("pool[?]", -1, ir.ValType{})
	}
	idx, ok := fir.PoolIndexOf(disp)
	if !ok {
		return ir.PoolObjConst("pool[?]", -1, ir.ValType{})
	}
	if s != nil && s.Pool != nil {
		if display, found := s.Pool(idx); found {
			return poolExprWithMeta(fir, display, idx)
		}
	}
	return poolExprWithMeta(fir, fmt.Sprintf("pool[%d]", idx), idx)
}

// poolExprWithMeta converts a PoolLookup display string and pool index into a
// typed ir.Expr, additionally attaching VMObjCode + CodeTarget when FuncIR
// metadata proves the pool slot holds a Dart Code object.
func poolExprWithMeta(fir *FuncIR, display string, poolIdx int) ir.Expr {
	expr := poolDisplayToExpr(display, poolIdx)
	if fir == nil || poolIdx < 0 {
		return expr
	}
	vt := expr.Type()
	changed := false
	if fir.PoolCodeAt != nil {
		if codeName, ok := fir.PoolCodeAt(poolIdx); ok && codeName != "" {
			vt.VMKind = ir.VMObjCode
			vt.CodeTarget = cleanCalleeName(codeName)
			vt.NonNull = true
			if vt.Repr == ir.ReprUnknown {
				vt.Repr = ir.ReprTaggedPtr
			}
			changed = true
		}
	}
	if fir.PoolClassAt != nil && vt.ClassID <= 0 {
		if cid := fir.PoolClassAt(poolIdx); cid > 0 {
			vt.ClassID = cid
			if vt.Repr == ir.ReprUnknown {
				vt.Repr = ir.ReprTaggedPtr
			}
			changed = true
		}
	}
	if changed {
		return expr.WithType(vt)
	}
	return expr
}

// poolDisplayToExpr converts a PoolLookup display string and pool index into a
// typed *ir.Const node carrying exact value and VM provenance.
func poolDisplayToExpr(display string, poolIdx int) ir.Expr {
	d := dartPoolDisplay(display)
	var poolVT ir.ValType
	if poolIdx >= 0 {
		poolVT.HasPoolIndex = true
		poolVT.PoolIndex = poolIdx
	}
	switch d {
	case "null":
		c := ir.NullConst()
		vt := c.ValType
		vt.HasPoolIndex, vt.PoolIndex = poolVT.HasPoolIndex, poolVT.PoolIndex
		return c.WithType(vt)
	case "true":
		c := ir.BoolConst(true)
		vt := c.ValType
		vt.HasPoolIndex, vt.PoolIndex = poolVT.HasPoolIndex, poolVT.PoolIndex
		return c.WithType(vt)
	case "false":
		c := ir.BoolConst(false)
		vt := c.ValType
		vt.HasPoolIndex, vt.PoolIndex = poolVT.HasPoolIndex, poolVT.PoolIndex
		return c.WithType(vt)
	case "<SubtypeTestCache>":
		vt := poolVT
		vt.Repr = ir.ReprTaggedPtr
		vt.VMKind = ir.VMObjSubtypeTestCache
		vt.NonNull = true
		return ir.PoolObjConst(d, poolIdx, vt)
	}
	if len(d) >= 2 && ((d[0] == '"' && d[len(d)-1] == '"') || (d[0] == '\'' && d[len(d)-1] == '\'')) {
		c := ir.StringConst(d)
		vt := c.ValType
		vt.HasPoolIndex, vt.PoolIndex = poolVT.HasPoolIndex, poolVT.PoolIndex
		return c.WithType(vt)
	}
	if v, ok := parseImm(d); ok {
		c := ir.IntConst(v)
		vt := c.ValType
		vt.HasPoolIndex, vt.PoolIndex = poolVT.HasPoolIndex, poolVT.PoolIndex
		return c.WithType(vt)
	}
	if strings.ContainsAny(d, ".eE") {
		if f, err := strconv.ParseFloat(d, 64); err == nil {
			c := ir.DoubleConst(f)
			vt := c.ValType
			vt.HasPoolIndex, vt.PoolIndex = poolVT.HasPoolIndex, poolVT.PoolIndex
			return c.WithType(vt)
		}
	}
	// ResolvePoolDisplay formats Type pool entries as "Type: Foo" (naming/pool.go:1049);
	// accept both "Type: Foo" and "<Type: Foo>" forms.
	if typeName, isType := parsePoolTypeDisplay(d); isType {
		vt := poolVT
		vt.Repr = ir.ReprTaggedPtr
		vt.VMKind = ir.VMObjType
		vt.NonNull = true
		vt.TTSTypeName = typeName
		if poolIdx >= 0 {
			vt.HasTTSPool = true
			vt.TTSPoolIndex = poolIdx
		}
		return &ir.Const{Kind: ir.ConstTypeRef, StrVal: d, ValType: vt}
	}
	if strings.HasPrefix(d, "TypeArgs: ") {
		vt := poolVT
		vt.Repr = ir.ReprTaggedPtr
		vt.VMKind = ir.VMObjTypeArguments
		vt.NonNull = true
		return ir.PoolObjConst(d, poolIdx, vt)
	}
	if fnName, ok := strings.CutPrefix(d, "Closure: "); ok && fnName != "" {
		vt := poolVT
		vt.Repr = ir.ReprTaggedPtr
		vt.VMKind = ir.VMObjClosure
		vt.NonNull = true
		clean := cleanCalleeName(fnName)
		if parent, isAnon := strings.CutSuffix(clean, ".<anonymous closure>"); isAnon && parent != "" {
			clean = "closure(" + parent + ")"
		}
		return ir.PoolObjConst(clean, poolIdx, vt)
	}
	if enumVal, ok := strings.CutPrefix(d, "Enum: "); ok && enumVal != "" {
		vt := poolVT
		vt.Repr = ir.ReprTaggedPtr
		vt.NonNull = true
		return ir.PoolObjConst(enumVal, poolIdx, vt)
	}
	if instSpec, ok := strings.CutPrefix(d, "Instance: "); ok && instSpec != "" {
		vt := poolVT
		vt.Repr = ir.ReprTaggedPtr
		vt.NonNull = true
		if strings.HasSuffix(instSpec, "()") {
			return ir.PoolObjConst("const "+instSpec, poolIdx, vt)
		}
		return ir.PoolObjConst("constInstance("+instSpec+")", poolIdx, vt)
	}
	if strings.HasPrefix(d, "const [") && strings.HasSuffix(d, "]") {
		vt := poolVT
		vt.Repr = ir.ReprTaggedPtr
		vt.VMKind = ir.VMObjArray
		vt.NonNull = true
		return ir.PoolObjConst(escapeDartDollarsInConstList(d), poolIdx, vt)
	}
	vt := poolVT
	vt.Repr = ir.ReprTaggedPtr
	vt.NonNull = true
	return ir.PoolObjConst(d, poolIdx, vt)
}

func parsePoolTypeDisplay(d string) (string, bool) {
	if strings.HasPrefix(d, "Type: ") {
		t := strings.TrimSpace(strings.TrimPrefix(d, "Type: "))
		return t, t != ""
	}
	if strings.HasPrefix(d, "<Type: ") && strings.HasSuffix(d, ">") {
		t := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(d, "<Type: "), ">"))
		return t, t != ""
	}
	return "", false
}

// dartPoolDisplay converts naming's Go-quoted string display into valid Dart
// source spelling (escaping bare '$' inside quoted strings).
func dartPoolDisplay(display string) string {
	if len(display) < 2 {
		return display
	}
	quote := display[0]
	if (quote != '"' && quote != '\'') || display[len(display)-1] != quote {
		return display
	}
	return display[:1] + escapeDartLiteralDollars(display[1:len(display)-1]) + display[len(display)-1:]
}

func escapeDartLiteralDollars(s string) string {
	var b strings.Builder
	backslashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '$' && backslashes%2 == 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
		if c == '\\' {
			backslashes++
		} else {
			backslashes = 0
		}
	}
	return b.String()
}

func escapeDartDollarsInConstList(s string) string {
	if !strings.ContainsRune(s, '$') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	inStr := false
	backslashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !inStr {
			if c == '"' {
				inStr = true
				backslashes = 0
			}
			b.WriteByte(c)
			continue
		}
		if c == '"' && backslashes%2 == 0 {
			inStr = false
			backslashes = 0
			b.WriteByte(c)
			continue
		}
		if c == '$' && backslashes%2 == 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
		if c == '\\' {
			backslashes++
		} else {
			backslashes = 0
		}
	}
	return b.String()
}

// parsePPOffsetExpr extracts the byte offset from a `PP + N` (or `x27 + N`) AST.
func parsePPOffsetExpr(fir *FuncIR, e ir.Expr) (int64, bool) {
	b, ok := e.(*ir.Binary)
	if !ok || b.Op != ir.BinAdd {
		return 0, false
	}
	lv, okL := b.L.(*ir.Var)
	if !okL {
		return 0, false
	}
	base := strings.ToLower(lv.Name)
	if base != "pp" && (fir == nil || base != strings.ToLower(fir.PoolReg)) {
		return 0, false
	}
	if v, okV := ir.IntValOf(b.R); okV {
		return v, true
	}
	if sb, okS := b.R.(*ir.Binary); okS && sb.Op == ir.BinShl {
		l, ok1 := ir.IntValOf(sb.L)
		r, ok2 := ir.IntValOf(sb.R)
		if ok1 && ok2 && r >= 0 && r <= 63 {
			return l << uint(r), true
		}
	}
	return 0, false
}
