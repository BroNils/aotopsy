package decompiler

import (
	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// isPredefinedSymbolsExpr reports whether e is `THR.predefined_symbols_address`
// (Thread::predefined_symbols_address_ = Symbols::PredefinedAddress(), SDK @3.9.2
// thread.h:269, symbols.h:787-789, symbols.cc:451).
func isPredefinedSymbolsExpr(e ir.Expr) bool {
	f, ok := e.(*ir.Field)
	if !ok || f.Name != "predefined_symbols_address" {
		return false
	}
	v, okV := f.Base.(*ir.Var)
	return okV && v.Name == sdk.SymTHR
}

// charCodeSymbolLoad renders the load of a one-character symbol as
// `String.fromCharCode(c)` (F-032, OneByteStringFromCharCode).
func charCodeSymbolLoad(fir *FuncIR, s *LiftState, tok string) (ir.Expr, bool) {
	op := parseOperand(tok)
	mi, indexed := parseMemIndex(tok)
	if !op.isMem || !indexed || mi.noBase || op.memDisp != 0 || !isPredefinedSymbolsExpr(s.lookupRegExpr(op.memBase)) {
		return nil, false
	}
	idx := s.lookupRegExpr(mi.reg)
	switch mi.shift {
	case 3: // arm64: untagged char code, word-scaled
		if mi.extend != "" && mi.extend != "lsl" && mi.extend != "uxtx" {
			return nil, false
		}
		if tagged, ok := cutSmiUntagExpr(idx); ok {
			idx = smiUntagAST(tagged)
		}
	case 2: // x64: Smi char code, half-word-scaled
		idx = smiUntagAST(idx)
	default:
		return nil, false
	}
	return &ir.Unary{
		Op:      ir.UnFromChar,
		X:       idx,
		ValType: ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjOneByteString, NonNull: true},
	}, true
}

// cutSmiUntagExpr returns T when e is `T >> 1` or `T.toSigned(32) >> 1`.
func cutSmiUntagExpr(e ir.Expr) (ir.Expr, bool) {
	b, ok := e.(*ir.Binary)
	if !ok || b.Op != ir.BinShr {
		return nil, false
	}
	if amt, okA := ir.IntValOf(b.R); !okA || amt != 1 {
		return nil, false
	}
	t := b.L
	if u, okU := t.(*ir.Unary); okU && u.Op == ir.UnToSigned && u.Bits == 32 {
		t = u.X
	}
	return t, true
}

// smiUntagAST returns X when e is a Smi-tagging expression (`X << 1`, `X * 2`,
// `X + X`, with optional `& 0xffffffff`), else `e >> 1`.
func smiUntagAST(e ir.Expr) ir.Expr {
	if untagged, ok := ir.UntagSmi(e); ok {
		return untagged
	}
	return &ir.Binary{
		Op:      ir.BinShr,
		L:       e,
		R:       ir.IntConst(1),
		ValType: ir.ValType{Repr: ir.ReprInt64, NonNull: true},
	}
}
