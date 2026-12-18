package decompiler

import (
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// Indexed access folding (F-025): recognizes Dart AOT LoadIndexedInstr and
// StoreIndexedInstr element-address computations directly on the typed ir.Expr
// AST and produces `*ir.Index` nodes (`base[index]`).

func foldIndexedMemExpr(fir *FuncIR, s *LiftState, tok string) (*ir.Index, bool) {
	if fir == nil || s == nil {
		return nil, false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
	if !ok {
		return nil, false
	}
	idx, indexed := parseMemIndex(tok)
	if !indexed || idx.noBase {
		return nil, false
	}
	op := parseOperand(tok)
	if !op.isMem || !op.hasDisp {
		return nil, false
	}
	base := strings.ToLower(op.memBase)
	if base == fir.ThreadReg || base == fir.PoolReg || base == fir.StackReg || base == fir.FrameReg {
		return nil, false
	}
	if canonReg(base) == canonReg(idx.reg) {
		return nil, false
	}
	baseExpr := s.lookupRegExpr(base)
	if !isValidIndexedBaseExpr(fir, baseExpr) {
		return nil, false
	}
	shift := idx.shift
	switch idx.extend {
	case "", "lsl", "sxtw", "uxtw", "sxtx", "uxtx":
	case "asr":
		if idx.shift != 1 {
			return nil, false
		}
		shift = -1
	default:
		return nil, false
	}
	if !layout.ValidIndexedDataDisp(op.memDisp, shift) {
		return nil, false
	}
	idxExpr := s.lookupRegExpr(idx.reg)
	if fir.CompressedPointers || idx.extend == "sxtw" || idx.extend == "uxtw" {
		idxExpr = unwrapCompressedIndexAST(idxExpr)
	}
	if !isValidIndexedIndexExpr(idxExpr, shift) {
		return nil, false
	}
	if shift == -1 {
		idxExpr = &ir.Binary{
			Op:      ir.BinShr,
			L:       idxExpr,
			R:       ir.IntConst(1),
			ValType: ir.ValType{Repr: ir.ReprInt64, NonNull: true},
		}
	}
	return &ir.Index{Base: baseExpr, Idx: idxExpr, Scale: shift, DataDisp: op.memDisp}, true
}

func foldIndexedBaseDisp(fir *FuncIR, baseExpr ir.Expr, disp int64) (*ir.Index, bool) {
	if fir == nil || disp < 0 || baseExpr == nil {
		return nil, false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
	if !ok {
		return nil, false
	}
	b, okB := baseExpr.(*ir.Binary)
	if !okB || b.Op != ir.BinAdd {
		return nil, false
	}
	return foldIndexedTerms(fir, layout, b.L, b.R, disp)
}

func foldIndexedDeref(fir *FuncIR, baseExpr ir.Expr) (*ir.Index, int64, bool) {
	if fir == nil || baseExpr == nil {
		return nil, 0, false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
	if !ok {
		return nil, 0, false
	}
	b, okB := baseExpr.(*ir.Binary)
	if !okB || b.Op != ir.BinAdd {
		return nil, 0, false
	}
	disp, okDisp := ir.IntValOf(b.R)
	if !okDisp || disp <= 0 {
		return nil, 0, false
	}
	inner, okIn := b.L.(*ir.Binary)
	if !okIn || inner.Op != ir.BinAdd {
		return nil, 0, false
	}
	idx, okIdx := foldIndexedTerms(fir, layout, inner.L, inner.R, disp)
	if !okIdx {
		return nil, 0, false
	}
	return idx, disp, true
}

func foldIndexedTerms(fir *FuncIR, layout sdk.IndexedLayout, baseTerm, idxTerm ir.Expr, disp int64) (*ir.Index, bool) {
	if !isValidIndexedBaseExpr(fir, baseTerm) {
		return nil, false
	}
	idxExpr, shift, ok := extractScaledIndexAST(idxTerm, fir.CompressedPointers)
	if !ok {
		return nil, false
	}
	if !layout.ValidIndexedDataDisp(disp, shift) {
		return nil, false
	}
	if !isValidIndexedIndexExpr(idxExpr, shift) {
		return nil, false
	}
	return &ir.Index{Base: baseTerm, Idx: idxExpr, Scale: shift, DataDisp: disp}, true
}

func unwrapCompressedIndexAST(e ir.Expr) ir.Expr {
	s, _ := ir.StripUint32Mask(e)
	if b, ok := s.(*ir.Binary); ok && b.Op == ir.BinShr {
		if amt, okA := ir.IntValOf(b.R); okA && amt == 1 {
			if u, stripped := ir.StripUint32Mask(b.L); stripped {
				return &ir.Binary{Op: ir.BinShr, L: u, R: ir.IntConst(1), ValType: b.ValType}
			}
		}
	}
	return s
}

func extractScaledIndexAST(raw ir.Expr, compressed bool) (idxExpr ir.Expr, shift int64, ok bool) {
	if raw == nil {
		return nil, 0, false
	}
	s := raw
	if compressed {
		s, _ = ir.StripUint32Mask(s)
	}
	if b, okB := s.(*ir.Binary); okB {
		switch b.Op {
		case ir.BinUshr:
			return nil, 0, false
		case ir.BinShl:
			k, okK := ir.IntValOf(b.R)
			if !okK || k < 1 || k > 4 {
				return nil, 0, false
			}
			lhs := b.L
			if compressed {
				lhs, _ = ir.StripUint32Mask(lhs)
			}
			return lhs, k, true
		case ir.BinShr:
			k, okK := ir.IntValOf(b.R)
			if !okK || k != 1 {
				return nil, 0, false
			}
			if compressed {
				if u, stripped := ir.StripUint32Mask(b.L); stripped {
					return &ir.Binary{Op: ir.BinShr, L: u, R: ir.IntConst(1), ValType: b.ValType}, -1, true
				}
			}
			return s, -1, true
		}
	}
	return s, 0, true
}

func isValidIndexedBaseExpr(fir *FuncIR, base ir.Expr) bool {
	if base == nil {
		return false
	}
	if _, _, isFT := parseFieldTableBaseExpr(base); isFT {
		return false
	}
	switch n := base.(type) {
	case *ir.Var:
		switch n.Name {
		case sdk.SymSP, sdk.SymPP, sdk.SymTHR,
			sdk.SymHeapBits, sdk.SymHeapBase, sdk.SymBarrierMask,
			"framePointer":
			return false
		}
		if strings.HasPrefix(n.Name, "stack_") {
			return false
		}
		if fir != nil && fir.FrameReg != "" && strings.EqualFold(n.Name, fir.FrameReg) {
			return false
		}
		return n.Name != ""
	case *ir.Const:
		return n.Kind == ir.ConstString || n.Kind == ir.ConstPoolObj
	case *ir.Field:
		if v, ok := n.Base.(*ir.Var); ok && v.Name == sdk.SymTHR {
			return false
		}
		return true
	case *ir.Index, *ir.Call, *ir.Alloc, *ir.RecordField:
		return true
	default:
		return false
	}
}

func isValidIndexedIndexExpr(idx ir.Expr, shift int64) bool {
	if idx == nil {
		return false
	}
	switch n := idx.(type) {
	case *ir.Var:
		switch n.Name {
		case sdk.SymSP, sdk.SymPP, sdk.SymTHR,
			sdk.SymHeapBits, sdk.SymHeapBase, sdk.SymBarrierMask:
			return false
		}
		return n.Name != ""
	case *ir.Field:
		if v, ok := n.Base.(*ir.Var); ok && v.Name == sdk.SymTHR {
			return false
		}
		return true
	case *ir.Const:
		if n.Kind == ir.ConstNull || n.Kind == ir.ConstBool {
			return false
		}
		if shift == 0 {
			return false
		}
		return true
	case *ir.Binary:
		if shift == 0 && n.Op == ir.BinShl {
			if _, okL := ir.IntValOf(n.L); okL {
				if _, okR := ir.IntValOf(n.R); okR {
					return false
				}
			}
		}
		return true
	}
	return true
}
