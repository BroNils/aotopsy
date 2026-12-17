package decompiler

import (
	"fmt"

	"aotopsy/internal/decompiler/ir"
)

// Class-id tests are how the VM compiles `x is T`, `x as T`, and inlined
// polymorphic calls (EmitTestAndCall / GenerateCidRangesCheck in
// flow_graph_compiler.cc).
//
// annotateClassIDCondition inspects the typed comparison AST directly (no
// regexes) and appends class names from the snapshot's class table as a
// trailing comment. It deliberately does not guess which type T a CID range
// implements (HierarchyInfo::BuildRangesFor merges concrete subtypes).

func unwrapLowBitMask(e ir.Expr) ir.Expr {
	b, ok := e.(*ir.Binary)
	if !ok || b.Op != ir.BinBitAnd {
		return e
	}
	if m, okM := ir.UintValOf(b.R); okM && m > 0 && m&(m+1) == 0 {
		return b.L
	}
	return e
}

func resolveClassIDSubjectExpr(cmpIsClassID bool, e ir.Expr) (string, bool) {
	if cid, ok := e.(*ir.ClassID); ok {
		return ir.Render(cid.X), true
	}
	if cmpIsClassID {
		if v, ok := e.(*ir.Var); ok && isFrameSlotName(v.Name) {
			return v.Name, true
		}
	}
	return "", false
}

func annotateClassIDCondition(f *FuncIR, cmpIsClassID bool, expr ir.Expr, rendered string) string {
	if f == nil || f.ClassNameForCID == nil || expr == nil {
		return rendered
	}
	b, ok := expr.(*ir.Binary)
	if !ok {
		return rendered
	}
	// Case 1: CID range check `((X - lo) & 0xf...f) <=|> (span [& 0xf...f])`
	if b.Op == ir.BinLe || b.Op == ir.BinGt {
		lhs := unwrapLowBitMask(b.L)
		rhs := unwrapLowBitMask(b.R)
		if sub, okSub := lhs.(*ir.Binary); okSub && sub.Op == ir.BinSub {
			if subj, okSubj := resolveClassIDSubjectExpr(cmpIsClassID, sub.L); okSubj {
				lo, okLo := ir.IntValOf(sub.R)
				span, okSpan := ir.IntValOf(rhs)
				if okLo && okSpan && lo >= 0 && span >= 0 {
					first, last := f.ClassNameForCID(int(lo)), f.ClassNameForCID(int(lo+span))
					if first != "" && last != "" {
						rel := "outside"
						if b.Op == ir.BinLe {
							rel = "in"
						}
						return fmt.Sprintf("%s /* %s %s cid %d..%d: %s */",
							rendered, subj, rel, lo, lo+span, cidSpanLabel(first, last))
					}
				}
			}
		}
	}
	// Case 2: Single CID compare `X ==|!=|<|<=|>|>= cid`
	switch b.Op {
	case ir.BinEq, ir.BinNe, ir.BinLt, ir.BinLe, ir.BinGt, ir.BinGe:
		if _, okSubj := resolveClassIDSubjectExpr(cmpIsClassID, b.L); okSubj {
			if cid, okC := ir.IntValOf(b.R); okC && cid >= 0 {
				if name := f.ClassNameForCID(int(cid)); name != "" {
					return fmt.Sprintf("%s /* cid %d = %s */", rendered, cid, name)
				}
			}
		}
	}
	return rendered
}

func cidSpanLabel(first, last string) string {
	if first == last {
		return first
	}
	return first + ".." + last
}
