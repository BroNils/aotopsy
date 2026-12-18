package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/decompiler/ir"
)

// Class-id tests are how the VM compiles `x is T`, `x as T`, and inlined
// polymorphic calls (EmitTestAndCall / GenerateCidRangesCheck in
// flow_graph_compiler.cc).
//
// annotateClassIDCondition inspects the typed comparison AST directly (no
// regexes). When FuncIR.ClassRangeTypeForCID proves a unique public Dart type
// T whose concrete subtypes in the snapshot match the exact tested CID range
// (or single CID) and the subject is an explicit `classId(x)` expression (not
// a spilled integer slot), it folds the condition directly to `x is T` or
// `x is! T`. Otherwise it appends the covered class names as a trailing
// comment without guessing.

func unwrapUnsignedWordMask(e ir.Expr) (ir.Expr, uint64, bool) {
	b, ok := e.(*ir.Binary)
	if !ok || b.Op != ir.BinBitAnd {
		return e, 0, false
	}
	if m, okM := ir.UintValOf(b.R); okM && (m == 0xffffffff || m == 0xffffffffffffffff) {
		return b.L, m, true
	}
	return e, 0, false
}

func resolveClassIDSubjectExpr(cmpIsClassID bool, e ir.Expr) (subj string, isExplicitClassID bool, ok bool) {
	if cid, okC := e.(*ir.ClassID); okC {
		return ir.Render(cid.X), true, true
	}
	if cmpIsClassID {
		if v, okV := e.(*ir.Var); okV && isFrameSlotName(v.Name) {
			return v.Name, false, true
		}
	}
	return "", false, false
}

func isPublicDartTypeName(name string) bool {
	return name != "" && !strings.HasPrefix(name, "_") && !strings.ContainsAny(name, "@& \t\r\n")
}

func hasBalancedOuterParens(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			q := s[i]
			i++
			for i < len(s) {
				if s[i] == '\\' {
					i += 2
					continue
				}
				if s[i] == q {
					break
				}
				i++
			}
			if i >= len(s) {
				return false
			}
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i == len(s)-1
			}
		}
	}
	return false
}

func formatIsTypeExpr(subj string, isNeg bool, typeName string) string {
	// Wrap compound expressions whose precedence is <= relational (`is`/`is!`).
	wrapped := subj
	if strings.ContainsAny(subj, " +-*/%&|^<>?=") && !hasBalancedOuterParens(subj) {
		wrapped = "(" + subj + ")"
	}
	if isNeg {
		return wrapped + " is! " + typeName
	}
	return wrapped + " is " + typeName
}

func annotateClassIDCondition(f *FuncIR, cmpIsClassID bool, expr ir.Expr, rendered string) string {
	if f == nil || expr == nil {
		return rendered
	}
	b, ok := expr.(*ir.Binary)
	if !ok {
		return rendered
	}
	// Case 1: Unsigned 32/64-bit CID range check `((X - lo) & 0xf...f) <=|> (span [& 0xf...f])`
	if b.Op == ir.BinLe || b.Op == ir.BinGt {
		lhs, lMask, lMasked := unwrapUnsignedWordMask(b.L)
		rhs, rMask, rMasked := unwrapUnsignedWordMask(b.R)
		unsignedWordCmp := (b.Unsigned && (b.Width == 32 || b.Width == 64)) || (lMasked && rMasked && lMask == rMask)
		if unsignedWordCmp {
			if sub, okSub := lhs.(*ir.Binary); okSub && sub.Op == ir.BinSub {
				if subj, explicitCID, okSubj := resolveClassIDSubjectExpr(cmpIsClassID, sub.L); okSubj {
					lo, okLo := ir.IntValOf(sub.R)
					span, okSpan := ir.IntValOf(rhs)
					if okLo && okSpan && lo >= 0 && span >= 0 && lo <= 1<<24 && span <= 1<<24 && lo+span <= 1<<24 {
						hi := lo + span
						if explicitCID && f.ClassRangeTypeForCID != nil {
							if typeName := f.ClassRangeTypeForCID(int(lo), int(hi)); isPublicDartTypeName(typeName) {
								return formatIsTypeExpr(subj, b.Op == ir.BinGt, typeName)
							}
						}
						if f.ClassNameForCID != nil {
							first, last := f.ClassNameForCID(int(lo)), f.ClassNameForCID(int(hi))
							if first != "" && last != "" {
								rel := "outside"
								if b.Op == ir.BinLe {
									rel = "in"
								}
								return fmt.Sprintf("%s /* %s %s cid %d..%d: %s */",
									rendered, subj, rel, lo, hi, cidSpanLabel(first, last))
							}
						}
					}
				}
			}
		}
	}
	// Case 2: Single CID compare `X ==|!=|<|<=|>|>= cid`
	switch b.Op {
	case ir.BinEq, ir.BinNe, ir.BinLt, ir.BinLe, ir.BinGt, ir.BinGe:
		if subj, explicitCID, okSubj := resolveClassIDSubjectExpr(cmpIsClassID, b.L); okSubj {
			if cid, okC := ir.IntValOf(b.R); okC && cid >= 0 {
				if explicitCID && (b.Op == ir.BinEq || b.Op == ir.BinNe) && f.ClassRangeTypeForCID != nil {
					if typeName := f.ClassRangeTypeForCID(int(cid), int(cid)); isPublicDartTypeName(typeName) {
						return formatIsTypeExpr(subj, b.Op == ir.BinNe, typeName)
					}
				}
				if f.ClassNameForCID != nil {
					if name := f.ClassNameForCID(int(cid)); name != "" {
						return fmt.Sprintf("%s /* cid %d = %s */", rendered, cid, name)
					}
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
