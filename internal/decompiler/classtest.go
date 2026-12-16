package decompiler

import (
	"fmt"
	"regexp"
	"strconv"
)

// Class-id tests are how the VM compiles `x is T`, `x as T` and the arms of
// an inlined polymorphic call (EmitTestAndCall / GenerateCidRangesCheck in
// flow_graph_compiler.cc): the object's class id is extracted
// (`classId(x)`) and compared with one cid or a cid RANGE.
//
// annotateClassIDCondition appends the class NAMES at the ends of the tested
// cid range as a trailing comment. It deliberately does not claim which type
// `T` the test implements: HierarchyInfo::BuildRangesFor (il.cc) builds the
// range from every concrete SUBTYPE of T (`extends` AND `implements`),
// merging across abstract/top-level "don't care" classes, so a range alone
// does not identify T. The names are facts read from the class table.

var (
	// ((X - lo) & MASK) >|<= ((n) & MASK), with or without the redundant
	// parentheses the pretty printer may drop. X is `classId(obj)` or, when
	// cmpIsClassID is true, a frame slot / local identifier (`local_m8`)
	// snapshotted as holding a classId at the compare site.
	reCIDRange = regexp.MustCompile(`^\(*(.+?) - (\d+)\)* & 0x[f]+\)+ (>|<=) \(*(\d+)\)* & 0x[f]+\)+$`)
	reCIDCmp   = regexp.MustCompile(`^(.+?) (==|!=|<|<=|>|>=) (\d+)$`)
)

// resolveClassIDSubject extracts the object label when expr is `classId(obj)`
// or (when cmpIsClassID was proven at the compare instruction) a frame slot.
func resolveClassIDSubject(cmpIsClassID bool, expr string) (subject string, ok bool) {
	if isClassIDExpr(expr) {
		return expr[len("classId(") : len(expr)-1], true
	}
	if cmpIsClassID && isFrameSlotName(expr) {
		return expr, true
	}
	return "", false
}

func annotateClassIDCondition(f *FuncIR, cmpIsClassID bool, cond string) string {
	if f == nil || f.ClassNameForCID == nil {
		return cond
	}
	if m := reCIDRange.FindStringSubmatch(cond); m != nil {
		subj, ok := resolveClassIDSubject(cmpIsClassID, m[1])
		if !ok {
			return cond
		}
		lo, err1 := strconv.Atoi(m[2])
		span, err2 := strconv.Atoi(m[4])
		if err1 != nil || err2 != nil || span < 0 {
			return cond
		}
		first, last := f.ClassNameForCID(lo), f.ClassNameForCID(lo+span)
		if first == "" || last == "" {
			return cond
		}
		rel := "outside"
		if m[3] == "<=" {
			rel = "in"
		}
		return fmt.Sprintf("%s /* %s %s cid %d..%d: %s */", cond, subj, rel, lo, lo+span, cidSpanLabel(first, last))
	}
	if m := reCIDCmp.FindStringSubmatch(cond); m != nil {
		if _, ok := resolveClassIDSubject(cmpIsClassID, m[1]); !ok {
			return cond
		}
		cid, err := strconv.Atoi(m[3])
		if err != nil {
			return cond
		}
		if name := f.ClassNameForCID(cid); name != "" {
			return fmt.Sprintf("%s /* cid %d = %s */", cond, cid, name)
		}
	}
	return cond
}

func cidSpanLabel(first, last string) string {
	if first == last {
		return first
	}
	return first + ".." + last
}
