package decompiler

import (
	"fmt"
	"strings"
)

// Branch conditions are carried as the machine condition code, normalized
// across architectures, and rendered against the comparison that set the flags
// only when the emitter needs the text.
//
// A condition code alone does not say what a branch tests: the same `lt` means
// signed less-than after an integer CMP and "less than OR unordered" after an
// ARM64 FCMP, and x86 `je` after COMISD is also taken for NaN operands. The
// comparison kind recorded by the flag-setting instruction (LiftState.CmpKind)
// is what makes the rendering exact.
//
// Normalized codes (ARM64 spelling; x86 Jcc/SETcc/CMOVcc map onto them):
//
//	eq ne lt le gt ge   signed / equality
//	lo ls hi hs         unsigned (x86 b be a ae)
//	mi pl vs vc         sign / overflow flag
//	p np                x86 parity (only meaningful after COMISD/UCOMISD)

// Comparison kinds recorded by the instruction that set the flags.
const (
	cmpInt      = iota // CMP/CMN/TST/TEST: two's-complement integer flags
	cmpFloatA64        // FCMP: NZCV, unordered = 0011
	cmpFloatX64        // COMISD/UCOMISD: ZF PF CF, unordered = 1 1 1
)

// Condition is a branch condition rendered both ways. Pos is exactly the
// condition under which the branch is taken, Neg exactly its negation. Neither
// is ever produced by flipping the other's operator after the fact: for a
// floating-point comparison `!(a < b)` is not `a >= b` (NaN makes both of the
// latter false), so each side is built from the flags.
//
// PreferNeg is set when Pos needs an explicit NaN term and Neg does not; the
// emitter then prints `if (Neg) {not-taken} else {taken}`, which reads like the
// source the compiler swapped the operands of.
type Condition struct {
	Pos, Neg  string
	PreferNeg bool
}

func plainCond(pos, neg string) Condition { return Condition{Pos: pos, Neg: neg} }

// arm64CondCode normalizes an ARM64 condition-code token.
func arm64CondCode(cc string) string {
	switch cc = strings.ToLower(strings.TrimSpace(cc)); cc {
	case "cs":
		return "hs"
	case "cc":
		return "lo"
	case "eq", "ne", "lt", "le", "gt", "ge", "lo", "ls", "hi", "hs", "mi", "pl", "vs", "vc":
		return cc
	}
	return ""
}

// x86CondCodeFromSuffix normalizes the condition suffix of a Jcc/SETcc/CMOVcc
// mnemonic (`e`, `nbe`, `ge`, ...).
func x86CondCodeFromSuffix(suf string) string {
	switch strings.ToLower(suf) {
	case "e", "z":
		return "eq"
	case "ne", "nz":
		return "ne"
	case "l", "nge":
		return "lt"
	case "le", "ng":
		return "le"
	case "g", "nle":
		return "gt"
	case "ge", "nl":
		return "ge"
	case "b", "c", "nae":
		return "lo"
	case "be", "na":
		return "ls"
	case "a", "nbe":
		return "hi"
	case "ae", "nb", "nc":
		return "hs"
	case "s":
		return "mi"
	case "ns":
		return "pl"
	case "o":
		return "vs"
	case "no":
		return "vc"
	case "p", "pe":
		return "p"
	case "np", "po":
		return "np"
	}
	return ""
}

// flagCondition renders condition code `code` against the comparison the
// state remembers.
func flagCondition(compressed bool, s *LiftState, code string) (Condition, bool) {
	if s == nil || !s.HasCmp || code == "" {
		return Condition{}, false
	}
	if s.CmpBoolExpr != "" {
		switch code {
		case "eq":
			return plainCond(s.CmpBoolExpr, negateBoolExpr(s.CmpBoolExpr)), true
		case "ne":
			return plainCond(negateBoolExpr(s.CmpBoolExpr), s.CmpBoolExpr), true
		}
	}
	a, b := s.LastCmp[0], s.LastCmp[1]
	switch s.CmpKind {
	case cmpFloatA64:
		return floatConditionA64(a, b, code)
	case cmpFloatX64:
		return floatConditionX64(a, b, code)
	}
	return intCondition(compressed, s, a, b, code)
}

func isCompressedObjectOperand(expr string) bool {
	s := stripOuterParens(strings.TrimSpace(expr))
	if isObjectLiteralExpr(s) {
		return true
	}
	// Pool object placeholders (`<ImmutableArray>`, `<List>`, etc.)
	return len(s) >= 3 && s[0] == '<' && s[len(s)-1] == '>' && !strings.ContainsAny(s, " \t")
}

func intCondition(compressed bool, s *LiftState, a, b, code string) (Condition, bool) {
	if (code == "eq" || code == "ne") && s.CmpBits == 32 {
		// Under DART_COMPRESSED_POINTERS, CompareObject / CompareCompressed
		// compares 32-bit tagged object pointers (`cmp w0, w22` / `cmp eax, ecx`).
		// Unwrap the 32-bit view mask when either side is a Dart object literal
		// (null, true, false, string, sentinel, <...>) or when both sides carry
		// a 32-bit view mask on a compressed-pointer binary.
		ua, ub := unwrapUint32Mask(a), unwrapUint32Mask(b)
		if isCompressedObjectOperand(ua) || isCompressedObjectOperand(ub) ||
			(compressed && ua != stripOuterParens(strings.TrimSpace(a)) && ub != stripOuterParens(strings.TrimSpace(b)) &&
				!hasTopLevelBinaryOp(ua) && !hasTopLevelBinaryOp(ub)) {
			a, b = ua, ub
		}
	}
	signed := func(op string) Condition {
		return plainCond(fmt.Sprintf("%s %s %s", a, op, b), fmt.Sprintf("%s %s %s", a, cmpFlips[op], b))
	}
	switch code {
	case "eq":
		return signed("=="), true
	case "ne":
		return signed("!="), true
	case "lt":
		return signed("<"), true
	case "le":
		return signed("<="), true
	case "gt":
		return signed(">"), true
	case "ge":
		return signed(">="), true
	case "lo", "ls", "hi", "hs":
		var mask string
		var maskVal uint64
		switch s.CmpBits {
		case 8:
			mask, maskVal = "0xff", 0xff
		case 16:
			mask, maskVal = "0xffff", 0xffff
		case 32:
			mask, maskVal = "0xffffffff", 0xffffffff
		case 64:
			mask, maskVal = "0xffffffffffffffff", 0xffffffffffffffff
		default:
			// Unknown width is not enough evidence to choose unsigned semantics.
			return Condition{}, false
		}
		op := map[string]string{"lo": "<", "ls": "<=", "hi": ">", "hs": ">="}[code]
		maskSide := func(x string) string {
			if alreadyMaskedWithin(x, maskVal) {
				return x
			}
			return fmt.Sprintf("((%s) & %s)", x, mask)
		}
		ma, mb := maskSide(a), maskSide(b)
		u := func(op string) string {
			return fmt.Sprintf("%s %s %s", ma, op, mb)
		}
		return plainCond(u(op), u(cmpFlips[op])), true
	case "mi", "pl":
		// N is the sign of the 64-bit difference. Dart int arithmetic wraps at
		// the same width, so `(a - b) < 0` is exactly N for a 64-bit compare;
		// for a narrower one the wrap point differs and nothing is claimed.
		if s.CmpBits != 64 {
			return Condition{}, false
		}
		diff := a
		if b != "0" {
			diff = fmt.Sprintf("(%s - %s)", a, b)
		}
		c := plainCond(diff+" < 0", diff+" >= 0")
		if code == "pl" {
			c.Pos, c.Neg = c.Neg, c.Pos
		}
		return c, true
	}
	return Condition{}, false
}

// nanTerm is `a.isNaN || b.isNaN`, or just `a.isNaN` for the self-compare
// `fcmp d0, d0` / `comisd x, x` that the SDK emits for `isNaN`.
func nanTerm(a, b string) string {
	if a == b {
		return fmt.Sprintf("(%s).isNaN", a)
	}
	return fmt.Sprintf("((%s).isNaN || (%s).isNaN)", a, b)
}

// floatConditionA64 renders a B.cc after FCMP a, b. Unordered sets NZCV to 0011,
// so the codes that read Z=0, N=V or C=0 are false for NaN and the others true
// (ARMv8 ARM C1.2.4; the SDK relies on exactly this in EmitDoubleComparisonOp,
// which swaps the operands of `<`/`<=` so the taken condition is GT/GE).
func floatConditionA64(a, b, code string) (Condition, bool) {
	cmp := func(op string) string { return fmt.Sprintf("%s %s %s", a, op, b) }
	orNaN := func(op string) string { return fmt.Sprintf("(%s || %s)", cmp(op), nanTerm(a, b)) }
	switch code {
	case "eq":
		return plainCond(cmp("=="), cmp("!=")), true // Dart != is true for NaN, like NE
	case "ne":
		return plainCond(cmp("!="), cmp("==")), true
	case "gt":
		return plainCond(cmp(">"), orNaN("<=")), true
	case "ge":
		return plainCond(cmp(">="), orNaN("<")), true
	case "mi", "lo":
		return plainCond(cmp("<"), orNaN(">=")), true
	case "ls":
		return plainCond(cmp("<="), orNaN(">")), true
	case "lt":
		return Condition{Pos: orNaN("<"), Neg: cmp(">="), PreferNeg: true}, true
	case "hs", "pl":
		return Condition{Pos: orNaN(">="), Neg: cmp("<"), PreferNeg: true}, true
	case "le":
		return Condition{Pos: orNaN("<="), Neg: cmp(">"), PreferNeg: true}, true
	case "hi":
		return Condition{Pos: orNaN(">"), Neg: cmp("<="), PreferNeg: true}, true
	case "vs":
		return plainCond(nanTerm(a, b), "!"+nanTerm(a, b)), true
	case "vc":
		return plainCond("!"+nanTerm(a, b), nanTerm(a, b)), true
	}
	return Condition{}, false
}

// floatConditionX64 renders a Jcc after COMISD/UCOMISD a, b. Unordered sets
// ZF=PF=CF=1 (Intel SDM Vol. 2A, COMISD), which is why the SDK emits a `jp`
// to the NaN outcome before any other test; `je`/`jb`/`jbe` are true for NaN on
// their own.
func floatConditionX64(a, b, code string) (Condition, bool) {
	cmp := func(op string) string { return fmt.Sprintf("%s %s %s", a, op, b) }
	orNaN := func(op string) string { return fmt.Sprintf("(%s || %s)", cmp(op), nanTerm(a, b)) }
	ordered := fmt.Sprintf("(%s || %s)", cmp("<"), cmp(">"))
	switch code {
	case "hi":
		return plainCond(cmp(">"), orNaN("<=")), true
	case "hs":
		return plainCond(cmp(">="), orNaN("<")), true
	case "lo":
		return Condition{Pos: orNaN("<"), Neg: cmp(">="), PreferNeg: true}, true
	case "ls":
		return Condition{Pos: orNaN("<="), Neg: cmp(">"), PreferNeg: true}, true
	case "eq":
		return Condition{Pos: orNaN("=="), Neg: ordered, PreferNeg: true}, true
	case "ne":
		return plainCond(ordered, orNaN("==")), true
	case "p":
		return plainCond(nanTerm(a, b), "!"+nanTerm(a, b)), true
	case "np":
		return plainCond("!"+nanTerm(a, b), nanTerm(a, b)), true
	}
	return Condition{}, false
}

// conditionalSelect renders a flag-reading select (CSEL/CSET/CMOVcc/SETcc) as
// `cond ? onTrue : onFalse`, printing the negative side with swapped arms when
// that is the side that needs no NaN term. An unrenderable condition keeps the
// machine condition token as a placeholder rather than guessing an operator.
func conditionalSelect(compressed bool, s *LiftState, code, rawToken, onTrue, onFalse string) string {
	c, ok := flagCondition(compressed, s, code)
	if !ok {
		return fmt.Sprintf("(/* %s */ ? %s : %s)", strings.ToLower(strings.TrimSpace(rawToken)), onTrue, onFalse)
	}
	if c.PreferNeg {
		return fmt.Sprintf("(%s ? %s : %s)", c.Neg, onFalse, onTrue)
	}
	return fmt.Sprintf("(%s ? %s : %s)", c.Pos, onTrue, onFalse)
}

// cmpFlips is the integer negation of each comparison operator.
var cmpFlips = map[string]string{
	"==": "!=",
	"!=": "==",
	"<":  ">=",
	">=": "<",
	">":  "<=",
	"<=": ">",
}
