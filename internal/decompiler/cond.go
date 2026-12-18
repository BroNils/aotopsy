package decompiler

import (
	"strings"

	"aotopsy/internal/decompiler/ir"
)

// Condition is a rendered branch condition with both its exact taken form and
// its exact negation (built from ir.Cond so floating-point NaN semantics stay
// exact across ARM64 FCMP and x86_64 COMISD/UCOMISD).
type Condition struct {
	Pos, Neg  string
	PosExpr   ir.Expr
	NegExpr   ir.Expr
	PreferNeg bool
}

func condFromIR(c ir.Cond) Condition {
	return Condition{
		Pos:       ir.Render(c.Pos),
		Neg:       ir.Render(c.Neg),
		PosExpr:   c.Pos,
		NegExpr:   c.Neg,
		PreferNeg: c.PreferNeg,
	}
}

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

// flagCondition renders condition code `code` against s.Cmp via ir.FlagCondition.
func flagCondition(compressed bool, s *LiftState, code string) (Condition, bool) {
	if s == nil {
		return Condition{}, false
	}
	c, ok := ir.FlagCondition(compressed, s.Cmp, code)
	if !ok {
		return Condition{}, false
	}
	return condFromIR(c), true
}

// conditionalSelect builds a typed ternary AST for CSEL/CSET/CMOVcc/SETcc.
func conditionalSelect(compressed bool, s *LiftState, code, rawToken string, onTrue, onFalse ir.Expr) ir.Expr {
	var cmp ir.CmpState
	if s != nil {
		cmp = s.Cmp
	}
	return ir.ConditionalSelect(compressed, cmp, code, rawToken, onTrue, onFalse)
}
