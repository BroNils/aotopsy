package decompiler

import (
	"fmt"
	"strings"
)

// thrPredefinedSymbols is the Thread field OneByteStringFromCharCode reads:
// Thread::predefined_symbols_address_ = Symbols::PredefinedAddress(), the
// table of the 256 one-character symbols indexed by char code (SDK @3.9.2
// thread.h:269, symbols.h:787-789 and :820, symbols.cc:451 `return
// predefined_[char_code]`; the same @2.10.0 symbols.h:721-723).
const thrPredefinedSymbols = "THR.predefined_symbols_address"

// charCodeSymbolLoad renders the load of a one-character symbol as the call
// it is, `String.fromCharCode(c)` (F-032). OneByteStringFromCharCode is, on
// every supported version (SDK il_arm64.cc / il_x64.cc, Read @2.10.0
// :1399-1411 / :1282-1294 and @3.9.2 :1747-1759 / :1572-1588):
//
//	arm64  ldr r, [THR, #predefined_symbols_address]
//	       AddImmediate(r, kNullCharCodeSymbolOffset * 8)   ; 0: no instruction
//	       SmiUntag TMP, c                                   ; asr / sbfx #1
//	       ldr r, [r, TMP, lsl #3]
//	x64    movq r, [THR + predefined_symbols_address]
//	       movq r, [r + c*4 + kNullCharCodeSymbolOffset * 8] ; c is a Smi
//
// kNullCharCodeSymbolOffset is 0 in all 23 supported versions (symbols.h).
// Printed as memory it read `*(THR.predefined_symbols_address + (... << 3))`,
// a field of the symbol table.
//
// The char code is below 256 -- the table has no other entries -- so tagging
// and untagging it is the identity, and the Smi arithmetic around it is
// dropped rather than printed.
func charCodeSymbolLoad(fir *FuncIR, s *LiftState, tok string) (string, bool) {
	op := parseOperand(tok)
	mi, indexed := parseMemIndex(tok)
	if !op.isMem || !indexed || mi.noBase || op.memDisp != 0 || s.lookupReg(op.memBase) != thrPredefinedSymbols {
		return "", false
	}
	idx := s.lookupReg(mi.reg)
	switch mi.shift {
	case 3: // arm64: the untagged char code, word-scaled
		if mi.extend != "" && mi.extend != "lsl" && mi.extend != "uxtx" {
			return "", false
		}
		if tagged, ok := cutSmiUntag(idx); ok {
			idx = smiUntagExpr(tagged)
		}
	case 2: // x64: the Smi char code, half-word-scaled
		idx = smiUntagExpr(idx)
	default:
		return "", false
	}
	return fmt.Sprintf("String.fromCharCode(%s)", idx), true
}

// cutSmiUntag returns T when expr is the untag of the Smi T: `T >> 1`, or the
// compressed `T.toSigned(32) >> 1` (sbfx #1, #31).
func cutSmiUntag(expr string) (string, bool) {
	e := stripOuterParens(expr)
	t, ok := strings.CutSuffix(e, " >> 1")
	if !ok || hasTopLevelOperator(t) {
		return "", false
	}
	t = stripOuterParens(t)
	if base, compressed := strings.CutSuffix(t, ".toSigned(32)"); compressed {
		t = base
	}
	return t, true
}

// smiUntagExpr is the value of the Smi expr: X for its tagging `X << 1` or
// `X + X` (optionally truncated to the compressed 32 bits), else `expr >> 1`.
func smiUntagExpr(expr string) string {
	e := stripOuterParens(expr)
	if base, ok := strings.CutSuffix(e, " & 0xffffffff"); ok && !hasTopLevelOperator(base) {
		e = stripOuterParens(base)
	}
	if x, ok := strings.CutSuffix(e, " << 1"); ok && !hasTopLevelOperator(x) {
		return x
	}
	if l, r, ok := cutTopLevel(e, " + "); ok && l == r && !hasTopLevelOperator(l) {
		return l
	}
	return fmt.Sprintf("(%s >> 1)", expr)
}

// cutTopLevel splits expr at the first sep outside parentheses and string
// literals.
func cutTopLevel(expr, sep string) (string, string, bool) {
	depth := 0
	inStr := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case depth == 0 && strings.HasPrefix(expr[i:], sep):
			return expr[:i], expr[i+len(sep):], true
		}
	}
	return "", "", false
}

// stripOuterParens removes parentheses that enclose the whole of expr.
func stripOuterParens(expr string) string {
	for len(expr) >= 2 && expr[0] == '(' && matchingParen(expr) == len(expr)-1 {
		expr = expr[1 : len(expr)-1]
	}
	return expr
}

// hasTopLevelOperator reports a binary operator outside any parentheses or
// string literal in expr: such an expr cannot be an operand of another
// operator without parentheses.
func hasTopLevelOperator(expr string) bool {
	depth := 0
	inStr := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case c == ' ' && depth == 0:
			return true
		}
	}
	return false
}
