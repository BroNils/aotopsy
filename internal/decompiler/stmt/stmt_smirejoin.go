package stmt

import (
	"regexp"
	"strings"
)

// A Smi test whose other branch only rejoins.
//
// An array or field store checks whether the stored value is a Smi before the
// generational write barrier (StoreBarrier / BranchIfSmi). Once the barrier stub
// call is elided, what remains prints as
//
//	if ((v >> 0 & 1) == 0) {
//	  block_N:;
//	  ...rest...
//	} else {
//	  goto block_N;
//	}
//
// Both paths run the rest with the same values, so the construct is the rest.
// The BoxInt64/LoadInt64FromBoxOrSmi Smi-or-Mint diamonds are recognised on the
// CFG instead (decompiler/smislow.go), where the slow path is known from its
// instructions rather than its rendering.

// lineOrVerbatimText returns the trimmed text of a leaf, or "" and false for a
// construct.
func lineOrVerbatimText(s Stmt) (string, bool) {
	switch v := s.(type) {
	case *Line:
		return strings.TrimSpace(v.Text), true
	case *Verbatim:
		return strings.TrimSpace(v.Raw), true
	}
	return "", false
}

var gotoLabelRe = regexp.MustCompile(`^goto (block_\d+);$`)

// openingLabel returns the label that is the first code statement of body.
func openingLabel(body []Stmt) (label string, ok bool) {
	for _, s := range body {
		t, leaf := lineOrVerbatimText(s)
		if !leaf {
			return "", false
		}
		if t == "" || strings.HasPrefix(t, "//") {
			continue
		}
		if m := LabelDeclRe.FindStringSubmatch(t); m != nil {
			return "block_" + m[1], true
		}
		return "", false
	}
	return "", false
}

// isPureGotoPath reports whether body is nothing but a `goto label` (plus
// comments and labels): a branch that only rejoins the other branch.
func isPureGotoPath(body []Stmt, label string) bool {
	sawGoto := false
	for _, s := range body {
		t, leaf := lineOrVerbatimText(s)
		if !leaf {
			return false
		}
		switch {
		case t == "" || strings.HasPrefix(t, "//"):
			continue
		case sawGoto:
			return false
		case LabelDeclRe.MatchString(t):
			continue
		default:
			m := gotoLabelRe.FindStringSubmatch(t)
			if m == nil || m[1] != label {
				return false
			}
			sawGoto = true
		}
	}
	return sawGoto
}

var callInCondRe = regexp.MustCompile(`(\.?)([A-Za-z_]\w*)\s*\(`)

// hasCall reports whether cond calls anything with a possible side effect.
// int.toSigned/toUnsigned are pure: they are how a sign or zero extension of a
// register is written (SmiTag `sbfiz #1, #31` is `x.toSigned(31) << 1`).
func hasCall(cond string) bool {
	if !strings.Contains(cond, "(") {
		return false
	}
	for _, m := range callInCondRe.FindAllStringSubmatch(cond, -1) {
		if m[1] == "." && (m[2] == "toSigned" || m[2] == "toUnsigned") {
			continue
		}
		return true
	}
	return false
}

// smiTestCondRe matches the Smi-tag test `(... >> 0 & 1) == 0` / `!= 0` (bit 0
// of a value). A rejoin-only `else` behind any OTHER condition is not dropped:
// a bool bit test (`>> 4 & 1`) is a real branch whose join value differs by
// path (`enabled ? "on" : "off"`).
var smiTestCondRe = regexp.MustCompile(`>>\s*0\s*&\s*1\)\s*(==|!=)\s*0`)

// collapseSmiTestRejoinStmt replaces `if (<Smi test>) { L: X } else { goto L }`
// (either orientation) by X.
func collapseSmiTestRejoinStmt(body []Stmt) ([]Stmt, bool) {
	changed := false
	out := make([]Stmt, 0, len(body))
	for _, s := range body {
		c := asConstruct(s)
		if c == nil || !c.isIf() || len(c.Clauses) != 2 || !c.hasElse() {
			out = append(out, s)
			continue
		}
		cond := c.cond()
		if hasCall(cond) || !smiTestCondRe.MatchString(cond) {
			out = append(out, s)
			continue
		}
		hit, miss := c.Clauses[0].Body, c.Clauses[1].Body
		label, ok := openingLabel(hit)
		if !ok || !isPureGotoPath(miss, label) {
			hit, miss = c.Clauses[1].Body, c.Clauses[0].Body
			label, ok = openingLabel(hit)
			if !ok || !isPureGotoPath(miss, label) {
				out = append(out, s)
				continue
			}
		}
		for _, h := range hit {
			h.shift(-1)
			out = append(out, h)
		}
		changed = true
	}
	return out, changed
}
