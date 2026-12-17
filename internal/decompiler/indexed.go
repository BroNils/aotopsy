package decompiler

import (
	"fmt"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
)

// Indexed access folding (F-025): recognizes Dart AOT LoadIndexedInstr and
// StoreIndexedInstr element-address computations (ElementAddressForRegIndex,
// ComputeElementAddressForRegIndex, ElementAddressForIntIndex) and renders
// them as `base[index]` / `base[index] = value` instead of raw pointer
// arithmetic (`(base + (i << 2)).f15`, `*(base + (i << 3) + 23)`).
//
// Soundness rules:
//   - Only displacements matching sdk.IndexedObjectLayout for (DartVersion,
//     CompressedPointers) and a compatible element shift are folded.
//   - Bases that are VM/runtime/stack/frame/classId/arithmetic/unary expressions
//     are never folded.
//   - Unshifted (shift == 0) integer literals or constant shifts (e.g.
//     `(THR.top + 1).f23` inline allocation tagging or `(base + (8 << 12)).f15`
//     large struct offsets) are never treated as indices.
//   - Non-element shifts (`<< 5`, `>> 3`, `>>> 32`) fail closed rather than
//     falling back to `shift = 0`.
//   - Mixed `+`/`-` address expressions (e.g. `lea [rdi + 4*rcx - 0x10]`) are
//     rejected by splitTopLevelAdd.

// foldIndexedMemExpr folds a direct register-indexed memory operand (x86_64
// SIB `[base + scale*idx + disp]` or ARM64 `[base, idx{, ext #shift}]` with
// displacement) into `base[index]`.
func foldIndexedMemExpr(fir *FuncIR, s *LiftState, tok string) (string, bool) {
	if fir == nil || s == nil {
		return "", false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
	if !ok {
		return "", false
	}
	idx, indexed := parseMemIndex(tok)
	if !indexed || idx.noBase {
		return "", false
	}
	op := parseOperand(tok)
	if !op.isMem || !op.hasDisp {
		return "", false
	}
	base := strings.ToLower(op.memBase)
	if base == fir.ThreadReg || base == fir.PoolReg || base == fir.StackReg || base == fir.FrameReg {
		return "", false
	}
	// Same-register SIB `[rdi + rdi + disp]` is address scaling (`2 * rdi`),
	// matching addressExpr's canonReg(base) == canonReg(idx) rule.
	if canonReg(base) == canonReg(idx.reg) {
		return "", false
	}
	baseExpr := s.lookupReg(base)
	if !isValidIndexedBase(fir, baseExpr) {
		return "", false
	}
	shift := idx.shift
	switch idx.extend {
	case "", "lsl", "sxtw", "uxtw", "sxtx", "uxtx":
		// shift is already the left-shift count (0..4).
	case "asr":
		if idx.shift != 1 {
			return "", false
		}
		shift = -1
	default:
		return "", false
	}
	if !layout.ValidIndexedDataDisp(op.memDisp, shift) {
		return "", false
	}
	idxExpr := s.lookupReg(idx.reg)
	if fir.CompressedPointers || idx.extend == "sxtw" || idx.extend == "uxtw" {
		idxExpr = unwrapCompressedIndexExpr(idxExpr)
	}
	if !isValidIndexedIndex(idxExpr, shift) {
		return "", false
	}
	if shift == -1 {
		idxExpr = formatSmiUntagIndex(idxExpr)
	}
	return formatSubscriptExpr(baseExpr, idxExpr), true
}

// foldIndexedBaseDisp folds a lifted element-base expression `baseExpr`
// dereferenced at tagged displacement `disp` (`(base + scaledIdx).f<disp>`),
// produced by ARM64 ElementAddressForRegIndex (`add tmp, arr, idx[, lsl #k]`
// followed by `ldr/str ..., [tmp, #data_offset-1]`).
func foldIndexedBaseDisp(fir *FuncIR, baseExpr string, disp int64) (string, bool) {
	if fir == nil || disp < 0 {
		return "", false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
	if !ok {
		return "", false
	}
	terms := splitTopLevelAdd(stripOuterParens(baseExpr))
	if len(terms) != 2 {
		return "", false
	}
	return foldIndexedTerms(fir, layout, terms[0], terms[1], disp)
}

// foldIndexedDeref folds a zero-displacement dereference `*(baseExpr)` where
// `baseExpr` already includes the constant `DataOffsetFor(cid) - 1`, produced
// by ARM64 ComputeElementAddressForRegIndex (`((base + (i << k)) + disp)`) and
// x86_64 `lea r, [base + scale*i + disp]` (`(base + (i << k) + disp)`).
func foldIndexedDeref(fir *FuncIR, baseExpr string) (string, bool) {
	if fir == nil {
		return "", false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
	if !ok {
		return "", false
	}
	terms := splitTopLevelAdd(stripOuterParens(baseExpr))
	switch len(terms) {
	case 2:
		disp, okDisp := parsePositiveDecInt(terms[1])
		if !okDisp {
			return "", false
		}
		inner := splitTopLevelAdd(stripOuterParens(terms[0]))
		if len(inner) != 2 {
			return "", false
		}
		return foldIndexedTerms(fir, layout, inner[0], inner[1], disp)
	case 3:
		disp, okDisp := parsePositiveDecInt(terms[2])
		if !okDisp {
			return "", false
		}
		return foldIndexedTerms(fir, layout, terms[0], terms[1], disp)
	default:
		return "", false
	}
}

func foldIndexedTerms(fir *FuncIR, layout sdk.IndexedLayout, baseTerm, idxTerm string, disp int64) (string, bool) {
	base := stripOuterParens(strings.TrimSpace(baseTerm))
	if !isValidIndexedBase(fir, base) {
		return "", false
	}
	idxExpr, shift, ok := extractScaledIndex(idxTerm, fir.CompressedPointers)
	if !ok {
		return "", false
	}
	if !layout.ValidIndexedDataDisp(disp, shift) {
		return "", false
	}
	if !isValidIndexedIndex(idxExpr, shift) {
		return "", false
	}
	return formatSubscriptExpr(base, idxExpr), true
}

// hasLowerThanAndTopLevelOp reports whether s contains a top-level operator
// with precedence lower than bitwise `&` (`|`, `^`, `?:`, comparisons, `&&`, `||`).
func hasLowerThanAndTopLevelOp(s string) bool {
	for _, op := range []string{" | ", " ^ ", " ? ", " ?? ", " == ", " != ", " < ", " > ", " <= ", " >= ", " && ", " || "} {
		if lastTopLevelOp(s, op) >= 0 {
			return true
		}
	}
	return false
}

// unwrapUint32Mask strips a single trailing top-level `& 0xffffffff` 32-bit
// zero-extension wrapper produced by compressed-pointer 32-bit register views
// (`wN` / `eXX` / `or ecx, ecx`). Rejects expressions with lower-precedence
// top-level operators (`|`, `^`, `?:`, comparisons) so `a | b & 0xffffffff` is
// never misread as `(a | b) & 0xffffffff`.
func unwrapUint32Mask(raw string) string {
	s := stripOuterParens(strings.TrimSpace(raw))
	if hasLowerThanAndTopLevelOp(s) {
		return s
	}
	if pos := lastTopLevelOp(s, " & "); pos > 0 {
		rhs := strings.TrimSpace(s[pos+3:])
		if rhs == "0xffffffff" {
			return stripOuterParens(strings.TrimSpace(s[:pos]))
		}
	}
	return s
}

// unwrapCompressedIndexExpr strips redundant 32-bit `& 0xffffffff` masks around
// compressed Smi-tagged indices, including `(((x & 0xffffffff) >> 1) & 0xffffffff)`
// -> `x >> 1` (ARM64 `asr w16, w2, #1` / x64 `sar ecx, 1`).
func unwrapCompressedIndexExpr(raw string) string {
	s := unwrapUint32Mask(raw)
	if pos := lastTopLevelOp(s, " >> "); pos > 0 {
		lhs := strings.TrimSpace(s[:pos])
		rhs := strings.TrimSpace(s[pos+4:])
		if rhs == "1" && !hasLowerThanShiftTopLevelOp(lhs) {
			unwrapped := unwrapUint32Mask(lhs)
			if unwrapped != lhs {
				return formatSmiUntagIndex(unwrapped)
			}
		}
	}
	return s
}

// extractScaledIndex parses an index term from `base + idxTerm`:
//   - `(x << k)` / `x << k` (1 <= k <= 4) -> (x, k, true)
//   - `(x >> 1)` / `x >> 1` (including compressed `asr w, #1` / `sxtw` Smi untag) -> (x >> 1, -1, true)
//   - any other top-level ` << `, ` >> `, or ` >>> ` -> fail closed (false)
//   - plain `x` -> (x, 0, true)
func extractScaledIndex(raw string, compressed bool) (idxExpr string, shift int64, ok bool) {
	s := stripOuterParens(strings.TrimSpace(raw))
	if compressed {
		s = unwrapUint32Mask(s)
	}
	if s == "" {
		return "", 0, false
	}
	// Reject unsigned right shift unconditionally: never an element scale.
	if lastTopLevelOp(s, " >>> ") >= 0 {
		return "", 0, false
	}
	// Top-level ` << ` MUST be a valid element scale (1..4); large constant
	// shifts (`8 << 12` from PrepareLargeOffset) or `<< 5` fail closed.
	if pos := lastTopLevelOp(s, " << "); pos >= 0 {
		lhs := strings.TrimSpace(s[:pos])
		rhs := strings.TrimSpace(s[pos+4:])
		if pos == 0 {
			return "", 0, false
		}
		k, err := strconv.ParseInt(rhs, 10, 64)
		if err != nil || k < 1 || k > 4 || hasLowerThanShiftTopLevelOp(lhs) {
			return "", 0, false
		}
		// Reject constant-offset expressions like `8 << 12` (already caught by
		// k <= 4) and reject scaled non-zero integer literals? Shifted `0 << 2`
		// is valid (index 0); any non-negative small int is fine as an index.
		unwrapped := stripOuterParens(lhs)
		if compressed {
			unwrapped = unwrapUint32Mask(unwrapped)
		}
		return unwrapped, k, true
	}
	// Top-level ` >> ` MUST be `>> 1` (Smi-tagged 1-byte `asr #1`, or
	// compressed `asr w, #1` / `sxtw; asr #1`); any other shift fails closed.
	if pos := lastTopLevelOp(s, " >> "); pos >= 0 {
		lhs := strings.TrimSpace(s[:pos])
		rhs := strings.TrimSpace(s[pos+4:])
		if pos == 0 || rhs != "1" || hasLowerThanShiftTopLevelOp(lhs) {
			return "", 0, false
		}
		if compressed {
			unwrapped := unwrapUint32Mask(lhs)
			if unwrapped != lhs {
				return formatSmiUntagIndex(unwrapped), -1, true
			}
		}
		return s, -1, true
	}
	return s, 0, true
}

func isValidIndexedBase(fir *FuncIR, base string) bool {
	if base == "" {
		return false
	}
	if base == sdk.SymSP || base == sdk.SymPP || base == sdk.SymTHR ||
		base == sdk.SymHeapBits || base == sdk.SymHeapBase || base == sdk.SymBarrierMask ||
		base == "null" || base == "true" || base == "false" || base == "framePointer" ||
		strings.HasPrefix(base, sdk.SymTHR+".") ||
		strings.HasPrefix(base, "stack_") ||
		strings.HasPrefix(base, "classId(") {
		return false
	}
	if fir != nil && fir.FrameReg != "" && strings.EqualFold(base, fir.FrameReg) {
		return false
	}
	if _, _, isFT := parseFieldTableBase(base); isFT {
		return false
	}
	if _, ok := parseDecOrHexInt(base); ok {
		return false
	}
	// Reject unary prefixes (`~x`, `-x`, `!x`, `*p`) and top-level binary
	// expressions as array bases: Dart heap object pointers are identifiers,
	// member chains, call results, string literals, or `<ImmutableArray>`.
	switch base[0] {
	case '*', '~', '-', '!':
		return false
	}
	return !hasTopLevelBinaryOp(base)
}

func isValidIndexedIndex(idx string, shift int64) bool {
	if idx == "" {
		return false
	}
	if idx == sdk.SymSP || idx == sdk.SymPP || idx == sdk.SymTHR ||
		idx == sdk.SymHeapBits || idx == sdk.SymHeapBase || idx == sdk.SymBarrierMask ||
		idx == "null" || idx == "true" || idx == "false" ||
		strings.HasPrefix(idx, sdk.SymTHR+".") {
		return false
	}
	// Unshifted literal (`base + 1`, `base + 8`, `base + (8 << 12)`) is pointer
	// tagging or struct offset arithmetic, not a dynamic LoadIndexed index.
	// (Shifted literals like `(t1 + (0 << 2)).f15` have shift > 0 and fold to `t1[0]`.)
	if shift == 0 {
		if _, ok := parseDecOrHexInt(idx); ok {
			return false
		}
		if _, ok := parseConstOffsetExpr(idx); ok {
			return false
		}
		if strings.HasPrefix(idx, `"`) || strings.HasPrefix(idx, `'`) || strings.HasPrefix(idx, "<") {
			return false
		}
	}
	return true
}

func formatSmiUntagIndex(idxExpr string) string {
	s := stripOuterParens(strings.TrimSpace(idxExpr))
	if hasLowerThanShiftTopLevelOp(s) {
		return fmt.Sprintf("(%s) >> 1", s)
	}
	return s + " >> 1"
}

func formatSubscriptExpr(baseExpr, idxExpr string) string {
	b := stripOuterParens(strings.TrimSpace(baseExpr))
	i := stripOuterParens(strings.TrimSpace(idxExpr))
	if !isSimpleSubscriptBase(b) {
		b = "(" + b + ")"
	}
	return fmt.Sprintf("%s[%s]", b, i)
}

func isSimpleSubscriptBase(b string) bool {
	if isSimpleLvalueExpr(b) {
		return true
	}
	// Pool string literal `"..."` or placeholder `<ImmutableArray>` / `<List>`.
	if len(b) >= 2 && ((b[0] == '"' && b[len(b)-1] == '"') || (b[0] == '\'' && b[len(b)-1] == '\'')) {
		return true
	}
	if len(b) >= 3 && b[0] == '<' && b[len(b)-1] == '>' && !strings.ContainsAny(b, " \t") {
		return true
	}
	// Simple call expression like `AllocateArray()`.
	if strings.HasSuffix(b, "()") && !strings.ContainsAny(b, " \t") {
		return true
	}
	return false
}

// splitTopLevelAdd splits s on top-level ` + ` (outside parentheses, brackets,
// and quotes). Returns nil if a top-level ` - ` is present, because mixed
// `+`/`-` address expressions (e.g. `lea [rdi + 4*rcx - 0x10]`) cannot be
// decomposed as pure additive element addressing.
func splitTopLevelAdd(s string) []string {
	var parts []string
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case ' ':
			if depth == 0 && i+3 <= len(s) {
				if s[i:i+3] == " - " {
					return nil
				}
				if s[i:i+3] == " + " {
					parts = append(parts, strings.TrimSpace(s[start:i]))
					start = i + 3
					i += 2
				}
			}
		}
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts
}

func lastTopLevelOp(s, op string) int {
	depth := 0
	var quote byte
	last := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && i+len(op) <= len(s) && s[i:i+len(op)] == op {
				last = i
			}
		}
	}
	return last
}

func hasLowerThanShiftTopLevelOp(s string) bool {
	for _, op := range []string{" + ", " - ", " & ", " | ", " ^ ", " ? ", " ?? ", " == ", " != ", " < ", " > ", " <= ", " >= ", " && ", " || "} {
		if lastTopLevelOp(s, op) >= 0 {
			return true
		}
	}
	return false
}

func hasTopLevelBinaryOp(s string) bool {
	if hasLowerThanShiftTopLevelOp(s) {
		return true
	}
	for _, op := range []string{" << ", " >> ", " >>> ", " * ", " / ", " ~/ ", " % "} {
		if lastTopLevelOp(s, op) >= 0 {
			return true
		}
	}
	return false
}

func parsePositiveDecInt(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func parseDecOrHexInt(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
