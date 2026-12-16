package decompiler

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"aotopsy/internal/snapshot"
)

// Exact Dart renderings of the ARM64 bitfield family (UBFX/UBFIZ/SBFX/SBFIZ/
// BFI/BFXIL) and the sign/zero extends. They used to print as the pseudo-call
// `bitField(x, lsb, width)`, which is not Dart, or -- for every shape but the
// Smi tag/untag -- were dropped. Each form below is the instruction's
// definition (ARMv8 ARM C6.2) written with Dart int operators; `toSigned(n)`
// is int.toSigned from dart:core.

// regBits is the operation width of a destination register: 32 for Wn/eN, 64
// otherwise.
func regBits(dst string) int64 {
	if v, ok := gprView(dst); ok && v.width == 32 {
		return 32
	}
	return 64
}

// hexMask is (1 << width) - 1 in hex.
func hexMask(width int64) string {
	if width >= 64 {
		return "0xffffffffffffffff"
	}
	return fmt.Sprintf("0x%x", uint64(1)<<uint(width)-1)
}

// receiver parenthesises an expression used as a method receiver.
func receiver(expr string) string {
	if simpleReceiverRe.MatchString(expr) || (strings.HasPrefix(expr, "(") && matchingParen(expr) == len(expr)-1) {
		return expr
	}
	return "(" + expr + ")"
}

var simpleReceiverRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)

// matchingParen returns the index of the parenthesis closing expr[0], or -1.
func matchingParen(expr string) int {
	depth := 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

var lowMaskRe = regexp.MustCompile(`^\((.+) & 0x([0-9a-f]+)\)$`)

// signExtendExpr is `src.toSigned(bits)`. A low-bit mask on src that keeps at
// least those bits is dropped first: it cannot change the result.
func signExtendExpr(src string, bits int64) string {
	if bits >= 64 {
		return src
	}
	if m := lowMaskRe.FindStringSubmatch(src); m != nil && matchingParen(src) == len(src)-1 {
		if mask, err := strconv.ParseUint(m[2], 16, 64); err == nil && mask&(uint64(1)<<uint(bits)-1) == uint64(1)<<uint(bits)-1 && mask&(mask+1) == 0 {
			src = m[1]
		}
	}
	return fmt.Sprintf("%s.toSigned(%d)", receiver(src), bits)
}

// bitfieldExpr renders one bitfield instruction. old is the destination's
// value before the instruction (BFI/BFXIL keep its other bits); bits is the
// register width.
func bitfieldExpr(mnemonic, old, src string, lsb, width, bits int64) string {
	mask := hexMask(width)
	switch mnemonic {
	case "ubfx":
		switch {
		case lsb == 0:
			// The zero-extension IntConverter emits (`ubfx x, y, #0, #32` = uxtw):
			// no mask when y is already that narrow.
			return truncateRegExpr(src, uint(width))
		case lsb+width == bits:
			return fmt.Sprintf("(%s >>> %d)", src, lsb)
		}
		return fmt.Sprintf("((%s >>> %d) & %s)", src, lsb, mask)
	case "ubfiz":
		if lsb+width == bits {
			return fmt.Sprintf("(%s << %d)", src, lsb)
		}
		return fmt.Sprintf("(%s << %d)", truncateRegExpr(src, uint(width)), lsb)
	case "sbfx":
		if lsb+width == 64 {
			return fmt.Sprintf("(%s >> %d)", src, lsb)
		}
		ext := signExtendExpr(src, lsb+width)
		if lsb == 0 {
			return ext
		}
		return fmt.Sprintf("(%s >> %d)", ext, lsb)
	case "sbfiz":
		if lsb+width == 64 {
			return fmt.Sprintf("(%s << %d)", src, lsb)
		}
		ext := signExtendExpr(src, width)
		if lsb == 0 {
			return ext
		}
		return fmt.Sprintf("(%s << %d)", ext, lsb)
	case "bfi":
		keep := ^((uint64(1)<<uint(width) - 1) << uint(lsb))
		if bits == 32 {
			keep &= 0xffffffff
		}
		return fmt.Sprintf("((%s & 0x%x) | ((%s & %s) << %d))", old, keep, src, mask, lsb)
	case "bfxil":
		keep := ^(uint64(1)<<uint(width) - 1)
		if bits == 32 {
			keep &= 0xffffffff
		}
		return fmt.Sprintf("((%s & 0x%x) | ((%s >>> %d) & %s))", old, keep, src, lsb, mask)
	}
	return ""
}

// tagWordClassID recognises the 2.19+ x86_64 class-id load: the 32-bit header
// word shifted right by kClassIdTagPos, `movl r, [obj-1]; shrl r, 12`
// (Assembler::LoadClassId, assembler_x64.cc:2462-2467 @2.19.0). With the class
// id in the top kClassIdTagSize bits of that word nothing needs masking. lhs is
// the value being shifted, amount the shift count.
func tagWordClassID(fir *FuncIR, mnemonic, lhs, amount string, bits int64) (string, bool) {
	if mnemonic != "shr" && mnemonic != "lsr" {
		return "", false
	}
	pos, size, ok := snapshot.ClassIdTagLayout(fir.DartVersion)
	if !ok || pos+size != 32 {
		return "", false
	}
	if n, ok := parseImm(amount); !ok || n != int64(pos) {
		return "", false
	}
	word := lhs
	if m := lowMaskRe.FindStringSubmatch(lhs); m != nil && matchingParen(lhs) == len(lhs)-1 && m[2] == "ffffffff" {
		word = m[1]
	} else if bits != 32 {
		return "", false
	}
	obj, ok := strings.CutSuffix(word, "._tag")
	return obj, ok
}

// isClassIDExpr reports whether s is a single balanced `classId(...)` call.
func isClassIDExpr(s string) bool {
	if !strings.HasPrefix(s, "classId(") || !strings.HasSuffix(s, ")") {
		return false
	}
	return matchingParen(s[len("classId"):]) == len(s)-len("classId")-1
}

// untagClassIDExpr unwraps a Smi-tagged classId expression (`classId(x) << 1`
// or `classId(x) + classId(x)`, with optional `.toSigned(32)` or `& 0xffffffff`
// wrappers) back to `classId(x)`. Dart class IDs fit in 16..20 unsigned bits
// across all versions, so doubling and halving never overflows 32/64-bit ints.
func untagClassIDExpr(expr string) (string, bool) {
	s := strings.TrimSpace(expr)
	for {
		if len(s) >= 2 && s[0] == '(' && matchingParen(s) == len(s)-1 {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		if cut, ok := strings.CutSuffix(s, ".toSigned(32)"); ok {
			s = strings.TrimSpace(cut)
			continue
		}
		if cut, ok := strings.CutSuffix(s, " & 0xffffffff"); ok {
			s = strings.TrimSpace(cut)
			continue
		}
		break
	}
	if cut, ok := strings.CutSuffix(s, " << 1"); ok {
		inner := strings.TrimSpace(cut)
		for len(inner) >= 2 && inner[0] == '(' && matchingParen(inner) == len(inner)-1 {
			inner = strings.TrimSpace(inner[1 : len(inner)-1])
		}
		if isClassIDExpr(inner) {
			return inner, true
		}
	}
	if lhs, rhs, ok := splitTopLevelBinary(s, " + "); ok {
		l := strings.TrimSpace(lhs)
		r := strings.TrimSpace(rhs)
		for len(l) >= 2 && l[0] == '(' && matchingParen(l) == len(l)-1 {
			l = strings.TrimSpace(l[1 : len(l)-1])
		}
		for len(r) >= 2 && r[0] == '(' && matchingParen(r) == len(r)-1 {
			r = strings.TrimSpace(r[1 : len(r)-1])
		}
		if l == r && isClassIDExpr(l) {
			return l, true
		}
	}
	return "", false
}

// foldTaggedClassIDCompare turns a compare of a Smi-tagged class id against a
// tagged constant -- `classId(x) << 1 == 340` from LoadTaggedClassIdMayBeSmi
// (ARM64 `lsl`, x86 `add r, r`) -- into the compare of the class id itself,
// `classId(x) == 170`, so the class can be named.
func foldTaggedClassIDCompare(a, b string) (string, string) {
	v, ok := parseImm(b)
	if !ok || v%2 != 0 {
		return a, b
	}
	cidExpr, ok := untagClassIDExpr(a)
	if !ok {
		return a, b
	}
	return cidExpr, strconv.FormatInt(v/2, 10)
}

// shiftAmount parses an ARM64 shift suffix like "lsl #16".
func shiftAmount(spec string) (int64, bool) {
	spec = strings.TrimSpace(spec)
	i := strings.Index(spec, "#")
	if i < 0 {
		return 0, false
	}
	return parseImm(spec[i+1:])
}

// halfwordClassIDLoad recognises the pre-2.19 class-id load: with the class id
// in the upper 16 bits of the 32-bit header (kClassIdTagPos 16, size 16) the
// SDK reads it as one halfword, `ldurh w, [obj, #1]` / `movzx r, word [obj+1]`
// (Assembler::LoadClassId, assembler_arm64.cc:1146-1154 @2.10.0,
// assembler_x64.cc:2151-2158 @2.10.0: tags_offset + kClassIdTagPos/8 -
// kHeapObjectTag). It returns the object whose class id is read.
func halfwordClassIDLoad(fir *FuncIR, s *LiftState, memTok string) (string, bool) {
	pos, size, ok := snapshot.ClassIdTagLayout(fir.DartVersion)
	if !ok || size != 16 || pos%8 != 0 {
		return "", false
	}
	op := parseOperand(memTok)
	if !op.isMem || !op.hasDisp || op.memDisp != int64(pos/8)-1 {
		return "", false
	}
	base := strings.ToLower(op.memBase)
	if base == fir.FrameReg || base == fir.StackReg || base == fir.ThreadReg || base == fir.PoolReg {
		return "", false
	}
	return s.lookupReg(base), true
}
