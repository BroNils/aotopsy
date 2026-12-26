package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// canonReg maps a register token to the canonical key of its underlying
// PHYSICAL register, collapsing width sub-register aliases so that a single
// value slot backs every width view of the same hardware register.
func canonReg(tok string) string {
	n := len(tok)
	if n == 0 {
		return tok
	}
	// Fast path: 99% of inputs are already trimmed lowercase canonical names
	// (e.g. "x0".."x30", "v0".."v31", "sp", "rax".."r15", "local_m8").
	c0 := tok[0]
	if c0 != ' ' && c0 != '\t' && tok[n-1] != ' ' && tok[n-1] != '\t' {
		if (c0 == 'x' || c0 == 'v') && n >= 2 && n <= 3 {
			if tok[1] >= '0' && tok[1] <= '9' && (n == 2 || (tok[2] >= '0' && tok[2] <= '9')) {
				return tok
			}
		}
		if c0 == 'l' && strings.HasPrefix(tok, "local_") && n > 6 {
			clean := true
			for i := 6; i < n; i++ {
				b := tok[i]
				if !((b >= '0' && b <= '9') || b == 'm') {
					clean = false
					break
				}
			}
			if clean {
				return tok
			}
		}
		if c0 == 'r' && n == 3 {
			switch tok {
			case "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r10", "r11", "r12", "r13", "r14", "r15":
				return tok
			}
		}
		if tok == "r8" || tok == "r9" || tok == "sp" || tok == "xzr" {
			return tok
		}
	}
	tok = strings.ToLower(strings.TrimSpace(tok))
	if tok == "" {
		return tok
	}
	// ARM64: w<n> and x<n> are the low-32 and full-64 views of GPR n.
	if (tok[0] == 'w' || tok[0] == 'x') && len(tok) > 1 && isAllDigits(tok[1:]) {
		if tok[0] == 'x' {
			return tok
		}
		return "x" + tok[1:]
	}
	// ARM64: b<n>/h<n>/s<n>/d<n>/q<n>/v<n> are the 8/16/32/64/128-bit and
	// vector views of SIMD&FP register n.
	if len(tok) > 1 && isAllDigits(tok[1:]) {
		switch tok[0] {
		case 'v':
			return tok
		case 'b', 'h', 's', 'd', 'q':
			return "v" + tok[1:]
		}
	}
	// x86-64 extended registers r8..r15 with optional width suffix d/l/w/b.
	if tok[0] == 'r' && len(tok) > 1 {
		body := tok[1:]
		if m := len(body); m >= 1 {
			core := body
			switch body[m-1] {
			case 'd', 'l', 'w', 'b':
				core = body[:m-1]
			}
			if isAllDigits(core) {
				switch core {
				case "8", "9", "10", "11", "12", "13", "14", "15":
					if len(core) == len(body) {
						return tok
					}
					return "r" + core
				}
			}
		}
	}
	// x86-64 legacy registers: collapse every width view onto the 64-bit name.
	if canon, ok := x86RegCanon[tok]; ok {
		return canon
	}
	return tok
}

var x86RegCanon = map[string]string{
	"rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
	"rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
	"rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
	"rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
	"rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
	"rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
	"rbp": "rbp", "ebp": "rbp", "bpl": "rbp",
	"rsp": "rsp", "esp": "rsp", "spl": "rsp",
}

// regView describes a GPR spelling as a bit slice of the canonical 64-bit
// physical register. zeroExtendWrite is true for the architectural 32-bit
// views whose writes clear bits 32..63 (ARM64 Wn and x86-64 En/RnD).
type regView struct {
	width           uint
	shift           uint
	zeroExtendWrite bool
}

func gprView(tok string) (regView, bool) {
	tok = strings.ToLower(strings.TrimSpace(tok))
	if tok == "" {
		return regView{}, false
	}
	if len(tok) > 1 && isAllDigits(tok[1:]) {
		switch tok[0] {
		case 'x':
			return regView{width: 64}, true
		case 'w':
			return regView{width: 32, zeroExtendWrite: true}, true
		}
	}
	if tok[0] == 'r' && len(tok) > 1 {
		body := tok[1:]
		core := body
		view := regView{width: 64}
		if n := len(body); n > 0 {
			switch body[n-1] {
			case 'd', 'l':
				core = body[:n-1]
				view = regView{width: 32, zeroExtendWrite: true}
			case 'w':
				core = body[:n-1]
				view = regView{width: 16}
			case 'b':
				core = body[:n-1]
				view = regView{width: 8}
			}
		}
		if isAllDigits(core) {
			switch core {
			case "8", "9", "10", "11", "12", "13", "14", "15":
				return view, true
			}
		}
	}
	switch tok {
	case "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp":
		return regView{width: 64}, true
	case "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp":
		return regView{width: 32, zeroExtendWrite: true}, true
	case "ax", "bx", "cx", "dx", "si", "di":
		return regView{width: 16}, true
	case "al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl":
		return regView{width: 8}, true
	case "ah", "bh", "ch", "dh":
		return regView{width: 8, shift: 8}, true
	}
	return regView{}, false
}

func regBitMask(width uint) uint64 {
	if width >= 64 {
		return ^uint64(0)
	}
	return (uint64(1) << width) - 1
}

func readRegViewExpr(tok string, full ir.Expr) ir.Expr {
	v, ok := gprView(tok)
	if !ok || v.width == 64 || full == nil {
		return full
	}
	if imm, okImm := ir.IntValOf(full); okImm {
		return ir.IntConst(int64((uint64(imm) >> v.shift) & regBitMask(v.width)))
	}
	if v.shift == 0 {
		return ir.Truncate(full, v.width)
	}
	shifted := &ir.Binary{
		Op:      ir.BinShr,
		L:       full,
		R:       ir.IntConst(int64(v.shift)),
		ValType: ir.ValType{Repr: ir.ReprUint32},
	}
	return ir.Simplify(&ir.Binary{
		Op:      ir.BinBitAnd,
		L:       shifted,
		R:       ir.HexConst(regBitMask(v.width)),
		Width:   int(v.width),
		ValType: full.Type().Narrow(v.width),
	})
}

func writeRegViewExpr(tok string, oldFull, value ir.Expr) ir.Expr {
	v, ok := gprView(tok)
	if !ok || v.width == 64 || value == nil {
		return value
	}
	if v.zeroExtendWrite {
		return ir.Truncate(value, v.width)
	}
	if oldFull == nil {
		oldFull = ir.RawRegVar(canonReg(tok), ir.ValType{})
	}
	mask := regBitMask(v.width) << v.shift
	if oldImm, okOld := ir.IntValOf(oldFull); okOld {
		if newImm, okNew := ir.IntValOf(value); okNew {
			u := (uint64(oldImm) &^ mask) | ((uint64(newImm) << v.shift) & mask)
			return ir.IntConst(int64(u))
		}
	}
	insert := ir.Truncate(value, v.width)
	if v.shift != 0 {
		insert = &ir.Binary{
			Op:      ir.BinShl,
			L:       insert,
			R:       ir.IntConst(int64(v.shift)),
			ValType: ir.ValType{Repr: ir.ReprInt64},
		}
	}
	kept := &ir.Binary{
		Op:      ir.BinBitAnd,
		L:       oldFull,
		R:       ir.HexConst(^mask),
		ValType: ir.ValType{Repr: ir.ReprInt64},
	}
	return ir.Simplify(&ir.Binary{
		Op:      ir.BinBitOr,
		L:       kept,
		R:       insert,
		ValType: ir.ValType{Repr: ir.ReprInt64},
	})
}

// stackComputedSlot recognises a symbolic SP-relative address -- `SP`,
// `SP - k`, or `SP + k` -- directly on the AST and renders it as `stack_sp` /
// `stack_mK` / `stack_pK`.
func stackComputedSlot(e ir.Expr) (string, bool) {
	if e == nil {
		return "", false
	}
	if v, ok := e.(*ir.Var); ok && v.Name == sdk.SymSP {
		return "stack_sp", true
	}
	b, ok := e.(*ir.Binary)
	if !ok || (b.Op != ir.BinAdd && b.Op != ir.BinSub) {
		return "", false
	}
	lv, okL := b.L.(*ir.Var)
	if !okL || lv.Name != sdk.SymSP {
		return "", false
	}
	k, okK := ir.IntValOf(b.R)
	if !okK {
		return "", false
	}
	if b.Op == ir.BinSub {
		k = -k
	}
	return sdk.StackSlotName(k), true
}

// maxForwardedExprLen and maxForwardedExprCost bound expression growth carried
// in a register (e.g. `_SystemHash.combine` / `SystemHash.hash20`) before it is
// materialized into a named temporary `_tN`.
const (
	maxForwardedExprLen  = 240
	maxForwardedExprCost = 64
)

// isTrackedValue reports whether e carries a real symbolic value (as opposed to
// nil or a bare RawRegVar placeholder carrying only ValType provenance for key).
func isTrackedValue(key string, e ir.Expr) bool {
	if e == nil {
		return false
	}
	if v, ok := e.(*ir.Var); ok && v.Kind == ir.VarRawReg && v.Name == key {
		return false
	}
	return true
}

// isInternalSentinel reports whether e is an internal ABI marker (THR stub
// entry point or native-transition vm_tag marker) that must never render as a
// Dart value.
func isInternalSentinel(e ir.Expr) bool {
	if e == nil {
		return false
	}
	vt := e.Type()
	return vt.NativeTransition || vt.THRStub != ""
}

// setReg writes val as the symbolic AST value of register dst, keyed by the
// canonical physical register so every width view observes it.
func (s *LiftState) setReg(dst string, val ir.Expr) {
	key := canonReg(dst)
	if val == nil {
		delete(s.Regs, key)
		return
	}
	old := s.Regs[key]
	if isInternalSentinel(old) {
		old = ir.RawRegVar(key, ir.ValType{})
	}
	val = ir.Simplify(writeRegViewExpr(dst, old, val))
	vt := val.Type()
	if _, ok := val.(*ir.ClassID); ok {
		vt.IsClassID = true
		if vt.Repr == ir.ReprUnknown {
			vt.Repr = ir.ReprClassID
		}
		vt.NonNull = true
		val = val.WithType(vt)
	}
	if c, ok := val.(*ir.Const); ok && c.Kind == ir.ConstBool {
		vt.IsBool = true
		vt.Repr = ir.ReprBool
		vt.NonNull = true
		val = val.WithType(vt)
	}
	noteReturnWrite := func() {
		switch key {
		case "v0", "xmm0":
			s.FpuRetSpeculative = false
			s.LastReturnIsFpu = true
		case "x0", "rax":
			s.LastReturnIsFpu = false
		}
	}
	if !isInternalSentinel(val) && (ir.NodeCost(val) > maxForwardedExprCost || len(ir.Render(val)) > maxForwardedExprLen) {
		if s.spillSeq == nil {
			delete(s.Regs, key)
			return
		}
		*s.spillSeq++
		name := fmt.Sprintf("_t%d", *s.spillSeq)
		s.Spills = append(s.Spills, fmt.Sprintf("var %s = %s;", name, ir.Render(val)))
		s.Regs[key] = ir.TempVar(name, val.Type())
		noteReturnWrite()
		return
	}
	s.Regs[key] = val
	noteReturnWrite()
}

// setRegRaw sets a canonical register directly without applying a sub-register
// write view (used when seeding pinned/ABI/phi/load values whose width is
// already exact).
func (s *LiftState) setRegFull(dst string, val ir.Expr) {
	s.setReg(canonReg(dst), val)
}
