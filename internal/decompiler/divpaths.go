package decompiler

import (
	"fmt"
	"strings"
)

// Integer division's compiler-generated paths (F-013, F-021).
//
// EmitInt64ModTruncDiv and Int64DivideSlowPath (il_arm64.cc / il_x64.cc,
// 3.9.2 Read; the same shape in every supported version) surround the divide
// with code the operator implies:
//
//   - a division-by-zero check: `cbz right, slow` / `test right, right; je
//     slow`, the slow path throwing IntegerDivisionByZeroException through
//     the runtime (ThrowErrorSlowPathCode, flow_graph_compiler.cc);
//   - x64 only, a division by -1, where idiv would fault on MIN_INT64:
//     `cmp right, -1; je m`, m clearing RDX (x % -1 == 0) or negating RAX
//     (x ~/ -1 == -x);
//   - x64 only, a 32-bit fast path taken when both operands fit (idivl and
//     idivq give the same quotient and remainder there);
//   - for `%`, the Euclidean fix-up: the machine remainder truncates, Dart's
//     `%` is never negative, so a negative remainder gets |right| added.
//
// None of it is source: `x % y` already says all of it. The divisions with a
// constant divisor are multiplications (magicdiv.go); their fix-up is the same
// one as here.

// divisionByZeroCheck matches the zero check: A branches on right == 0 into a
// block that does nothing but throw IntegerDivisionByZeroException.
func divisionByZeroCheck(fir *FuncIR, a int) (idiomPath, bool) {
	blk := &fir.Blocks[a]
	taken, fall := branchTargets(blk)
	var z, fast int
	br := blk.Instrs[len(blk.Instrs)-1]
	// cbz/cbnz from 2.17; `CompareRegisters(right, ZR); b.eq` before.
	switch {
	case br.CondKind == "eqz", br.CondKind == "cmp" && br.CondCode == "eq" && comparesWithZero(blk):
		z, fast = taken, fall
	case br.CondKind == "nez", br.CondKind == "cmp" && br.CondCode == "ne" && comparesWithZero(blk):
		z, fast = fall, taken
	default:
		return idiomPath{}, false
	}
	if z < 0 || fast < 0 || z == fast {
		return idiomPath{}, false
	}
	zb := &fir.Blocks[z]
	if !onlyPred(zb, a) || len(zb.Succs) != 0 || !throwsRuntimeEntry(fir, zb, "IntegerDivisionByZeroException") || mayBeCaught(fir, zb) {
		return idiomPath{}, false
	}
	return idiomPath{fast: fast, skip: []int{z}}, true
}

// comparesWithZero reports A's flags set by `cmp r, zr|#0`.
func comparesWithZero(a *Block) bool {
	_, ok := zeroCompared(a)
	return ok
}

// zeroCompared returns r when A's final branch reads the flags of `cmp r,
// zr|#0`.
func zeroCompared(a *Block) (string, bool) {
	if len(a.Instrs) < 2 {
		return "", false
	}
	mn, ops := instrText(a.Instrs[len(a.Instrs)-2])
	if mn != "cmp" || len(ops) != 2 || !isRegisterToken(ops[0]) {
		return "", false
	}
	if v, isImm := parseImm(ops[1]); isZeroReg(ops[1]) || (isImm && v == 0) {
		return canonReg(ops[0]), true
	}
	return "", false
}

// mayBeCaught reports a block with an instruction or call return-address
// PcDescriptor inside a try region: a throw there is control flow into a catch
// (`try { a ~/ b } catch (e) { ... }`). Checking PcTryPoints alongside
// TryRegions catches out-of-line shared slow-path calls whose return-address
// descriptor lands immediately after the trailing `bl`/`call` (at or past
// TryRegion.StartVA or endPC).
func mayBeCaught(fir *FuncIR, b *Block) bool {
	if len(b.Instrs) == 0 {
		return false
	}
	for _, ins := range b.Instrs {
		for _, r := range fir.TryRegions {
			if ins.Addr >= r.StartVA && ins.Addr < r.EndVA {
				return true
			}
		}
		if ins.Op == OpCall {
			for _, pt := range fir.PcTryPoints {
				if pt.TryIndex >= 0 && pt.ReturnVA > ins.Addr && pt.ReturnVA <= ins.Addr+16 {
					return true
				}
			}
		}
	}
	start := b.Instrs[0].Addr
	end := b.Instrs[len(b.Instrs)-1].Addr
	if end > start {
		for _, pt := range fir.PcTryPoints {
			if pt.TryIndex >= 0 && pt.ReturnVA > start && pt.ReturnVA < end {
				return true
			}
		}
	}
	return false
}

// throwsRuntimeEntry reports whether b's first call is the runtime call of
// entry (runtimeEntryCall).
func throwsRuntimeEntry(fir *FuncIR, b *Block, entry string) bool {
	s := newLiftState(fir.NullReg)
	for _, ins := range b.Instrs {
		switch ins.Op {
		case OpCall:
			name, _, ok := runtimeEntryCall(fir, s, ins)
			return ok && name == entry
		case OpOther:
			ApplyOther(fir, s, ins)
		}
	}
	return false
}

// x64DivisionByMinusOne matches `cmp right, -1; je m` where m only clears RDX
// or negates RAX on its way to the operation's end, and the other path divides
// by right.
func x64DivisionByMinusOne(fir *FuncIR, a int) (idiomPath, bool) {
	blk := &fir.Blocks[a]
	n := len(blk.Instrs)
	if fir.LinkReg != "" || n < 2 || blk.Instrs[n-1].CondCode != "eq" {
		return idiomPath{}, false
	}
	mn, ops := instrText(blk.Instrs[n-2])
	if mn != "cmp" || len(ops) != 2 || !isRegisterToken(ops[0]) {
		return idiomPath{}, false
	}
	if v, ok := parseImm(ops[1]); !ok || v != -1 {
		return idiomPath{}, false
	}
	m, fast := branchTargets(blk)
	if m < 0 || fast < 0 || m == fast {
		return idiomPath{}, false
	}
	mb := &fir.Blocks[m]
	if _, ok := onlySucc(mb); !ok || !onlyPred(mb, a) {
		return idiomPath{}, false
	}
	code := slowPathCode(fir, mb)
	// Int64DivideSlowPath clears RDX with xorq(RDX, RDX) up to 3.6.2 and
	// ClearRegister(RDX) (xorl) from 3.7.0.
	if len(code) != 1 || !(isInstr(code[0], "xor", "edx", "edx") || isInstr(code[0], "xor", "rdx", "rdx") || isInstr(code[0], "neg", "rax")) {
		return idiomPath{}, false
	}
	if !dividesBy(fir, fast, canonReg(ops[0])) {
		return idiomPath{}, false
	}
	return idiomPath{fast: fast, skip: []int{m}}, true
}

// dividesBy reports an idiv by reg within the few blocks after b, where the
// division the -1 check guards is (directly, or behind the 32-bit fast path's
// two range checks).
func dividesBy(fir *FuncIR, b int, reg string) bool {
	frontier, seen := []int{b}, map[int]bool{b: true}
	for depth := 0; depth < 3 && len(frontier) > 0; depth++ {
		var next []int
		for _, id := range frontier {
			for _, ins := range fir.Blocks[id].Instrs {
				if mn, ops := instrText(ins); mn == "idiv" && len(ops) == 1 && canonReg(ops[0]) == reg {
					return true
				}
			}
			for _, s := range fir.Blocks[id].Succs {
				if s.BlockID >= 0 && s.BlockID < len(fir.Blocks) && !seen[s.BlockID] {
					seen[s.BlockID] = true
					next = append(next, s.BlockID)
				}
			}
		}
		frontier = next
	}
	return false
}

// x64DivisionFastPath matches EmitInt64ModTruncDiv's 32-bit fast path:
//
//	movsxd rdx, eax; cmp rdx, rax; jne div64        A
//	movsxd rdx, r32; cmp rdx, r;   jne div64        B
//	cdq; idiv r32; movsxd out, out32; jmp merge     C
//	div64: cqo; idiv r                              D
//	merge:
//
// The walk goes from A straight to D.
func x64DivisionFastPath(fir *FuncIR, a int) (idiomPath, bool) {
	blk := &fir.Blocks[a]
	n := len(blk.Instrs)
	if fir.LinkReg != "" || n < 3 || !isInstr(blk.Instrs[n-3], "movsxd", "rdx", "eax") ||
		!isInstr(blk.Instrs[n-2], "cmp", "rdx", "rax") || blk.Instrs[n-1].CondCode != "ne" {
		return idiomPath{}, false
	}
	nb := len(fir.Blocks)
	d64, b := branchTargets(blk)
	if d64 < 0 || b < 0 || d64 >= nb || b >= nb || d64 == b {
		return idiomPath{}, false
	}
	bb := &fir.Blocks[b]
	if !onlyPred(bb, a) || len(bb.Instrs) != 3 || !endsInTwoWayBranch(bb) || bb.Instrs[2].CondCode != "ne" {
		return idiomPath{}, false
	}
	mn, ops := instrText(bb.Instrs[0])
	if mn != "movsxd" || len(ops) != 2 || ops[0] != "rdx" || !isRegisterToken(ops[1]) {
		return idiomPath{}, false
	}
	r32, r := ops[1], canonReg(ops[1])
	if cm, cops := instrText(bb.Instrs[1]); cm != "cmp" || len(cops) != 2 || cops[0] != "rdx" || cops[1] != r {
		return idiomPath{}, false
	}
	bt, c := branchTargets(bb)
	if bt != d64 || c < 0 || c >= nb || c == d64 {
		return idiomPath{}, false
	}
	cb := &fir.Blocks[c]
	merge, ok := onlySucc(cb)
	if !ok || !onlyPred(cb, b) {
		return idiomPath{}, false
	}
	code := slowPathCode(fir, cb)
	if len(code) != 3 || !isInstr(code[0], "cdq") || !isInstr(code[1], "idiv", r32) {
		return idiomPath{}, false
	}
	xm, xops := instrText(code[2])
	if xm != "movsxd" || len(xops) != 2 || canonReg(xops[1]) != xops[0] || (xops[0] != "rax" && xops[0] != "rdx") {
		return idiomPath{}, false
	}
	db := &fir.Blocks[d64]
	if dn, ok := onlySucc(db); !ok || dn != merge || len(db.Instrs) != 2 || !isInstr(db.Instrs[0], "cqo") || !isInstr(db.Instrs[1], "idiv", r) {
		return idiomPath{}, false
	}
	if len(db.Preds) != 2 || !((db.Preds[0] == a && db.Preds[1] == b) || (db.Preds[0] == b && db.Preds[1] == a)) {
		return idiomPath{}, false
	}
	return idiomPath{fast: d64, skip: []int{b, c}}, true
}

// euclidFixup is the Euclidean `%` fix-up: divisor is its operand (a register
// or an immediate); sign is +1 when it only adds the divisor (the compiler
// proved it positive), -1 when it only subtracts it, 0 when it picks by the
// divisor's sign.
type euclidFixup struct {
	divisor string
	sign    int
}

// value is `x % d`, read off the truncating remainder reg holds at the end of
// A; when that is no longer spelled out (e.g. spilled), the fix-up itself.
func (f *euclidFixup) value(fir *FuncIR, s *LiftState, reg string) string {
	r := s.lookupReg(reg)
	d := operandExpr(fir, s, f.divisor)
	if x, rd, ok := remainderParts(r); ok && rd == d {
		return fmt.Sprintf("(%s %% %s)", x, d)
	}
	var fixed string
	switch f.sign {
	case 1:
		fixed = fmt.Sprintf("%s + %s", r, d)
	case -1:
		fixed = fmt.Sprintf("%s - %s", r, d)
	default:
		fixed = fmt.Sprintf("(%s < 0 ? %s - %s : %s + %s)", d, r, d, r, d)
	}
	return fmt.Sprintf("(%s < 0 ? %s : %s)", r, fixed, r)
}

// euclidPath matches the fix-up after a remainder:
//
//	arm64 Int64:  cmp r, xzr; b.lt fix  ...  fix: add|sub r, r, d  (sign known)
//	              or cmp d, xzr; sub t, r, d; add r, r, d; csel r, t, r, lt
//	              ; b done
//	x64 Int64:    test rdx, rdx; jl fix  ...  fix: add|sub rdx, d (sign known)
//	              or test d, d; jl s; add rdx, d; jmp done; s: sub rdx, d; jmp done
//	x64 constant: sub rax, rdx; jge pos; add|sub rax, TMP(=d); pos:
//
// A skips the fix-up exactly when the register is >= 0, and the register
// holds a truncating remainder by d along the straight-line run into A.
func euclidPath(fir *FuncIR, pool PoolLookup, a int, skipped map[int]bool) (idiomPath, bool) {
	blk := &fir.Blocks[a]
	reg, ok := testsSignOf(blk)
	if !ok {
		return idiomPath{}, false
	}
	taken, fall := branchTargets(blk)
	var s, j int
	switch blk.Instrs[len(blk.Instrs)-1].CondCode {
	case "lt":
		s, j = taken, fall
	case "ge":
		s, j = fall, taken
	default:
		return idiomPath{}, false
	}
	if s < 0 || j < 0 || s >= len(fir.Blocks) || j >= len(fir.Blocks) || s == j {
		return idiomPath{}, false
	}
	fix, skip, ok := euclidRegion(fir, a, s, j, reg)
	if !ok {
		return idiomPath{}, false
	}
	st := chainState(fir, pool, a, skipped)
	_, d, ok := remainderParts(st.lookupReg(reg))
	if !ok || operandExpr(fir, st, fix.divisor) != d {
		return idiomPath{}, false
	}
	if v, isConst := parseImm(d); isConst && (v == 0 || (fix.sign == 1 && v < 0) || (fix.sign == -1 && v > 0)) {
		return idiomPath{}, false
	}
	return idiomPath{fast: j, skip: skip, reg: reg, mod: &fix}, true
}

// testsSignOf returns the register whose sign A's final branch tests: `cmp r,
// #0|zr`, `test r, r`, or x64's `sub r, x` (the flags of the remainder's own
// subtraction).
func testsSignOf(a *Block) (string, bool) {
	if r, ok := zeroCompared(a); ok {
		return r, true
	}
	if len(a.Instrs) < 2 {
		return "", false
	}
	mn, ops := instrText(a.Instrs[len(a.Instrs)-2])
	if len(ops) != 2 || !isRegisterToken(ops[0]) {
		return "", false
	}
	switch mn {
	case "test":
		if canonReg(ops[0]) == canonReg(ops[1]) {
			return canonReg(ops[0]), true
		}
	case "sub":
		return canonReg(ops[0]), true
	}
	return "", false
}

// euclidRegion matches the fix-up code from S to J and returns it with the
// blocks it spans.
func euclidRegion(fir *FuncIR, a, s, j int, reg string) (euclidFixup, []int, bool) {
	sb := &fir.Blocks[s]
	if !onlyPred(sb, a) {
		return euclidFixup{}, nil, false
	}
	code := slowPathCode(fir, sb)
	if next, ok := onlySucc(sb); ok {
		if next != j {
			return euclidFixup{}, nil, false
		}
		if d, sign, ok := addSubOf(code, reg); ok {
			return euclidFixup{divisor: d, sign: sign}, []int{s}, true
		}
		if d, ok := cselFixup(code, reg); ok {
			return euclidFixup{divisor: d}, []int{s}, true
		}
		return euclidFixup{}, nil, false
	}
	// x64's general case is a diamond on the divisor's sign.
	if len(code) != 2 || !endsInTwoWayBranch(sb) || sb.Instrs[len(sb.Instrs)-1].CondCode != "lt" {
		return euclidFixup{}, nil, false
	}
	mn, ops := instrText(code[0])
	if mn != "test" || len(ops) != 2 || ops[0] != ops[1] || !isRegisterToken(ops[0]) {
		return euclidFixup{}, nil, false
	}
	d := ops[0]
	sub, add := branchTargets(sb)
	for _, arm := range []struct{ id, sign int }{{add, 1}, {sub, -1}} {
		if arm.id < 0 || arm.id >= len(fir.Blocks) {
			return euclidFixup{}, nil, false
		}
		b := &fir.Blocks[arm.id]
		if next, ok := onlySucc(b); !ok || next != j || !onlyPred(b, s) {
			return euclidFixup{}, nil, false
		}
		gd, gs, ok := addSubOf(slowPathCode(fir, b), reg)
		if !ok || gs != arm.sign || canonReg(gd) != canonReg(d) {
			return euclidFixup{}, nil, false
		}
	}
	return euclidFixup{divisor: d}, []int{s, add, sub}, true
}

// addSubOf matches one `add|sub reg, d` (x64) / `add|sub reg, reg, d` (arm64).
func addSubOf(code []Instr, reg string) (d string, sign int, ok bool) {
	if len(code) != 1 || code[0].Op != OpOther {
		return "", 0, false
	}
	mn, ops := instrText(code[0])
	switch mn {
	case "add":
		sign = 1
	case "sub":
		sign = -1
	default:
		return "", 0, false
	}
	switch {
	case len(ops) == 2 && canonReg(ops[0]) == reg:
		return ops[1], sign, true
	case len(ops) == 3 && canonReg(ops[0]) == reg && canonReg(ops[1]) == reg:
		return ops[2], sign, true
	}
	return "", 0, false
}

// cselFixup matches arm64's general case: cmp d, zr; sub t, r, d; add r, r,
// d; csel r, t, r, lt.
func cselFixup(code []Instr, reg string) (string, bool) {
	if len(code) != 4 {
		return "", false
	}
	cm, cops := instrText(code[0])
	sm, sops := instrText(code[1])
	am, aops := instrText(code[2])
	xm, xops := instrText(code[3])
	if cm != "cmp" || sm != "sub" || am != "add" || xm != "csel" ||
		len(cops) != 2 || len(sops) != 3 || len(aops) != 3 || len(xops) != 4 {
		return "", false
	}
	d := canonReg(cops[0])
	t := canonReg(sops[0])
	ok := isZeroReg(cops[1]) && isRegisterToken(cops[0]) &&
		canonReg(sops[1]) == reg && canonReg(sops[2]) == d &&
		canonReg(aops[0]) == reg && canonReg(aops[1]) == reg && canonReg(aops[2]) == d &&
		canonReg(xops[0]) == reg && canonReg(xops[1]) == t && canonReg(xops[2]) == reg && xops[3] == "lt" &&
		t != reg && t != d
	return cops[0], ok
}

// chainState lifts the straight-line run of blocks ending at A: back through
// single predecessors (skipped blocks are not predecessors), from a fresh
// state that a call resets. Pool loads read the pool: a 64-bit magic number
// is one (LoadImmediate through the object pool).
func chainState(fir *FuncIR, pool PoolLookup, a int, skipped map[int]bool) *LiftState {
	chain, seen := []int{a}, map[int]bool{a: true}
	for cur := a; len(chain) < 8; {
		var preds []int
		for _, p := range fir.Blocks[cur].Preds {
			if !skipped[p] {
				preds = append(preds, p)
			}
		}
		if len(preds) != 1 || seen[preds[0]] {
			break
		}
		cur = preds[0]
		seen[cur] = true
		chain = append(chain, cur)
	}
	s := newLiftState(fir.NullReg)
	for i := len(chain) - 1; i >= 0; i-- {
		for _, ins := range fir.Blocks[chain[i]].Instrs {
			switch ins.Op {
			case OpCall:
				s = newLiftState(fir.NullReg)
			case OpLoadPool:
				applyLoadPoolState(s, ins, pool)
			case OpOther:
				ApplyOther(fir, s, ins)
			}
		}
	}
	return s
}

// remainderParts splits a truncating remainder as the lifters spell it: arm64
// MSUB of an SDIV and x64 idiv (`x.remainder(d)`), x64 a constant divisor's
// quotient multiplied back (`(x - ((x ~/ d) * d))`, magicdiv.go).
func remainderParts(v string) (x, d string, ok bool) {
	if open, ok := lastParenGroup(v); ok {
		if x, isRem := strings.CutSuffix(v[:open], ".remainder"); isRem && x != "" {
			return x, v[open+1 : len(v)-1], true
		}
	}
	inner, ok := strings.CutPrefix(v, "(")
	if !ok {
		return "", "", false
	}
	if inner, ok = strings.CutSuffix(inner, ")"); !ok {
		return "", "", false
	}
	for from := 0; ; {
		i := strings.Index(inner[from:], " - ((")
		if i < 0 {
			return "", "", false
		}
		i += from
		x := inner[:i]
		if rest, ok := strings.CutPrefix(inner[i+5:], x+" ~/ "); ok && x != "" && len(rest) > 5 && (len(rest)-5)%2 == 0 {
			d := rest[:(len(rest)-5)/2]
			if rest == d+") * "+d+")" {
				return x, d, true
			}
		}
		from = i + 1
	}
}

// lastParenGroup returns the index of the `(` matching v's final `)`.
func lastParenGroup(v string) (int, bool) {
	if !strings.HasSuffix(v, ")") {
		return 0, false
	}
	depth := 0
	for i := len(v) - 1; i >= 0; i-- {
		switch v[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}
