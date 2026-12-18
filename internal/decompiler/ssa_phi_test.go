package decompiler

import (
	"reflect"
	"strings"
	"testing"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// CODE_REG and ARGS_DESC_REG are seeded at entry so their reads before any
// reassignment resolve to honest names instead of leaking the raw register.
func TestSeedEntryStateSpecialRegs(t *testing.T) {
	fir := newFuncIR("f", 0)
	fir.ThreadReg, fir.PoolReg, fir.StackReg = sdk.X86ThreadRegStr, sdk.X86PoolRegStr, sdk.X86StackRegStr
	fir.CodeReg, fir.ArgsDescReg = sdk.X86CodeRegStr, sdk.X86ArgsDescStr
	s := seedEntryState(fir, nil)
	if got := ir.Render(s.Regs[canonReg(sdk.X86CodeRegStr)]); got != sdk.SymCode {
		t.Errorf("CODE_REG seed = %q, want %s", got, sdk.SymCode)
	}
	if got := ir.Render(s.Regs[canonReg(sdk.X86ArgsDescStr)]); got != sdk.SymArgsDesc {
		t.Errorf("ARGS_DESC seed = %q, want %s", got, sdk.SymArgsDesc)
	}
}

// A diamond whose arms define x0 differently needs a variable at the join; a
// register the arms leave alone, or one the join does not read, does not.
func TestComputeJoinPhisDiamond(t *testing.T) {
	fir := newFuncIR("diamond", 0x1000)
	fir.ArgRegs = []string{"x1"}
	fir.ReturnReg = "x0"
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, Instrs: []Instr{
		{Op: OpOther, Src: "cmp x1, #10"},
		{Op: OpBranch, Src: "b.gt 0x1010", CondKind: "cmp", CondCode: "gt"},
	}, Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}}})
	fir.addBlock(Block{ID: 1, StartVA: 0x1008, Instrs: []Instr{
		{Op: OpOther, Src: "mov x0, #0"},
		{Op: OpOther, Src: "mov x2, #5"},
	}, Succs: []Succ{{BlockID: 3}}})
	fir.addBlock(Block{ID: 2, StartVA: 0x1010, Instrs: []Instr{
		{Op: OpOther, Src: "mov x0, #4"},
		{Op: OpOther, Src: "mov x2, #6"},
	}, Succs: []Succ{{BlockID: 3}}})
	fir.addBlock(Block{ID: 3, StartVA: 0x1018, Instrs: []Instr{{Op: OpReturn, Src: "ret"}}})
	fir.ComputePreds()
	got := computeJoinPhis(fir, nil, nil, nil)
	if want := map[int][]string{3: {"x0"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("join phis = %v, want %v", got, want)
	}
}

// A value clobbered by a call on one incoming path has no value there: no
// variable is created for it.
func TestComputeJoinPhisSkipsCallClobbered(t *testing.T) {
	fir := newFuncIR("clobber", 0x1000)
	fir.DartVersion = "3.9.2"
	fir.ArgRegs = []string{"x1"}
	fir.ReturnReg = "x0"
	fir.ThreadReg = "x26"
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, Instrs: []Instr{
		{Op: OpOther, Src: "mov x3, #1"},
		{Op: OpBranch, Src: "cbz x1, 0x1010", CondKind: "eqz", CondReg: "x1"},
	}, Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}}})
	fir.addBlock(Block{ID: 1, StartVA: 0x1008, Instrs: []Instr{
		{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
	}, Succs: []Succ{{BlockID: 2}}})
	fir.addBlock(Block{ID: 2, StartVA: 0x1010, Instrs: []Instr{
		{Op: OpOther, Src: "mov x0, x3"},
		{Op: OpReturn, Src: "ret"},
	}})
	fir.ComputePreds()
	if got := computeJoinPhis(fir, nil, nil, nil); len(got[2]) != 0 {
		t.Fatalf("call-clobbered x3 got a join variable: %v", got)
	}
}

// A stack-overflow slow path preserves every register: the value live across
// a loop's interrupt check joins only with itself there.
func TestComputeJoinPhisSlowPathPreservesRegisters(t *testing.T) {
	fir := newFuncIR("check", 0x1000)
	fir.DartVersion = "3.9.2"
	fir.ArgRegs = []string{"x1"}
	fir.ReturnReg = "x0"
	fir.ThreadReg = "x26"
	fir.addBlock(Block{ID: 0, StartVA: 0x1000, Instrs: []Instr{
		{Op: OpOther, Src: "mov x0, #3"},
		{Op: OpBranch, Src: "b.ls 0x1010", CondKind: "cmp", CondCode: "ls"},
	}, Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}}})
	fir.addBlock(Block{ID: 1, StartVA: 0x1008, Instrs: []Instr{{Op: OpReturn, Src: "ret"}}})
	fir.addBlock(Block{ID: 2, StartVA: 0x1010, Instrs: []Instr{
		{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
	}, Succs: []Succ{{BlockID: 1}}})
	fir.ComputePreds()
	if got := computeJoinPhis(fir, nil, nil, nil); len(got[1]) != 1 {
		t.Fatalf("ordinary call: join phis = %v, want x0 at block 1", got)
	}
	if got := computeJoinPhis(fir, func(b int) bool { return b == 2 }, nil, nil); len(got) != 0 {
		t.Fatalf("slow-path call took for a definition: %v", got)
	}
}

// The moves into a join are one parallel assignment: ordered so nothing is
// overwritten while still read, and a swap goes through one temporary.
func TestEdgeMovesAreParallel(t *testing.T) {
	phiX1 := ir.PhiVar("phi_b4_x1", ir.ValType{})
	phiX2 := ir.PhiVar("phi_b4_x2", ir.ValType{})
	phiX3 := ir.PhiVar("phi_b4_x3", ir.ValType{})
	phiX10 := ir.PhiVar("phi_b4_x10", ir.ValType{})
	cases := []struct {
		regs map[string]ir.Expr
		want string
	}{
		// a, b = b, a + b; i = i + 1
		{map[string]ir.Expr{
			"x1": phiX2,
			"x2": &ir.Binary{Op: ir.BinAdd, L: phiX1, R: phiX2},
			"x3": &ir.Binary{Op: ir.BinAdd, L: phiX3, R: ir.IntConst(1)},
		},
			"phi_b4_x3 = phi_b4_x3 + 1;\nfinal _t1 = phi_b4_x1;\nphi_b4_x1 = phi_b4_x2;\nphi_b4_x2 = _t1 + phi_b4_x2;"},
		// x1 reads x2's old value: x1 first, no temporary.
		{map[string]ir.Expr{
			"x1": &ir.Binary{Op: ir.BinMul, L: phiX2, R: ir.IntConst(2)},
			"x2": ir.IntConst(0),
			"x3": phiX3,
		},
			"phi_b4_x1 = phi_b4_x2 * 2;\nphi_b4_x2 = 0;"},
		// A name that merely shares a prefix with a target is not a read of it.
		{map[string]ir.Expr{
			"x1": ir.IntConst(1),
			"x2": phiX10,
			"x3": phiX3,
		},
			"phi_b4_x1 = 1;\nphi_b4_x2 = phi_b4_x10;"},
	}
	for _, c := range cases {
		seq := 0
		st := newLiftState("")
		for k, v := range c.regs {
			st.Regs[k] = v
		}
		e := &emitter{
			state:    st,
			joinPhis: map[int][]string{4: {"x1", "x2", "x3"}},
			phiUsed:  map[string]bool{},
			spillSeq: &seq,
		}
		e.emitEdgeMoves(4, 0)
		if got := strings.Join(e.lines, "\n"); got != c.want {
			t.Errorf("edge moves:\n%s\nwant:\n%s", got, c.want)
		}
	}
}
