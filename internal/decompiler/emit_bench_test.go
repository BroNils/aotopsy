package decompiler

import "testing"

func BenchmarkEmitPseudocodeDiamondLoop(b *testing.B) {
	fir := makeARM64FuncIR("benchLoop", []Block{
		{
			ID: 0, StartVA: 0x1000,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "mov x2, #0"},
				{Addr: 0x1004, Op: OpJump, Target: "0x1008", Src: "b 0x1008"},
			},
			Succs: []Succ{{BlockID: 1}},
		},
		{
			ID: 1, StartVA: 0x1008,
			Instrs: []Instr{
				{Addr: 0x1008, Op: OpOther, Src: "cmp x2, x1"},
				{Addr: 0x100c, Op: OpBranch, CondKind: "cmp", CondCode: "ge", Target: "0x1030", Src: "b.ge 0x1030"},
			},
			Succs: []Succ{{BlockID: 5, Cond: "T"}, {BlockID: 2, Cond: "F"}},
		},
		{
			ID: 2, StartVA: 0x1010,
			Instrs: []Instr{
				{Addr: 0x1010, Op: OpOther, Src: "tst x2, #2"},
				{Addr: 0x1014, Op: OpBranch, CondKind: "cmp", CondCode: "eq", Target: "0x1020", Src: "b.eq 0x1020"},
			},
			Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 3, Cond: "F"}},
		},
		{
			ID: 3, StartVA: 0x1018,
			Instrs: []Instr{
				{Addr: 0x1018, Op: OpOther, Src: "add x0, x0, x2"},
				{Addr: 0x101c, Op: OpJump, Target: "0x1024", Src: "b 0x1024"},
			},
			Succs: []Succ{{BlockID: 4}},
		},
		{
			ID: 4, StartVA: 0x1020,
			Instrs: []Instr{
				{Addr: 0x1020, Op: OpOther, Src: "add x2, x2, #2"},
				{Addr: 0x1024, Op: OpJump, Target: "0x1008", Src: "b 0x1008"},
			},
			Succs: []Succ{{BlockID: 1}},
		},
		{
			ID: 5, StartVA: 0x1030, IsTerm: true,
			Instrs: []Instr{
				{Addr: 0x1030, Op: OpReturn, Src: "ret"},
			},
		},
	})
	fir.ArgRegIndices = []int{0, 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = EmitPseudocode(fir, nil, nil)
	}
}
