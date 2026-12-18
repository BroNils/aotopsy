package decompiler

import (
	"strings"
	"testing"
)

func TestM3LifterCompleteness(t *testing.T) {
	t.Run("x64_add_carry_and_test_across_mov_have_zero_placeholderIf", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "x64Flags",
			EntryVA:            0x1000,
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			FrameReg:           "rbp",
			StackReg:           "rsp",
			PoolReg:            "r15",
			ThreadReg:          "r14",
			ReturnReg:          "rax",
			ArgRegs:            []string{"rdi", "rsi"},
			ArgRegIndices:      []int{0, 1},
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpOther, Src: "add rdi, rsi"},
						{Addr: 0x1003, Op: OpBranch, CondKind: "cmp", CondCode: "lo", Target: "0x1020", Src: "jb 0x1020"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID: 1, StartVA: 0x1005,
					Instrs: []Instr{
						{Addr: 0x1005, Op: OpOther, Src: "test dil, 0x18"},
						{Addr: 0x1009, Op: OpOther, Src: "mov esi, 0x3c"},
						{Addr: 0x100e, Op: OpBranch, CondKind: "cmp", CondCode: "eq", Target: "0x1020", Src: "je 0x1020"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 3, Cond: "F"}},
				},
				{
					ID: 2, StartVA: 0x1020, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x1020, Op: OpOther, Src: "mov rax, 0x2"},
						{Addr: 0x1027, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID: 3, StartVA: 0x1028, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x1028, Op: OpOther, Src: "mov rax, 0x4"},
						{Addr: 0x102f, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, nil, nil)
		if art.Stats.PlaceholderIfs != 0 {
			t.Fatalf("expected 0 placeholderIfs, got %d:\n%s", art.Stats.PlaceholderIfs, art.Source)
		}
		if strings.Contains(art.Source, "/* cond */") {
			t.Fatalf("unexpected /* cond */ placeholder:\n%s", art.Source)
		}
	})

	t.Run("optimized_identical_with_number_check_sets_zf_condition", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "identCheck",
			EntryVA:            0x1000,
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			FrameReg:           "rbp",
			StackReg:           "rsp",
			PoolReg:            "r15",
			ThreadReg:          "r14",
			ReturnReg:          "rax",
			ArgRegs:            []string{"rdi", "rsi"},
			ArgRegIndices:      []int{0, 1},
			CallArgRegs:        []string{"rdi", "rsi"},
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpOther, Src: "push rdi"},
						{Addr: 0x1001, Op: OpOther, Src: "push rsi"},
						{Addr: 0x1002, Op: OpCall, Target: "0x2000", Src: "call 0x2000"},
						{Addr: 0x1007, Op: OpOther, Src: "pop rsi"},
						{Addr: 0x1008, Op: OpOther, Src: "pop rdi"},
						{Addr: 0x1009, Op: OpBranch, CondKind: "cmp", CondCode: "eq", Target: "0x1010", Src: "je 0x1010"},
					},
					Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
				},
				{
					ID: 1, StartVA: 0x1010, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x1010, Op: OpOther, Src: "mov rax, 0x2"},
						{Addr: 0x1017, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID: 2, StartVA: 0x1018, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x1018, Op: OpOther, Src: "mov rax, 0x0"},
						{Addr: 0x101f, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "OptimizedIdenticalWithNumberCheck", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		if art.Stats.PlaceholderIfs != 0 {
			t.Fatalf("expected 0 placeholderIfs, got %d:\n%s", art.Stats.PlaceholderIfs, art.Source)
		}
		if !strings.Contains(art.Source, "identical(arg0, arg1)") {
			t.Fatalf("expected identical(arg0, arg1) condition, got:\n%s", art.Source)
		}
	})

	t.Run("direct_subtype_test_cache_binds_result_reg_and_ffi_exit_resolves_call", func(t *testing.T) {
		fir := &FuncIR{
			Name:                      "stcAndFfi",
			EntryVA:                   0x1000,
			DartVersion:               "3.12.2",
			CompressedPointers:        true,
			FrameReg:                  "rbp",
			StackReg:                  "rsp",
			PoolReg:                   "r15",
			ThreadReg:                 "r14",
			ReturnReg:                 "rax",
			ArgRegs:                   []string{"rdi"},
			ArgRegIndices:             []int{0},
			SubtypeTestCacheReg:       "r9",
			SubtypeTestCacheResultReg: "r8",
			ThreadFieldNames: map[int64]string{
				0x100: "exit_through_ffi",
			},
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpCall, Target: "0x2000", Src: "call 0x2000"},
						{Addr: 0x1005, Op: OpOther, Src: "test r8b, 0x10"},
						{Addr: 0x1009, Op: OpBranch, CondKind: "cmp", CondCode: "ne", Target: "0x1020", Src: "jne 0x1020"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID: 1, StartVA: 0x1010, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x1010, Op: OpOther, Src: "mov [r14+0x100], 0x1"},
						{Addr: 0x1017, Op: OpCall, Target: "rax", Src: "call rax"},
						{Addr: 0x1019, Op: OpOther, Src: "mov [r14+0x100], 0x0"},
						{Addr: 0x1020, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID: 2, StartVA: 0x1020, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x1020, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "Subtype6TestCache", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		if art.Stats.RawRegisterCalls != 0 {
			t.Fatalf("expected 0 RawRegisterCalls for FfiCallInstr, got %d:\n%s", art.Stats.RawRegisterCalls, art.Source)
		}
		if !strings.Contains(art.Source, "ffiCall(") {
			t.Fatalf("expected ffiCall(...) when exit_through_ffi==1, got:\n%s", art.Source)
		}
		if strings.Contains(art.Source, "if (r8") || strings.Contains(art.Source, "if (!r8") {
			t.Fatalf("expected Subtype6TestCache result bound to temp instead of raw r8:\n%s", art.Source)
		}
	})

	t.Run("pool_code_survives_across_basic_block_join", func(t *testing.T) {
		fir := makeARM64FuncIR("crossBlockPoolCode", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpLoadPool, Target: "x8", PoolIndex: 5, Src: "ldr x8, [x27, #40]"},
					{Addr: 0x1004, Op: OpOther, Src: "ldur x9, [x8, #7]"},
					{Addr: 0x1008, Op: OpBranch, CondKind: "eqz", CondReg: "x0", Target: "0x1014", Src: "cbz x0, 0x1014"},
				},
				Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
			},
			{
				ID: 1, StartVA: 0x100c,
				Instrs: []Instr{
					{Addr: 0x100c, Op: OpOther, Src: "add x0, x0, #2"},
					{Addr: 0x1010, Op: OpJump, Target: "0x1014", Src: "b 0x1014"},
				},
				Succs: []Succ{{BlockID: 2}},
			},
			{
				ID: 2, StartVA: 0x1014, IsTerm: true,
				Instrs: []Instr{
					{Addr: 0x1014, Op: OpCall, Target: "x9", Src: "blr x9"},
					{Addr: 0x1018, Op: OpReturn, Src: "ret"},
				},
			},
		})
		fir.PoolCodeAt = func(idx int) (string, bool) {
			if idx == 5 {
				return "CallBootstrapNative", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, nil, nil)
		if art.Stats.RawRegisterCalls != 0 {
			t.Fatalf("expected PoolCode entry to survive join into B2, got RawRegisterCalls=%d:\n%s", art.Stats.RawRegisterCalls, art.Source)
		}
		if !strings.Contains(art.Source, "CallBootstrapNative(") {
			t.Fatalf("expected CallBootstrapNative( across join, got:\n%s", art.Source)
		}
	})
}
