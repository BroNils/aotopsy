package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/decompiler/ir"
)

func TestBoundsCheckElisionARM64(t *testing.T) {
	const rangeErrVA = 0x9000
	syms := func(va uint64) (string, bool) {
		if va == rangeErrVA {
			return "RangeErrorSharedWithoutFPURegs", true
		}
		return "", false
	}

	t.Run("elides unsigned bounds check to RangeErrorShared", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "bwListGet",
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			ThreadReg:          "x26",
			PoolReg:            "x27",
			NullReg:            "x22",
			FrameReg:           "x29",
			LinkReg:            "x30",
			StackReg:           "x15",
			ReturnReg:          "x0",
			ArgRegs:            []string{"x0", "x1"},
			ArgRegIndices:      []int{0, 1},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "ldr w2, [x0, #0xb]"},
						{Addr: 0x104, Op: OpOther, Src: "asr w2, w2, #1"},
						{Addr: 0x108, Op: OpOther, Src: "cmp x1, x2"},
						{Addr: 0x10c, Op: OpBranch, Src: "b.hs 0x120", CondKind: "cmp", CondCode: "hs", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x110, Op: OpOther, Src: "add x3, x0, x1, lsl #2"},
						{Addr: 0x114, Op: OpOther, Src: "ldr w0, [x3, #0xf]"},
						{Addr: 0x118, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if strings.Contains(art.Source, "RangeError") || strings.Contains(art.Source, "if (") {
			t.Fatalf("expected implicit bounds check to be elided, got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "return arg0[arg1];") {
			t.Fatalf("expected clean indexed return, got:\n%s", art.Source)
		}
	})

	t.Run("elides packed consecutive RangeErrorShared blocks with fallthrough", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "twoGets",
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			ThreadReg:          "x26",
			PoolReg:            "x27",
			NullReg:            "x22",
			FrameReg:           "x29",
			LinkReg:            "x30",
			StackReg:           "x15",
			ReturnReg:          "x0",
			ArgRegs:            []string{"x0", "x1"},
			ArgRegIndices:      []int{0, 1},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp x1, #0x4"},
						{Addr: 0x104, Op: OpBranch, Src: "b.hs 0x130", CondKind: "cmp", CondCode: "hs", Target: "0x130"},
					},
					Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpOther, Src: "cmp x1, #0x8"},
						{Addr: 0x10c, Op: OpBranch, Src: "b.hs 0x134", CondKind: "cmp", CondCode: "hs", Target: "0x134"},
					},
					Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 2, Cond: "F"}},
				},
				{
					ID:    2,
					Preds: []int{1},
					Instrs: []Instr{
						{Addr: 0x110, Op: OpOther, Src: "add x3, x0, x1, lsl #2"},
						{Addr: 0x114, Op: OpOther, Src: "ldr w0, [x3, #0xf]"},
						{Addr: 0x118, Op: OpReturn, Src: "ret"},
					},
				},
				{
					// Packed slow path 1 falls through into slow path 2 (no brk after shared stub).
					ID:    3,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x130, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
					Succs: []Succ{{BlockID: 4, Cond: ""}},
				},
				{
					ID:    4,
					Preds: []int{3, 1},
					Instrs: []Instr{
						{Addr: 0x134, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if strings.Contains(art.Source, "RangeError") || strings.Contains(art.Source, "if (") || strings.Contains(art.Source, "orphan") {
			t.Fatalf("expected both packed bounds checks to be elided with 0 orphans, got:\n%s", art.Source)
		}
	})

	t.Run("elides BranchIfNotSmi plus unsigned check sharing one RangeError block", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "smiAndBound",
			DartVersion:   "2.12.0",
			ThreadReg:     "x26",
			PoolReg:       "x27",
			NullReg:       "x22",
			FrameReg:      "x29",
			LinkReg:       "x30",
			StackReg:      "x15",
			ReturnReg:     "x0",
			ArgRegs:       []string{"x0", "x1"},
			ArgRegIndices: []int{0, 1},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpBranch, Src: "tbnz x1, #0, 0x120", CondKind: "bittest1", CondReg: "x1", CondBit: 0, Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x104, Op: OpOther, Src: "cmp x1, #0x10"},
						{Addr: 0x108, Op: OpBranch, Src: "b.hs 0x120", CondKind: "cmp", CondCode: "hs", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 2, Cond: "F"}},
				},
				{
					ID:    2,
					Preds: []int{1},
					Instrs: []Instr{
						{Addr: 0x10c, Op: OpOther, Src: "mov x0, x1"},
						{Addr: 0x110, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    3,
					Preds: []int{0, 1},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if strings.Contains(art.Source, "RangeError") || strings.Contains(art.Source, "if (") {
			t.Fatalf("expected BranchIfNotSmi + unsigned check sharing RangeError block to be elided, got:\n%s", art.Source)
		}
	})

	t.Run("preserves RangeError inside try region", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "inTry",
			DartVersion:   "3.9.2",
			ThreadReg:     "x26",
			PoolReg:       "x27",
			NullReg:       "x22",
			FrameReg:      "x29",
			LinkReg:       "x30",
			StackReg:      "x15",
			ReturnReg:     "x0",
			ArgRegs:       []string{"x0", "x1"},
			ArgRegIndices: []int{0, 1},
			TryRegions: []TryRegionEntry{
				{TryIndex: 0, StartVA: 0x100, EndVA: 0x124, HandlerVA: 0x130},
			},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp x1, #0x4"},
						{Addr: 0x104, Op: OpBranch, Src: "b.hs 0x120", CondKind: "cmp", CondCode: "hs", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpOther, Src: "mov x0, #0x2"},
						{Addr: 0x10c, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
				},
				{
					ID: 3,
					Instrs: []Instr{
						{Addr: 0x130, Op: OpOther, Src: "mov x0, #0x0"},
						{Addr: 0x134, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, "RangeErrorSharedWithoutFPURegs") {
			t.Fatalf("bounds check inside try MUST NOT be elided, got:\n%s", art.Source)
		}
	})
}

func TestNullCheckElisionARM64AndX64(t *testing.T) {
	const nullErrVA = 0x9100
	const throwVA = 0x9200
	syms := func(va uint64) (string, bool) {
		switch va {
		case nullErrVA:
			return "NullErrorSharedWithoutFPURegs", true
		case throwVA:
			return "StateError._throwNew", true
		}
		return "", false
	}

	t.Run("ARM64 elides CheckNull comparing against NULL_REG", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "derefARM64",
			DartVersion:   "3.9.2",
			ThreadReg:     "x26",
			PoolReg:       "x27",
			NullReg:       "x22",
			FrameReg:      "x29",
			LinkReg:       "x30",
			StackReg:      "x15",
			ReturnReg:     "x0",
			ArgRegs:       []string{"x0"},
			ArgRegIndices: []int{0},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp x0, x22"},
						{Addr: 0x104, Op: OpBranch, Src: "b.eq 0x120", CondKind: "cmp", CondCode: "eq", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpOther, Src: "ldr x0, [x0, #0x7]"},
						{Addr: 0x10c, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "bl 0x9100", Target: "0x9100"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if strings.Contains(art.Source, "NullError") || strings.Contains(art.Source, "if (") {
			t.Fatalf("expected ARM64 CheckNull to be elided, got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "return arg0.f7;") {
			t.Fatalf("expected clean field return, got:\n%s", art.Source)
		}
	})

	t.Run("x64 elides CheckNull comparing against THR.object_null", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "derefX64",
			DartVersion:        "3.12.2",
			CompressedPointers: true,
			ThreadReg:          "r14",
			PoolReg:            "r15",
			FrameReg:           "rbp",
			StackReg:           "rsp",
			ReturnReg:          "rax",
			ArgRegs:            []string{"rdi"},
			ArgRegIndices:      []int{0},
			ThreadFieldNames:   map[int64]string{0x40: "object_null"},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp edi, dword [r14+0x40]"},
						{Addr: 0x104, Op: OpBranch, Src: "je 0x120", CondKind: "cmp", CondCode: "eq", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpOther, Src: "mov rax, [rdi+0x7]"},
						{Addr: 0x10c, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "call 0x9100", Target: "0x9100"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if strings.Contains(art.Source, "NullError") || strings.Contains(art.Source, "if (") {
			t.Fatalf("expected x64 CheckNull to be elided, got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "return arg0.f7;") {
			t.Fatalf("expected clean field return, got:\n%s", art.Source)
		}
	})

	t.Run("preserves user null check calling StateError._throwNew", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "userNullThrow",
			DartVersion:   "3.9.2",
			ThreadReg:     "x26",
			PoolReg:       "x27",
			NullReg:       "x22",
			FrameReg:      "x29",
			LinkReg:       "x30",
			StackReg:      "x15",
			ReturnReg:     "x0",
			ArgRegs:       []string{"x0"},
			ArgRegIndices: []int{0},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp x0, x22"},
						{Addr: 0x104, Op: OpBranch, Src: "b.eq 0x120", CondKind: "cmp", CondCode: "eq", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "bl 0x9200", Target: "0x9200"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, "StateError._throwNew") || !strings.Contains(art.Source, "if (") {
			t.Fatalf("user null throw MUST NOT be elided, got:\n%s", art.Source)
		}
	})
}

func TestInlineAllocDiamondElisionARM64AndX64(t *testing.T) {
	const allocDoubleVA = 0x9300
	syms := func(va uint64) (string, bool) {
		if va == allocDoubleVA {
			return "AllocateDouble", true
		}
		return "", false
	}

	t.Run("ARM64 BoxDouble TryAllocate diamond folds to AllocateDouble", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "boxDoubleARM64",
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			ThreadReg:          "x26",
			PoolReg:            "x27",
			NullReg:            "x22",
			FrameReg:           "x29",
			LinkReg:            "x30",
			StackReg:           "x15",
			ReturnReg:          "x0",
			ArgRegs:            []string{"x1"},
			ArgRegIndices:      []int{0},
			ThreadFieldNames:   map[int64]string{0x50: "top", 0x58: "end"},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "ldr d0, [x1, #0x7]"},
						{Addr: 0x104, Op: OpOther, Src: "ldp x2, x16, [x26, #0x50]"},
						{Addr: 0x108, Op: OpOther, Src: "add x2, x2, #0x10"},
						{Addr: 0x10c, Op: OpOther, Src: "cmp x16, x2"},
						{Addr: 0x110, Op: OpBranch, Src: "b.ls 0x130", CondKind: "cmp", CondCode: "ls", Target: "0x130"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					// Fast path: update THR.top, tag, initialize header
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x114, Op: OpOther, Src: "str x2, [x26, #0x50]"},
						{Addr: 0x118, Op: OpOther, Src: "sub x2, x2, #0xf"},
						{Addr: 0x11c, Op: OpOther, Src: "movz x16, #0xe15c"},
						{Addr: 0x120, Op: OpOther, Src: "stur x16, [x2, #-1]"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					// Slow path: SaveLiveRegisters, call AllocateDouble, mov dst, RestoreLiveRegisters
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x130, Op: OpOther, Src: "str q0, [x15, #-16]!"},
						{Addr: 0x134, Op: OpCall, Src: "bl 0x9300", Target: "0x9300"},
						{Addr: 0x138, Op: OpOther, Src: "mov x2, x0"},
						{Addr: 0x13c, Op: OpOther, Src: "ldr q0, [x15], #16"},
						{Addr: 0x140, Op: OpJump, Src: "b 0x124", Target: "0x124"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					ID:    3,
					Preds: []int{1, 2},
					Instrs: []Instr{
						{Addr: 0x124, Op: OpOther, Src: "str d0, [x2, #0x7]"},
						{Addr: 0x128, Op: OpOther, Src: "mov x0, x2"},
						{Addr: 0x12c, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		for _, forbidden := range []string{"THR.top", "THR.end", "._tag", "if (", "phi_"} {
			if strings.Contains(art.Source, forbidden) {
				t.Fatalf("inline allocation fast path should not contain %q, got:\n%s", forbidden, art.Source)
			}
		}
		if !strings.Contains(art.Source, "return AllocateDouble()..f7 = arg0.f7;") {
			t.Fatalf("expected clean AllocateDouble box sequence, got:\n%s", art.Source)
		}
	})

	t.Run("x64 BoxDouble TryAllocate diamond folds to AllocateDouble", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "boxDoubleX64",
			DartVersion:        "3.12.2",
			CompressedPointers: true,
			ThreadReg:          "r14",
			PoolReg:            "r15",
			FrameReg:           "rbp",
			StackReg:           "rsp",
			ReturnReg:          "rax",
			ArgRegs:            []string{"rsi"},
			ArgRegIndices:      []int{0},
			ThreadFieldNames:   map[int64]string{0x50: "top", 0x58: "end"},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "movsd_xmm xmm0, [rsi+0x7]"},
						{Addr: 0x104, Op: OpOther, Src: "mov rdi, [r14+0x50]"},
						{Addr: 0x108, Op: OpOther, Src: "add rdi, 0x10"},
						{Addr: 0x10c, Op: OpOther, Src: "cmp rdi, [r14+0x58]"},
						{Addr: 0x110, Op: OpBranch, Src: "jae 0x130", CondKind: "cmp", CondCode: "hs", Target: "0x130"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x114, Op: OpOther, Src: "mov [r14+0x50], rdi"},
						{Addr: 0x118, Op: OpOther, Src: "add rdi, -0xf"},
						{Addr: 0x11c, Op: OpOther, Src: "mov dword [rdi-0x1], 0x3e19c"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x130, Op: OpOther, Src: "sub rsp, 0x10"},
						{Addr: 0x134, Op: OpOther, Src: "movups [rsp], xmm0"},
						{Addr: 0x138, Op: OpCall, Src: "call 0x9300", Target: "0x9300"},
						{Addr: 0x13c, Op: OpOther, Src: "mov rdi, rax"},
						{Addr: 0x140, Op: OpOther, Src: "movups xmm0, [rsp]"},
						{Addr: 0x144, Op: OpOther, Src: "add rsp, 0x10"},
						{Addr: 0x148, Op: OpJump, Src: "jmp 0x124", Target: "0x124"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					ID:    3,
					Preds: []int{1, 2},
					Instrs: []Instr{
						{Addr: 0x124, Op: OpOther, Src: "movsd_xmm [rdi+0x7], xmm0"},
						{Addr: 0x128, Op: OpOther, Src: "mov rax, rdi"},
						{Addr: 0x12c, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		for _, forbidden := range []string{"THR.top", "THR.end", "._tag", "if (", "phi_"} {
			if strings.Contains(art.Source, forbidden) {
				t.Fatalf("x64 inline allocation fast path should not contain %q, got:\n%s", forbidden, art.Source)
			}
		}
		if !strings.Contains(art.Source, "return AllocateDouble()..f7 = arg0.f7;") {
			t.Fatalf("expected clean x64 AllocateDouble box sequence, got:\n%s", art.Source)
		}
	})

	t.Run("does not elide fast path with extra user field store", func(t *testing.T) {
		fir := &FuncIR{
			Name:             "notPureAlloc",
			DartVersion:      "3.9.2",
			ThreadReg:        "x26",
			PoolReg:          "x27",
			NullReg:          "x22",
			FrameReg:         "x29",
			LinkReg:          "x30",
			StackReg:         "x15",
			ReturnReg:        "x0",
			ThreadFieldNames: map[int64]string{0x50: "top", 0x58: "end"},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "ldp x2, x16, [x26, #0x50]"},
						{Addr: 0x104, Op: OpOther, Src: "add x2, x2, #0x10"},
						{Addr: 0x108, Op: OpOther, Src: "cmp x16, x2"},
						{Addr: 0x10c, Op: OpBranch, Src: "b.ls 0x130", CondKind: "cmp", CondCode: "ls", Target: "0x130"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x110, Op: OpOther, Src: "str x2, [x26, #0x50]"},
						{Addr: 0x114, Op: OpOther, Src: "sub x2, x2, #0xf"},
						{Addr: 0x118, Op: OpOther, Src: "stur x16, [x2, #-1]"},
						{Addr: 0x11c, Op: OpOther, Src: "str x3, [x2, #0xf]"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x130, Op: OpCall, Src: "bl 0x9300", Target: "0x9300"},
						{Addr: 0x134, Op: OpOther, Src: "mov x2, x0"},
						{Addr: 0x138, Op: OpJump, Src: "b 0x120", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					ID:    3,
					Preds: []int{1, 2},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpOther, Src: "mov x0, x2"},
						{Addr: 0x124, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, ".f15") {
			t.Fatalf("extra field store in fast path MUST NOT be silently dropped, got:\n%s", art.Source)
		}
	})
}

func TestWriteBarrierTriangleElision(t *testing.T) {
	const wbVA = 0x9400
	const userVA = 0x9500
	syms := func(va uint64) (string, bool) {
		switch va {
		case wbVA:
			return "WriteBarrierWrapper_rcx", true
		case userVA:
			return "notifyObserver", true
		}
		return "", false
	}

	t.Run("elides write-barrier triangle even without write_barrier_mask in cond", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "wbTriangle",
			DartVersion:   "3.12.2",
			ThreadReg:     "r14",
			PoolReg:       "r15",
			FrameReg:      "rbp",
			StackReg:      "rsp",
			ReturnReg:     "rax",
			ArgRegs:       []string{"rdi", "rsi"},
			ArgRegIndices: []int{0, 1},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "mov [rdi+0x7], rsi"},
						{Addr: 0x104, Op: OpOther, Src: "test byte [rdi-0x1], r11b"},
						{Addr: 0x108, Op: OpBranch, Src: "je 0x120", CondKind: "cmp", CondCode: "eq", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x10c, Op: OpCall, Src: "call 0x9400", Target: "0x9400"},
						{Addr: 0x110, Op: OpJump, Src: "jmp 0x120", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: ""}},
				},
				{
					ID:    2,
					Preds: []int{0, 1},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpOther, Src: "mov rax, rdi"},
						{Addr: 0x124, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if strings.Contains(art.Source, "WriteBarrier") || strings.Contains(art.Source, "if (") {
			t.Fatalf("expected structural write-barrier triangle to be elided, got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "arg0.f7 = arg1;") {
			t.Fatalf("store guarded by write barrier must remain, got:\n%s", art.Source)
		}
	})

	t.Run("preserves triangle calling user function", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "userTriangle",
			DartVersion:   "3.12.2",
			ThreadReg:     "r14",
			PoolReg:       "r15",
			FrameReg:      "rbp",
			StackReg:      "rsp",
			ReturnReg:     "rax",
			ArgRegs:       []string{"rdi", "rsi"},
			ArgRegIndices: []int{0, 1},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp rdi, rsi"},
						{Addr: 0x104, Op: OpBranch, Src: "je 0x120", CondKind: "cmp", CondCode: "eq", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpCall, Src: "call 0x9500", Target: "0x9500"},
						{Addr: 0x10c, Op: OpJump, Src: "jmp 0x120", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: ""}},
				},
				{
					ID:    2,
					Preds: []int{0, 1},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, "notifyObserver") || !strings.Contains(art.Source, "if (") {
			t.Fatalf("user call triangle MUST NOT be elided, got:\n%s", art.Source)
		}
	})
}

func TestF021ReviewRegressions(t *testing.T) {
	const (
		rangeErrVA = 0x9000
		allocObjVA = 0x9310
		allocDblVA = 0x9320
		userWBVA   = 0x9410
	)
	syms := func(va uint64) (string, bool) {
		switch va {
		case rangeErrVA:
			return "RangeErrorSharedWithoutFPURegs", true
		case allocObjVA:
			return "AllocateObject", true
		case allocDblVA:
			return "AllocateDouble", true
		case userWBVA:
			return "Cache.ensureRemembered", true
		}
		return "", false
	}

	t.Run("preserves PcTryPoints-protected out-of-line RangeError with empty TryRegions", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "pcTryPointRangeErr",
			DartVersion:   "3.9.2",
			ThreadReg:     "x26",
			PoolReg:       "x27",
			NullReg:       "x22",
			FrameReg:      "x29",
			LinkReg:       "x30",
			StackReg:      "x15",
			ReturnReg:     "x0",
			ArgRegs:       []string{"x0", "x1"},
			ArgRegIndices: []int{0, 1},
			// ReturnVA 0x124 sits immediately after trailing `bl` at 0x120.
			PcTryPoints: []PcTryPoint{{ReturnVA: 0x124, TryIndex: 0}},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp x1, #0x4"},
						{Addr: 0x104, Op: OpBranch, Src: "b.hs 0x120", CondKind: "cmp", CondCode: "hs", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, "RangeErrorSharedWithoutFPURegs") {
			t.Fatalf("PcTryPoints-protected RangeError MUST NOT be elided, got:\n%s", art.Source)
		}
	})

	t.Run("rejects inverted polarity bounds check (b.lo taken to RangeError)", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "invertedBounds",
			DartVersion:   "3.9.2",
			ThreadReg:     "x26",
			PoolReg:       "x27",
			NullReg:       "x22",
			FrameReg:      "x29",
			LinkReg:       "x30",
			StackReg:      "x15",
			ReturnReg:     "x0",
			ArgRegs:       []string{"x0", "x1"},
			ArgRegIndices: []int{0, 1},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp x1, #0x4"},
						{Addr: 0x104, Op: OpBranch, Src: "b.lo 0x120", CondKind: "cmp", CondCode: "lo", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, "RangeErrorSharedWithoutFPURegs") {
			t.Fatalf("inverted-polarity b.lo -> RangeError MUST NOT be elided, got:\n%s", art.Source)
		}
	})

	t.Run("does not skip err block reachable from an unmatched predecessor via fallthrough", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "unmatchedPredFallthrough",
			DartVersion:   "3.9.2",
			ThreadReg:     "x26",
			PoolReg:       "x27",
			NullReg:       "x22",
			FrameReg:      "x29",
			LinkReg:       "x30",
			StackReg:      "x15",
			ReturnReg:     "x0",
			ArgRegs:       []string{"x0", "x1"},
			ArgRegIndices: []int{0, 1},
			Blocks: []Block{
				{
					// Unmatched eq branch into E1
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp x0, #0x5"},
						{Addr: 0x104, Op: OpBranch, Src: "b.eq 0x130", CondKind: "cmp", CondCode: "eq", Target: "0x130"},
					},
					Succs: []Succ{{BlockID: 3, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					// Matched hs branch into E2
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpOther, Src: "cmp x1, #0x4"},
						{Addr: 0x10c, Op: OpBranch, Src: "b.hs 0x134", CondKind: "cmp", CondCode: "hs", Target: "0x134"},
					},
					Succs: []Succ{{BlockID: 4, Cond: "T"}, {BlockID: 2, Cond: "F"}},
				},
				{
					ID:    2,
					Preds: []int{1},
					Instrs: []Instr{
						{Addr: 0x110, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID:    3,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x130, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
					Succs: []Succ{{BlockID: 4, Cond: ""}},
				},
				{
					ID:    4,
					Preds: []int{3, 1},
					Instrs: []Instr{
						{Addr: 0x134, Op: OpCall, Src: "bl 0x9000", Target: "0x9000"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		// E2 must NOT be pruned as safeErr because E1 is still live and falls through to E2.
		if strings.Count(art.Source, "RangeErrorSharedWithoutFPURegs") < 2 {
			t.Fatalf("E2 reachable from live unmatched E1 must remain emitted, got:\n%s", art.Source)
		}
	})

	t.Run("rejects inlineAllocDiamond with non-box AllocateObject or unrelated [SP] store or x64 inc [mem]", func(t *testing.T) {
		fir := &FuncIR{
			Name:             "nonBoxAlloc",
			DartVersion:      "3.9.2",
			ThreadReg:        "x26",
			PoolReg:          "x27",
			NullReg:          "x22",
			FrameReg:         "x29",
			LinkReg:          "x30",
			StackReg:         "x15",
			ReturnReg:        "x0",
			ThreadFieldNames: map[int64]string{0x50: "top", 0x58: "end"},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "ldp x2, x16, [x26, #0x50]"},
						{Addr: 0x104, Op: OpOther, Src: "add x2, x2, #0x10"},
						{Addr: 0x108, Op: OpOther, Src: "cmp x16, x2"},
						{Addr: 0x10c, Op: OpBranch, Src: "b.ls 0x130", CondKind: "cmp", CondCode: "ls", Target: "0x130"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x110, Op: OpOther, Src: "str x2, [x26, #0x50]"},
						{Addr: 0x114, Op: OpOther, Src: "sub x2, x2, #0xf"},
						{Addr: 0x118, Op: OpOther, Src: "stur x16, [x2, #-1]"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					ID:    2,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x130, Op: OpCall, Src: "bl 0x9310", Target: "0x9310"},
						{Addr: 0x134, Op: OpOther, Src: "mov x2, x0"},
						{Addr: 0x138, Op: OpJump, Src: "b 0x120", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 3, Cond: ""}},
				},
				{
					ID:    3,
					Preds: []int{1, 2},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpOther, Src: "mov x0, x2"},
						{Addr: 0x124, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, "THR.top") {
			t.Fatalf("non-box AllocateObject diamond MUST NOT be elided, got:\n%s", art.Source)
		}

		// Also verify x64 1-op `inc qword [rdi+0x7]` is treated as a memory store.
		x64Fir := &FuncIR{ThreadReg: "r14"}
		if _, isStore := storeMemOperand(x64Fir, Instr{Op: OpOther, Src: "inc qword [rdi+0x7]"}); !isStore {
			t.Fatalf("expected x64 `inc qword [rdi+0x7]` to be detected as a store")
		}
		if _, isStore := storeMemOperand(x64Fir, Instr{Op: OpOther, Src: "xchg rax, [rdi+0x7]"}); !isStore {
			t.Fatalf("expected x64 `xchg rax, [rdi+0x7]` to be detected as a store")
		}
		if !isBoxAllocStubName("new _Double@0150898") {
			t.Fatalf("expected Dart 2.x private-key box stub `new _Double@0150898` to match")
		}
		if isBoxAllocStubName("new UserClass") {
			t.Fatalf("expected non-box `new UserClass` to be rejected")
		}
		armFir := &FuncIR{ThreadReg: "x26", LinkReg: "x30"}
		if _, isStore := storeMemOperand(armFir, Instr{Op: OpOther, Src: "stnp x0, x1, [x2, #8]"}); !isStore {
			t.Fatalf("expected ARM64 `stnp` to be detected as a store")
		}
	})

	t.Run("preserves user method Cache.ensureRemembered in triangle", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "userEnsureRemembered",
			DartVersion:   "3.12.2",
			ThreadReg:     "r14",
			PoolReg:       "r15",
			FrameReg:      "rbp",
			StackReg:      "rsp",
			ReturnReg:     "rax",
			ArgRegs:       []string{"rdi", "rsi"},
			ArgRegIndices: []int{0, 1},
			Blocks: []Block{
				{
					ID: 0,
					Instrs: []Instr{
						{Addr: 0x100, Op: OpOther, Src: "cmp rdi, rsi"},
						{Addr: 0x104, Op: OpBranch, Src: "je 0x120", CondKind: "cmp", CondCode: "eq", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: "T"}, {BlockID: 1, Cond: "F"}},
				},
				{
					ID:    1,
					Preds: []int{0},
					Instrs: []Instr{
						{Addr: 0x108, Op: OpCall, Src: "call 0x9410", Target: "0x9410"},
						{Addr: 0x10c, Op: OpJump, Src: "jmp 0x120", Target: "0x120"},
					},
					Succs: []Succ{{BlockID: 2, Cond: ""}},
				},
				{
					ID:    2,
					Preds: []int{0, 1},
					Instrs: []Instr{
						{Addr: 0x120, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, "Cache.ensureRemembered") || !strings.Contains(art.Source, "if (") {
			t.Fatalf("qualified user method Cache.ensureRemembered MUST NOT be elided as write barrier, got:\n%s", art.Source)
		}
	})

	t.Run("does not leak RegClass/VMObj on stackPop when setReg drops over-long expr", func(t *testing.T) {
		fir := &FuncIR{StackReg: "x15", FrameReg: "x29", LinkReg: "x30"}
		st := newLiftState("x22")
		st.spillSeq = nil // runFixpoint mode: over-long expr deletes Regs[cr]
		longExpr := strings.Repeat("a", maxForwardedExprLen+10)
		st.Regs["x1"] = ir.RawExpr(longExpr, ir.PrecSelector, ir.ValType{ClassID: 42, VMKind: ir.VMObjArray, IsBool: true})

		applyStackOp(fir, st, Instr{Op: OpOther, Src: "str x1, [x15, #-8]!"})
		st.clobberReg("x1")
		applyStackOp(fir, st, Instr{Op: OpOther, Src: "ldr x1, [x15], #8"})

		if _, ok := st.Regs["x1"]; ok {
			t.Fatalf("expected over-long expr to be dropped in fixpoint mode")
		}
		if st.regClassAt("x1") != 0 || st.vmObjAt("x1") != ir.VMObjNone || st.isBoolReg("x1") {
			t.Fatalf("RegClass/VMObj/BoolRegs must not leak when Regs[x1] was dropped: class=%d vmObj=%v bool=%v",
				st.regClassAt("x1"), st.vmObjAt("x1"), st.isBoolReg("x1"))
		}
	})
}
