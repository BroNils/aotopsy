package decompiler

import (
	"strings"
	"testing"
)

func TestX64SuspendResumeEpilogueAndAsyncReturnTailJump(t *testing.T) {
	t.Run("x64_await_5byte_epilogue_rewires_continuation_without_orphan", func(t *testing.T) {
		fir := &FuncIR{
			Name:               "asyncFetch",
			EntryVA:            0x1000,
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			FrameReg:           "rbp",
			StackReg:           "rsp",
			PoolReg:            "r15",
			ThreadReg:          "r14",
			ReturnReg:          "rax",
			ArgRegs:            []string{"rax", "rdi", "rsi", "rdx"},
			ArgRegIndices:      []int{0},
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpCall, Target: "0x2000", Src: "call 0x2000"},
						{Addr: 0x1005, Op: OpCall, Target: "0x2100", Src: "call 0x2100"},
						// 5-byte SuspendStubABI::kResumePcDistance epilogue:
						// mov rsp, rbp (3B) + pop rbp (1B) + ret (1B)
						{Addr: 0x100a, Op: OpOther, Src: "mov rsp, rbp"},
						{Addr: 0x100d, Op: OpOther, Src: "pop rbp"},
						{Addr: 0x100e, Op: OpReturn, Src: "ret"},
					},
				},
				{
					ID: 1, StartVA: 0x100f, IsTerm: true,
					Instrs: []Instr{
						{Addr: 0x100f, Op: OpOther, Src: "add rax, 0x2"},
						{Addr: 0x1013, Op: OpJump, Target: "0x2200", Src: "jmp 0x2200"},
					},
				},
			},
		}
		syms := func(va uint64) (string, bool) {
			switch va {
			case 0x2000:
				return "InitAsync", true
			case 0x2100:
				return "Await", true
			case 0x2200:
				return "ReturnAsyncNotFuture", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		if art.Stats.OrphanBlocks != 0 {
			t.Fatalf("expected 0 orphan blocks after rewiring x64 suspend epilogue, got %d:\n%s", art.Stats.OrphanBlocks, art.Source)
		}
		if !strings.Contains(art.Source, ") async {") {
			t.Fatalf("expected async modifier:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "await ") {
			t.Fatalf("expected await statement:\n%s", art.Source)
		}
		if strings.Contains(art.Source, "ReturnAsyncNotFuture") {
			t.Fatalf("expected ReturnAsyncNotFuture tail-jump folded into Dart return, got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "return t") {
			t.Fatalf("expected return of post-await expression, got:\n%s", art.Source)
		}
	})

	t.Run("sync_star_init_suspend_and_return_tail_jump", func(t *testing.T) {
		fir := makeARM64FuncIR("genSync", []Block{
			{
				ID: 0, StartVA: 0x1000, IsTerm: true,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpCall, Target: "0x2000", Src: "bl 0x2000"},
					{Addr: 0x1004, Op: OpCall, Target: "0x2100", Src: "bl 0x2100"},
					{Addr: 0x1008, Op: OpCall, Target: "0x2200", Src: "bl 0x2200"},
					{Addr: 0x100c, Op: OpJump, Target: "0x2300", Src: "b 0x2300"},
				},
			},
		})
		fir.SuspendModifierKnown = true
		fir.IsSyncStar = true
		syms := func(va uint64) (string, bool) {
			switch va {
			case 0x2000:
				return "InitSyncStarStub", true
			case 0x2100:
				return "SuspendSyncStarAtStartStub", true
			case 0x2200:
				return "SuspendSyncStarAtYieldStub", true
			case 0x2300:
				return "ReturnAsyncStarStub", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, nil)
		if !strings.Contains(art.Source, ") sync* {") {
			t.Fatalf("expected sync* modifier:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "InitSyncStarStub(") || !strings.Contains(art.Source, "SuspendSyncStarAtYieldStub(") {
			t.Fatalf("expected preserved sync* stub calls:\n%s", art.Source)
		}
		if strings.Contains(art.Source, "ReturnAsyncStarStub") || !strings.Contains(art.Source, "return;") {
			t.Fatalf("expected clean void return; for generator return tail-jump:\n%s", art.Source)
		}
	})
}
