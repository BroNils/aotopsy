package decompiler

import (
	"strings"
	"testing"
)

func TestIndirectCallRecovery_PoolCode_TTS_Closure_THRStub(t *testing.T) {
	t.Run("arm64_tts_assert_assignable", func(t *testing.T) {
		fir := makeARM64FuncIR("ttsCheck", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpLoadPool, Target: "x8", PoolIndex: 10, Src: "ldr x8, [x27, #80]"},
					{Addr: 0x1004, Op: OpOther, Src: "ldur x9, [x8, #7]"},
					{Addr: 0x1008, Op: OpLoadPool, Target: "x3", PoolIndex: 11, Src: "ldr x3, [x27, #88]"},
					{Addr: 0x100c, Op: OpCall, Target: "x9", Src: "blr x9"},
					{Addr: 0x1010, Op: OpCall, Target: "0x2000", Src: "bl 0x2000"},
					{Addr: 0x1014, Op: OpReturn, Src: "ret"},
				},
			},
		})
		fir.SubtypeTestCacheReg = "x3"
		fir.SubtypeTestCacheResultReg = "x7"
		syms := func(va uint64) (string, bool) {
			if va == 0x2000 {
				return "sink", true
			}
			return "", false
		}
		pool := func(idx int) (string, bool) {
			switch idx {
			case 10:
				return "Type: String", true
			case 11:
				return "<SubtypeTestCache>", true
			case 12:
				return `"value"`, true
			}
			return "", false
		}
		art := EmitPseudocode(fir, syms, pool)
		if art.Stats.RawRegisterCalls != 0 {
			t.Fatalf("expected RawRegisterCalls==0, got %d:\n%s", art.Stats.RawRegisterCalls, art.Source)
		}
		if !strings.Contains(art.Source, "(arg0 as String)") {
			t.Fatalf("expected (arg0 as String), got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, `// dst: "value"`) {
			t.Fatalf("expected dst_name comment from pool[stcIdx+1], got:\n%s", art.Source)
		}
	})

	t.Run("x64_tts_assert_assignable", func(t *testing.T) {
		fir := &FuncIR{
			Name:                      "ttsCheckX64",
			EntryVA:                   0x1000,
			DartVersion:               "3.9.2",
			CompressedPointers:        true,
			FrameReg:                  "rbp",
			StackReg:                  "rsp",
			PoolReg:                   "r15",
			ThreadReg:                 "r14",
			ReturnReg:                 "rax",
			ArgRegs:                   []string{"rax", "rdi", "rsi", "rdx"},
			ArgRegIndices:             []int{0},
			SubtypeTestCacheReg:       "r9",
			SubtypeTestCacheResultReg: "r8",
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpLoadPool, Target: "rbx", PoolIndex: 20, Src: "mov rbx, [r15+0xa7]"},
						{Addr: 0x1007, Op: OpLoadPool, Target: "r9", PoolIndex: 21, Src: "mov r9, [r15+0xaf]"},
						{Addr: 0x100e, Op: OpCall, Target: "[rbx+0x7]", Src: "call [rbx+0x7]"},
						{Addr: 0x1011, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		pool := func(idx int) (string, bool) {
			switch idx {
			case 20:
				return "Type: List<int>", true
			case 21:
				return "<SubtypeTestCache>", true
			}
			return "", false
		}
		art := EmitPseudocode(fir, nil, pool)
		if art.Stats.RawRegisterCalls != 0 {
			t.Fatalf("expected RawRegisterCalls==0, got %d:\n%s", art.Stats.RawRegisterCalls, art.Source)
		}
		if !strings.Contains(art.Source, "(arg0 as List<int>)") {
			t.Fatalf("expected (arg0 as List<int>), got:\n%s", art.Source)
		}
	})

	t.Run("arm64_and_x64_pool_code_call", func(t *testing.T) {
		firARM := makeARM64FuncIR("poolCodeARM", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpLoadPool, Target: "x30", PoolIndex: 5, Src: "ldr x30, [x27, #40]"},
					{Addr: 0x1004, Op: OpOther, Src: "ldur x30, [x30, #7]"},
					{Addr: 0x1008, Op: OpCall, Target: "x30", Src: "blr x30"},
					{Addr: 0x100c, Op: OpReturn, Src: "ret"},
				},
			},
		})
		firARM.PoolCodeAt = func(idx int) (string, bool) {
			if idx == 5 {
				return "CallBootstrapNative", true
			}
			return "", false
		}
		artARM := EmitPseudocode(firARM, nil, nil)
		if artARM.Stats.RawRegisterCalls != 0 || !strings.Contains(artARM.Source, "CallBootstrapNative(") {
			t.Fatalf("expected CallBootstrapNative() with RawRegisterCalls==0:\n%s", artARM.Source)
		}

		firX64 := &FuncIR{
			Name:        "poolCodeX64",
			EntryVA:     0x1000,
			DartVersion: "3.9.2",
			FrameReg:    "rbp",
			StackReg:    "rsp",
			PoolReg:     "r15",
			ThreadReg:   "r14",
			ReturnReg:   "rax",
			PoolCodeAt: func(idx int) (string, bool) {
				if idx == 5 {
					return "CallBootstrapNative", true
				}
				return "", false
			},
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpLoadPool, Target: "r11", PoolIndex: 5, Src: "mov r11, [r15+0x2f]"},
						{Addr: 0x1007, Op: OpCall, Target: "[r11+0x7]", Src: "call [r11+0x7]"},
						{Addr: 0x100b, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		artX64 := EmitPseudocode(firX64, nil, nil)
		if artX64.Stats.RawRegisterCalls != 0 || !strings.Contains(artX64.Source, "CallBootstrapNative(") {
			t.Fatalf("expected x64 CallBootstrapNative() with RawRegisterCalls==0:\n%s", artX64.Source)
		}
	})

	t.Run("arm64_and_x64_closure_call", func(t *testing.T) {
		// Dart 3.9.2 compressed: Closure::entry_point_offset() == 32 (disp = 31).
		firARM := makeARM64FuncIR("closureCallARM", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpOther, Src: "ldr x2, [x0, #31]"},
					{Addr: 0x1004, Op: OpCall, Target: "x2", Src: "blr x2"},
					{Addr: 0x1008, Op: OpReturn, Src: "ret"},
				},
			},
		})
		firARM.CompressedPointers = true
		artARM := EmitPseudocode(firARM, nil, nil)
		if artARM.Stats.RawRegisterCalls != 0 || !strings.Contains(artARM.Source, "arg0.call(") {
			t.Fatalf("expected ARM64 arg0.call(...) with RawRegisterCalls==0:\n%s", artARM.Source)
		}

		firX64 := &FuncIR{
			Name:               "closureCallX64",
			EntryVA:            0x1000,
			DartVersion:        "3.9.2",
			CompressedPointers: true,
			FrameReg:           "rbp",
			StackReg:           "rsp",
			PoolReg:            "r15",
			ThreadReg:          "r14",
			ReturnReg:          "rax",
			ArgRegs:            []string{"rax"},
			ArgRegIndices:      []int{0},
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpOther, Src: "mov rcx, [rax+0x1f]"},
						{Addr: 0x1004, Op: OpCall, Target: "rcx", Src: "call rcx"},
						{Addr: 0x1006, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		artX64 := EmitPseudocode(firX64, nil, nil)
		if artX64.Stats.RawRegisterCalls != 0 || !strings.Contains(artX64.Source, "arg0.call(") {
			t.Fatalf("expected x64 arg0.call(...) with RawRegisterCalls==0:\n%s", artX64.Source)
		}
	})

	t.Run("x64_thr_cached_stub_and_suspend_state_await", func(t *testing.T) {
		fir := &FuncIR{
			Name:          "thrStubX64",
			EntryVA:       0x1000,
			DartVersion:   "3.9.2",
			FrameReg:      "rbp",
			StackReg:      "rsp",
			PoolReg:       "r15",
			ThreadReg:     "r14",
			ReturnReg:     "rax",
			ArgRegs:       []string{"rax"},
			ArgRegIndices: []int{0},
			ThreadFieldNames: map[int64]string{
				0x1e8: "enter_safepoint_stub",
				0x6b8: "suspend_state_await_entry_point",
			},
			Blocks: []Block{
				{
					ID: 0, StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpOther, Src: "mov r11, [r14+0x1e8]"},
						{Addr: 0x1007, Op: OpOther, Src: "mov r11, [r11+0x7]"},
						{Addr: 0x100b, Op: OpCall, Target: "r11", Src: "call r11"},
						{Addr: 0x100e, Op: OpCall, Target: "[r14+0x6b8]", Src: "call [r14+0x6b8]"},
						{Addr: 0x1015, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
		art := EmitPseudocode(fir, nil, nil)
		if art.Stats.RawRegisterCalls != 0 {
			t.Fatalf("expected RawRegisterCalls==0, got %d:\n%s", art.Stats.RawRegisterCalls, art.Source)
		}
		if !strings.Contains(art.Source, "enter_safepoint_stub(") {
			t.Fatalf("expected enter_safepoint_stub():\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "await ") {
			t.Fatalf("expected await from suspend_state_await_entry_point:\n%s", art.Source)
		}
	})
}
