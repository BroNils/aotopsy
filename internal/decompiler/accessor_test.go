package decompiler

import "testing"

func TestSingleReceiverFieldOffset(t *testing.T) {
	t.Run("ARM64 register-CC getter", func(t *testing.T) {
		fir := &FuncIR{
			Name:                "User.get:email",
			ArgRegs:             []string{"x1", "x2", "x3"},
			ArgRegIndices:       []int{0},
			HasImplicitReceiver: true,
			ReceiverClassID:     100,
			ReturnReg:           "x0",
			ThreadReg:           "x26",
			PoolReg:             "x27",
			FrameReg:            "x29",
			StackReg:            "x15",
			NullReg:             "x22",
			Blocks: []Block{{
				ID: 0,
				Instrs: []Instr{
					{Addr: 0x1000, Op: OpOther, Src: "ldr x0, [x1, #0x17]", DefRegs: []string{"x0"}},
					{Addr: 0x1004, Op: OpReturn},
				},
			}},
		}
		off, ok := SingleReceiverFieldOffset(fir)
		if !ok || off != 0x18 {
			t.Fatalf("got (%#x, %v), want (0x18, true)", off, ok)
		}
	})

	t.Run("x64 setter with write barrier and header tag read", func(t *testing.T) {
		fir := &FuncIR{
			Name:                "User.set:email",
			ArgRegs:             []string{"rdi", "rsi"},
			ArgRegIndices:       []int{0, 1},
			HasImplicitReceiver: true,
			ReceiverClassID:     100,
			ReturnReg:           "rax",
			ThreadReg:           "r14",
			PoolReg:             "r15",
			FrameReg:            "rbp",
			StackReg:            "rsp",
			NullReg:             "r12",
			Blocks: []Block{{
				ID: 0,
				Instrs: []Instr{
					// Header tag read (disp=-1) must be ignored; receiver field store at disp=0x1f -> offset 0x20.
					{Addr: 0x2000, Op: OpOther, Src: "mov [rdi+0x1f], rsi"},
					{Addr: 0x2004, Op: OpOther, Src: "mov cl, [rdi-0x1]", DefRegs: []string{"rcx"}},
					{Addr: 0x2008, Op: OpReturn},
				},
			}},
		}
		off, ok := SingleReceiverFieldOffset(fir)
		if !ok || off != 0x20 {
			t.Fatalf("got (%#x, %v), want (0x20, true)", off, ok)
		}
	})

	t.Run("rejects chained delegate field access", func(t *testing.T) {
		fir := &FuncIR{
			Name:                "Wrapper.get:innerValue",
			ArgRegs:             []string{"x1"},
			ArgRegIndices:       []int{0},
			HasImplicitReceiver: true,
			ReceiverClassID:     100,
			ReturnReg:           "x0",
			ThreadReg:           "x26",
			PoolReg:             "x27",
			FrameReg:            "x29",
			StackReg:            "x15",
			NullReg:             "x22",
			Blocks: []Block{{
				ID: 0,
				Instrs: []Instr{
					{Addr: 0x3000, Op: OpOther, Src: "ldr x2, [x1, #0x0f]", DefRegs: []string{"x2"}},
					{Addr: 0x3004, Op: OpOther, Src: "ldr x0, [x2, #0x17]", DefRegs: []string{"x0"}},
					{Addr: 0x3008, Op: OpReturn},
				},
			}},
		}
		if off, ok := SingleReceiverFieldOffset(fir); ok {
			t.Fatalf("chained access returned (%#x, true), want false", off)
		}
	})

	t.Run("rejects multiple distinct receiver offsets", func(t *testing.T) {
		fir := &FuncIR{
			Name:                "Pair.get:sum",
			ArgRegs:             []string{"x1"},
			ArgRegIndices:       []int{0},
			HasImplicitReceiver: true,
			ReceiverClassID:     100,
			ReturnReg:           "x0",
			ThreadReg:           "x26",
			PoolReg:             "x27",
			FrameReg:            "x29",
			StackReg:            "x15",
			NullReg:             "x22",
			Blocks: []Block{{
				ID: 0,
				Instrs: []Instr{
					{Addr: 0x4000, Op: OpOther, Src: "ldr x2, [x1, #0x0f]", DefRegs: []string{"x2"}},
					{Addr: 0x4004, Op: OpOther, Src: "ldr x3, [x1, #0x17]", DefRegs: []string{"x3"}},
					{Addr: 0x4008, Op: OpReturn},
				},
			}},
		}
		if off, ok := SingleReceiverFieldOffset(fir); ok {
			t.Fatalf("multi-field getter returned (%#x, true), want false", off)
		}
	})

	t.Run("does not alias ArgRegs[1] with fallback receiver when ArgRegIndices omits 0", func(t *testing.T) {
		fir := &FuncIR{
			Name:                "Node.set:parent",
			ArgRegs:             []string{"rdi", "rsi"},
			HasImplicitReceiver: true,
			ReceiverClassID:     100,
			ReturnReg:           "rax",
			ThreadReg:           "r14",
			PoolReg:             "r15",
			FrameReg:            "rbp",
			StackReg:            "rsp",
			NullReg:             "r12",
			Blocks: []Block{{
				ID: 0,
				Instrs: []Instr{
					// LiveInArgIndices sees rsi (idx 1) as live-in while rdi (idx 0) is only in memory LHS.
					// Accessing [rsi+0x1f] reads a field on arg1 (NOT this), so this must be rejected.
					{Addr: 0x5000, Op: OpOther, Src: "mov rax, [rsi+0x1f]", DefRegs: []string{"rax"}},
					{Addr: 0x5004, Op: OpOther, Src: "mov [rdi+0x17], rax"},
					{Addr: 0x5008, Op: OpReturn},
				},
			}},
		}
		if off, ok := SingleReceiverFieldOffset(fir); ok {
			t.Fatalf("setter reading arg1 field returned (%#x, true), want false", off)
		}
	})

	t.Run("rejects pair load off receiver heap object", func(t *testing.T) {
		fir := &FuncIR{
			Name:                "Pair.get:both",
			ArgRegs:             []string{"x1"},
			ArgRegIndices:       []int{0},
			HasImplicitReceiver: true,
			ReceiverClassID:     100,
			ReturnReg:           "x0",
			ThreadReg:           "x26",
			PoolReg:             "x27",
			FrameReg:            "x29",
			StackReg:            "x15",
			NullReg:             "x22",
			Blocks: []Block{{
				ID: 0,
				Instrs: []Instr{
					{Addr: 0x6000, Op: OpOther, Src: "ldp x0, x2, [x1, #0x0f]", DefRegs: []string{"x0", "x2"}},
					{Addr: 0x6004, Op: OpReturn},
				},
			}},
		}
		if off, ok := SingleReceiverFieldOffset(fir); ok {
			t.Fatalf("receiver LDP returned (%#x, true), want false", off)
		}
	})
}
