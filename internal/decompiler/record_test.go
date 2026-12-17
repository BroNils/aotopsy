package decompiler

import (
	"strings"
	"testing"
)

func TestAllocateSmallRecordPositionalAndNamed(t *testing.T) {
	// ARM64 Dart 3.9.2 compressed pointers:
	//   AllocateSmallRecordABI: Result=x0, Shape=x1, V0=x2, V1=x3, V2=x4
	//   shape = (1 << 16) | 2 = 0x10002 -> Smi::RawValue = 0x20004
	shapeNamed2 := int64((1 << 16) | 2)
	shapeNamed3 := int64((2 << 16) | 3)
	recResolver := func(shape int64) (int, []string, bool) {
		switch shape {
		case shapeNamed2:
			return 2, []string{"x", "y"}, true
		case shapeNamed3:
			return 3, []string{"label"}, true
		default:
			return 0, nil, false
		}
	}

	// 1. AllocateRecord2Named -> `(x: 10, y: 20)` and field access `.y` at +19 (untagged 20).
	fir := &FuncIR{
		Name:               "makeNamed2",
		DartVersion:        "3.9.2",
		CompressedPointers: true,
		FrameReg:           "x29",
		StackReg:           "x15",
		ReturnReg:          "x0",
		LinkReg:            "x30",
		RecordFieldNames:   recResolver,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x1, #0x20004", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "mov x2, #10", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "mov x3, #20", DefRegs: []string{"x3"}},
				{Op: OpCall, Src: "bl 0x2000", Target: "0x2000"},
				{Op: OpOther, Src: "ldur w0, [x0, #19]", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	sym := func(va uint64) (string, bool) {
		switch va {
		case 0x2000:
			return "AllocateRecord2Named", true
		case 0x2010:
			return "AllocateRecord3Named", true
		case 0x2020:
			return "AllocateRecord2", true
		default:
			return "", false
		}
	}
	got := EmitPseudocode(fir, sym, nil).Source
	wantIn(t, "named record 2 literal", got, "(x: 10, y: 20)")
	wantIn(t, "named record field read", got, ".y")

	// 2. AllocateRecord3Named with 2 positional + 1 named field -> `(1, 2, label: 3)`.
	fir3 := &FuncIR{
		Name:               "makeNamed3",
		DartVersion:        "3.9.2",
		CompressedPointers: true,
		FrameReg:           "x29",
		StackReg:           "x15",
		ReturnReg:          "x0",
		LinkReg:            "x30",
		RecordFieldNames:   recResolver,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov x1, #0x40006", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "mov x2, #1", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "mov x3, #2", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "mov x4, #3", DefRegs: []string{"x4"}},
				{Op: OpCall, Src: "bl 0x2010", Target: "0x2010"},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	got3 := EmitPseudocode(fir3, sym, nil).Source
	wantIn(t, "named record 3 literal", got3, "return (1, 2, label: 3);")

	// 3. x64 AllocateRecord2 (positional) -> `(7, 9)`.
	//    x64 AllocateSmallRecordABI: Result=rax, Shape=r10, V0=rbx, V1=rdx, V2=rcx
	firX64 := &FuncIR{
		Name:               "makePos2X64",
		DartVersion:        "3.9.2",
		CompressedPointers: true,
		FrameReg:           "rbp",
		StackReg:           "rsp",
		ReturnReg:          "rax",
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov rbx, 0x7", DefRegs: []string{"rbx"}},
				{Op: OpOther, Src: "mov rdx, 0x9", DefRegs: []string{"rdx"}},
				{Op: OpCall, Src: "call 0x2020", Target: "0x2020"},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	gotX64 := EmitPseudocode(firX64, sym, nil).Source
	wantIn(t, "x64 positional record 2", gotX64, "return (7, 9);")
	if strings.Contains(gotX64, "AllocateRecord2") {
		t.Errorf("AllocateRecord2 stub should fold to record literal:\n%s", gotX64)
	}
}
