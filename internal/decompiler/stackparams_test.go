package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/sdk"
)

func TestStackParamsFramedARM64AndX64(t *testing.T) {
	// Framed ARM64 3.3.0 (no register CC): [x29,#24] = arg0, [x29,#16] = arg1.
	fir := &FuncIR{
		Name:                "sub_a_b",
		DartVersion:         "3.3.0",
		FrameReg:            "x29",
		StackReg:            "x15",
		ReturnReg:           "x0",
		FirstFramedParamOff: 16,
		HasFramedParamOff:   true,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
				{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
				{Op: OpOther, Src: "ldr x1, [x29, #24]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ldr x2, [x29, #16]", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "sub x0, x1, x2", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	art := EmitPseudocode(fir, nil, nil)
	if !strings.Contains(art.Source, "dynamic sub_a_b(dynamic arg0, dynamic arg1)") {
		t.Fatalf("missing recovered signature:\n%s", art.Source)
	}
	if !strings.Contains(art.Source, "return arg0 - arg1;") {
		t.Fatalf("expected `return arg0 - arg1;`:\n%s", art.Source)
	}

	// KnownFixedParams=3 with only last parameter [rbp+0x10] read -> arg2 with exact type!
	firX64 := &FuncIR{
		Name:                "onlyThird",
		DartVersion:         "2.12.0",
		FrameReg:            "rbp",
		StackReg:            "rsp",
		ReturnReg:           "rax",
		FirstFramedParamOff: 16,
		HasFramedParamOff:   true,
		KnownFixedParams:    3,
		ParamTypeNames:      []string{"String", "double", "int"},
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "push rbp", DefRegs: []string{"rsp"}},
				{Op: OpOther, Src: "mov rbp, rsp", DefRegs: []string{"rbp"}},
				{Op: OpOther, Src: "mov rax, [rbp+0x10]", DefRegs: []string{"rax"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	artX64 := EmitPseudocode(firX64, nil, nil)
	if !strings.Contains(artX64.Source, "dynamic onlyThird(String arg0, double arg1, int arg2)") {
		t.Fatalf("expected typed 3-param signature:\n%s", artX64.Source)
	}
	if !strings.Contains(artX64.Source, "return arg2;") {
		t.Fatalf("expected `return arg2;`:\n%s", artX64.Source)
	}
}

func TestStackParamsFramelessWithSlowPathFrame(t *testing.T) {
	// Frameless ARM64 closure on 3.9.2: block 0 reads [x15, #8] (arg0) and [x15] (arg1);
	// slow-path block 1 temporarily enters/leaves a stub frame via stp/ldp on x15.
	fir := &FuncIR{
		Name:                      "closureFn",
		DartVersion:               "3.9.2",
		FrameReg:                  "x29",
		StackReg:                  "x15",
		ReturnReg:                 "x0",
		FirstFramedParamOff:       16,
		HasFramedParamOff:         true,
		FirstFramelessParamOff:    0,
		HasFramelessParamOff:      true,
		KnownFixedParams:          2,
		ParamTypeNames:            []string{"int"},
		ParamTypesDroppedImplicit: true,
		Blocks: []Block{
			{
				ID: 0,
				Instrs: []Instr{
					{Op: OpOther, Src: "ldr x1, [x15, #8]", DefRegs: []string{"x1"}},
					{Op: OpOther, Src: "ldr x2, [x15]", DefRegs: []string{"x2"}},
					{Op: OpOther, Src: "add x0, x1, x2", DefRegs: []string{"x0"}},
					{Op: OpOther, Src: "cmp x0, #0"},
					{Op: OpBranch, Src: "b.lt 0x1040", CondKind: "cmp", CondCode: "lt"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				ID: 1,
				Instrs: []Instr{
					{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
					{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
					{Op: OpOther, Src: "ldp x29, x30, [x15], #16", DefRegs: []string{"x29", "x30", "x15"}},
					{Op: OpJump, Src: "b 0x1060"},
				},
				Succs: []Succ{{BlockID: 2}},
			},
			{
				ID:     2,
				IsTerm: true,
				Instrs: []Instr{{Op: OpReturn, Src: "ret"}},
			},
		},
	}
	art := EmitPseudocode(fir, nil, nil)
	if !strings.Contains(art.Source, "dynamic closureFn(dynamic arg0, int arg1)") {
		t.Fatalf("expected `(dynamic arg0, int arg1)` on frameless ARM64 closure:\n%s", art.Source)
	}
	if strings.Contains(art.Source, "stack_sp") || strings.Contains(art.Source, "stack_p8") {
		t.Fatalf("raw stack slot leaked:\n%s", art.Source)
	}
	if !strings.Contains(art.Source, "arg0 + arg1") {
		t.Fatalf("expected `arg0 + arg1`:\n%s", art.Source)
	}
}

func TestStackParamsMixedRegisterAndOverflow(t *testing.T) {
	// 3.9.2 ARM64: arg0 in x1, overflow arg1 at [x29, #16].
	cc, _ := sdk.DartRegisterCallingConvention("3.9.2", sdk.ArchARM64)
	fir := &FuncIR{
		Name:                "mixedArgs",
		DartVersion:         "3.9.2",
		ArgRegs:             cc.GPRNames,
		ArgRegIndices:       []int{0},
		FrameReg:            "x29",
		StackReg:            "x15",
		ReturnReg:           "x0",
		FirstFramedParamOff: 16,
		HasFramedParamOff:   true,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
				{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
				{Op: OpOther, Src: "ldr x2, [x29, #16]", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "add x0, x1, x2", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	art := EmitPseudocode(fir, nil, nil)
	if !strings.Contains(art.Source, "dynamic mixedArgs(dynamic arg0, dynamic arg1)") {
		t.Fatalf("expected `(dynamic arg0, dynamic arg1)`:\n%s", art.Source)
	}
	if !strings.Contains(art.Source, "return arg0 + arg1;") {
		t.Fatalf("expected `return arg0 + arg1;`:\n%s", art.Source)
	}
}

func TestStackParamsReceiverClassSeedingAndGuards(t *testing.T) {
	// Stack-CC instance method: loading [x29, #16] (arg0 = this) seeds ReceiverClassID=42
	// so [x1, #15] resolves to arg0.count!
	fir := &FuncIR{
		Name:                "Counter.getCount",
		DartVersion:         "3.3.0",
		FrameReg:            "x29",
		StackReg:            "x15",
		ReturnReg:           "x0",
		FirstFramedParamOff: 16,
		HasFramedParamOff:   true,
		KnownFixedParams:    1,
		HasImplicitReceiver: true,
		ReceiverClassID:     42,
		FieldNameResolver: func(cid int, off int64) string {
			if cid == 42 && off == 16 {
				return "count"
			}
			return ""
		},
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
				{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
				{Op: OpOther, Src: "ldr x1, [x29, #16]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "ldur x0, [x1, #15]", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	art := EmitPseudocode(fir, nil, nil)
	if !strings.Contains(art.Source, "return arg0.count;") {
		t.Fatalf("expected receiver class seeding `return arg0.count;`:\n%s", art.Source)
	}

	// Guards: HasOptionalParams, IsStub, IsFfiTrampoline, TypeTestingStub, dynamic base indexing must NOT fabricate params.
	for name, mutate := range map[string]func(*FuncIR){
		"optional": func(f *FuncIR) { f.HasOptionalParams = true },
		"stub":     func(f *FuncIR) { f.IsStub = true },
		"ffi":      func(f *FuncIR) { f.IsFfiTrampoline = true },
		"tts":      func(f *FuncIR) { f.Name = "TypeTestingStub_int" },
		"dynIndex": func(f *FuncIR) {
			f.Blocks[0].Instrs = append(f.Blocks[0].Instrs, Instr{Op: OpOther, Src: "add x2, x29, x1, lsl #2", DefRegs: []string{"x2"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := &FuncIR{
				Name:                "guarded",
				DartVersion:         "3.3.0",
				FrameReg:            "x29",
				StackReg:            "x15",
				ReturnReg:           "x0",
				FirstFramedParamOff: 16,
				HasFramedParamOff:   true,
				Blocks: []Block{{
					ID:     0,
					IsTerm: true,
					Instrs: []Instr{
						{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
						{Op: OpOther, Src: "ldr x0, [x29, #16]", DefRegs: []string{"x0"}},
						{Op: OpReturn, Src: "ret"},
					},
				}},
			}
			mutate(g)
			out := EmitPseudocode(g, nil, nil)
			if strings.Contains(out.Source, "arg0") {
				t.Fatalf("%s guard failed, fabricated arg0:\n%s", name, out.Source)
			}
		})
	}
}

func TestStackParamsX64FramelessSingleBlockAndDirtyMovups(t *testing.T) {
	// Single-block x64 frameless getter: `ret` lists `rsp` in DefRegs (x86.DstRegsOfInst),
	// which must NOT cause block 0 to be treated as modifying SP.
	fir := &FuncIR{
		Name:                   "RenderOffstage.get:sizedByParent",
		DartVersion:            "3.3.0",
		FrameReg:               "rbp",
		StackReg:               "rsp",
		ReturnReg:              "rax",
		FirstFramedParamOff:    16,
		HasFramedParamOff:      true,
		FirstFramelessParamOff: 8,
		HasFramelessParamOff:   true,
		KnownFixedParams:       1,
		HasImplicitReceiver:    true,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "mov rax, [rsp+0x8]", DefRegs: []string{"rax"}},
				{Op: OpReturn, Src: "ret", DefRegs: []string{"rsp"}},
			},
		}},
	}
	art := EmitPseudocode(fir, nil, nil)
	if !strings.Contains(art.Source, "(dynamic arg0)") || !strings.Contains(art.Source, "return arg0;") {
		t.Fatalf("expected single-block x64 frameless recovery:\n%s", art.Source)
	}

	// Dirty block using movups [rsp+8] (`stackSave`) after SP adjustment must fail closed.
	dirty := &FuncIR{
		Name:                   "dirtyMovups",
		DartVersion:            "3.3.0",
		FrameReg:               "rbp",
		StackReg:               "rsp",
		ReturnReg:              "rax",
		FirstFramedParamOff:    16,
		HasFramedParamOff:      true,
		FirstFramelessParamOff: 8,
		HasFramelessParamOff:   true,
		Blocks: []Block{
			{
				ID: 0,
				Instrs: []Instr{
					{Op: OpOther, Src: "mov rax, [rsp+0x8]", DefRegs: []string{"rax"}},
					{Op: OpBranch, Src: "je 0x1020", CondKind: "cmp", CondCode: "eq"},
				},
				Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
			},
			{
				ID: 1,
				Instrs: []Instr{
					{Op: OpOther, Src: "sub rsp, 0x10", DefRegs: []string{"rsp"}},
					{Op: OpOther, Src: "movups [rsp+0x8], xmm0"},
					{Op: OpOther, Src: "add rsp, 0x10", DefRegs: []string{"rsp"}},
					{Op: OpReturn, Src: "ret", DefRegs: []string{"rsp"}},
				},
				IsTerm: true,
			},
			{
				ID:     2,
				IsTerm: true,
				Instrs: []Instr{{Op: OpReturn, Src: "ret", DefRegs: []string{"rsp"}}},
			},
		},
	}
	artDirty := EmitPseudocode(dirty, nil, nil)
	if strings.Contains(artDirty.Source, "arg0") {
		t.Fatalf("dirty movups [rsp+0x8] must reject frameless recovery:\n%s", artDirty.Source)
	}
}

func TestStackParamsMutationInvalidatesStaleSlotsAndRegs(t *testing.T) {
	// Saving arg0 to local_m8, then mutating arg0 = arg0 + 1, then reloading
	// both local_m8 and arg0 must NOT alias local_m8 to the mutated arg0 or
	// evaluate arg0 again as (arg0 + 1).
	fir := &FuncIR{
		Name:                "mutateParam",
		DartVersion:         "3.3.0",
		FrameReg:            "x29",
		StackReg:            "x15",
		ReturnReg:           "x0",
		FirstFramedParamOff: 16,
		HasFramedParamOff:   true,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "stp x29, x30, [x15, #-16]!", DefRegs: []string{"x15"}},
				{Op: OpOther, Src: "mov x29, x15", DefRegs: []string{"x29"}},
				{Op: OpOther, Src: "ldr x1, [x29, #16]", DefRegs: []string{"x1"}},
				{Op: OpOther, Src: "stur x1, [x29, #-8]"},
				{Op: OpOther, Src: "add x2, x1, #1", DefRegs: []string{"x2"}},
				{Op: OpOther, Src: "str x2, [x29, #16]"},
				{Op: OpOther, Src: "ldur x3, [x29, #-8]", DefRegs: []string{"x3"}},
				{Op: OpOther, Src: "ldr x4, [x29, #16]", DefRegs: []string{"x4"}},
				{Op: OpOther, Src: "add x0, x3, x4", DefRegs: []string{"x0"}},
				{Op: OpReturn, Src: "ret"},
			},
		}},
	}
	art := EmitPseudocode(fir, nil, nil)
	if !strings.Contains(art.Source, "local_m8 = arg0;") || !strings.Contains(art.Source, "arg0 = arg0 + 1;") {
		t.Fatalf("expected save and mutation statements:\n%s", art.Source)
	}
	if !strings.Contains(art.Source, "return local_m8 + arg0;") {
		t.Fatalf("expected `return local_m8 + arg0;` after mutation invalidation:\n%s", art.Source)
	}
}

func TestStackParamsX64AsyncConstantZeroIndex(t *testing.T) {
	// x64 <= 3.3.0 async/async*/sync* PrologueBuilder emits:
	//   xor eax, eax; movsxd rax, eax; mov rcx, [rbp+4*rax+0x10]
	fir := &FuncIR{
		Name:                "bwAwaitLoop",
		DartVersion:         "3.3.0",
		FrameReg:            "rbp",
		StackReg:            "rsp",
		ReturnReg:           "rax",
		FirstFramedParamOff: 16,
		HasFramedParamOff:   true,
		KnownFixedParams:    1,
		Blocks: []Block{{
			ID:     0,
			IsTerm: true,
			Instrs: []Instr{
				{Op: OpOther, Src: "push rbp", DefRegs: []string{"rsp"}},
				{Op: OpOther, Src: "mov rbp, rsp", DefRegs: []string{"rbp"}},
				{Op: OpOther, Src: "xor eax, eax", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "movsxd rax, eax", DefRegs: []string{"rax"}},
				{Op: OpOther, Src: "mov rcx, [rbp+4*rax+0x10]", DefRegs: []string{"rcx"}},
				{Op: OpOther, Src: "mov rax, rcx", DefRegs: []string{"rax"}},
				{Op: OpReturn, Src: "ret", DefRegs: []string{"rsp"}},
			},
		}},
	}
	art := EmitPseudocode(fir, nil, nil)
	if !strings.Contains(art.Source, "dynamic bwAwaitLoop(dynamic arg0)") || !strings.Contains(art.Source, "return arg0;") {
		t.Fatalf("expected x64 async constant-zero-index recovery:\n%s", art.Source)
	}
}
