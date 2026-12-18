package decompiler

import (
	"strings"
	"testing"
)

func TestOM2TypetrackCallbacksPoolClassReturnClassIndirectAndField(t *testing.T) {
	// Verify PoolClassAt, CalleeInfo.ReturnClassID, IndirectTargetAt, and
	// FieldReceiverClassAt work end-to-end through EmitPseudocode.
	fir := featureFuncIR("typed_flow", []Instr{
		// Pool load at slot 5 carries ClassID 101 via PoolClassAt.
		{Addr: 0x1000, Op: OpLoadPool, Target: "x2", PoolIndex: 5, Src: "ldr x2, [x27, #0x38]"},
		{Addr: 0x1004, Op: OpOther, Src: "ldr x3, [x2, #0xf]"}, // offset 16 on CID 101 -> poolField
		// Direct call to 0x2000 returns ClassID 102 via CalleeInfo.ReturnClassID.
		{Addr: 0x1008, Op: OpCall, Target: "0x2000", Src: "bl 0x2000"},
		{Addr: 0x100c, Op: OpOther, Src: "ldr x4, [x0, #0x17]"}, // offset 24 on CID 102 -> retField
		// Forward both loaded fields as args to the indirect call so they stay live.
		{Addr: 0x100d, Op: OpOther, Src: "mov x1, x3"},
		{Addr: 0x100e, Op: OpOther, Src: "mov x2, x4"},
		// Indirect call at 0x1010 resolved by IndirectTargetAt.
		{Addr: 0x1010, Op: OpCall, Target: "x9", Src: "blr x9"},
		// Untyped register x8 load at 0x1014 resolved by per-PC FieldReceiverClassAt.
		{Addr: 0x1014, Op: OpOther, Src: "ldr x0, [x8, #0x1f]"}, // offset 32 on CID 103 -> pcField
		{Addr: 0x1018, Op: OpReturn, Src: "ret"},
	})
	fir.DartVersion = "3.9.2"
	fir.CallArgRegs = arm64ArgRegs
	fir.PoolClassAt = func(idx int) int {
		if idx == 5 {
			return 101
		}
		return 0
	}
	fir.CalleeAt = func(va uint64) (CalleeInfo, bool) {
		if va == 0x2000 {
			return CalleeInfo{FixedParams: 0, ReturnClassID: 102}, true
		}
		return CalleeInfo{}, false
	}
	fir.IndirectTargetAt = func(pc uint64) (string, bool) {
		if pc == 0x1010 {
			return "Service.fetch", true
		}
		return "", false
	}
	fir.FieldReceiverClassAt = func(pc uint64) int {
		if pc == 0x1014 {
			return 103
		}
		return 0
	}
	fir.FieldNameResolver = func(cid int, off int64) string {
		switch {
		case cid == 101 && off == 16:
			return "poolField"
		case cid == 102 && off == 24:
			return "retField"
		case cid == 103 && off == 32:
			return "pcField"
		}
		return ""
	}
	syms := func(va uint64) (string, bool) {
		if va == 0x2000 {
			return "Factory.make", true
		}
		return "", false
	}
	pool := func(idx int) (string, bool) {
		if idx == 5 {
			return "kConfig", true
		}
		return "", false
	}

	art := EmitPseudocode(fir, syms, pool)
	for _, want := range []string{"kConfig.poolField", "retField", "Service.fetch(", "pcField"} {
		if !strings.Contains(art.Source, want) {
			t.Errorf("missing %q in decompiled output:\n%s", want, art.Source)
		}
	}
	if art.Stats.RawRegisterCalls != 0 {
		t.Errorf("RawRegisterCalls = %d, want 0 (resolved by IndirectTargetAt)", art.Stats.RawRegisterCalls)
	}
}

func TestOM2DispatchCallInvalidatesClobberedLegacyIndexReg(t *testing.T) {
	fir := &FuncIR{
		Name:        "legacy_dispatch",
		DartVersion: "2.12.0",
		LinkReg:     "x30",
		Blocks: []Block{{
			ID: 0,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "sub x0, x0, #0x10", DefRegs: []string{"x0"}},
				// Overwrites x0 before the dispatch load!
				{Addr: 0x1004, Op: OpOther, Src: "ldr x0, [x29, #0x10]", DefRegs: []string{"x0"}},
				{Addr: 0x1008, Op: OpOther, Src: "ldr x30, [x21, x0, lsl #3]", DefRegs: []string{"x30"}},
				{Addr: 0x100c, Op: OpCall, Src: "blr x30", Target: "x30"},
			},
		}},
	}
	annotateDispatchCalls(fir)
	call := fir.Blocks[0].Instrs[3]
	if !call.IsDispatchCall {
		t.Fatal("expected dispatch call to still be recognized")
	}
	if call.DispatchSelector != dispatchSelectorUnknown {
		t.Fatalf("stale selector %d leaked after x0 clobber, want dispatchSelectorUnknown (%d)",
			call.DispatchSelector, dispatchSelectorUnknown)
	}
}

func TestOM2DispatchCallClearsDispatchLoadSeenOnUnrelatedAddSub(t *testing.T) {
	fir := &FuncIR{
		Name:        "legacy_dispatch_unrelated_add",
		DartVersion: "2.12.0",
		LinkReg:     "x30",
		Blocks: []Block{{
			ID: 0,
			Instrs: []Instr{
				{Addr: 0x1000, Op: OpOther, Src: "sub x0, x0, #0x10", DefRegs: []string{"x0"}},
				{Addr: 0x1004, Op: OpOther, Src: "ldr x30, [x21, x0, lsl #3]", DefRegs: []string{"x30"}},
				// Unrelated add between dispatch load and an unrelated blr x9.
				{Addr: 0x1008, Op: OpOther, Src: "add x5, x5, #0x1", DefRegs: []string{"x5"}},
				{Addr: 0x100c, Op: OpCall, Src: "blr x9", Target: "x9"},
			},
		}},
	}
	annotateDispatchCalls(fir)
	call := fir.Blocks[0].Instrs[3]
	if call.IsDispatchCall {
		t.Fatalf("unrelated blr x9 was falsely marked IsDispatchCall after intervening add x5, x5, #1")
	}
}

func TestOM2WriteBarrierElisionPicksNonSlowPathOnInvertedBranch(t *testing.T) {
	// When the taken branch IS the write-barrier slow path (e.g. B.NE slow),
	// structurer must continue on fallID (the normal path), NOT elide normalID.
	fir := newFuncIR("wb_inverted", 0x1000)
	fir.DartVersion = "3.9.2"
	fir.ArgRegs = arm64ArgRegs
	fir.FrameReg = "x29"
	fir.ReturnReg = "x0"
	fir.LinkReg = "x30"
	fir.PoolReg = "x27"
	fir.ThreadReg = "x26"
	fir.NullReg = "x22"
	fir.ThreadStubOffsets = map[int64]string{0x200: "write_barrier_entry_point"}
	fir.addBlock(Block{
		ID: 0, StartVA: 0x1000,
		Instrs: []Instr{
			{Addr: 0x1000, Op: OpOther, Src: "tst x2, x28, lsr #32"},
			{Addr: 0x1004, Op: OpBranch, Src: "b.ne 0x1008", CondKind: "cmp", CondCode: "ne", Target: "0x1008"},
		},
		Succs: []Succ{{BlockID: 1, Cond: "T"}, {BlockID: 2, Cond: "F"}},
	})
	// Block 1 (taken): write-barrier slow path calling THR.write_barrier_entry_point.
	fir.addBlock(Block{
		ID: 1, StartVA: 0x1008,
		Instrs: []Instr{
			{Addr: 0x1008, Op: OpOther, Src: "ldr x30, [x26, #0x200]"},
			{Addr: 0x100c, Op: OpCall, Src: "blr x30", Target: "x30"},
			{Addr: 0x1010, Op: OpJump, Src: "b 0x1014"},
		},
		Succs: []Succ{{BlockID: 2, Cond: ""}},
	})
	// Block 2 (fallthrough): real normal path returning 99.
	fir.addBlock(Block{
		ID: 2, StartVA: 0x1014, IsTerm: true,
		Instrs: []Instr{
			{Addr: 0x1014, Op: OpOther, Src: "movz x0, #0xc6"}, // Smi 99
			{Addr: 0x1018, Op: OpReturn, Src: "ret"},
		},
	})
	fir.ComputePreds()

	art := EmitPseudocode(fir, nil, nil)
	if strings.Contains(art.Source, "write_barrier") {
		t.Fatalf("write-barrier slow path was emitted instead of elided:\n%s", art.Source)
	}
	if !strings.Contains(art.Source, "return 99;") && !strings.Contains(art.Source, "return 198;") {
		t.Fatalf("normal return path was wrongly elided:\n%s", art.Source)
	}
}
