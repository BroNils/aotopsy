package decompiler

import (
	"strings"
	"testing"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
)

func TestCoreVMLayoutRecovery(t *testing.T) {
	t.Run("argsDesc_array_and_typeTestABI_typeArgs_indexing", func(t *testing.T) {
		fir := makeARM64FuncIR("TypeTestingStub: _TypeTest", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					// functionTypeArgs (x1) element 0: tagged disp = 24 - 1 = 23 (3.9.2 compressed)
					{Addr: 0x1000, Op: OpOther, Src: "ldur w0, [x1, #23]"},
					// argsDesc (x4) element 1: tagged disp = 16 + 4 - 1 = 19 (3.9.2 compressed)
					{Addr: 0x1004, Op: OpOther, Src: "ldur w2, [x4, #19]"},
					{Addr: 0x1008, Op: OpOther, Src: "add x0, x0, x2"},
					{Addr: 0x100c, Op: OpReturn, Src: "ret"},
				},
			},
		})
		fir.ArgsDescReg = "x4"
		fir.TypeTestABIRegs = sdk.TypeTestRegNames("3.9.2", true)
		art := EmitPseudocode(fir, nil, nil)
		if strings.Contains(art.Source, ".f23") || strings.Contains(art.Source, ".f19") {
			t.Fatalf("expected core VM array/typeArgs indexing instead of raw .fNN, got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "functionTypeArgs[0]") {
			t.Fatalf("expected functionTypeArgs[0], got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, "argsDesc[1]") {
			t.Fatalf("expected argsDesc[1], got:\n%s", art.Source)
		}
	})

	t.Run("growable_list_length_and_data_via_core_table", func(t *testing.T) {
		ct := &snapshot.CIDTable{
			Array:               80,
			GrowableObjectArray: 82,
			TypeArguments:       19,
		}
		coreFields := sdk.CoreVMFieldTable("3.9.2", true, ct)
		fir := makeARM64FuncIR("listLen", []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					// GrowableObjectArray compressed 3.9.2: length @ byte 12 (disp 11), data @ byte 16 (disp 15)
					{Addr: 0x1000, Op: OpOther, Src: "ldur w1, [x0, #11]"},
					{Addr: 0x1004, Op: OpOther, Src: "ldur w2, [x0, #15]"},
					{Addr: 0x1008, Op: OpOther, Src: "add x0, x1, x2"},
					{Addr: 0x100c, Op: OpReturn, Src: "ret"},
				},
			},
		})
		fir.ReceiverClassID = ct.GrowableObjectArray
		fir.FieldNameResolver = func(cid int, off int64) string {
			if m := coreFields[cid]; m != nil {
				return m[off].Name
			}
			return ""
		}
		art := EmitPseudocode(fir, nil, nil)
		if strings.Contains(art.Source, ".f11") || strings.Contains(art.Source, ".f15") {
			t.Fatalf("expected named GrowableObjectArray fields instead of raw .fNN, got:\n%s", art.Source)
		}
		if !strings.Contains(art.Source, ".length") || !strings.Contains(art.Source, ".data") {
			t.Fatalf("expected .length and .data, got:\n%s", art.Source)
		}
	})
}
