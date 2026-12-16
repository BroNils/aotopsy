package decompiler

import (
	"strings"
	"testing"
)

func TestStaticFieldResolutionLoadStoreSharedAndLargeOffset(t *testing.T) {
	fir := &FuncIR{
		Name:            "staticFieldTest",
		EntryVA:         0x1000,
		FrameReg:        "x29",
		ReturnReg:       "x0",
		ArgRegs:         []string{"x1"},
		ArgRegIndices:   []int{0},
		ThreadReg:       "x26",
		PoolReg:         "x27",
		StackReg:        "x15",
		NullReg:         "x22",
		DartVersion:     "3.13.0",
		ReceiverClassID: 42,
		// FieldNameResolver intentionally returns a trap name for offset 7993
		// (= 7992 + 1) to verify unresolved THR.field_table_values slots NEVER
		// fall through to instance field naming (dartFieldResolver).
		FieldNameResolver: func(classID int, byteOffset int64) string {
			if byteOffset == 7993 {
				return "wrongInstanceField"
			}
			return ""
		},
		ThreadFieldNames: map[int64]string{
			0x78: "field_table_values",
			0x80: "shared_field_table_values",
		},
		StaticFieldResolver: func(fieldID int, shared bool) string {
			if shared {
				switch fieldID {
				case 3:
					return "SharedBox.token"
				case 512: // 4096 = 1 << 12 (page-aligned AddImmediate + stlr/ldar)
					return "SharedBox.aligned"
				}
				return ""
			}
			switch fieldID {
			case 0:
				return "global.slotZero"
			case 1:
				return "global.x29"
			case 572:
				return "global.bwTable"
			case 4100: // offset 32800 = (8 << 12) + 32 (real arm64asm PrepareLargeOffset)
				return "BigTable.entries"
			}
			return ""
		},
		Blocks: []Block{
			{
				ID: 0, StartVA: 0x1000,
				Instrs: []Instr{
					// Direct load of global.bwTable (slot 572 -> offset 4576 = 0x11e0)
					{Addr: 0x1000, Op: OpOther, Src: "ldr x2, [x26, #0x78]"},
					{Addr: 0x1004, Op: OpOther, Src: "ldr x3, [x2, #0x11e0]"},
					// Two consecutive writes to global.slotZero must BOTH survive DSE!
					{Addr: 0x1008, Op: OpOther, Src: "str x3, [x2]"},
					{Addr: 0x100c, Op: OpOther, Src: "str x1, [x2]"},
					// Top-level static named `x29` must NOT be rewritten to framePointer!
					{Addr: 0x1010, Op: OpOther, Src: "str x1, [x2, #0x8]"},
					// Real arm64asm large-offset form: ADD X17, X2, #0x8, LSL #12 + STR
					{Addr: 0x1014, Op: OpOther, Src: "add x17, x2, #0x8, lsl #12"},
					{Addr: 0x1018, Op: OpOther, Src: "str x1, [x17, #0x20]"},
					// Indexed form: MOV X6, #0x11e0; LDR X7, [X2, X6]
					{Addr: 0x101c, Op: OpOther, Src: "mov x6, #0x11e0"},
					{Addr: 0x1020, Op: OpOther, Src: "ldr x7, [x2, x6]"},
					// ARM64 shared static field load/store (3.10.7+ LoadAcquire/StoreRelease):
					// ldar + stlr through AddImmediate (offset 24 = 0x18 and 1<<12 = 4096)
					{Addr: 0x1024, Op: OpOther, Src: "ldr x5, [x26, #0x80]"},
					{Addr: 0x1028, Op: OpOther, Src: "add x16, x5, #0x18"},
					{Addr: 0x102c, Op: OpOther, Src: "stlr x7, [x16]"},
					{Addr: 0x1030, Op: OpOther, Src: "add x16, x5, #0x1, lsl #12"},
					{Addr: 0x1034, Op: OpOther, Src: "ldar x8, [x16]"},
					{Addr: 0x1038, Op: OpOther, Src: "stlr x8, [x16]"},
					// Unresolved slot 999 -> MUST stay THR.field_table_values.f7992, NOT wrongInstanceField!
					{Addr: 0x103c, Op: OpOther, Src: "ldr x0, [x2, #0x1f38]"},
					{Addr: 0x1040, Op: OpReturn, Src: "ret x30"},
				},
			},
		},
	}

	art := EmitPseudocode(fir, nil, nil)
	src := art.Source
	for _, want := range []string{
		"global.slotZero = global.bwTable;",
		"global.slotZero = arg0;",
		"global.x29 = arg0;",
		"BigTable.entries = arg0;",
		"SharedBox.token = global.bwTable;",
		"SharedBox.aligned = SharedBox.aligned;",
		"return THR.field_table_values.f7992;",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in:\n%s", want, src)
		}
	}
	for _, forbid := range []string{"wrongInstanceField", "framePointer"} {
		if strings.Contains(src, forbid) {
			t.Errorf("unexpected %q in:\n%s", forbid, src)
		}
	}
	if vs := ValidateSource(src); len(vs) > 0 {
		t.Errorf("ValidateSource violations: %v\n%s", vs, src)
	}
}
