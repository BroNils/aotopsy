package decompiler

import (
	"fmt"
	"strings"
	"testing"
)

func TestEmitPseudocodeAlsoNames(t *testing.T) {
	baseIR := func(also []string) *FuncIR {
		return &FuncIR{
			Name:           "bwCastLen",
			EntryVA:        0x1000,
			ThreadReg:      "x26",
			PoolReg:        "x27",
			NullReg:        "x22",
			FrameReg:       "x29",
			LinkReg:        "x30",
			StackReg:       "x15",
			ReturnReg:      "x0",
			ArgRegs:        []string{"x0"},
			ArgRegIndices:  []int{0},
			ParamTypeNames: []string{"String"},
			AlsoNames:      also,
			Blocks: []Block{
				{
					ID:      0,
					StartVA: 0x1000,
					Instrs: []Instr{
						{Addr: 0x1000, Op: OpOther, Src: "stur x0, [x29, #-8]"},
						{Addr: 0x1004, Op: OpReturn, Src: "ret"},
					},
				},
			},
		}
	}

	t.Run("small alias list coexists with localTypeInference, VerifyCFG, and ValidateSource", func(t *testing.T) {
		fir := baseIR([]string{"bwNBang", "otherFn"})
		art := EmitPseudocode(fir, nil, nil)
		lines := strings.Split(art.Source, "\n")
		if len(lines) < 3 || lines[0] != "// also: bwNBang, otherFn" || !strings.HasPrefix(lines[1], "dynamic bwCastLen(") {
			t.Fatalf("expected // also: header directly above signature, got:\n%s", art.Source)
		}
		if strings.TrimSpace(lines[2]) != "// local types: local_m8: String" {
			t.Fatalf("expected // local types: inside body after signature brace, got:\n%s", art.Source)
		}
		if v := VerifyCFG(fir, art); v.MismatchedBranches != 0 || v.MismatchedReturns != 0 {
			t.Fatalf("VerifyCFG failed with AlsoNames: %s", v.Summary())
		}
		if errs := ValidateSource(art.Source); len(errs) > 0 {
			t.Fatalf("ValidateSource failed with AlsoNames: %v\n%s", errs, art.Source)
		}
	})

	t.Run("large alias list is capped with (+N more)", func(t *testing.T) {
		many := make([]string, 15)
		for i := range many {
			many[i] = fmt.Sprintf("fn_%02d", i)
		}
		art := EmitPseudocode(baseIR(many), nil, nil)
		lines := strings.Split(art.Source, "\n")
		if len(lines) < 2 || !strings.HasPrefix(lines[0], "// also: fn_00, ") || !strings.HasSuffix(lines[0], "(+3 more)") {
			t.Fatalf("expected capped // also: header, got:\n%s", art.Source)
		}
	})

	t.Run("splitFuncBody preserves // also: header for pre-2.18 continuation inlining", func(t *testing.T) {
		src := "// also: otherAsync\ndynamic f() async {\n  return new _Future();\n}"
		hdr, body, _, ok := splitFuncBody(src)
		if !ok || len(hdr) != 2 || hdr[0] != "// also: otherAsync" || len(body) != 1 {
			t.Fatalf("splitFuncBody failed with // also: header: ok=%v hdr=%q body=%q", ok, hdr, body)
		}
	})
}
