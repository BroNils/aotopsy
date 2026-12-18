package analysis

import (
	"encoding/binary"
	"reflect"
	"testing"

	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
)

func a64FuncIR(t *testing.T, words ...uint32) *decompiler.FuncIR {
	t.Helper()
	code := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(code[4*i:], w)
	}
	cc, ok := sdk.DartRegisterCallingConvention("3.9.2", true)
	if !ok {
		t.Fatal("no register CC for 3.9.2")
	}
	return decompiler.BuildARM64IR("f", "3.9.2", true, disasm.Disassemble(code, disasm.Options{BaseAddr: 0x1000}), cc)
}

// A function that may use the register calling convention does when its own
// code reads a parameter register among its min(F, registers) before writing
// it; its parameters are then all F of them. One forced onto the stack reads
// [FP+...] instead. Real encodings.
func TestOwnRegisterParams(t *testing.T) {
	fir := a64FuncIR(t,
		0xAA0103E2, // mov x2, x1        reads parameter 0
		0xAA0203E0, // mov x0, x2
		0xD65F03C0, // ret
	)
	if got, ok := ownRegisterParams(fir, 2); !ok || !reflect.DeepEqual(got, []int{0, 1}) {
		t.Errorf("register params = %v, %v; want [0 1], true", got, ok)
	}
	fir = a64FuncIR(t,
		0xF9400BA2, // ldr x2, [x29, #16]   a stack parameter
		0xAA0203E0, // mov x0, x2
		0xD65F03C0, // ret
	)
	if _, ok := ownRegisterParams(fir, 1); ok {
		t.Error("stack-parameter function taken for register CC")
	}
	fir = a64FuncIR(t,
		0xAA0203E0, // mov x0, x2   reads x2 = parameter 1, but F = 1
		0xD65F03C0, // ret
	)
	if _, ok := ownRegisterParams(fir, 1); ok {
		t.Error("a register beyond F taken as a parameter")
	}
}
