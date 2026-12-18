package decompiler

import (
	"testing"

	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
)

// FuzzBuildARM64IR asserts that arbitrary ARM64 instruction streams never panic
// during disassembly, IR lifting, CFG structuring, or Dart pseudocode emission.
func FuzzBuildARM64IR(f *testing.F) {
	// RET (0xd65f03c0), NOP (0xd503201f), MOV X0, #1 + RET
	f.Add([]byte{0xc0, 0x03, 0x5f, 0xd6})
	f.Add([]byte{0x20, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00})
	cc, _ := sdk.DartRegisterCallingConvention("3.9.2", sdk.ArchARM64)
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 4096 {
			payload = payload[:4096]
		}
		insts := disasm.Disassemble(payload, disasm.Options{BaseAddr: 0x1000})
		fir := BuildARM64IR("fuzz_fn", "3.9.2", true, insts, cc)
		if fir == nil {
			return
		}
		fir.MaxSteps = 2000
		_ = EmitPseudocode(fir, nil, nil)
	})
}
