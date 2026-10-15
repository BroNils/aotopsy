package decompiler

import (
	"encoding/binary"
	"testing"

	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
)

// Helpers for regression tests that start from real machine code: the words are
// decoded by the project's own disassemblers and lifted by the real builders, so
// a test pins the behaviour end to end rather than an IR shape typed by hand.

// a64 decodes little-endian ARM64 instruction words placed from base.
func a64(t *testing.T, base uint64, words ...uint32) []disasm.Inst {
	t.Helper()
	code := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(code[4*i:], w)
	}
	insts := disasm.Disassemble(code, disasm.Options{BaseAddr: base})
	if len(insts) != len(words) {
		t.Fatalf("decoded %d of %d ARM64 words", len(insts), len(words))
	}
	return insts
}

// emitA64 lifts and emits ARM64 words as a function at base.
func emitA64(t *testing.T, version string, base uint64, words ...uint32) string {
	t.Helper()
	fir := BuildARM64IR("f", version, false, a64(t, base, words...), sdk.RegisterCallingConvention{})
	return EmitPseudocode(fir, nil, nil).Source
}

// emitX64 lifts and emits x86_64 bytes as a function at base.
func emitX64(t *testing.T, version string, base uint64, code []byte) string {
	t.Helper()
	insts, err := DecodeX86Range(code, base)
	if err != nil {
		t.Fatal(err)
	}
	fir := BuildX86IR("f", version, insts, sdk.RegisterCallingConvention{})
	return EmitPseudocode(fir, nil, nil).Source
}
