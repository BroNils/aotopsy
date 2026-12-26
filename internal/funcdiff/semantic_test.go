package funcdiff

import (
	"encoding/binary"
	"testing"

	"aotopsy/internal/binfmt"
)

func encodeWords(ws ...uint32) []byte {
	var b []byte
	for _, w := range ws {
		b = binary.LittleEndian.AppendUint32(b, w)
	}
	return b
}

const arm32BXLR = 0xe12fff1e

// The normalizer's soundness rule (SemanticNormalizer doc): unresolved call
// targets and unstable pool objects keep their raw bytes. Two ARM32 functions
// that differ only in which of them they touch must not hash equal.
func TestComputeNormHashARM32KeepsUnresolvedTargetsDistinct(t *testing.T) {
	n := &SemanticNormalizer{Arch: binfmt.ArchARM32, Symbols: map[uint64]string{}, PoolDisplay: map[int]string{
		3: "<ref:12>",
		4: "<ref:99>",
		5: `"same"`,
	}}
	cases := []struct {
		name   string
		f1, f2 []byte
	}{
		{"unnamed BL target", encodeWords(0xeb00003e, arm32BXLR), encodeWords(0xeb0001fe, arm32BXLR)},
		{"external B target", encodeWords(0xe1a00000, 0xea00003e), encodeWords(0xe1a00000, 0xea0001fe)},
		// ldr r0, [r5, #0x13] (pool index 3) vs ldr r0, [r5, #0x17] (index 4).
		{"unstable pool object", encodeWords(0xe5950013, arm32BXLR), encodeWords(0xe5950017, arm32BXLR)},
		// ldr r0, [r5, #0x1b] vs ldr r1, [r5, #0x1b]: same object, different destination.
		{"pool load destination register", encodeWords(0xe595001b, arm32BXLR), encodeWords(0xe595101b, arm32BXLR)},
	}
	for _, tc := range cases {
		if h1, h2 := n.ComputeNormHash(tc.f1, 0x8000), n.ComputeNormHash(tc.f2, 0x8000); h1 == h2 {
			t.Errorf("%s: NormHash collapsed two different functions", tc.name)
		}
	}
}

// LoadWordFromPoolIndex (assembler_arm.cc @3.14.0:1603-1628) splits a pool
// offset that ldr cannot encode into `add rd, pp, #hi; ldr rd, [rd, #lo]`.
// The pair names one pool slot, so renumbering that object across the hi
// boundary must not change the semantic hash.
func TestComputeNormHashARM32FoldsSplitPoolLoad(t *testing.T) {
	// offset = 7 + 4*index: 0x1013 -> index 1027, 0x2013 -> index 2051.
	n := &SemanticNormalizer{Arch: binfmt.ArchARM32, Symbols: map[uint64]string{}, PoolDisplay: map[int]string{
		1027: `"anchor"`,
		2051: `"anchor"`,
	}}
	f1 := encodeWords(0xe2859a01, 0xe5999013, arm32BXLR) // add r9, r5, #0x1000; ldr r9, [r9, #0x13]
	f2 := encodeWords(0xe2859a02, 0xe5999013, arm32BXLR) // add r9, r5, #0x2000; ldr r9, [r9, #0x13]
	if n.ComputeNormHash(f1, 0x8000) != n.ComputeNormHash(f2, 0x8000) {
		t.Fatal("split pool load of the same object hashed differently after pool renumbering")
	}
	n.PoolDisplay[2051] = `"other"`
	if n.ComputeNormHash(f1, 0x8000) == n.ComputeNormHash(f2, 0x8000) {
		t.Fatal("split pool loads of different objects hashed equal")
	}
}
