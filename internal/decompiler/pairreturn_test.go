package decompiler

import (
	"strings"
	"testing"
)

// Real code: the ground-truth build of
//
//	({int x, int y}) bwRNamed(int a) => (x: a, y: a * 2);
//
// (Dart 3.9.2), which returns its record unboxed: `a` boxed in x0/rax, `a * 2`
// boxed in x1/rdx (arm64 `mov x1, x0; mov x0, x2`, x64 `xchg rax, rdx`).
var (
	rNamed392A64 = []uint32{
		0xA9BF79FD, 0xAA0F03FD, 0xAA0103E2, 0xD37FF843, 0x937F7840, 0xEB80045F, 0x54000060, 0x97FF8E89,
		0xF8007002, 0xAA0003E2, 0x937F7860, 0xEB80047F, 0x54000060, 0x97FF8E83, 0xF8007003, 0xAA0003E1,
		0xAA0203E0, 0xAA1D03EF, 0xA8C179FD, 0xD65F03C0,
	}
	rNamed392X64 = []byte{
		0x55, 0x48, 0x89, 0xE5, 0x48, 0x89, 0xF9, 0x48, 0xD1, 0xE1, 0x48, 0x8D, 0x04, 0x3F, 0x48, 0x89,
		0xFB, 0x48, 0xC1, 0xFB, 0x1E, 0x48, 0x83, 0xC3, 0x01, 0x48, 0x83, 0xFB, 0x02, 0x0F, 0x82, 0x09,
		0x00, 0x00, 0x00, 0xE8, 0x74, 0x1C, 0xFE, 0xFF, 0x48, 0x89, 0x78, 0x07, 0x48, 0x89, 0xC2, 0x48,
		0x8D, 0x04, 0x09, 0x48, 0x89, 0xCB, 0x48, 0xC1, 0xFB, 0x1E, 0x48, 0x83, 0xC3, 0x01, 0x48, 0x83,
		0xFB, 0x02, 0x0F, 0x82, 0x09, 0x00, 0x00, 0x00, 0xE8, 0x4F, 0x1C, 0xFE, 0xFF, 0x48, 0x89, 0x48,
		0x07, 0x48, 0x87, 0xD0, 0x48, 0x89, 0xEC, 0x5D, 0xC3, 0xCC, 0xCC, 0xCC,
	}
)

// F-034. A function that returns its record unboxed returns both fields.
func TestPairReturnReturnsBothFields(t *testing.T) {
	facts := binaryFacts{registerCC: true, compressed: true, returnsPair: true}
	for _, c := range []struct{ arch, got string }{
		{"arm64", emitA64With(t, "3.9.2", 0x2c54d0, facts, rNamed392A64...)},
		{"x64", emitX64With(t, "3.9.2", 0x2d0bf0, facts, rNamed392X64)},
	} {
		line := ""
		for _, l := range strings.Split(c.got, "\n") {
			if strings.Contains(l, "return") {
				line = strings.TrimSpace(l)
			}
		}
		// (a, a * 2), each boxed: the second is the first doubled.
		if !strings.HasPrefix(line, "return (") || countArgs(strings.TrimSuffix(strings.TrimPrefix(line, "return ("), ");")) != 2 {
			t.Errorf("%s: want a two-field record return, got %q in:\n%s", c.arch, line, c.got)
		}
	}
}

// The caller side: after a call that returns a record, the two return
// registers are its fields; the second one is never the value it held before
// the call.
// function is the snapshot's word that 0x1100 is a Dart Function.
var function = map[uint64]CalleeInfo{0x1100: {ParamsUnknown: true}}

func TestPairReturnCallerReadsTheRecordFields(t *testing.T) {
	facts := binaryFacts{symbols: map[uint64]string{0x1100: "bwRPair"}, callees: function}
	// mov x1, #7; bl 0x1100; add x0, x0, x1; ret
	a64 := emitA64With(t, "3.9.2", 0x1000, facts, 0xD28000E1, 0x9400003F, 0x8B010000, 0xD65F03C0)
	wantIn(t, "arm64 caller", a64, "final t1 = bwRPair(", "return t1.$1 + t1.$2;")
	// mov edx, 7; call 0x1100; add rax, rdx; ret
	x64 := emitX64With(t, "3.9.2", 0x1000, facts,
		[]byte{0xBA, 0x07, 0x00, 0x00, 0x00, 0xE8, 0xF6, 0x00, 0x00, 0x00, 0x48, 0x01, 0xD0, 0xC3})
	wantIn(t, "x64 caller", x64, "final t1 = bwRPair(", "return t1.$1 + t1.$2;")
	for _, got := range []string{a64, x64} {
		if strings.Contains(got, "+ 7") {
			t.Errorf("the second return register kept its value from before the call:\n%s", got)
		}
	}
}

// A call that does not return a record leaves no value in the second return
// register; a stub keeps its own ABI, and so may a callee the snapshot does
// not identify (a stub called through the object pool, say): neither is read
// as a record, and the stub's preserved register keeps its value.
func TestPairReturnNeedsADartCallReadingTheRegister(t *testing.T) {
	syms := map[uint64]string{0x1100: "bwHelper"}
	// bl 0x1100; mov x1, #3; add x0, x0, x1; ret: x1 is written before it is read.
	plain := emitA64With(t, "3.9.2", 0x1000, binaryFacts{symbols: syms, callees: function}, 0x94000040, 0xD2800061, 0x8B010000, 0xD65F03C0)
	wantIn(t, "plain call", plain, "return bwHelper() + 3;")
	// mov x1, #7; bl 0x1100; add x0, x0, x1; ret
	words := []uint32{0xD28000E1, 0x9400003F, 0x8B010000, 0xD65F03C0}
	for _, c := range []struct {
		name    string
		version string
		callees map[uint64]CalleeInfo
	}{
		{"stub", "3.9.2", map[uint64]CalleeInfo{0x1100: {Stub: true}}},
		{"unknown callee", "3.9.2", nil},
		{"2.18.0, before unboxed records", "2.18.0", function},
	} {
		got := emitA64With(t, c.version, 0x1000, binaryFacts{symbols: syms, callees: c.callees}, words...)
		if strings.Contains(got, ".$2") {
			t.Errorf("%s: read as a record return:\n%s", c.name, got)
		}
		if c.name != "2.18.0, before unboxed records" {
			wantIn(t, c.name, got, "+ 7")
		}
	}
}

// The whole-binary pass collects exactly the callees a call site reads the
// second register after, and only Dart functions.
func TestPairReturnCallTargets(t *testing.T) {
	insts := a64(t, 0x1000, 0x94000040, 0xAA0103E4, 0x94000080, 0xD2800061, 0x8B010000, 0xD65F03C0)
	fir := BuildARM64IR("f", "3.9.2", true, insts, binaryFacts{}.cc("3.9.2", true))
	got := PairReturnCallTargets(fir, func(uint64) bool { return true })
	if len(got) != 1 || got[0] != 0x1100 {
		t.Fatalf("PairReturnCallTargets = %#x, want [0x1100] (the bl followed by mov x4, x1)", got)
	}
	if got := PairReturnCallTargets(fir, func(va uint64) bool { return va != 0x1100 }); len(got) != 0 {
		t.Fatalf("a target that is not a Function was collected: %#x", got)
	}
}
