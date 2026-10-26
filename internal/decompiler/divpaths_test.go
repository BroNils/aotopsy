package decompiler

import (
	"strings"
	"testing"
)

// Real code: the ground-truth build of `int bwModVar(int a, int b) => a % b;`
// and `int bwDivVar(int a, int b) => a ~/ b;` (Dart 3.9.2, arm64 and x64).
var (
	modVarX64 = []byte{
		0x55, 0x48, 0x89, 0xE5, 0x48, 0x89, 0xF8, 0x48, 0x85, 0xF6, 0x0F, 0x84, 0x38, 0x00, 0x00, 0x00,
		0x48, 0x83, 0xFE, 0xFF, 0x0F, 0x84, 0x42, 0x00, 0x00, 0x00, 0x48, 0x63, 0xD0, 0x48, 0x3B, 0xD0,
		0x75, 0x10, 0x48, 0x63, 0xD6, 0x48, 0x3B, 0xD6, 0x75, 0x08, 0x99, 0xF7, 0xFE, 0x48, 0x63, 0xD2,
		0xEB, 0x05, 0x48, 0x99, 0x48, 0xF7, 0xFE, 0x48, 0x85, 0xD2, 0x0F, 0x8C, 0x20, 0x00, 0x00, 0x00,
		0x48, 0x89, 0xD0, 0x48, 0x89, 0xEC, 0x5D, 0xC3, 0x56, 0x50, 0x49, 0x8B, 0x9E, 0x68, 0x04, 0x00,
		0x00, 0x45, 0x33, 0xD2, 0x41, 0xFF, 0x96, 0x10, 0x02, 0x00, 0x00, 0xCC, 0x33, 0xD2, 0xEB, 0xE0,
		0x48, 0x85, 0xF6, 0x7C, 0x05, 0x48, 0x03, 0xD6, 0xEB, 0xD6, 0x48, 0x2B, 0xD6, 0xEB, 0xD1, 0xCC,
	}
	modVarA64 = []uint32{
		0xA9BF79FD, 0xAA0F03FD, 0xB4000102, 0x9AC20C23, 0x9B028460, 0xEB1F001F, 0x5400014B, 0xAA1D03EF,
		0xA8C179FD, 0xD65F03C0, 0xA9BF09E1, 0xF9423745, 0xD2800004, 0xF9410B5E, 0xD63F03C0, 0xD4200000,
		0xEB1F005F, 0xCB020003, 0x8B020000, 0x9A80B060, 0x17FFFFF3,
	}
	divVarX64 = []byte{
		0x55, 0x48, 0x89, 0xE5, 0x48, 0x89, 0xF8, 0x48, 0x85, 0xF6, 0x0F, 0x84, 0x2C, 0x00, 0x00, 0x00,
		0x48, 0x83, 0xFE, 0xFF, 0x0F, 0x84, 0x36, 0x00, 0x00, 0x00, 0x48, 0x63, 0xD0, 0x48, 0x3B, 0xD0,
		0x75, 0x10, 0x48, 0x63, 0xD6, 0x48, 0x3B, 0xD6, 0x75, 0x08, 0x99, 0xF7, 0xFE, 0x48, 0x63, 0xC0,
		0xEB, 0x05, 0x48, 0x99, 0x48, 0xF7, 0xFE, 0x48, 0x89, 0xEC, 0x5D, 0xC3, 0x56, 0x50, 0x49, 0x8B,
		0x9E, 0x68, 0x04, 0x00, 0x00, 0x45, 0x33, 0xD2, 0x41, 0xFF, 0x96, 0x10, 0x02, 0x00, 0x00, 0xCC,
		0x48, 0xF7, 0xD8, 0xEB, 0xE2, 0xCC, 0xCC, 0xCC,
	}
	divVarA64 = []uint32{
		0xA9BF79FD, 0xAA0F03FD, 0xB40000A2, 0x9AC20C20, 0xAA1D03EF, 0xA8C179FD, 0xD65F03C0, 0xA9BF09E1,
		0xF9423745, 0xD2800004, 0xF9410B5E, 0xD63F03C0, 0xD4200000,
	}
)

var gtFacts = binaryFacts{registerCC: true, thread: true}

// F-013. `a % b` printed the zero check's throw, x64's 32-bit fast path, its
// division by -1 and the Euclidean fix-up as five branches and two join
// variables.
func TestVariableModuloIsPercent(t *testing.T) {
	for _, c := range []struct{ arch, got string }{
		{"x64", emitX64With(t, "3.9.2", 0x2d4f20, gtFacts, modVarX64)},
		{"arm64", emitA64With(t, "3.9.2", 0x2c9020, gtFacts, modVarA64...)},
	} {
		wantIn(t, c.arch+" a % b", c.got, "return arg0 % arg1;")
		for _, junk := range []string{"if (", "phi_", "remainder", "CallToRuntime", "push("} {
			if strings.Contains(c.got, junk) {
				t.Errorf("%s: %q left in:\n%s", c.arch, junk, c.got)
			}
		}
	}
}

// F-013. `a ~/ b`: the same checks around the divide.
func TestVariableDivisionIsTruncatingDivide(t *testing.T) {
	for _, c := range []struct{ arch, got string }{
		{"x64", emitX64With(t, "3.9.2", 0x2d4f90, gtFacts, divVarX64)},
		{"arm64", emitA64With(t, "3.9.2", 0x2c9074, gtFacts, divVarA64...)},
	} {
		wantIn(t, c.arch+" a ~/ b", c.got, "return arg0 ~/ arg1;")
		for _, junk := range []string{"if (", "phi_", "toSigned", "CallToRuntime", "push("} {
			if strings.Contains(c.got, junk) {
				t.Errorf("%s: %q left in:\n%s", c.arch, junk, c.got)
			}
		}
	}
}

// F-013. The constant modulus's magic number is a pool load in the real build
// (`int bwModConst(int a) => a % 10;`, 3.9.2 x64): the fix-up's remainder is
// lifted with the pool, as the walk lifts it.
func TestPoolMagicModuloIsPercent(t *testing.T) {
	facts := binaryFacts{registerCC: true, pool: map[int]string{3416: "7378697629483820647"}}
	got := emitX64With(t, "3.9.2", 0x2d4fe8, facts, []byte{
		0x55, 0x48, 0x89, 0xE5, 0xB9, 0x0A, 0x00, 0x00, 0x00, 0x48, 0x89, 0xF8, 0x49, 0x89, 0xC3, 0x49,
		0x8B, 0x87, 0xCF, 0x6A, 0x00, 0x00, // mov rax, [r15+0x6acf]  pool[3416] = magic(10)
		0x49, 0xF7, 0xEB, 0x48, 0xC1, 0xFA, 0x02, 0x48, 0x89, 0xD0, 0x48, 0xC1, 0xEA, 0x3F, 0x48, 0x03,
		0xD0, 0x4C, 0x89, 0xD8, 0x41, 0xBB, 0x0A, 0x00, 0x00, 0x00, 0x49, 0x0F, 0xAF, 0xD3, 0x48, 0x2B,
		0xC2, 0x0F, 0x8D, 0x03, 0x00, 0x00, 0x00, 0x49, 0x03, 0xC3, 0x48, 0x89, 0xC2, 0x48, 0x89, 0xD0,
		0x48, 0x89, 0xEC, 0x5D, 0xC3, 0xCC,
	})
	wantIn(t, "pool magic % 10", got, "return arg0 % 10;")
}

// F-002. A compressed 2.15 arm64 build had no Thread table, so the throw's
// runtime entry was `THR.f1056` and the zero check stayed as code
// (`push(local_24); push(local_16); dynamicCall(dispatchTarget, [])`).
// Real code: bwModVar, 2.15.0 arm64 ground-truth build (stack-passed
// parameters, `cmp x1, xzr; b.eq` zero check).
func TestCompressedPre218ArmHasThreadNames(t *testing.T) {
	got := emitA64With(t, "2.15.0", 0x2ba370, binaryFacts{thread: true},
		0xA9BF79FD, 0xAA0F03FD, 0xF9400FA2, 0xF9400BA1, 0xEB1F003F, 0x54000100, 0x9AC10C43, 0x9B018860,
		0xEB1F001F, 0x5400014B, 0xAA1D03EF, 0xA8C179FD, 0xD65F03C0, 0xA9BF09E1, 0xF9421345, 0xD2800004,
		0xF9410B5E, 0xD63F03C0, 0xD4200000, 0xEB1F003F, 0xCB010003, 0x8B010000, 0x9A80B060, 0x17FFFFF3,
	)
	wantIn(t, "2.15 arm64 a % b", got, "return local_24 % local_16;")
	for _, junk := range []string{"if (", "push(", "dynamicCall", "THR.f"} {
		if strings.Contains(got, junk) {
			t.Errorf("%q left in:\n%s", junk, got)
		}
	}
}

// A call into the runtime is named by its entry, with its stack arguments
// (the top argc words); the registers saved before a throw are not
// statements.
func TestRuntimeCallIsNamedByEntry(t *testing.T) {
	got := emitA64With(t, "3.9.2", 0x1000, gtFacts,
		0xA9BF79FD, // stp x29, x30, [x15, #-16]!
		0xAA0F03FD, // mov x29, x15
		0xA9BF09E1, // stp x1, x2, [x15, #-16]!   SaveLiveRegisters
		0xF81F8DE2, // str x2, [x15, #-8]!        the argument
		0xF9423345, // ldr x5, [x26, #1120]       ArgumentErrorUnboxedInt64
		0xD2800024, // mov x4, #1
		0xF9410B5E, // ldr x30, [x26, #528]       CallToRuntime
		0xD63F03C0, // blr x30
		0xD4200000, // brk #0
	)
	wantIn(t, "runtime call", got, "ArgumentErrorUnboxedInt64(arg1);")
	if strings.Contains(got, "push(") || strings.Contains(got, "CallToRuntime") {
		t.Errorf("runtime call not named or saved registers printed:\n%s", got)
	}
}

// The throw is only an implied check when the block throws exactly that: a
// different runtime entry behind a zero test stays a branch.
func TestZeroTestIntoOtherThrowIsABranch(t *testing.T) {
	got := emitA64With(t, "3.9.2", 0x1000, gtFacts,
		0xA9BF79FD, // stp x29, x30, [x15, #-16]!
		0xAA0F03FD, // mov x29, x15
		0xB4000082, // cbz x2, throw
		0x9AC20C20, // sdiv x0, x1, x2
		0xA8C179FD, // ldp x29, x30, [x15], #16
		0xD65F03C0, // ret
		0xA9BF09E1, // throw: stp x1, x2, [x15, #-16]!
		0xF9423345, // ldr x5, [x26, #1120]  (not IntegerDivisionByZeroException)
		0xD2800004, // mov x4, #0
		0xF9410B5E, // ldr x30, [x26, #528]  CallToRuntime
		0xD63F03C0, // blr x30
		0xD4200000, // brk #0
	)
	wantIn(t, "other throw", got, "arg1 == 0")
}

// A division-by-zero throw inside a try region is caught: it is control flow
// into the catch, so the check stays (safeDivide: `try { return 10 ~/ b; }
// catch (e) { return -1; }`).
//
// The try region is the throw's return address alone (PcDescriptors mark call
// sites), so the throw block is protected by its call, not by its whole
// extent: before, the catch was an orphan block.
func TestCaughtDivisionByZeroStaysABranch(t *testing.T) {
	const base = 0x1ee3a4
	fir := BuildARM64IR("f", "3.9.2", false, a64(t, base,
		0xA9BF79FD, 0xAA0F03FD, 0xD100E1EF, 0xD2800142, // ...; mov x2, #10
		0xB4000141,                         // cbz x1, throw
		0x9AC10C40,                         // sdiv x0, x2, x1
		0xAA1D03EF, 0xA8C179FD, 0xD65F03C0, // leave; ret
		0xD100E3AF, 0x92800000, // catch: sub x15, x29, #0x38; mov x0, #-1
		0xAA1D03EF, 0xA8C179FD, 0xD65F03C0, // leave; ret
		0xA9BF09E1, 0xF9423745, 0xD2800004, 0xF9410B5E, 0xD63F03C0, // throw: save; x5 = entry; x4 = 0; blr CallToRuntime
		0xD4200000, // brk #0 (the call's return address)
	), gtFacts.cc("3.9.2", true))
	brk := uint64(base + 19*4)
	fir.TryRegions = []TryRegionEntry{{StartVA: brk, EndVA: brk + 4, HandlerVA: base + 9*4, Handler: ExceptionHandlerEntry{HasCatchAll: true}}}
	got := gtFacts.emit(fir)
	wantIn(t, "caught throw", got, "arg0 == 0", "try {", "IntegerDivisionByZeroException()", "catch (e)", "return -1;", "return 10 ~/ arg0;")
	if strings.Contains(got, "orphan") {
		t.Errorf("catch left as an orphan:\n%s", got)
	}
}

// patched returns code with the bytes at off replaced.
func patched(code []byte, off int, b ...byte) []byte {
	out := append([]byte(nil), code...)
	copy(out[off:], b)
	return out
}

// Each piece is matched on its own instructions; change one and that branch
// is a real one again.
func TestDivisionShapesThatAreNotTheIdiom(t *testing.T) {
	// The 64-bit path divides by rcx, not by the register the guard checked.
	got := emitX64With(t, "3.9.2", 0x2d4f90, gtFacts, patched(divVarX64, 0x34, 0x48, 0xF7, 0xF9))
	wantIn(t, "fast path of another divisor", got, "toSigned")
	// The -1 test is on rcx, which nothing divides by.
	got = emitX64With(t, "3.9.2", 0x2d4f90, gtFacts, patched(divVarX64, 0x10, 0x48, 0x83, 0xF9, 0xFF))
	wantIn(t, "-1 test of another register", got, "== -1")
	// The sign fix-up's subtract arm subtracts rcx.
	got = emitX64With(t, "3.9.2", 0x2d4f20, gtFacts, patched(modVarX64, 0x6A, 0x48, 0x2B, 0xD1))
	wantIn(t, "x64 fix-up of another value", got, "if (")
	// arm64 csel picks on gt, not lt.
	words := append([]uint32(nil), modVarA64...)
	words[19] = 0x9A80C060 // csel x0, x3, x0, gt
	got = emitA64With(t, "3.9.2", 0x2c9020, gtFacts, words...)
	if strings.Contains(got, "% arg1") {
		t.Errorf("csel on gt folded to %%:\n%s", got)
	}
}

// x64: a call that does not return ends its block -- the int3 after it is not
// a fall-through into the next block.
func TestX64Int3EndsTheBlock(t *testing.T) {
	insts, err := DecodeX86Range([]byte{
		0x41, 0xFF, 0x96, 0x10, 0x02, 0x00, 0x00, // call [r14+0x210]
		0xCC,             // int3
		0x48, 0x31, 0xC0, // xor rax, rax
		0xC3, // ret
	}, 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	fir := BuildX86IR("f", "3.9.2", true, insts, gtFacts.cc("3.9.2", false))
	if len(fir.Blocks) != 2 || len(fir.Blocks[0].Succs) != 0 || !fir.Blocks[0].IsTerm {
		t.Fatalf("int3 did not end the block: %+v", fir.Blocks)
	}
}
