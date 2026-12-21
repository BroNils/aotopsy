//go:build semoracle

package semoracle

import (
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/samplecorpus"
	"aotopsy/internal/sdk"
)

// shiftValues and shiftCounts include the counts where a hardware-masked shift
// and an unmasked Dart shift disagree: >= 64 and negative.
var (
	shiftValues = []int64{-12345, 0x123456789ABCDEF, math.MinInt64}
	shiftCounts = []int64{0, 1, 31, 63, 64, 65, 127, 128, 200, -1, -63, -64, -65, math.MinInt64, math.MaxInt64}
)

func wordsToBytes(words ...uint32) []byte {
	out := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(out[4*i:], w)
	}
	return out
}

func decompileARM64(t *testing.T, name string, baseVA uint64, compressed bool, code []byte) string {
	t.Helper()
	insts := disasm.Disassemble(code, disasm.Options{BaseAddr: baseVA})
	cc, _ := sdk.DartRegisterCallingConvention("3.12.2", true)
	fir := decompiler.BuildARM64IR(name, "3.12.2", compressed, insts, cc)
	art := decompiler.EmitPseudocode(fir, nil, nil)
	return art.Source
}

func decompileX64(t *testing.T, name string, baseVA uint64, compressed bool, code []byte) string {
	t.Helper()
	insts, err := decompiler.DecodeX86Range(code, baseVA)
	if err != nil {
		t.Fatalf("DecodeX86Range: %v", err)
	}
	cc, _ := sdk.DartRegisterCallingConvention("3.12.2", false)
	fir := decompiler.BuildX86IR(name, "3.12.2", compressed, insts, cc)
	art := decompiler.EmitPseudocode(fir, nil, nil)
	return art.Source
}

// TestSemanticOracleARM64Patterns differentially compares real Unicorn 2.x
// ARM64 CPU execution against AOTopsy's ARM64 decompiler + AST evaluator across
// arithmetic, branching, looping, and Dart tagged-pointer heap field loads.
func TestSemanticOracleARM64Patterns(t *testing.T) {
	const baseVA = 0x100000

	t.Run("add_and_sub_int64", func(t *testing.T) {
		// ADD X0, X1, X2; SUB X0, X0, #5; RET
		code := wordsToBytes(
			0x8B020020, // add x0, x1, x2
			0xD1001400, // sub x0, x0, #5
			0xD65F03C0, // ret
		)
		src := decompileARM64(t, "addSub", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, tc := range [][2]int64{{10, 20}, {0, 5}, {-7, 3}, {1000, -250}} {
			ucRes, err := Emulate(RunConfig{
				Arch:   ArchARM64,
				Code:   code,
				BaseVA: baseVA,
				Regs:   map[string]uint64{"x1": uint64(tc[0]), "x2": uint64(tc[1])},
			})
			if err != nil {
				t.Fatalf("Unicorn(%v): %v", tc, err)
			}
			astVal, err := EvalDartSource(src, EvalConfig{
				Args:  []int64{tc[0], tc[1]},
				Named: map[string]int64{"x1": tc[0], "x2": tc[1]},
			})
			if err != nil {
				t.Fatalf("EvalDartSource(%v): %v\nsource:\n%s", tc, err, src)
			}
			if int64(ucRes.ReturnVal) != astVal {
				t.Fatalf("DIVERGENCE for %v: Unicorn=%d != DecompilerAST=%d\nsource:\n%s", tc, int64(ucRes.ReturnVal), astVal, src)
			}
		}
	})

	t.Run("if_else_max", func(t *testing.T) {
		// CMP X1, X2; B.LE +12 (else); MOV X0, X1; RET; else: MOV X0, X2; RET
		code := wordsToBytes(
			0xEB02003F, // cmp x1, x2
			0x5400006D, // b.le +12 (PC+12 -> inst 4)
			0xAA0103E0, // mov x0, x1
			0xD65F03C0, // ret
			0xAA0203E0, // mov x0, x2
			0xD65F03C0, // ret
		)
		src := decompileARM64(t, "max2", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, tc := range [][2]int64{{3, 9}, {42, 7}, {-5, -2}, {0, 0}, {100, -100}} {
			ucRes, err := Emulate(RunConfig{
				Arch:   ArchARM64,
				Code:   code,
				BaseVA: baseVA,
				Regs:   map[string]uint64{"x1": uint64(tc[0]), "x2": uint64(tc[1])},
			})
			if err != nil {
				t.Fatalf("Unicorn(%v): %v", tc, err)
			}
			astVal, err := EvalDartSource(src, EvalConfig{
				Args:  []int64{tc[0], tc[1]},
				Named: map[string]int64{"x1": tc[0], "x2": tc[1]},
			})
			if err != nil {
				t.Fatalf("EvalDartSource(%v): %v\nsource:\n%s", tc, err, src)
			}
			if int64(ucRes.ReturnVal) != astVal {
				t.Fatalf("DIVERGENCE for %v: Unicorn=%d != DecompilerAST=%d\nsource:\n%s", tc, int64(ucRes.ReturnVal), astVal, src)
			}
		}
	})

	t.Run("while_loop_sum", func(t *testing.T) {
		// MOVZ X0, #0
		// loop (off 4): CMP X1, #0; B.LE +16 (done @ off 24)
		// ADD X0, X0, X1; SUB X1, X1, #1; B -16 (loop @ off 4)
		// done (off 24): RET
		code := wordsToBytes(
			0xD2800000, // mov x0, #0
			0xF100003F, // cmp x1, #0
			0x5400008D, // b.le +16 (inst 6)
			0x8B010000, // add x0, x0, x1
			0xD1000421, // sub x1, x1, #1
			0x17FFFFFC, // b -16 (inst 1)
			0xD65F03C0, // ret
		)
		src := decompileARM64(t, "sumToN", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, n := range []int64{0, 1, 5, 10, 25, -3} {
			ucRes, err := Emulate(RunConfig{
				Arch:   ArchARM64,
				Code:   code,
				BaseVA: baseVA,
				Regs:   map[string]uint64{"x1": uint64(n)},
			})
			if err != nil {
				t.Fatalf("Unicorn(%d): %v", n, err)
			}
			astVal, err := EvalDartSource(src, EvalConfig{
				Args:  []int64{n},
				Named: map[string]int64{"x1": n},
			})
			if err != nil {
				t.Fatalf("EvalDartSource(%d): %v\nsource:\n%s", n, err, src)
			}
			if int64(ucRes.ReturnVal) != astVal {
				t.Fatalf("DIVERGENCE for n=%d: Unicorn=%d != DecompilerAST=%d\nsource:\n%s", n, int64(ucRes.ReturnVal), astVal, src)
			}
		}
	})

	t.Run("tagged_heap_field_load", func(t *testing.T) {
		// LDUR X0, [X1, #0xF]; RET  (untagged field offset 0x10 - kHeapObjectTag(1) = 0xF)
		code := wordsToBytes(
			0xF840F020, // ldur x0, [x1, #15]
			0xD65F03C0, // ret
		)
		src := decompileARM64(t, "getField16", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)

		objBase := HeapBaseVA + 0x200
		objMem := make([]byte, 0x40)
		binary.LittleEndian.PutUint64(objMem[0x10:0x18], 0x123456789ABCDEF0)
		taggedPtr := objBase | 1 // kHeapObjectTag = 1

		ucRes, err := Emulate(RunConfig{
			Arch:       ArchARM64,
			Code:       code,
			BaseVA:     baseVA,
			Regs:       map[string]uint64{"x1": taggedPtr},
			HeapWrites: map[uint64][]byte{objBase: objMem},
		})
		if err != nil {
			t.Fatalf("Unicorn: %v", err)
		}
		astVal, err := EvalDartSource(src, EvalConfig{
			Args:  []int64{int64(taggedPtr)},
			Named: map[string]int64{"x1": int64(taggedPtr)},
			Heap:  map[uint64][]byte{objBase: objMem},
		})
		if err != nil {
			t.Fatalf("EvalDartSource: %v\nsource:\n%s", err, src)
		}
		if uint64(astVal) != ucRes.ReturnVal {
			t.Fatalf("DIVERGENCE: Unicorn=0x%x != DecompilerAST=0x%x\nsource:\n%s", ucRes.ReturnVal, uint64(astVal), src)
		}
	})

	// sdiv truncates toward zero; Dart spells that `~/`. Rendering it as `/`
	// (a double in Dart) must fail the evaluator instead of matching.
	t.Run("sdiv_truncating_division", func(t *testing.T) {
		code := wordsToBytes(
			0x9AC20C20, // sdiv x0, x1, x2
			0xD65F03C0, // ret
		)
		src := decompileARM64(t, "tdiv", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, tc := range [][2]int64{{7, 2}, {-7, 2}, {7, -2}, {-7, -2}, {100, 7}} {
			assertARM64Agrees(t, code, src, tc[0], tc[1])
		}
	})

	// LSLV/ASRV/LSRV reduce the count modulo 64 in hardware; Dart does not.
	// Counts below 64 agree; counts >= 64 and negative ones are covered by
	// register_shifts_mask_count.
	t.Run("register_shifts_below_64", func(t *testing.T) {
		for name, word := range map[string]uint32{
			"lslv": 0x9AC22020, // lsl x0, x1, x2
			"asrv": 0x9AC22820, // asr x0, x1, x2
			"lsrv": 0x9AC22420, // lsr x0, x1, x2
		} {
			code := wordsToBytes(word, 0xD65F03C0)
			src := decompileARM64(t, name, baseVA, false, code)
			for _, n := range []int64{0, 1, 31, 63} {
				assertARM64Agrees(t, code, src, -12345, n)
			}
		}
	})

	// The decompiler renders the hardware count reduction (`b & 63`), so counts
	// >= 64 and negative counts must agree with the CPU end to end.
	t.Run("register_shifts_mask_count", func(t *testing.T) {
		for name, word := range map[string]uint32{
			"lslv": 0x9AC22020, // lsl x0, x1, x2
			"asrv": 0x9AC22820, // asr x0, x1, x2
			"lsrv": 0x9AC22420, // lsr x0, x1, x2
		} {
			code := wordsToBytes(word, 0xD65F03C0)
			src := decompileARM64(t, name, baseVA, false, code)
			t.Logf("%s decompiled:\n%s", name, src)
			for _, v := range shiftValues {
				for _, n := range shiftCounts {
					assertARM64Agrees(t, code, src, v, n)
				}
			}
		}
	})

	// LoadCompressed (SDK @3.12.2 assembler_arm64.cc:1147-1150): a 32-bit load
	// followed by `add dest, dest, HEAP_BITS, LSL #32`. With the heap mapped
	// above 4 GiB the CPU result must carry the heap base in its upper half;
	// a zero HEAP_BITS seed would make the add a no-op and this check vacuous.
	t.Run("compressed_pointer_heap_base", func(t *testing.T) {
		code := wordsToBytes(
			0xB840F020, // ldur w0, [x1, #15]
			0x8B1C8000, // add x0, x0, x28, lsl #32
			0xD65F03C0, // ret
		)
		src := decompileARM64(t, "getCompressed", baseVA, true, code)
		t.Logf("decompiled:\n%s", src)

		objBase := HeapBaseVA + 0x400
		objMem := make([]byte, 0x40)
		const slot = 0x30000561 // compressed tagged pointer (low 32 bits)
		binary.LittleEndian.PutUint32(objMem[0x10:0x14], slot)
		taggedPtr := objBase | 1

		ucRes, err := Emulate(RunConfig{
			Arch:       ArchARM64,
			Code:       code,
			BaseVA:     baseVA,
			Regs:       map[string]uint64{"x1": taggedPtr},
			HeapWrites: map[uint64][]byte{objBase: objMem},
		})
		if err != nil {
			t.Fatalf("Unicorn: %v", err)
		}
		if want := HeapBaseVA&^0xFFFFFFFF | slot; want>>32 == 0 || ucRes.ReturnVal != want {
			t.Fatalf("decompressed pointer = 0x%x, want 0x%x (heap base not reconstructed)", ucRes.ReturnVal, want)
		}
		astVal, err := EvalDartSource(src, EvalConfig{
			Args:               []int64{int64(taggedPtr)},
			Named:              map[string]int64{"x1": int64(taggedPtr)},
			Heap:               map[uint64][]byte{objBase: objMem},
			CompressedPointers: true,
		})
		if err != nil {
			t.Fatalf("EvalDartSource: %v\nsource:\n%s", err, src)
		}
		// The rendered field load denotes the decompressed object; the
		// evaluator reads the 32-bit slot, so only the low half is comparable.
		if uint64(astVal) != ucRes.ReturnVal&0xFFFFFFFF {
			t.Fatalf("DIVERGENCE: Unicorn=0x%x != DecompilerAST=0x%x\nsource:\n%s", ucRes.ReturnVal, uint64(astVal), src)
		}
	})
}

// assertARM64Agrees runs code with x1=a, x2=b in Unicorn and src in the
// evaluator with the same arguments, failing on any divergence.
func assertARM64Agrees(t *testing.T, code []byte, src string, a, b int64) {
	t.Helper()
	ucRes, err := Emulate(RunConfig{
		Arch:   ArchARM64,
		Code:   code,
		BaseVA: 0x100000,
		Regs:   map[string]uint64{"x1": uint64(a), "x2": uint64(b)},
	})
	if err != nil {
		t.Fatalf("Unicorn(%d, %d): %v", a, b, err)
	}
	astVal, err := EvalDartSource(src, EvalConfig{
		Args:  []int64{a, b},
		Named: map[string]int64{"x1": a, "x2": b},
	})
	if err != nil {
		t.Fatalf("EvalDartSource(%d, %d): %v\nsource:\n%s", a, b, err, src)
	}
	if int64(ucRes.ReturnVal) != astVal {
		t.Fatalf("DIVERGENCE for (%d, %d): Unicorn=%d != DecompilerAST=%d\nsource:\n%s", a, b, int64(ucRes.ReturnVal), astVal, src)
	}
}

// TestSemanticOracleX64Patterns differentially compares real Unicorn 2.x x86_64
// CPU execution against AOTopsy's x86_64 decompiler + AST evaluator.
func TestSemanticOracleX64Patterns(t *testing.T) {
	const baseVA = 0x200000

	t.Run("add_and_sub_int64", func(t *testing.T) {
		// mov rax, rdi (48 89 f8)
		// add rax, rsi (48 01 f0)
		// sub rax, 5   (48 83 e8 05)
		// ret          (c3)
		code := []byte{0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0x48, 0x83, 0xe8, 0x05, 0xc3}
		src := decompileX64(t, "addSubX64", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, tc := range [][2]int64{{10, 20}, {0, 5}, {-7, 3}, {1000, -250}} {
			ucRes, err := Emulate(RunConfig{
				Arch:   ArchX64,
				Code:   code,
				BaseVA: baseVA,
				Regs:   map[string]uint64{"rdi": uint64(tc[0]), "rsi": uint64(tc[1])},
			})
			if err != nil {
				t.Fatalf("Unicorn(%v): %v", tc, err)
			}
			astVal, err := EvalDartSource(src, EvalConfig{
				Args:  []int64{tc[0], tc[1]},
				Named: map[string]int64{"rdi": tc[0], "rsi": tc[1]},
			})
			if err != nil {
				t.Fatalf("EvalDartSource(%v): %v\nsource:\n%s", tc, err, src)
			}
			if int64(ucRes.ReturnVal) != astVal {
				t.Fatalf("DIVERGENCE for %v: Unicorn=%d != DecompilerAST=%d\nsource:\n%s", tc, int64(ucRes.ReturnVal), astVal, src)
			}
		}
	})

	t.Run("if_else_max", func(t *testing.T) {
		// cmp rdi, rsi   (48 39 f7)
		// jle +4         (7e 04)
		// mov rax, rdi   (48 89 f8)
		// ret            (c3)
		// mov rax, rsi   (48 89 f0)
		// ret            (c3)
		code := []byte{
			0x48, 0x39, 0xf7,
			0x7e, 0x04,
			0x48, 0x89, 0xf8,
			0xc3,
			0x48, 0x89, 0xf0,
			0xc3,
		}
		src := decompileX64(t, "max2X64", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, tc := range [][2]int64{{3, 9}, {42, 7}, {-5, -2}, {0, 0}} {
			ucRes, err := Emulate(RunConfig{
				Arch:   ArchX64,
				Code:   code,
				BaseVA: baseVA,
				Regs:   map[string]uint64{"rdi": uint64(tc[0]), "rsi": uint64(tc[1])},
			})
			if err != nil {
				t.Fatalf("Unicorn(%v): %v", tc, err)
			}
			astVal, err := EvalDartSource(src, EvalConfig{
				Args:  []int64{tc[0], tc[1]},
				Named: map[string]int64{"rdi": tc[0], "rsi": tc[1]},
			})
			if err != nil {
				t.Fatalf("EvalDartSource(%v): %v\nsource:\n%s", tc, err, src)
			}
			if int64(ucRes.ReturnVal) != astVal {
				t.Fatalf("DIVERGENCE for %v: Unicorn=%d != DecompilerAST=%d\nsource:\n%s", tc, int64(ucRes.ReturnVal), astVal, src)
			}
		}
	})

	t.Run("while_loop_sum", func(t *testing.T) {
		// xor eax, eax     (31 c0)
		// loop (off 2):
		//   cmp rdi, 0     (48 83 ff 00)
		//   jle +9         (7e 09 -> off 17)
		//   add rax, rdi   (48 01 f8)
		//   sub rdi, 1     (48 83 ef 01)
		//   jmp -15        (eb ef -> off 2)
		// done (off 17):
		//   ret            (c3)
		code := []byte{
			0x31, 0xc0,
			0x48, 0x83, 0xff, 0x00,
			0x7e, 0x09,
			0x48, 0x01, 0xf8,
			0x48, 0x83, 0xef, 0x01,
			0xeb, 0xf1, // jmp -15 (17 - 15 = 2, back to cmp rdi, 0)
			0xc3,
		}
		src := decompileX64(t, "sumToNX64", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, n := range []int64{0, 1, 5, 10, 25, -3} {
			ucRes, err := Emulate(RunConfig{
				Arch:   ArchX64,
				Code:   code,
				BaseVA: baseVA,
				Regs:   map[string]uint64{"rdi": uint64(n)},
			})
			if err != nil {
				t.Fatalf("Unicorn(%d): %v", n, err)
			}
			astVal, err := EvalDartSource(src, EvalConfig{
				Args:  []int64{n},
				Named: map[string]int64{"rdi": n},
			})
			if err != nil {
				t.Fatalf("EvalDartSource(%d): %v\nsource:\n%s", n, err, src)
			}
			if int64(ucRes.ReturnVal) != astVal {
				t.Fatalf("DIVERGENCE for n=%d: Unicorn=%d != DecompilerAST=%d\nsource:\n%s", n, int64(ucRes.ReturnVal), astVal, src)
			}
		}
	})

	t.Run("tagged_heap_field_load", func(t *testing.T) {
		// mov rax, [rdi + 0xf]  (48 8b 47 0f)
		// ret                   (c3)
		code := []byte{0x48, 0x8b, 0x47, 0x0f, 0xc3}
		src := decompileX64(t, "getField16X64", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)

		objBase := HeapBaseVA + 0x300
		objMem := make([]byte, 0x40)
		binary.LittleEndian.PutUint64(objMem[0x10:0x18], 0x0FEDCBA987654321)
		taggedPtr := objBase | 1

		ucRes, err := Emulate(RunConfig{
			Arch:       ArchX64,
			Code:       code,
			BaseVA:     baseVA,
			Regs:       map[string]uint64{"rdi": taggedPtr},
			HeapWrites: map[uint64][]byte{objBase: objMem},
		})
		if err != nil {
			t.Fatalf("Unicorn: %v", err)
		}
		astVal, err := EvalDartSource(src, EvalConfig{
			Args:  []int64{int64(taggedPtr)},
			Named: map[string]int64{"rdi": int64(taggedPtr)},
			Heap:  map[uint64][]byte{objBase: objMem},
		})
		if err != nil {
			t.Fatalf("EvalDartSource: %v\nsource:\n%s", err, src)
		}
		if uint64(astVal) != ucRes.ReturnVal {
			t.Fatalf("DIVERGENCE: Unicorn=0x%x != DecompilerAST=0x%x\nsource:\n%s", ucRes.ReturnVal, uint64(astVal), src)
		}
	})

	// shl/sar/shr by cl mask the count to 6 bits for 64-bit operands, so the
	// rendering must mask too: counts >= 64 and negative counts disagree with
	// Dart's own shift semantics unless it does.
	t.Run("register_shifts_mask_count", func(t *testing.T) {
		for name, shift := range map[string][3]byte{
			"shl": {0x48, 0xd3, 0xe0}, // shl rax, cl
			"sar": {0x48, 0xd3, 0xf8}, // sar rax, cl
			"shr": {0x48, 0xd3, 0xe8}, // shr rax, cl
		} {
			// mov rax, rdi; mov rcx, rsi; <shift>; ret
			code := []byte{0x48, 0x89, 0xf8, 0x48, 0x89, 0xf1, shift[0], shift[1], shift[2], 0xc3}
			src := decompileX64(t, name+"X64", baseVA, false, code)
			t.Logf("%s decompiled:\n%s", name, src)
			for _, v := range shiftValues {
				for _, n := range shiftCounts {
					assertX64Agrees(t, code, src, baseVA, v, n)
				}
			}
		}
	})

	t.Run("idiv_truncating_division", func(t *testing.T) {
		// mov rax, rdi (48 89 f8); cqo (48 99); idiv rsi (48 f7 fe); ret (c3)
		code := []byte{0x48, 0x89, 0xf8, 0x48, 0x99, 0x48, 0xf7, 0xfe, 0xc3}
		src := decompileX64(t, "tdivX64", baseVA, false, code)
		t.Logf("decompiled:\n%s", src)
		for _, tc := range [][2]int64{{7, 2}, {-7, 2}, {7, -2}, {-7, -2}} {
			ucRes, err := Emulate(RunConfig{
				Arch:   ArchX64,
				Code:   code,
				BaseVA: baseVA,
				Regs:   map[string]uint64{"rdi": uint64(tc[0]), "rsi": uint64(tc[1])},
			})
			if err != nil {
				t.Fatalf("Unicorn(%v): %v", tc, err)
			}
			astVal, err := EvalDartSource(src, EvalConfig{
				Args:  []int64{tc[0], tc[1]},
				Named: map[string]int64{"rdi": tc[0], "rsi": tc[1]},
			})
			if err != nil {
				t.Fatalf("EvalDartSource(%v): %v\nsource:\n%s", tc, err, src)
			}
			if int64(ucRes.ReturnVal) != astVal {
				t.Fatalf("DIVERGENCE for %v: Unicorn=%d != DecompilerAST=%d\nsource:\n%s", tc, int64(ucRes.ReturnVal), astVal, src)
			}
		}
	})
}

// assertX64Agrees runs code with rdi=a, rsi=b in Unicorn and src in the
// evaluator with the same arguments, failing on any divergence.
func assertX64Agrees(t *testing.T, code []byte, src string, baseVA uint64, a, b int64) {
	t.Helper()
	ucRes, err := Emulate(RunConfig{
		Arch:   ArchX64,
		Code:   code,
		BaseVA: baseVA,
		Regs:   map[string]uint64{"rdi": uint64(a), "rsi": uint64(b)},
	})
	if err != nil {
		t.Fatalf("Unicorn(%d, %d): %v", a, b, err)
	}
	astVal, err := EvalDartSource(src, EvalConfig{
		Args:  []int64{a, b},
		Named: map[string]int64{"rdi": a, "rsi": b},
	})
	if err != nil {
		t.Fatalf("EvalDartSource(%d, %d): %v\nsource:\n%s", a, b, err, src)
	}
	if int64(ucRes.ReturnVal) != astVal {
		t.Fatalf("DIVERGENCE for (%d, %d): Unicorn=%d != DecompilerAST=%d\nsource:\n%s", a, b, int64(ucRes.ReturnVal), astVal, src)
	}
}

// TestSemanticOracleRealCorpusLeafGetters extracts real compiled leaf
// ImplicitGetter machine code from actual Dart 3.12.2 ARM64 & x86_64 corpus
// binaries, executes the real binary bytes in Unicorn 2.x on a concrete heap
// receiver object, and asserts exact return-value equality with AOTopsy's
// decompiled Dart AST evaluator.
func TestSemanticOracleRealCorpusLeafGetters(t *testing.T) {
	samples := []struct {
		file string
		arch Arch
	}{
		{"dart-3.12.2-arm64.so", ArchARM64},
		{"dart-3.12.2-x64.so", ArchX64},
	}

	for _, sc := range samples {
		t.Run(sc.file, func(t *testing.T) {
			path := samplecorpus.RequireSampleForTest(t, sc.file)
			ctx, err := analysis.LoadContext(path)
			if err != nil {
				t.Fatalf("LoadContext(%s): %v", sc.file, err)
			}
			defer func() { _ = ctx.Close() }()

			profile := ctx.Info.Version
			ct := profile.CIDs
			var wordSize uint64 = 8
			if profile.CompressedPointers {
				wordSize = 4
			}

			// Map Field RefID -> (name, untagged byte offset).
			type fieldMeta struct {
				name string
				off  uint64
			}
			fields := make(map[int]fieldMeta, len(ctx.Result.Fields))
			for _, fi := range ctx.Result.Fields {
				if fi.HostOffset < 0 {
					continue
				}
				if w, ok := ctx.Result.MintValues[int(fi.HostOffset)]; ok && w > 0 {
					name := ""
					if fi.NameRefID >= 0 {
						name, _ = ctx.Pool.StringForRef(fi.NameRefID)
					}
					fields[fi.RefID] = fieldMeta{name: name, off: uint64(w) * wordSize}
				}
			}

			rangeByCluster := make(map[int]cluster.CodeRange, len(ctx.Ranges))
			for _, r := range ctx.Ranges {
				if r.RefID >= 0 && r.Index >= 0 && r.Size > 0 {
					rangeByCluster[r.Index] = r
				}
			}

			// Build concrete receiver object in Unicorn heap with unique canary per 4-byte slot.
			objBase := HeapBaseVA + 0x1000
			objMem := make([]byte, 0x400)
			for off := uint64(0); off < uint64(len(objMem)); off += 4 {
				// Use even canary values (Smi-tagged ints) so no pointer/heap-base
				// tag bits interfere across compressed vs uncompressed loads.
				canary := uint32(0x10000 + (off << 1))
				binary.LittleEndian.PutUint32(objMem[off:off+4], canary)
			}
			taggedReceiver := objBase | 1

			sym := func(va uint64) (string, bool) {
				s, ok := ctx.SymbolNames[va]
				return s, ok && s != ""
			}
			pool := func(i int) (string, bool) {
				s, ok := ctx.PoolDisplay[i]
				return s, ok
			}

			verified := 0
			seenVA := make(map[uint64]bool, 16)
			for i := range ctx.Result.Named {
				if verified >= 8 {
					break
				}
				no := &ctx.Result.Named[i]
				if no.CID != ct.Function || !no.HasKindTag || no.FuncKind != cluster.FunctionKindImplicitGetter || no.IsStatic {
					continue
				}
				fm, ok := fields[no.DataRefID]
				if !ok || fm.off == 0 || fm.off+8 > uint64(len(objMem)) {
					continue
				}
				if ctx.InstrTable == nil || no.CodeIndex <= 0 {
					continue
				}
				cidx := no.CodeIndex - 1 - int(ctx.InstrTable.FirstEntryWithCode)
				r, hasR := rangeByCluster[cidx]
				if !hasR || r.Size > 64 {
					continue // pick clean leaf getters without slow-path calls
				}
				fs, ok := ctx.Slice(r)
				if !ok || len(fs.Code) == 0 || seenVA[fs.VA] {
					continue
				}
				seenVA[fs.VA] = true

				fir, err := ctx.FuncIRFor(r)
				if err != nil || fir == nil {
					continue
				}
				// Ensure pure leaf function (no calls, single block).
				if len(fir.Blocks) != 1 {
					continue
				}
				hasCall := false
				hasFieldLoad := false
				returnsFPU := false
				is64BitLoad := false
				for _, ins := range fir.Blocks[0].Instrs {
					if ins.Op == decompiler.OpCall {
						hasCall = true
						break
					}
					if ins.Op == decompiler.OpOther && strings.Contains(ins.Src, "[") {
						hasFieldLoad = true
						s := strings.ToLower(ins.Src)
						if strings.Contains(s, " d0,") || strings.Contains(s, " v0,") || strings.Contains(s, " xmm0,") {
							returnsFPU = true
							is64BitLoad = true
						} else if strings.HasPrefix(s, "ldur x0,") || strings.HasPrefix(s, "ldr x0,") || strings.HasPrefix(s, "mov rax,") {
							is64BitLoad = true
						}
					}
				}
				if hasCall || !hasFieldLoad {
					continue
				}
				// Only test ranges whose canonical symbol is itself a non-closure getter.
				canonSym := ctx.SymbolNames[fs.VA]
				if !strings.Contains(canonSym, ".get:") || strings.Contains(canonSym, "closure") {
					continue
				}

				entryOff := ctx.EntryOffsets[fs.VA]
				if int(entryOff) >= len(fs.Code) {
					entryOff = 0
				}

				// Seed return register (`x0`/`rax`) with a non-receiver poison value so
				// a getter that fails to write its return register is caught immediately.
				const poisonRet = uint64(0xDEADBEEF)
				var regs map[string]uint64
				if sc.arch == ArchARM64 {
					regs = map[string]uint64{"x0": poisonRet, "x1": taggedReceiver}
				} else {
					regs = map[string]uint64{"rax": poisonRet, "rdi": taggedReceiver}
				}

				ucRes, err := Emulate(RunConfig{
					Arch:        sc.arch,
					Code:        fs.Code,
					BaseVA:      fs.VA,
					EntryOffset: entryOff,
					Regs:        regs,
					StackArgs:   []uint64{taggedReceiver, taggedReceiver},
					HeapWrites:  map[uint64][]byte{objBase: objMem},
				})
				if err != nil {
					continue // skip getters relying on runtime PP/type-check paths
				}

				art := decompiler.EmitPseudocode(fir, sym, pool)

				fieldMap := map[string]uint64{}
				if fm.name != "" {
					fieldMap[fm.name] = fm.off
				}
				if _, after, okG := strings.Cut(canonSym, ".get:"); okG {
					// Strip trailing `_<hex>` disambiguation suffix appended by symbol naming.
					withKey := after
					if idx := strings.LastIndexByte(withKey, '_'); idx > 0 {
						suf := withKey[idx+1:]
						allHex := len(suf) >= 4
						for j := 0; j < len(suf) && allHex; j++ {
							allHex = isHexDigit(suf[j])
						}
						if allHex {
							withKey = withKey[:idx]
						}
					}
					if withKey != "" {
						fieldMap[withKey] = fm.off
					}
					cname := withKey
					if idx := strings.IndexByte(cname, '@'); idx >= 0 {
						cname = cname[:idx]
					}
					if cname != "" {
						fieldMap[cname] = fm.off
					}
				}
				var fieldWidth uint64
				if is64BitLoad {
					fieldWidth = 8 // unboxed 64-bit double/int64 slot even under compressed pointers
				}
				evalCfg := EvalConfig{
					Args: []int64{int64(taggedReceiver)},
					Named: map[string]int64{
						"this": int64(taggedReceiver),
						"x1":   int64(taggedReceiver),
						"rdi":  int64(taggedReceiver),
					},
					Heap:               map[uint64][]byte{objBase: objMem},
					CompressedPointers: profile.CompressedPointers,
					DefaultFieldWidth:  fieldWidth,
					FieldOffsets:       fieldMap,
					NullVal:            int64(NullSentinelVA),
				}
				astVal, err := EvalDartSource(art.Source, evalCfg)
				if err != nil {
					t.Fatalf("real getter %s @ 0x%x failed AST eval: %v\nsource:\n%s", art.FunctionName, fs.VA, err, art.Source)
				}

				gotCPU := ucRes.ReturnVal
				gotAST := uint64(astVal)
				if returnsFPU {
					gotCPU = ucRes.ReturnFPU
				} else if profile.CompressedPointers && !is64BitLoad {
					// Compressed tagged slot: low 32 bits match heap slot (upper 32 bits carry heap base for pointers).
					gotCPU &= 0xFFFFFFFF
					gotAST &= 0xFFFFFFFF
				}
				if gotCPU != gotAST {
					t.Fatalf("DIVERGENCE on real corpus getter %s @ 0x%x (off=0x%x, fpu=%v, w64=%v): Unicorn=0x%x != DecompilerAST=0x%x\nsource:\n%s",
						art.FunctionName, fs.VA, fm.off, returnsFPU, is64BitLoad, gotCPU, gotAST, art.Source)
				}
				verified++
				t.Logf("verified real leaf getter #%d: %s @ 0x%x (off=0x%x, fpu=%v) CPU=0x%x AST=0x%x",
					verified, art.FunctionName, fs.VA, fm.off, returnsFPU, gotCPU, gotAST)
			}
			if verified == 0 {
				t.Fatalf("%s: verified 0 real corpus leaf getters — expected at least 1", sc.file)
			}
		})
	}
}

// TestEmulateBounds covers Emulate's input validation; the evaluator half of
// the former combined test lives in eval_test.go, which needs no libunicorn.
func TestEmulateBounds(t *testing.T) {
	// EntryOffset OOB, region overlap, HeapWrites OOB.
	if _, err := Emulate(RunConfig{Arch: ArchARM64, Code: []byte{0xc0, 0x03, 0x5f, 0xd6}, BaseVA: 0x100000, EntryOffset: 4}); err == nil {
		t.Fatalf("expected error for EntryOffset == len(Code)")
	}
	if _, err := Emulate(RunConfig{Arch: ArchARM64, Code: []byte{0xc0, 0x03, 0x5f, 0xd6}, BaseVA: HeapBaseVA}); err == nil {
		t.Fatalf("expected error for code region overlapping heap page")
	}
	if _, err := Emulate(RunConfig{
		Arch:       ArchARM64,
		Code:       []byte{0xc0, 0x03, 0x5f, 0xd6},
		BaseVA:     0x100000,
		HeapWrites: map[uint64][]byte{0x1000: {1, 2, 3, 4}},
	}); err == nil {
		t.Fatalf("expected error for HeapWrites outside heap region")
	}
}
