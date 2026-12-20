//go:build semoracle

package semoracle

import (
	"encoding/binary"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/samplecorpus"
	"aotopsy/internal/sdk"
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

func TestEvalDartSemanticsAndEmulateBounds(t *testing.T) {
	// 1. Dart precedence: bitwise `&` binds tighter than `==` (`x & 1 == 0` -> `(x & 1) == 0`).
	srcPrec := "int f(Map<String, int> m, int x) {\n  if (x & 1 == 0) {\n    return 10;\n  }\n  return 20;\n}"
	if got, err := EvalDartSource(srcPrec, EvalConfig{Args: []int64{0, 4}}); err != nil || got != 10 {
		t.Fatalf("Dart precedence x=4: got (%d, %v), want (10, nil)", got, err)
	}
	if got, err := EvalDartSource(srcPrec, EvalConfig{Args: []int64{0, 5}}); err != nil || got != 20 {
		t.Fatalf("Dart precedence x=5: got (%d, %v), want (20, nil)", got, err)
	}

	// 2. Dart Euclidean modulo (`-7 % 3 == 2`), `>>>=`, and short-circuit `?:` & `&&`.
	srcOps := `int f(int x, int p) {
  var a = -7 % 3;
  var b = -8;
  b >>>= 1;
  var c = x != 0 ? (10 ~/ x) : 0;
  var d = (p != null && p.f15 == 1) ? 1 : 0;
  return a + (b > 0 ? 1 : 0) + c + d;
}`
	if got, err := EvalDartSource(srcOps, EvalConfig{Args: []int64{0, 0}}); err != nil || got != 3 {
		t.Fatalf("Euclidean mod / >>>= / short-circuit: got (%d, %v), want (3, nil)", got, err)
	}

	// 3. Reject non-identifier LHS (e.g. field store) rather than silently writing bogus env key.
	if _, err := EvalDartSource("void f(dynamic a) {\n  a.f15 = 42;\n}", EvalConfig{Args: []int64{1}}); err == nil {
		t.Fatalf("expected error on unsupported field-store assignment, got nil")
	}

	// 4. Emulate bounds checks: EntryOffset OOB, region overlap, HeapWrites OOB.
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
