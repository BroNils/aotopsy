//go:build semoracle

package run

// Hand-written machine code and a few getters of real binaries, each run by package machine
// and replayed by package replay with the same registers and memory: the text has to return
// what the code returns, for inputs that are chosen here rather than by the search of
// Function. There is no binary for the hand-written code, so its text comes from the
// decompiler's own entry points. This file imports the decompiler and the analysis only to
// print that text and to choose the getters.

import (
	encbin "encoding/binary"
	"math"
	"strings"
	"testing"

	"aotopsy/internal/analysis"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/samplecorpus"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
	"aotopsy/tools/semoracle/text"
	"aotopsy/tools/semoracle/text/source"
)

const (
	patternDart  = "3.12.2" // of the hand-written code
	patternSteps = 1000     // instructions of one of its runs
)

// shiftValues and shiftCounts include the counts where a hardware-masked shift and an
// unmasked Dart shift disagree: >= 64 and negative.
var (
	shiftValues = []int64{-12345, 0x123456789ABCDEF, math.MinInt64}
	shiftCounts = []int64{0, 1, 31, 63, 64, 65, 127, 128, 200, -1, -63, -64, -65, math.MinInt64, math.MaxInt64}
)

// pattern is machine code that stands alone, with the text that the decompiler prints for it.
type pattern struct {
	img *facts.Image
	fn  facts.Func
	ast *text.Func
	src string
}

func arm64Words(words ...uint32) []byte {
	var out []byte
	for _, w := range words {
		out = encbin.LittleEndian.AppendUint32(out, w)
	}
	return out
}

func newPattern(t *testing.T, arch binfmt.Arch, name string, va uint64, compressed bool, code []byte) pattern {
	t.Helper()
	cc, _ := sdk.DartRegisterCallingConvention(patternDart, arch == binfmt.ArchARM64)
	var ir *decompiler.FuncIR
	if arch == binfmt.ArchARM64 {
		ir = decompiler.BuildARM64IR(name, patternDart, compressed, disasm.Disassemble(code, disasm.Options{BaseAddr: va}), cc)
	} else {
		insts, err := decompiler.DecodeX86Range(code, va)
		if err != nil {
			t.Fatalf("DecodeX86Range: %v", err)
		}
		ir = decompiler.BuildX86IR(name, patternDart, compressed, insts, cc)
	}
	src := decompiler.EmitPseudocode(ir, nil, nil).Source
	t.Logf("decompiled:\n%s", src)
	ast, err := text.Parse(src)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	fn := facts.Func{VA: va, Size: len(code), Name: name, Code: code}
	return pattern{patternImage(arch, compressed, fn), fn, ast, src}
}

// patternImage holds nothing but fn. For ARM64 at this version the only layout of the Thread
// that is known is that of compressed pointers, whatever the text was printed for.
func patternImage(arch binfmt.Arch, compressed bool, fn facts.Func) *facts.Image {
	return facts.Synthetic(patternDart, arch, compressed || arch == binfmt.ArchARM64, []facts.Func{fn}, nil, nil)
}

func emptyMemory(img *facts.Image) *mem.Memory {
	m := mem.New(1, mem.Layout{Compressed: img.Compressed, WordSize: img.WordSize, DartVersion: img.Version})
	img.Populate(m)
	return m
}

// run gives code and text the same registers and memory. Both have to return.
func (p pattern) run(t *testing.T, m *mem.Memory, regs map[int]uint64) (*machine.Trace, replay.Outcome) {
	t.Helper()
	in := machine.Input{Regs: regs}
	tr, err := machine.Run(p.img, p.fn, m, in, patternSteps)
	if err != nil {
		t.Fatalf("Unicorn(%v): %v", regs, err)
	}
	if tr.Exit != machine.Returned {
		t.Fatalf("Unicorn(%v): the machine %v %s %s", regs, tr.Exit, tr.Reason, tr.ExitStub)
	}
	out := replay.Run(p.ast, tr, m, p.img, in, 0)
	if out.Exit != machine.Returned || out.Ret.Kind == replay.Tainted {
		t.Fatalf("replay(%v): %v %s %+v\nsource:\n%s", regs, out.Exit, out.Reason, out.Ret, p.src)
	}
	return tr, out
}

// agrees runs p with args in the first argument registers and fails if the text returns
// anything but the integer that the code returns.
func (p pattern) agrees(t *testing.T, args ...int64) {
	t.Helper()
	cc, _ := sdk.DartRegisterCallingConvention(patternDart, p.img.Arch == binfmt.ArchARM64)
	regs := map[int]uint64{}
	for n, a := range args {
		regs[cc.GPR[n]] = uint64(a)
	}
	tr, out := p.run(t, emptyMemory(p.img), regs)
	if out.Ret.Kind != replay.Int || out.Ret.Bits != tr.X0 {
		t.Fatalf("DIVERGENCE for %v: Unicorn=%d != DecompilerAST=%+v\nsource:\n%s", args, int64(tr.X0), out.Ret, p.src)
	}
}

// loads runs p, which reads the field at 0x10 of its argument, on an object that holds word
// there in width bytes, and gives what code and text return.
func (p pattern) loads(t *testing.T, width int, word uint64) (machineWord uint64, out replay.Outcome) {
	t.Helper()
	m := emptyMemory(p.img)
	object := m.Pointer(1)
	m.Set(object-sdk.HeapObjectTag+0x10, width, word)
	cc, _ := sdk.DartRegisterCallingConvention(patternDart, p.img.Arch == binfmt.ArchARM64)
	tr, out := p.run(t, m, map[int]uint64{cc.GPR[0]: object})
	return tr.X0, out
}

func TestARM64PatternsAgree(t *testing.T) {
	const va = 0x100000
	arm64 := func(t *testing.T, name string, words ...uint32) pattern {
		t.Helper()
		return newPattern(t, binfmt.ArchARM64, name, va, false, arm64Words(words...))
	}

	t.Run("add_and_sub_int64", func(t *testing.T) {
		p := arm64(t, "addSub",
			0x8B020020, // add x0, x1, x2
			0xD1001400, // sub x0, x0, #5
			0xD65F03C0, // ret
		)
		for _, tc := range [][2]int64{{10, 20}, {0, 5}, {-7, 3}, {1000, -250}} {
			p.agrees(t, tc[0], tc[1])
		}
	})

	t.Run("if_else_max", func(t *testing.T) {
		p := arm64(t, "max2",
			0xEB02003F, // cmp x1, x2
			0x5400006D, // b.le +12 (PC+12 -> inst 4)
			0xAA0103E0, // mov x0, x1
			0xD65F03C0, // ret
			0xAA0203E0, // mov x0, x2
			0xD65F03C0, // ret
		)
		for _, tc := range [][2]int64{{3, 9}, {42, 7}, {-5, -2}, {0, 0}, {100, -100}} {
			p.agrees(t, tc[0], tc[1])
		}
	})

	t.Run("while_loop_sum", func(t *testing.T) {
		p := arm64(t, "sumToN",
			0xD2800000, // mov x0, #0
			0xF100003F, // cmp x1, #0
			0x5400008D, // b.le +16 (inst 6)
			0x8B010000, // add x0, x0, x1
			0xD1000421, // sub x1, x1, #1
			0x17FFFFFC, // b -16 (inst 1)
			0xD65F03C0, // ret
		)
		for _, n := range []int64{0, 1, 5, 10, 25, -3} {
			p.agrees(t, n)
		}
	})

	t.Run("tagged_heap_field_load", func(t *testing.T) {
		p := arm64(t, "getField16",
			0xF840F020, // ldur x0, [x1, #15], the field at 0x10 less kHeapObjectTag
			0xD65F03C0, // ret
		)
		x0, out := p.loads(t, 8, 0x123456789ABCDEF0)
		if out.Ret.Bits != x0 {
			t.Fatalf("DIVERGENCE: Unicorn=0x%x != DecompilerAST=%+v\nsource:\n%s", x0, out.Ret, p.src)
		}
	})

	// sdiv truncates toward zero; Dart spells that `~/`. Rendering it as `/`, a double in
	// Dart, must not agree.
	t.Run("sdiv_truncating_division", func(t *testing.T) {
		p := arm64(t, "tdiv",
			0x9AC20C20, // sdiv x0, x1, x2
			0xD65F03C0, // ret
		)
		for _, tc := range [][2]int64{{7, 2}, {-7, 2}, {7, -2}, {-7, -2}, {100, 7}} {
			p.agrees(t, tc[0], tc[1])
		}
	})

	// LSLV, ASRV and LSRV reduce the count modulo 64 in hardware; Dart does not. Counts
	// below 64 agree; the others are covered by register_shifts_mask_count.
	shifts := map[string]uint32{
		"lslv": 0x9AC22020, // lsl x0, x1, x2
		"asrv": 0x9AC22820, // asr x0, x1, x2
		"lsrv": 0x9AC22420, // lsr x0, x1, x2
	}
	t.Run("register_shifts_below_64", func(t *testing.T) {
		for name, word := range shifts {
			p := arm64(t, name, word, 0xD65F03C0)
			for _, n := range []int64{0, 1, 31, 63} {
				p.agrees(t, -12345, n)
			}
		}
	})

	// The decompiler renders the hardware count reduction (`b & 63`), so counts >= 64 and
	// negative counts must agree with the CPU end to end.
	t.Run("register_shifts_mask_count", func(t *testing.T) {
		for name, word := range shifts {
			p := arm64(t, name, word, 0xD65F03C0)
			for _, v := range shiftValues {
				for _, n := range shiftCounts {
					p.agrees(t, v, n)
				}
			}
		}
	})

	// LoadCompressed (SDK @3.12.2 runtime/vm/compiler/assembler/assembler_arm64.cc:1147-1150)
	// is a 32-bit load followed by `add dest, dest, HEAP_BITS, LSL #32`. The heap lies above
	// 4 GiB, so the CPU result carries the heap base in its upper half; a zero HEAP_BITS
	// would make the add do nothing and this check empty.
	t.Run("compressed_pointer_heap_base", func(t *testing.T) {
		p := newPattern(t, binfmt.ArchARM64, "getCompressed", va, true, arm64Words(
			0xB840F020, // ldur w0, [x1, #15]
			0x8B1C8000, // add x0, x0, x28, lsl #32
			0xD65F03C0, // ret
		))
		const slot = 0x30000561 // compressed tagged pointer (low 32 bits)
		x0, out := p.loads(t, 4, slot)
		if want := mem.HeapBase&^0xFFFFFFFF | slot; want>>32 == 0 || x0 != want {
			t.Fatalf("decompressed pointer = 0x%x, want 0x%x (heap base not reconstructed)", x0, want)
		}
		// The rendered field load denotes the decompressed object.
		if out.Ret.Bits != x0 {
			t.Fatalf("DIVERGENCE: Unicorn=0x%x != DecompilerAST=%+v\nsource:\n%s", x0, out.Ret, p.src)
		}
	})
}

func TestX64PatternsAgree(t *testing.T) {
	const va = 0x200000
	x64 := func(t *testing.T, name string, code ...byte) pattern {
		t.Helper()
		return newPattern(t, binfmt.ArchX86_64, name, va, false, code)
	}

	t.Run("add_and_sub_int64", func(t *testing.T) {
		p := x64(t, "addSubX64",
			0x48, 0x89, 0xf8, // mov rax, rdi
			0x48, 0x01, 0xf0, // add rax, rsi
			0x48, 0x83, 0xe8, 0x05, // sub rax, 5
			0xc3, // ret
		)
		for _, tc := range [][2]int64{{10, 20}, {0, 5}, {-7, 3}, {1000, -250}} {
			p.agrees(t, tc[0], tc[1])
		}
	})

	t.Run("if_else_max", func(t *testing.T) {
		p := x64(t, "max2X64",
			0x48, 0x39, 0xf7, // cmp rdi, rsi
			0x7e, 0x04, // jle +4
			0x48, 0x89, 0xf8, // mov rax, rdi
			0xc3,             // ret
			0x48, 0x89, 0xf0, // mov rax, rsi
			0xc3, // ret
		)
		for _, tc := range [][2]int64{{3, 9}, {42, 7}, {-5, -2}, {0, 0}} {
			p.agrees(t, tc[0], tc[1])
		}
	})

	t.Run("while_loop_sum", func(t *testing.T) {
		p := x64(t, "sumToNX64",
			0x31, 0xc0, // xor eax, eax
			0x48, 0x83, 0xff, 0x00, // cmp rdi, 0
			0x7e, 0x09, // jle +9 (off 17)
			0x48, 0x01, 0xf8, // add rax, rdi
			0x48, 0x83, 0xef, 0x01, // sub rdi, 1
			0xeb, 0xf1, // jmp -15 (17 - 15 = 2, back to cmp rdi, 0)
			0xc3, // ret
		)
		for _, n := range []int64{0, 1, 5, 10, 25, -3} {
			p.agrees(t, n)
		}
	})

	t.Run("tagged_heap_field_load", func(t *testing.T) {
		p := x64(t, "getField16X64",
			0x48, 0x8b, 0x47, 0x0f, // mov rax, [rdi + 0xf]
			0xc3, // ret
		)
		rax, out := p.loads(t, 8, 0x0FEDCBA987654321)
		if out.Ret.Bits != rax {
			t.Fatalf("DIVERGENCE: Unicorn=0x%x != DecompilerAST=%+v\nsource:\n%s", rax, out.Ret, p.src)
		}
	})

	// shl, sar and shr by cl mask the count to 6 bits for 64-bit operands, so the rendering
	// must mask too: counts >= 64 and negative counts disagree with Dart's own shift
	// semantics unless it does.
	t.Run("register_shifts_mask_count", func(t *testing.T) {
		for name, shift := range map[string][3]byte{
			"shl": {0x48, 0xd3, 0xe0}, // shl rax, cl
			"sar": {0x48, 0xd3, 0xf8}, // sar rax, cl
			"shr": {0x48, 0xd3, 0xe8}, // shr rax, cl
		} {
			// mov rax, rdi; mov rcx, rsi; <shift>; ret
			p := x64(t, name+"X64", 0x48, 0x89, 0xf8, 0x48, 0x89, 0xf1, shift[0], shift[1], shift[2], 0xc3)
			for _, v := range shiftValues {
				for _, n := range shiftCounts {
					p.agrees(t, v, n)
				}
			}
		}
	})

	t.Run("idiv_truncating_division", func(t *testing.T) {
		// mov rax, rdi; cqo; idiv rsi; ret
		p := x64(t, "tdivX64", 0x48, 0x89, 0xf8, 0x48, 0x99, 0x48, 0xf7, 0xfe, 0xc3)
		for _, tc := range [][2]int64{{7, 2}, {-7, 2}, {7, -2}, {-7, -2}} {
			p.agrees(t, tc[0], tc[1])
		}
	})
}

// Leaf getters of compiled 3.12.2 samples, run on an object whose every 4 bytes are different.
// Each returns the slot of its field, or what lies there.
func TestRealLeafGettersAgree(t *testing.T) {
	for _, file := range []string{"dart-3.12.2-arm64.so", "dart-3.12.2-x64.so"} {
		t.Run(file, func(t *testing.T) {
			path := samplecorpus.RequireSampleForTest(t, file)
			ctx, err := analysis.LoadContext(path)
			if err != nil {
				t.Fatalf("LoadContext(%s): %v", file, err)
			}
			defer func() { _ = ctx.Close() }()
			img, err := facts.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = img.Close() }()
			texts, err := source.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = texts.Close() }()

			profile := ctx.Info.Version
			var wordSize uint64 = 8
			if profile.CompressedPointers {
				wordSize = 4
			}
			const receiverBytes = 0x400

			// Untagged byte offset of each instance field, by Field reference.
			offsets := map[int]uint64{}
			for _, fi := range ctx.Result.Fields {
				if fi.HostOffset < 0 {
					continue
				}
				if w, ok := ctx.Result.MintValues[int(fi.HostOffset)]; ok && w > 0 {
					offsets[fi.RefID] = uint64(w) * wordSize
				}
			}
			ranges := map[int]cluster.CodeRange{}
			for _, r := range ctx.Ranges {
				if r.RefID >= 0 && r.Index >= 0 && r.Size > 0 {
					ranges[r.Index] = r
				}
			}

			verified := 0
			seen := map[uint64]bool{}
			for i := range ctx.Result.Named {
				if verified >= 8 {
					break
				}
				no := &ctx.Result.Named[i]
				if no.CID != profile.CIDs.Function || !no.HasKindTag || no.FuncKind != cluster.FunctionKindImplicitGetter || no.IsStatic {
					continue
				}
				off, ok := offsets[no.DataRefID]
				if !ok || off == 0 || off+8 > receiverBytes {
					continue
				}
				if ctx.InstrTable == nil || no.CodeIndex <= 0 {
					continue
				}
				r, ok := ranges[no.CodeIndex-1-int(ctx.InstrTable.FirstEntryWithCode)]
				if !ok || r.Size > 64 {
					continue // only clean leaf getters without slow-path calls
				}
				fs, ok := ctx.Slice(r)
				if !ok || len(fs.Code) == 0 || seen[fs.VA] {
					continue
				}
				seen[fs.VA] = true

				ir, err := ctx.FuncIRFor(r)
				if err != nil || ir == nil || len(ir.Blocks) != 1 {
					continue
				}
				hasCall, hasFieldLoad, returnsFPU, is64BitLoad := false, false, false, false
				for _, ins := range ir.Blocks[0].Instrs {
					if ins.Op == decompiler.OpCall {
						hasCall = true
						break
					}
					if ins.Op == decompiler.OpOther && strings.Contains(ins.Src, "[") {
						hasFieldLoad = true
						s := strings.ToLower(ins.Src)
						if strings.Contains(s, " d0,") || strings.Contains(s, " v0,") || strings.Contains(s, " xmm0,") {
							returnsFPU, is64BitLoad = true, true
						} else if strings.HasPrefix(s, "ldur x0,") || strings.HasPrefix(s, "ldr x0,") || strings.HasPrefix(s, "mov rax,") {
							is64BitLoad = true
						}
					}
				}
				if hasCall || !hasFieldLoad {
					continue
				}
				// Only ranges whose canonical symbol is itself a getter that is no closure.
				symbol := ctx.SymbolNames[fs.VA]
				_, member, isGetter := strings.Cut(symbol, ".get:")
				if !isGetter || strings.Contains(symbol, "closure") {
					continue
				}

				fn, ok := img.Func(fs.VA)
				if !ok {
					t.Fatalf("facts has no function at 0x%x", fs.VA)
				}
				// Every even word is a Smi, so no pointer or heap base gets into a load.
				m := emptyMemory(img)
				receiver := m.Pointer(1)
				for at := uint64(0); at < receiverBytes; at += 4 {
					m.Set(receiver-sdk.HeapObjectTag+at, 4, 0x10000+at<<1)
				}
				// A field name in the text says something only about an object of a class that
				// has the field.
				field, _, _ := facts.SplitName(member)
				field, _, _ = strings.Cut(field, "@")
				for id := int32(1); id < 1<<16; id++ {
					if c, ok := img.Class(id); ok && c.Fields[int(off)] == field {
						m.SetClass(receiver, uint32(id))
						break
					}
				}
				// The result register starts with a value that is not the receiver, so that a
				// getter that does not write it is caught.
				const poison = uint64(0xDEADBEEF)
				cc, _ := sdk.DartRegisterCallingConvention(img.Version, img.Arch == binfmt.ArchARM64)
				in := machine.Input{Regs: map[int]uint64{0: poison, cc.GPR[0]: receiver}, Stack: []uint64{receiver, receiver}}
				tr, err := machine.Run(img, fn, m, in, patternSteps)
				if err != nil {
					t.Fatalf("Unicorn: 0x%x: %v", fs.VA, err)
				}
				if tr.Exit != machine.Returned {
					continue // a getter that relies on the pool or a type check
				}

				src, err := texts.Emit(fs.VA)
				if err != nil {
					t.Fatal(err)
				}
				ast, err := text.Parse(src)
				if err != nil {
					t.Fatalf("%v\n%s", err, src)
				}
				out := replay.Run(ast, tr, m, img, in, 0)
				if out.Exit != machine.Returned || out.Ret.Kind == replay.Tainted {
					t.Fatalf("real getter %s @ 0x%x failed replay: %v %s %+v\nsource:\n%s", symbol, fs.VA, out.Exit, out.Reason, out.Ret, src)
				}
				gotCPU, gotAST := tr.X0, out.Ret.Bits
				if returnsFPU {
					gotCPU = tr.D0
				} else if profile.CompressedPointers && !is64BitLoad {
					// A compressed tagged slot: the low 32 bits are the slot, the upper ones carry
					// the heap base for pointers.
					gotCPU &= 0xFFFFFFFF
					gotAST &= 0xFFFFFFFF
				}
				if gotCPU != gotAST {
					t.Fatalf("DIVERGENCE on real corpus getter %s @ 0x%x (off=0x%x, fpu=%v, w64=%v): Unicorn=0x%x != DecompilerAST=0x%x\nsource:\n%s",
						symbol, fs.VA, off, returnsFPU, is64BitLoad, gotCPU, gotAST, src)
				}
				verified++
				t.Logf("verified real leaf getter #%d: %s @ 0x%x (off=0x%x, fpu=%v) CPU=0x%x AST=0x%x",
					verified, symbol, fs.VA, off, returnsFPU, gotCPU, gotAST)
			}
			if verified == 0 {
				t.Fatalf("%s: verified 0 real corpus leaf getters, expected at least 1", file)
			}
		})
	}
}

func TestRunRejectsBadArguments(t *testing.T) {
	ret := arm64Words(0xD65F03C0)
	run := func(fn facts.Func) error {
		img := patternImage(binfmt.ArchARM64, false, fn)
		_, err := machine.Run(img, fn, emptyMemory(img), machine.Input{}, patternSteps)
		return err
	}
	if run(facts.Func{VA: 0x100000, Size: 4, Entry: 4, Code: ret}) == nil {
		t.Error("expected an error for an entry offset of len(Code)")
	}
	if run(facts.Func{VA: mem.HeapBase, Size: 4, Code: ret}) == nil {
		t.Error("expected an error for code that overlaps the heap")
	}
	defer func() {
		if recover() == nil {
			t.Error("expected a write outside the heap to be refused")
		}
	}()
	img := patternImage(binfmt.ArchARM64, false, facts.Func{VA: 0x100000, Size: 4, Code: ret})
	emptyMemory(img).Set(0x1000, 4, 0x04030201)
}
