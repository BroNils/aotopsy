package machine

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/tools/semoracle/facts"
)

const (
	arm313 = "3.13.0-arm64"
	x64313 = "3.13.0-x64"
	arm210 = "2.10.0-arm64"
	x64210 = "2.10.0-x64"
	arm314 = "3.14.0-bw-arm64"
	x64314 = "3.14.0-bw-x64"
)

// reference are the versions whose stubs were modelled first.
var reference = []string{
	arm313, x64313, "3.12.2-arm64", "3.12.2-x64", "2.19.0-arm64", "2.19.0-x64", arm210, x64210,
}

var opened = map[string]*facts.Image{}

// open returns the facts of a sample. An Image never changes, so the tests share
// it, and the process ends before the file needs closing.
func open(t *testing.T, name string) *facts.Image {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("backward_gt", "out")
	if strings.Contains(name, "-bw-") {
		dir = "rsi_samples"
	}
	path := filepath.Join(home, "dev", dir, "dart-"+name+".so")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("sample %s is absent", path)
	}
	if opened[name] == nil {
		img, err := facts.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		opened[name] = img
	}
	return opened[name]
}

func each(t *testing.T, names []string, f func(t *testing.T, img *facts.Image)) {
	for _, name := range names {
		t.Run(name, func(t *testing.T) { f(t, open(t, name)) })
	}
}

func funcNamed(t *testing.T, img *facts.Image, name string) facts.Func {
	t.Helper()
	for _, f := range img.Funcs() {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("no function %s", name)
	return facts.Func{}
}

// bwFuncs are the functions of the ground truth sources.
func bwFuncs(img *facts.Image) []facts.Func {
	var out []facts.Func
	for _, f := range img.Funcs() {
		if bwName.MatchString(f.Name) {
			out = append(out, f)
		}
	}
	return out
}

var bwName = regexp.MustCompile(`^(new )?[Bb]w`)

func words(ws ...uint32) []byte {
	var out []byte
	for _, w := range ws {
		out = binary.LittleEndian.AppendUint32(out, w)
	}
	return out
}

func blocks(t *testing.T, img *facts.Image, name string) (fn facts.Func, reachable, slow []uint64) {
	t.Helper()
	fn = funcNamed(t, img, name)
	reachable, slow, err := Blocks(img, fn)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return fn, reachable, slow
}

func TestBlocks(t *testing.T) {
	// The block that only calls StackOverflowSharedWithoutFPURegs.
	for name, want := range map[string]uint64{arm313: 0x2d0a38, x64313: 0x2ebe55} {
		t.Run("bwFib "+name, func(t *testing.T) {
			_, reachable, slow := blocks(t, open(t, name), "bwFib")
			if !slices.Equal(slow, []uint64{want}) || len(reachable) != 6 || !slices.Contains(reachable, want) {
				t.Errorf("reachable %#x, slow path %#x", reachable, slow)
			}
		})
	}
	// Case n loads its string at start + 8*n and returns.
	for name, first := range map[string]uint64{arm313: 0x2cffc8, x64313: 0x2eb3dd} {
		t.Run("bwSwitchDense "+name, func(t *testing.T) {
			fn, reachable, slow := blocks(t, open(t, name), "bwSwitchDense")
			for n := range uint64(18) {
				if va := first + 8*n; !slices.Contains(reachable, va) || slices.Contains(slow, va) {
					t.Errorf("case %d at %#x is not reachable: %#x", n, va, reachable)
				}
			}
			if len(slow) != 1 { // the box of the index, which nothing reads
				t.Errorf("slow path %#x", slow)
			}
			for _, va := range reachable {
				if fn.Code[va-fn.VA] == 0xCC {
					t.Errorf("padding at %#x is a block", va)
				}
			}
		})
	}
	t.Run("division by zero", func(t *testing.T) {
		each(t, reference, func(t *testing.T, img *facts.Image) {
			_, reachable, slow := blocks(t, img, "bwDivVar")
			if len(slow) != 1 {
				t.Fatalf("reachable %#x, slow path %#x", reachable, slow)
			}
			c, err := decode(img, funcNamed(t, img, "bwDivVar"))
			if err != nil {
				t.Fatal(err)
			}
			names := map[string]bool{}
			for _, i := range c.block(slow[0]) {
				names[c.stubCalls[i.va]] = true
			}
			if !names["IntegerDivisionByZeroException"] {
				t.Errorf("the slow path at %#x calls %v", slow[0], names)
			}
		})
	})
	t.Run("the code of handlers is not reachable", func(t *testing.T) {
		if _, reachable, _ := blocks(t, open(t, arm313), "bwMultiCatch"); slices.Contains(reachable, 0x2cfdcc) {
			t.Errorf("reachable %#x", reachable)
		}
	})
	t.Run("every bw function", func(t *testing.T) {
		each(t, reference, func(t *testing.T, img *facts.Image) {
			fns := bwFuncs(img)
			if len(fns) < 70 {
				t.Fatalf("only %d functions", len(fns))
			}
			for _, fn := range fns {
				reachable, slow, err := Blocks(img, fn)
				if err != nil || len(reachable) == 0 || reachable[0] != fn.VA+fn.Entry || len(slow) >= len(reachable) {
					t.Errorf("%s: reachable %#x, slow path %#x, %v", fn.Name, reachable, slow, err)
				}
			}
		})
	})
}

func TestBlocksOfAnUnknownJump(t *testing.T) {
	fn := facts.Func{VA: 0x1000, Size: 8, Name: "f", Code: words(0xd61f0040, 0xd65f03c0)} // BR X2; RET
	img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{fn}, nil, nil)
	if _, _, err := Blocks(img, fn); !errors.Is(err, ErrIndirectJump) {
		t.Errorf("error %v", err)
	}
}

// Nobody knows what lies behind bytes that x86asm cannot decode. It gives no error
// for the first two.
func TestBlocksOfUndecodableCode(t *testing.T) {
	for name, unknown := range map[string][]byte{
		"andn eax, eax, eax":       {0xc4, 0xe2, 0x78, 0xf2, 0xc0},
		"vaddps xmm0, xmm0, xmm1":  {0xc5, 0xf8, 0x58, 0xc1},
		"vaddps zmm0, zmm0, zmm1":  {0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1},
		"half of mov rax, [rcx+7]": {0x48, 0x8b, 0x41},
	} {
		// test rdi, rdi; je .+1; ret; unknown
		code := slices.Concat([]byte{0x48, 0x85, 0xff, 0x74, 0x01, 0xc3}, unknown)
		fn := facts.Func{VA: 0x1000, Size: len(code), Name: "f", Code: code}
		img := facts.Synthetic("3.13.0", binfmt.ArchX86_64, true, []facts.Func{fn}, nil, nil)
		if got, _, err := Blocks(img, fn); !errors.Is(err, ErrUndecodable) {
			t.Errorf("%s: blocks %#x, %v", name, got, err)
		}
	}
}

// A pool offset past 32 KiB takes an ADD, and targets outside the function are no
// jump table.
func TestJumpTable(t *testing.T) {
	table := func(to ...uint32) facts.PoolSlot { return facts.PoolSlot{Class: -1, Data: words(to...)} }
	code := words(
		0x91401370, // ADD X16, X27, #4, LSL #12
		0xf9400a01, // LDR X1, [X16, #16]
		0x8b20c430, // ADD X16, X1, W0, SXTW #1
		0xb8817201, // LDURSW X1, [X16, #23]
		0x10ffff82, // ADR X2, .-16
		0x8b010042, // ADD X2, X2, X1
		0xd61f0040, // BR X2
		0xd65f03c0, // RET
		0xd65f03c0, // RET
	)
	for _, x := range []struct {
		name string
		slot facts.PoolSlot
		want []uint64
	}{
		{"two cases", table(28, 32), []uint64{0x1000, 0x101c, 0x1020}},
		{"outside", table(28, 36), nil},
		{"between two instructions", table(28, 30), nil},
		{"no table", facts.PoolSlot{Kind: cluster.PoolImmediate, Class: -1}, nil},
	} {
		t.Run(x.name, func(t *testing.T) {
			pool := make([]facts.PoolSlot, 2049) // entry 2048 lies at 0x4010
			for n := range pool {
				pool[n] = facts.PoolSlot{IsSmi: true, Class: -1}
			}
			pool[2048] = x.slot
			fn := facts.Func{VA: 0x1000, Size: len(code), Name: "f", Code: code}
			img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{fn}, nil, pool)
			got, _, err := Blocks(img, fn)
			if !slices.Equal(got, x.want) || (err != nil) != (x.want == nil) {
				t.Errorf("blocks %#x, %v, want %#x", got, err, x.want)
			}
		})
	}
}

// The registers an ARM64 instruction reads, against the text x/arch gives the same
// word, on all code of the bw functions.
func TestReadsARM64(t *testing.T) {
	register := regexp.MustCompile(`\b[XW](\d+)\b`)
	each(t, []string{arm313, arm210}, func(t *testing.T, img *facts.Image) {
		checked := 0
		for _, fn := range bwFuncs(img) {
			for at := 0; at+4 <= len(fn.Code); at += 4 {
				raw := binary.LittleEndian.Uint32(fn.Code[at:])
				inst, err := arm64.DecodeInst(fn.Code[at:])
				if err != nil {
					continue
				}
				op, operands, _ := strings.Cut(inst.String(), " ")
				written := 1 // operands that are only written, in front
				switch {
				case strings.HasPrefix(op, "ST"), strings.HasPrefix(op, "CB"), strings.HasPrefix(op, "TB"),
					op == "CMP", op == "CMN", op == "TST", op == "BLR", op == "BR", op == "RET", op == "MOVK", op == "BFXIL", op == "BFI":
					written = 0
				case strings.HasPrefix(op, "LDP"):
					written = 2
				}
				var want uint32
				for n, o := range strings.Split(operands, ",") {
					if n < written {
						continue
					}
					for _, m := range register.FindAllStringSubmatch(o, -1) {
						r, _ := strconv.Atoi(m[1])
						want |= 1 << r
					}
				}
				checked++
				if got := decodeARM64(raw, 0).reads; got != want {
					t.Errorf("%s+%#x %v: reads %#x, want %#x", fn.Name, at, inst, got, want)
				}
			}
		}
		if checked < 2000 {
			t.Errorf("only %d instructions", checked)
		}
	})
}

func TestReadsX64(t *testing.T) {
	const rax, rcx, rdx, rbx, rsi, rdi = 1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 6, 1 << 7
	for _, x := range []struct {
		name  string
		code  []byte
		reads uint32
	}{
		{"mov rax, rcx", []byte{0x48, 0x89, 0xc8}, rcx},
		{"add rax, rcx", []byte{0x48, 0x01, 0xc8}, rax | rcx},
		{"xor eax, eax", []byte{0x31, 0xc0}, 0},
		{"xor eax, ecx", []byte{0x31, 0xc8}, rax | rcx},
		{"mov [rax+7], rcx", []byte{0x48, 0x89, 0x48, 0x07}, rax | rcx},
		{"mov rax, [rcx+rdx*8+1]", []byte{0x48, 0x8b, 0x44, 0xd1, 0x01}, rcx | rdx},
		{"lea rax, [rcx+rcx]", []byte{0x48, 0x8d, 0x04, 0x09}, rcx},
		{"cqo", []byte{0x48, 0x99}, rax},
		{"idiv rcx", []byte{0x48, 0xf7, 0xf9}, rax | rcx | rdx},
		{"imul rcx", []byte{0x48, 0xf7, 0xe9}, rax | rcx},
		{"imul rax, rcx", []byte{0x48, 0x0f, 0xaf, 0xc1}, rax | rcx},
		{"imul rax, rcx, 3", []byte{0x48, 0x6b, 0xc1, 0x03}, rcx},
		{"sar rbx, 30", []byte{0x48, 0xc1, 0xfb, 0x1e}, rbx},
		{"xchg rax, rdx", []byte{0x48, 0x92}, rax | rdx},
		{"rep movsb", []byte{0xf3, 0xa4}, rcx | rsi | rdi},
		{"call rcx", []byte{0xff, 0xd1}, rcx},
		{"cmp rdi, rcx", []byte{0x48, 0x39, 0xcf}, rcx | rdi},
	} {
		i, ok := decodeX64(x.code, 0)
		if !ok || i.size != len(x.code) || i.reads != x.reads {
			t.Errorf("%s: %+v", x.name, i)
		}
	}
}

// Every model of a stub cites its source, and says nothing about versions and
// stubs that nobody has looked at.
func TestModel(t *testing.T) {
	const arm, x64 = binfmt.ArchARM64, binfmt.ArchX86_64
	for _, x := range []struct {
		version, stub string
		arch          binfmt.Arch
		effect        Effect
		result        int
	}{
		{"3.13.0", "StackOverflowSharedWithoutFPURegs", arm, Omitted, -1},
		{"2.10.0", "StackOverflowSharedWithFPURegs", x64, Omitted, -1},
		{"3.13.0", "WriteBarrierWrappers", arm, Omitted, -1},
		{"3.13.0", "ArrayWriteBarrier", x64, Omitted, -1},
		{"3.13.0", "AllocateMintSharedWithFPURegs", x64, Box, 0},
		{"2.10.0", "AllocateDouble", arm, Box, 0},
		{"3.13.0", "new BwVec", arm, Allocates, 0},
		{"2.10.0", "AllocateArray", x64, Allocates, 0},
		{"3.13.0", "AllocateUint8Array", x64, Allocates, 0},
		{"3.13.0", "RangeErrorSharedWithoutFPURegs", arm, Throws, -1},
		{"3.13.0", "IntegerDivisionByZeroException", arm, Throws, -1},
		{"3.13.0", "assert type is BwA", arm, TypeTest, -1},
		{"3.13.0", "InstanceOf", x64, TypeTest, 0},
		{"3.13.0", "Subtype2TestCache", arm, Omitted, 7},
		{"3.13.0", "Subtype2TestCache", x64, Omitted, 8},
		{"2.10.0", "Subtype2TestCache", arm, Omitted, 1},
		{"2.10.0", "Subtype2TestCache", x64, Omitted, 8},
		{"2.10.0", "OptimizedIdenticalWithNumberCheck", x64, Compares, -1},
		{"3.13.0", "InitLateFinalStaticField", x64, Opaque, 0},
	} {
		m, ok := Model(x.version, x.arch, x.stub)
		if !ok || m.Effect != x.effect || m.Result != x.result || !strings.Contains(m.Cite, "SDK @") {
			t.Errorf("%s %s: %+v, %v", x.version, x.stub, m, ok)
		}
	}
	for _, x := range [][2]string{
		{"3.13.0", "Await"}, {"3.13.0", "NoSuchStub"}, {"3.13.0", ""}, {"3.13.0", "SharedWithoutFPURegs"},
		{"2.13.0", "AllocateClosure"}, {"9.9.9", "AllocateArray"},
	} {
		if m, ok := Model(x[0], arm, x[1]); ok {
			t.Errorf("%v has the model %+v", x, m)
		}
	}
	if m, ok := Model("3.13.0", binfmt.ArchARM32, "AllocateArray"); ok {
		t.Errorf("ARM32 has the model %+v", m)
	}
}

// Only the variants for a closure with instantiator type arguments read them, and only
// from 3.13 on is there a length.
func TestOperandsOfAllocateClosure(t *testing.T) {
	for _, x := range []struct {
		version, stub string
		arm, x64      []int
	}{
		{"2.14.0", "AllocateClosure", []int{1, 2}, []int{3, 2}},
		{"3.1.0", "AllocateClosure", []int{1, 2}, []int{3, 2}},
		{"3.4.3", "AllocateClosure", []int{1, 2}, []int{3, 2}},
		{"3.12.2", "AllocateClosure", []int{1, 2}, []int{3, 2}},
		{"3.4.3", "AllocateClosureTA", []int{1, 2, 3}, []int{3, 2, 1}},
		{"3.12.2", "AllocateClosureTA", []int{1, 2, 3}, []int{3, 2, 1}},
		{"3.13.0", "AllocateClosure1", []int{1, 3, 2}, []int{3, 1, 2}},
	} {
		for arch, want := range map[binfmt.Arch][]int{binfmt.ArchARM64: x.arm, binfmt.ArchX86_64: x.x64} {
			if m, ok := Model(x.version, arch, x.stub); !ok || !slices.Equal(m.Args, want) {
				t.Errorf("%s %s on %s: operands %v, want %v", x.version, x.stub, arch, m.Args, want)
			}
		}
	}
}

// bwMultiCatch keeps X2 and X4 alive across the BL at 0x2cfda8. BoxInt64Instr
// reserves only kTempReg, R1 or RBX.
func TestSharedStubPreservesRegisters(t *testing.T) {
	img := open(t, arm313)
	raw := binary.LittleEndian.Uint32(funcNamed(t, img, "bwMultiCatch").Code[0x2cfda8-0x2cfd18:])
	target, _ := arm64.BL(raw, 0x2cfda8)
	stub, _ := img.StubAt(target)
	if stub.Name != "AllocateMintSharedWithoutFPURegs" {
		t.Fatalf("the call leads to %+v", stub)
	}
	for arch, want := range map[binfmt.Arch][]int{binfmt.ArchARM64: {1, 16, 17}, binfmt.ArchX86_64: {3, 11}} {
		m, ok := Model(img.Version, arch, stub.Name)
		slices.Sort(m.Clobbers)
		if !ok || !slices.Equal(m.Clobbers, want) || !m.ClobbersFP {
			t.Errorf("%s: %+v", arch, m)
		}
	}
	// A type test keeps its four operands: SDK @3.13.0 constants_arm64.h:251-253.
	m, _ := Model(img.Version, binfmt.ArchARM64, "assert type is int")
	for r := range 25 {
		if kept, clobbered := slices.Contains([]int{0, 1, 2, 8}, r), slices.Contains(m.Clobbers, r); kept && clobbered {
			t.Errorf("a type test clobbers X%d", r)
		}
	}
}
