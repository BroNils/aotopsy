package machine

import (
	"math/bits"
	"slices"
	"testing"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
)

func TestTouchesFP(t *testing.T) {
	const unknown = 1 << 31
	type masks struct{ reads, writes uint32 }
	check := func(name string, arch binfmt.Arch, i Instruction, want masks) {
		t.Helper()
		var got masks
		for n := range 16 {
			reads, writes, known := i.TouchesFP(arch, n)
			if reads {
				got.reads |= 1 << n
			}
			if writes {
				got.writes |= 1 << n
			}
			if !known {
				got.reads |= unknown
			}
		}
		if got != want {
			t.Errorf("%s: reads %#x and writes %#x, want %#x and %#x", name, got.reads, got.writes, want.reads, want.writes)
		}
	}
	for _, c := range []struct {
		name string
		raw  uint32
		want masks
	}{
		{"FADD D3, D1, D4", 0x1e642823, masks{1<<1 | 1<<4, 1 << 3}},
		{"FCMP D15, D4", 0x1e6421e0, masks{1<<15 | 1<<4, 0}},
		{"FCMP D2, #0.0", 0x1e602048, masks{1 << 2, 0}},
		{"FMOV D1, #1.5", 0x1e6f1001, masks{0, 1 << 1}},
		{"FNEG D2, D4", 0x1e614082, masks{1 << 4, 1 << 2}},
		{"FCSEL D0, D1, D2, EQ", 0x1e620c20, masks{1<<1 | 1<<2, 1}},
		{"FMADD D0, D1, D2, D3", 0x1f420c20, masks{1<<1 | 1<<2 | 1<<3, 1}},
		{"SCVTF D1, X2", 0x9e620041, masks{0, 1 << 1}},
		{"FCVTZS X0, D2", 0x9e780040, masks{1 << 2, 0}},
		{"FMOV X0, D2", 0x9e660040, masks{1 << 2, 0}},
		{"FMOV D2, X0", 0x9e670002, masks{0, 1 << 2}},
		{"MOV V5.16B, V9.16B", 0x4ea91d25, masks{1 << 9, 1 << 5}},
		{"EOR V9.16B, V9.16B, V9.16B", 0x6e291d29, masks{0, 1 << 9}},
		{"LDR D0, [X27,#25632]", 0xfd721360, masks{0, 1}},
		{"STUR D3, [X0,#7]", 0xfc007003, masks{1 << 3, 0}},
		{"STP D13, D12, [X15,#-16]!", 0x6dbf31ed, masks{1<<13 | 1<<12, 0}},
		{"LDP D9, D8, [X15], #16", 0x6cc121e9, masks{0, 1<<9 | 1<<8}},
		{"FMAX V3.2D, V1.2D, V2.2D", 0x4e62f423, masks{1<<1 | 1<<2, 1 << 3}},
		{"FMIN V3.2D, V1.2D, V2.2D", 0x4ee2f423, masks{1<<1 | 1<<2, 1 << 3}},
		{"FADD V2.4S, V0.4S, V1.4S", 0x4e21d402, masks{1 | 1<<1, 1 << 2}},
		{"FMUL V2.4S, V0.4S, V1.4S", 0x6e21dc02, masks{1 | 1<<1, 1 << 2}},
		{"ADD V2.4S, V0.4S, V1.4S", 0x4ea18402, masks{1 | 1<<1, 1 << 2}},
		{"MOV X7, V1.D[0]", 0x4e083c27, masks{1 << 1, 0}},
		{"FMLA V3.2D, V1.2D, V2.2D", 0x4e62cc23, masks{unknown, 0}},
		{"MOV X0, X1", 0xaa0103e0, masks{}},
		{"LDR X0, [X1]", 0xf9400020, masks{}},
		{"B .", 0x14000000, masks{}},
	} {
		check(c.name, binfmt.ArchARM64, Instruction{Raw: c.raw}, c.want)
	}
	for _, c := range []struct {
		name string
		code []byte
		want masks
	}{
		{"addsd xmm1, xmm3", []byte{0xf2, 0x0f, 0x58, 0xcb}, masks{1<<1 | 1<<3, 1 << 1}},
		{"movaps xmm1, xmm3", []byte{0x0f, 0x28, 0xcb}, masks{1 << 3, 1 << 1}},
		{"movsd xmm0, [rax+7]", []byte{0xf2, 0x0f, 0x10, 0x40, 0x07}, masks{0, 1}},
		{"movsd [rax+7], xmm0", []byte{0xf2, 0x0f, 0x11, 0x40, 0x07}, masks{1, 0}},
		{"comisd xmm0, xmm1", []byte{0x66, 0x0f, 0x2f, 0xc1}, masks{1<<0 | 1<<1, 0}},
		{"xorps xmm1, xmm1", []byte{0x0f, 0x57, 0xc9}, masks{0, 1 << 1}},
		{"xorpd xmm1, xmm2", []byte{0x66, 0x0f, 0x57, 0xca}, masks{1<<1 | 1<<2, 1 << 1}},
		{"addpd xmm1, xmm3", []byte{0x66, 0x0f, 0x58, 0xcb}, masks{1<<1 | 1<<3, 1 << 1}},
		{"pmovmskb ecx, xmm3", []byte{0x66, 0x0f, 0xd7, 0xcb}, masks{1 << 3, 0}},
		{"cvttsd2si rax, xmm0", []byte{0xf2, 0x48, 0x0f, 0x2c, 0xc0}, masks{1, 0}},
		{"mov rax, rcx", []byte{0x48, 0x89, 0xc8}, masks{}},
	} {
		x, err := x86asm.Decode(c.code, 64)
		if err != nil {
			t.Fatal(c.name, err)
		}
		check(c.name, binfmt.ArchX86_64, Instruction{X: x}, c.want)
	}
}

// Everything that a function goes on with after a suspension is part of it: on x86-64 it
// lies behind an epilogue.
func TestDecodeBehindASuspension(t *testing.T) {
	each(t, []string{arm313, x64313}, func(t *testing.T, img *facts.Image) {
		d, err := Decode(img, funcNamed(t, img, "bwAwaitLoop"))
		if err != nil {
			t.Fatal(err)
		}
		suspensions := 0
		for _, va := range d.All() {
			i, _ := d.At(va)
			if sdk.ClassifyStubRole(img.Version, i.Stub) != sdk.StubRoleAsyncAwait {
				continue
			}
			suspensions++
			resumed := i.End
			if img.Arch == binfmt.ArchX86_64 {
				resumed += 5
			}
			if next, ok := d.At(resumed); !slices.Contains(i.Next, resumed) || !ok || len(next.Next) == 0 {
				t.Errorf("the call at %#x goes on at %#x, want %#x", va, i.Next, resumed)
			}
		}
		if suspensions == 0 {
			t.Error("no call of a suspend stub")
		}
	})
}

// A function with optional parameters is called with a descriptor of the arguments that
// the caller has given.
func TestDescriptorOfACall(t *testing.T) {
	each(t, []string{arm313, x64313, arm210, x64210}, func(t *testing.T, img *facts.Image) {
		shapes := map[string][]facts.ArgsDescriptor{"bwWithOpt": nil, "bwWithNamed": nil}
		for _, fn := range img.Funcs() {
			d, err := Decode(img, fn)
			if err != nil {
				t.Fatal(err)
			}
			for _, va := range d.All() {
				i, _ := d.At(va)
				callee, _ := img.Func(i.Target)
				idx, ok := d.Descriptor(i)
				if _, wanted := shapes[callee.Name]; !i.Call || i.Target == 0 || !wanted {
					continue
				}
				if s, _ := img.Pool(idx); ok && s.ArgsDesc != nil {
					shapes[callee.Name] = append(shapes[callee.Name], *s.ArgsDesc)
				} else {
					t.Errorf("the call of %s at %#x has no descriptor", callee.Name, va)
				}
			}
		}
		for name, got := range shapes {
			slices.SortFunc(got, func(a, b facts.ArgsDescriptor) int { return a.Count - b.Count })
			if len(got) != 2 || got[0].Count != 1 || got[1].Count != 2 || (name == "bwWithNamed") != (len(got[1].Names) == 1) {
				t.Errorf("%s is called with %+v", name, got)
			}
		}
	})
}

// The stub that allocates an object of a class takes type arguments only if the class has
// some; any other call has no known operands.
func TestOperandsOfAllocations(t *testing.T) {
	each(t, []string{arm313, x64313, arm210}, func(t *testing.T, img *facts.Image) {
		plain, generic := 0, 0
		for _, fn := range img.Funcs() {
			if plain > 20 && generic > 20 {
				return
			}
			d, err := Decode(img, fn)
			if err != nil {
				t.Fatal(err)
			}
			for _, va := range d.All() {
				i, _ := d.At(va)
				if !i.Call {
					continue
				}
				gprs, ok := d.Operands(i)
				if ok && i.Stub == "" {
					t.Errorf("%s: operands of the call at %#x, which leads to no stub", fn.Name, va)
				}
				if s, isStub := img.StubAt(i.Target); isStub && s.Class >= 0 {
					c, _ := img.Class(s.Class)
					if want := min(c.TypeArgs, 1); bits.OnesCount32(gprs) != want {
						t.Errorf("%s: the stub for %s takes %#x", fn.Name, c.Name, gprs)
					}
					if c.TypeArgs == 0 {
						plain++
					} else {
						generic++
					}
				}
			}
		}
		t.Errorf("only %d allocations of plain classes and %d of generic ones", plain, generic)
	})
}
