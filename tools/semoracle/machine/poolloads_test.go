package machine

import (
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/facts"
)

// bwInterp is 'a=$a b=$b c=$c' (backward_gt/src/backward_a.dart:184): an interpolation whose
// constant pieces are the three strings it loads, on both architectures and with either
// calling convention.
func TestPoolLoads(t *testing.T) {
	// A method extractor reaches the two objects that it loads through an ADD of a register
	// that holds the offset (SDK @2.17.6 runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:250-292,
	// assembler/assembler_arm64.cc:857-868 and :717-740). In the code of this one, MOVZ X17, #0xfcb0;
	// ADD X17, X27, X17; LDR X1, [X17] reads the extracted function, entry 8084, and the same with
	// #0xfca8 reads the Code of the stub that makes the closure, entry 8083.
	t.Run("method extractor", func(t *testing.T) {
		img := open(t, "2.17.6-arm64")
		d, err := Decode(img, funcNamed(t, img, "_HashMapKeyIterable.get:contains"))
		if err != nil {
			t.Fatal(err)
		}
		if got := d.PoolLoads(); !slices.Equal(got, []int{8083, 8084}) {
			t.Errorf("loads %v, want [8083 8084]", got)
		}
		s, _ := img.Pool(8083)
		if st, ok := img.StubAt(s.StubVA); !ok || st.Name != "BuildNonGenericMethodExtractor" {
			t.Errorf("entry 8083 is the stub %q", st.Name)
		}
	})
	each(t, []string{"2.12.0-arm64", "2.12.0-x64", "2.19.0-arm64", "2.19.0-x64", arm313, x64313, arm314, x64314}, func(t *testing.T, img *facts.Image) {
		d, err := Decode(img, funcNamed(t, img, "bwInterp"))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, idx := range d.PoolLoads() {
			if s, ok := img.Pool(idx); ok && s.IsStr {
				got = append(got, s.Str)
			}
		}
		slices.Sort(got)
		if want := []string{" b=", " c=", "a="}; !slices.Equal(got, want) {
			t.Errorf("bwInterp loads the strings %q, want %q", got, want)
		}
	})
}

// Every way in which the VM's assembler reads an entry of the pool (SDK @3.9.2
// runtime/vm/compiler/assembler/assembler_arm64.cc:439-531 and :733-754, assembler_x64.cc:1422-1427
// and :1574-1649; up to 2.17.6 also @2.17.6 assembler_arm64.cc:857-868 with :596-680, an ADD of
// the offset in a register), with what only looks like one. Entry i lies 16+8*i bytes behind the
// untagged pool pointer, which x86-64 code holds tagged.
func TestPoolLoadForms(t *testing.T) {
	var arm []byte
	for _, w := range []uint32{
		0xf9400f60,             // LDR X0, [X27,#24]: 1
		0x91402360, 0xf9409c00, // ADD X0, X27, #8, LSL #12; LDR X0, [X0,#312]: 4133
		0xfd401360, // LDR D0, [X27,#32]: 2
		0xa942fb65, // LDP X5, X30, [X27,#40]: 3 and 4
		// ADD X16, X27, #8, LSL #12; ADD X16, X16, #32; LDP X5, X30, [X16]: 4098 and 4099
		0x91402370, 0x91008210, 0xa9407a05,
		0xd2800200, 0xf2a00020, 0xf8606b60, // MOVZ X0, #16; MOVK X0, #1, LSL #16; LDR X0, [X27,X0]: 8192
		0xd2800302, 0xf2a00022, 0xfc626b60, // MOVZ X2, #24; MOVK X2, #1, LSL #16; LDR D0, [X27,X2]: 8193
		0xd2900311, 0x8b110371, 0xf9400221, // MOVZ X17, #0x8018; ADD X17, X27, X17; LDR X1, [X17]: 4097
		// MOVZ X17, #40; MOVK X17, #1, LSL #16; ADD X17, X27, X17; LDR X1, [X17]: 8195
		0xd2800511, 0xf2a00031, 0x8b110371, 0xf9400221,
		0xb27c33f1, 0x8b110371, 0xf9400221, // MOV X17, #0x1fff0 (ORR); ADD; LDR X1, [X17]: 16380
		0xf9400820, // LDR X0, [X1,#16]: a field
		0xf9002360, // STR X0, [X27,#64]: a store
		0xd65f03c0, // RET
		0xf9401f61, // LDR X1, [X27,#56]: 5, where only an exception handler gets to
	} {
		arm = binary.LittleEndian.AppendUint32(arm, w)
	}
	x64, err := hex.DecodeString("498b4717" + // MOV RAX, [R15+23]: 1
		"493b471f" + // CMP RAX, [R15+31]: 2
		"41ff7727" + // PUSH [R15+39]: 3
		"f2410f10472f" + // MOVSD XMM0, [R15+47]: 4
		"4d8b8f0f100000" + // MOV R9, [R15+4111]: 512
		"49894737" + // MOV [R15+55], RAX: a store
		"498b4638" + // MOV RAX, [R14+56]: a field of the Thread
		"c3" + // RET
		"498b5f3f") // MOV RBX, [R15+63]: 6, where only an exception handler gets to
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		arch binfmt.Arch
		code []byte
		want []int
	}{
		{binfmt.ArchARM64, arm, []int{1, 2, 3, 4, 5, 4097, 4098, 4099, 4133, 8192, 8193, 8195, 16380}},
		{binfmt.ArchX86_64, x64, []int{1, 2, 3, 4, 6, 512}},
	} {
		fn := facts.Func{VA: 0x1000, Size: len(c.code), Code: c.code}
		img := facts.Synthetic("3.13.0", c.arch, true, []facts.Func{fn}, nil, nil)
		d, err := Decode(img, fn)
		if err != nil {
			t.Fatal(err)
		}
		if got := d.PoolLoads(); !slices.Equal(got, c.want) {
			t.Errorf("%s: loads %v, want %v", c.arch, got, c.want)
		}
	}
}
