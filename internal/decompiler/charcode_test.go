package decompiler

import (
	"strings"
	"testing"
)

// Real code: StringTools.countVowels (compare_sample, Dart 3.9.2), the inlined
// `s[i]` of `vowels.contains(s[i])` -- LoadCodeUnits, then
// OneByteStringFromCharCode through the Thread's one-character symbol table --
// followed here by a return of the string it produced.
func TestOneCharSymbolLoadIsFromCharCode(t *testing.T) {
	facts := binaryFacts{thread: true, compressed: true}
	a64 := emitA64With(t, "3.9.2", 0x1ee440, facts,
		0x8B050090, // add x16, x4, x5
		0x39403E00, // ldrb w0, [x16, #15]
		0xD37FF801, // lsl x1, x0, #1          SmiTag
		0xF9415B42, // ldr x2, [x26, #688]     THR.predefined_symbols_address
		0x93417C30, // sbfx x16, x1, #1, #31   SmiUntag
		0xF8707842, // ldr x2, [x2, x16, lsl #3]
		0xAA0203E0, // mov x0, x2
		0xD65F03C0) // ret
	x64 := emitX64With(t, "3.9.2", 0x213642, facts, []byte{
		0x4A, 0x0F, 0xB6, 0x44, 0x02, 0x0F, // movzx rax, byte [rdx+r8+0xf]
		0x48, 0x8D, 0x1C, 0x00, // lea rbx, [rax+rax]     SmiTag
		0x0B, 0xDB, // or ebx, ebx                        compressed Smi
		0x49, 0x8B, 0xB6, 0xB0, 0x02, 0x00, 0x00, // mov rsi, [r14+0x2b0]
		0x48, 0x8B, 0x34, 0x9E, // mov rsi, [rsi+4*rbx]
		0x48, 0x89, 0xF0, // mov rax, rsi
		0xC3, // ret
	})
	for _, c := range []struct{ arch, got, code string }{
		// x4 is ARGS_DESC_REG, seeded `argsDesc` at entry; this snippet is
		// cut out of the loop, where it holds the string.
		{"arm64", a64, "(argsDesc + x5).f15"},
		{"x64", x64, "*(rdx + r8 + 15)"},
	} {
		wantIn(t, c.arch, c.got, "return String.fromCharCode("+c.code+");")
		if strings.Contains(c.got, "predefined_symbols_address") {
			t.Errorf("%s: the symbol table printed as memory:\n%s", c.arch, c.got)
		}
	}
}

// Only a load from the symbol table itself, at offset 0, is the call: any
// other indexed load stays memory.
func TestOneCharSymbolLoadNeedsTheTable(t *testing.T) {
	facts := binaryFacts{thread: true, compressed: true}
	got := emitA64With(t, "3.9.2", 0x1000, facts,
		0xD37FF801, // lsl x1, x0, #1
		0x93417C30, // sbfx x16, x1, #1, #31
		0xF8707862, // ldr x2, [x3, x16, lsl #3]
		0xAA0203E0, // mov x0, x2
		0xD65F03C0) // ret
	if strings.Contains(got, "fromCharCode") {
		t.Errorf("an ordinary indexed load read as String.fromCharCode:\n%s", got)
	}
}
