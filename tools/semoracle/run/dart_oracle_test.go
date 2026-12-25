//go:build semoracle

package run

import (
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
)

// Two fields are compared, and if they are the same the code computes with one of the words. So
// both are integers, whatever objects they lie in, and `==` is right.
func TestSameIntegerInTwoFields(t *testing.T) {
	const number = "arg0.f7.toSigned(32) >> 1"
	for _, c := range []struct {
		name  string
		arch  binfmt.Arch
		code  string
		value string // if they are the same
	}{
		{"arm64", binfmt.ArchARM64, "237040b8447040b87f00046b61000054607c4193c0035fd6200580d2c0035fd6", number},
		{"x64", binfmt.ArchX86_64, "8b4f078b560739d175074863c148d1f8c3b829000000c3", number},
		// The search learns late that they are integers: only for an arg2 of 777.
		{"arm64, late", binfmt.ArchARM64, "247040b8457040b89f00056ba10000547f240cf1a1000054807c4193c0035fd6200580d2c0035fd6e00080d2c0035fd6", "arg2 == 777 ? " + number + " : 7"},
		{"x64, late", binfmt.ArchX86_64, "8b4f078b460739c175104881fa09030000750d4863c148d1f8c3b829000000c3b807000000c3", "arg2 == 777 ? " + number + " : 7"},
	} {
		img, fn := assembled(t, c.arch, c.code)
		got := verdictsBySeed(img, "dynamic f(dynamic arg0, dynamic arg1, int arg2) {\n  return (arg0.f7 == arg1.f7) ? ("+c.value+") : 41;\n}\n", fn)
		// It is honest for a few seeds, as the upper half of a compressed negative number is
		// undefined, or thin, as not every seed comes to all points. With objects in the fields it
		// is honest for 20 and more.
		if got[judge.Equal] < 20 || got[judge.Differs] > 0 {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// A text means what it means in Dart, not what the code does with the same operands.
func TestTextsMeanWhatTheyMeanInDart(t *testing.T) {
	ct := snapshot.ProfileForVersion("3.13.0").CIDs
	latin := facts.PoolSlot{IsStr: true, Str: "backward", Ref: 40, Class: int32(ct.OneByteString)}
	greek := facts.PoolSlot{IsStr: true, Str: "βackwαrδ", Ref: 41, Class: int32(ct.TwoByteString)}
	for _, c := range []struct {
		name       string
		arm64, x64 string
		pool       []facts.PoolSlot
		params     string
		texts      map[string]judge.Verdict // the result
	}{
		{
			// ldrb w0, ["backward" + 15 + (arg0 & 7)]
			"a code unit of one byte",
			"620b40f9210840925000018b003e4039c0035fd6", "498b4f0f4883e7070fb644390fc3",
			[]facts.PoolSlot{latin}, "int arg0",
			map[string]judge.Verdict{
				`"backward".codeUnitAt(arg0 & 7)`:       judge.Equal,
				`"backward"[arg0 & 7]`:                  judge.Differs,
				`"backward".codeUnitAt(arg0 & 3)`:       judge.Differs,
				`"backward"[arg0 & 7].codeUnitAt(0)`:    judge.Equal,
				`"backward".codeUnitAt((arg0 & 7) + 1)`: judge.Differs,
			},
		},
		{
			"a code unit of two bytes",
			"620b40f9210840925004018b00f24078c0035fd6", "498b4f0f4883e7070fb744790fc3",
			[]facts.PoolSlot{greek}, "int arg0",
			map[string]judge.Verdict{
				`"βackwαrδ".codeUnitAt(arg0 & 7)`: judge.Equal,
				`"βackwαrδ"[arg0 & 7]`:            judge.Differs,
			},
		},
		{
			// The byte is the index in the VM's table of strings, which lies at THR+0x2b0.
			"a character",
			"620b40f9210840925000018b033e4039405b41f9007863f8c0035fd6", "498b4f0f4883e7070fb654390f498b86b0020000488b04d0c3",
			[]facts.PoolSlot{latin}, "int arg0",
			map[string]judge.Verdict{
				`"backward"[arg0 & 7]`:                                 judge.Equal,
				`"backward".codeUnitAt(arg0 & 7)`:                      judge.Differs,
				`String.fromCharCode("backward".codeUnitAt(arg0 & 7))`: judge.Equal,
				`"backward"[arg0 & 3]`:                                 judge.Differs,
			},
		},
		{
			// Only the load says that arg0 is a String.
			"a code unit of an argument, one byte",
			"420840923000028b003e4039c0035fd6", "4883e6070fb644370fc3",
			nil, "dynamic arg0, int arg1",
			map[string]judge.Verdict{
				`arg0.codeUnitAt(arg1 & 7)`:             judge.Equal,
				`arg0[arg1 & 7]`:                        judge.Honest,
				`(arg0 as String).codeUnitAt(arg1 & 7)`: judge.Honest,
				`arg0.codeUnitAt(nobody)`:               judge.Honest,
			},
		},
		{
			"a code unit of a field",
			"237040b863801c8b420840927000028b003e4039c0035fd6", "8b4f0749034e584883e6070fb644310fc3",
			nil, "dynamic arg0, int arg1",
			map[string]judge.Verdict{`arg0.f7.codeUnitAt(arg1 & 7)`: judge.Equal, `arg0.source.codeUnitAt(arg1 & 7)`: judge.Honest},
		},
		{
			"a code unit of an argument, two bytes",
			"420840923004028b00f24078c0035fd6", "4883e6070fb744770fc3",
			nil, "dynamic arg0, int arg1",
			map[string]judge.Verdict{`arg0.codeUnitAt(arg1 & 7)`: judge.Equal, `arg0[arg1 & 7]`: judge.Honest},
		},
		{
			// cmp arg0, arg1: the class of arg0 can define ==.
			"the same object",
			"3f0002eb61000054a00780d2c0035fd6200580d2c0035fd6", "4839f77506b83d000000c3b829000000c3",
			nil, "dynamic arg0, dynamic arg1",
			map[string]judge.Verdict{
				"identical(arg0, arg1) ? 61 : 41": judge.Equal,
				"arg0 == arg1 ? 61 : 41":          judge.Honest,
				"arg0 == arg1 ? 61 : 42":          judge.Differs, // for any two objects that are not equal
			},
		},
		{
			// cmp [arg0, #7], [arg1, #7]
			"the same object in two fields",
			"237040b8447040b87f00046b61000054a00780d2c0035fd6200580d2c0035fd6", "8b4f078b560739d17506b83d000000c3b829000000c3",
			nil, "dynamic arg0, dynamic arg1",
			// identical(arg0.f7, arg1.f7) is honest for a few seeds: the upper half of a compressed
			// negative number is undefined.
			map[string]judge.Verdict{"arg0.f7 == arg1.f7 ? 61 : 41": judge.Honest, "arg0.f7 != arg1.f7 ? 42 : 61": judge.Differs},
		},
		{
			// cset x0, eq; x0 * 4 + 3. The code computes with the outcome, not with the words.
			"the same object, as a number",
			"3f0002ebe0179f9a00f47ed3000c0091c0035fd6", "31c04839f70f94c048c1e0024883c003c3",
			nil, "dynamic arg0, dynamic arg1",
			map[string]judge.Verdict{"identical(arg0, arg1) ? 7 : 3": judge.Equal, "arg0 == arg1 ? 7 : 3": judge.Honest},
		},
		{
			// (cset x0, ne) - 1 & 4 + 3
			"the same object, as a mask",
			"3f0002ebe0079f9a000400d100007e92000c0091c0035fd6", "31c04839f70f95c04883e8014883e0044883c003c3",
			nil, "dynamic arg0, dynamic arg1",
			map[string]judge.Verdict{"identical(arg0, arg1) ? 7 : 3": judge.Equal, "arg0 == arg1 ? 7 : 3": judge.Honest},
		},
		{
			// arg1 |= 511; strb arg1, [arg0, #23]; return arg1. The byte in memory is not the number.
			"a narrow store",
			"402040b2205c0039c0035fd6", "4889f0480dff010000884717c3",
			nil, "dynamic arg0, int arg1",
			map[string]judge.Verdict{"(arg0.f23 = arg1 | 511)": judge.Equal, "(arg0.f23 = arg1 | 511) == 0 ? 0 : arg0.f23": judge.Differs},
		},
		{
			// The same comparison of two numbers, for which it is `==`.
			"the same number",
			"3f0002eb61000054a00780d2c0035fd6200580d2c0035fd6", "4839f77506b83d000000c3b829000000c3",
			nil, "int arg0, int arg1",
			map[string]judge.Verdict{"arg0 == arg1 ? 61 : 41": judge.Equal},
		},
	} {
		for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: c.arm64, binfmt.ArchX86_64: c.x64} {
			img, fn := assembled(t, arch, code, c.pool...)
			for text, want := range c.texts {
				if got := verdictsBySeed(img, "dynamic f("+c.params+") {\n  return "+text+";\n}\n", fn); got[want] != 30 {
					t.Errorf("%s, %s, %s: %v, want only %s", c.name, arch, text, got, want)
				}
			}
		}
	}
}
