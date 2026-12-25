//go:build semoracle

package run

import (
	"fmt"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/replay"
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

// The compiler makes many things of an `==`. A right text is never accused, whatever it was,
// and it is equal where the code does not leave open what it means.
func TestRightEqualities(t *testing.T) {
	const open = judge.Honest
	ct := snapshot.ProfileForVersion("3.13.0").CIDs
	b := facts.PoolSlot{IsStr: true, Str: "b", Ref: 40, Class: int32(ct.OneByteString)}
	const objects = "dynamic arg0, dynamic arg1"
	for _, c := range []struct {
		name       string
		arm64, x64 string
		params     string
		texts      map[string]judge.Verdict // whole bodies, with "" for any verdict but differs
	}{
		{
			"64 bits", "3f0002eb61000054800080d2c0035fd6600080d2c0035fd6", "4839f77506b804000000c3b803000000c3", "int arg0, int arg1",
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": judge.Equal, "return arg0 != arg1 ? 3 : 4;": judge.Equal},
		},
		{
			// Words that differ in their upper halves only are none that a program compares so.
			"32 bits", "3f00026b61000054800080d2c0035fd6600080d2c0035fd6", "39f77506b804000000c3b803000000c3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": open, "return identical(arg0, arg1) ? 4 : 3;": ""},
		},
		{
			"32 bits, computed", "3f00026be0179f9a000c0091c0035fd6", "31c039f70f94c04883c003c3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": open, "return identical(arg0, arg1) ? 4 : 3;": ""},
		},
		{
			"32 bits, integers", "3f00026b61000054800080d2c0035fd6600080d2c0035fd6", "39f77506b804000000c3b803000000c3", "int arg0, int arg1",
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": ""},
		},
		{
			"numbers", "3f0002eb610000542000028bc0035fd6200002cbc0035fd6", "4839f77505488d0437c34889f84829f0c3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? arg0 + arg1 : arg0 - arg1;": ""},
		},
		{
			"null", "3f00166b61000054800080d2c0035fd6600080d2c0035fd6", "493bbe880000007506b804000000c3b803000000c3", "dynamic arg0",
			map[string]judge.Verdict{
				"return arg0 == null ? 4 : 3;":              judge.Equal,
				"return null == arg0 ? 4 : 3;":              judge.Equal,
				"final n = null; return arg0 == n ? 4 : 3;": judge.Equal,
			},
		},
		{
			"null, and then two objects",
			"3f00166ba10000545f00166be0000054600080d2c0035fd63f0002eb60000054600080d2c0035fd6800080d2c0035fd6",
			"493bbe88000000750f493bb6880000007411b803000000c34839f77406b803000000c3b804000000c3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": open, "return arg0 == null ? (arg1 == null ? 4 : 3) : (arg0 == arg1 ? 4 : 3);": open},
		},
		{
			"a loop until two objects are the same",
			"3f00026bc00000543f00166bc000005421b040b821801c8bfaffff17800080d2c0035fd6600080d2c0035fd6",
			"39f77412493bbe88000000740f8b7f0b49037e58ebeab804000000c3b803000000c3", objects,
			map[string]judge.Verdict{
				"while (arg0 != arg1) { if (arg0 == null) { return 3; } arg0 = arg0.f11; } return 4;":           open,
				"while (!identical(arg0, arg1)) { if (arg0 == null) { return 3; } arg0 = arg0.f11; } return 4;": "",
			},
		},
		{
			"an == that is called",
			"fd79bfa9fd030faafe0f009460002037800080d202000014600080d2ef031daafd79c1a8c0035fd6",
			"554889e5e8f73f0000a8107507b804000000eb05b8030000004889ec5dc3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": "", "return arg0 != arg1 ? 3 : 4;": ""},
		},
		{
			"an inlined == of two fields",
			"23b040b844b040b87f00046be100005423f040b844f040b87f00046b61000054800080d2c0035fd6600080d2c0035fd6",
			"8b470b3b460b750e8b470f3b460f7506b804000000c3b803000000c3", objects,
			map[string]judge.Verdict{
				"return arg0 == arg1 ? 4 : 3;":              open,
				"return arg0 != arg1 ? 3 : 4;":              open,
				"if (arg0 == arg1) { return 4; } return 3;": open,
			},
		},
		{
			"an inlined == of a double",
			"20f040fc41f040fc0020611e61000054800080d2c0035fd6600080d2c0035fd6",
			"f20f10470ff20f104e0f660f2fc17a087506b804000000c3b803000000c3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": open},
		},
		{
			"an inlined == of an integer",
			"23f040f844f040f87f0004eb61000054800080d2c0035fd6600080d2c0035fd6",
			"488b470f483b460f7506b804000000c3b803000000c3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": open},
		},
		{
			"the same object, or an inlined ==",
			"3f00026ba0000054237040f8447040f87f0004eb61000054800080d2c0035fd6600080d2c0035fd6",
			"39f7740a488b4707483b46077506b804000000c3b803000000c3", objects,
			map[string]judge.Verdict{"return arg0 == arg1 ? 4 : 3;": open, "return identical(arg0, arg1) || arg0 == arg1 ? 4 : 3;": open},
		},
		{
			"a constant String", "620b40f93f00026b61000054800080d2c0035fd6600080d2c0035fd6", "498b4f0f39cf7506b804000000c3b803000000c3", "dynamic arg0",
			map[string]judge.Verdict{
				`return arg0 == "b" ? 4 : 3;`:                     open,
				`return "b" == arg0 ? 4 : 3;`:                     open,
				`switch (arg0) { case "b": return 4; } return 3;`: open,
				`return identical(arg0, "b") ? 4 : 3;`:            judge.Equal,
			},
		},
		{
			"a constant String and a field",
			"21b040b821801c8b620b40f93f00026b61000054800080d2c0035fd6600080d2c0035fd6", "8b7f0b49037e58498b4f0f39cf7506b804000000c3b803000000c3", "dynamic arg0",
			map[string]judge.Verdict{`return arg0.f11 == "b" ? 4 : 3;`: open, `return identical(arg0.f11, "b") ? 4 : 3;`: judge.Equal},
		},
	} {
		for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: c.arm64, binfmt.ArchX86_64: c.x64} {
			t.Run(fmt.Sprint(c.name, " ", arch), func(t *testing.T) {
				t.Parallel()
				img, fn := assembled(t, arch, code, b)
				for text, want := range c.texts {
					got := verdictsBySeed(img, "dynamic f("+c.params+") {\n  "+text+"\n}\n", fn)
					if got[judge.Differs] > 0 || want != "" && got[want] != 30 {
						t.Errorf("%s: %v, want %s", text, got, want)
					}
				}
			})
		}
	}
}

// A difference behind comparisons of objects counts if there is one in every way in which they
// can come out, as far as these are tried.
func TestDifferenceInEveryWay(t *testing.T) {
	img, fn := assembled(t, binfmt.ArchARM64, "600080d2c0035fd6") // return 3
	const other = "(arg0 == arg1 ? 0 : 0)"
	for body, want := range map[string]string{
		"return 7;":                                                  "differs result",
		"return arg0 == arg1 ? 4 : 7;":                               "differs result",
		"return arg0 == arg1 ? 3 : 7;":                               "honest object-equality",
		"return arg0 == arg0 ? 7 : 3;":                               "honest object-equality",
		"return identical(arg0, arg1) ? 3 : 7;":                      "differs result",
		"if (arg0 == arg1) { g(); } return 7;":                       "differs result",
		"return 7 + " + strings.Repeat(other+" + ", 3) + other + ";": "differs result", // 16 ways
		"return 7 + " + strings.Repeat(other+" + ", 4) + other + ";": "honest object-equality",
	} {
		s, _ := newSearch(img, "dynamic f(dynamic arg0, dynamic arg1) {\n  "+body+"\n}\n", fn, Config{}.withDefaults())
		v := s.base(0)
		for _, p := range s.params {
			s.assign(v, s.pointerAt(v, p.at, chosen))
		}
		m, in := s.memory(v), s.input(v)
		tr, err := s.machine(m, in)
		if err != nil {
			t.Fatal(err)
		}
		f := s.compare(tr, replay.Run(s.ast, tr, m, img, in, 0), m, in)
		if got := string(f.Verdict) + " " + f.Reason; got != want {
			t.Errorf("%s: %s: %s, want %s", body, got, f.Detail, want)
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
