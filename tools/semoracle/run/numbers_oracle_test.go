//go:build semoracle

package run

import (
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/judge"
)

// numberVersions are builds on both sides of what the words of a number depend on: arguments on
// the stack or in registers (from 3.4 on), and words of 8 bytes or compressed ones.
var numberVersions = []struct {
	version             string
	compressed, onStack bool
}{{"2.12.0", false, true}, {"2.19.0", true, true}, {"3.13.0", true, false}, {"3.14.0", true, false}}

// numberParameters are the parameters of a function with the code that loads them from the stack
// into the registers in which later versions pass them: X1, X2, D0, D1 and RDI, RSI, XMM1, XMM2.
var numberParameters = map[string]map[binfmt.Arch]string{
	"int arg0":                   {binfmt.ArchARM64: "e10140f9", binfmt.ArchX86_64: "488b7c2408"},
	"dynamic arg0":               {binfmt.ArchARM64: "e10140f9", binfmt.ArchX86_64: "488b7c2408"},
	"int arg0, int arg1":         {binfmt.ArchARM64: "e10540f9e20140f9", binfmt.ArchX86_64: "488b7c2410488b742408"},
	"double farg0":               {binfmt.ArchARM64: "e00140fd", binfmt.ArchX86_64: "f20f104c2408"},
	"double farg0, double farg1": {binfmt.ArchARM64: "e00540fde10140fd", binfmt.ArchX86_64: "f20f104c2410f20f10542408"},
}

// numberVerdicts judges `return <text>;` for code on every version and architecture, with the
// seeds 1 to 30, and wants one verdict from all of them.
func numberVerdicts(t *testing.T, params, arm64, x64 string, texts map[string]judge.Verdict) {
	for _, v := range numberVersions {
		for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: arm64, binfmt.ArchX86_64: x64} {
			if v.onStack {
				code = numberParameters[params][arch] + code
			}
			img, fn := assembledFor(t, v.version, arch, v.compressed, code)
			for text, want := range texts {
				if got := verdictsBySeed(img, "dynamic f("+params+") {\n  return "+text+";\n}\n", fn); got[want] != 30 {
					t.Errorf("%s %s: %s: %v, want only %s", v.version, arch, text, got, want)
				}
			}
		}
	}
}

// Two operators can agree for nearly all numbers. What they mean is Dart's: `>>` keeps the sign
// and `>>>` does not, `~/` truncates and `>>` rounds down, the result of `%` is never negative and
// that of remainder has the sign of its receiver, integers wrap at 64 bits, `==` finds NaN unequal
// to itself and both zeros equal, and identical the other way round.
func TestNumbersThatTellOperatorsApart(t *testing.T) {
	const integer, integers, double, doubles = "int arg0", "int arg0, int arg1", "double farg0", "double farg0, double farg1"
	for _, c := range []struct{ params, right, wrong, arm64, x64 string }{
		{integer, "arg0 >> 3", "arg0 >>> 3", "20fc4393c0035fd6", "4889f848c1f803c3"},
		{integer, "arg0 >>> 3", "arg0 >> 3", "20fc43d3c0035fd6", "4889f848c1e803c3"},
		{integer, "arg0 ~/ 8", "arg0 >> 3", "22fc7f9320f4428b00fc4393c0035fd6", "4889f848c1f83f48c1e83d4801f848c1f803c3"},
		{integer, "arg0 % 8", "arg0.remainder(8)", "20084092c0035fd6", "4889f84883e007c3"},
		{integer, "arg0.toSigned(32)", "arg0", "207c4093c0035fd6", "4863c7c3"},
		{
			integers, "arg0 - arg1 > 0 ? 7 : 3", "arg0 > arg1 ? 7 : 3",
			"200002eb1f0000f1e0d79f9a00f47ed3000c0091c0035fd6", "4829f74883ff000f9fc00fb6c048c1e0024883c003c3",
		},
		{
			doubles, "farg0 == farg1 ? 7 : 3", "identical(farg0, farg1) ? 7 : 3",
			"0020611ee0179f9a00f47ed3000c0091c0035fd6", "660f2fca0f94c00f9bc120c80fb6c048c1e0024883c003c3",
		},
		{
			double, "farg0.abs() > 1.0 ? 7 : 3", "farg0 > 1.0 ? 7 : 3",
			"00c0601e01106e1e0020611ee0d79f9a00f47ed3000c0091c0035fd6",
			"66480f7ec848d1e048d1e866480f6ec848b9000000000000f03f66480f6ed1660f2fca0f97c00fb6c048c1e0024883c003c3",
		},
	} {
		t.Run(c.right, func(t *testing.T) {
			numberVerdicts(t, c.params, c.arm64, c.x64, map[string]judge.Verdict{c.right: judge.Equal, c.wrong: judge.Differs})
		})
	}
}

// The same holds for a number that only one way through the function uses, for what two numbers
// make together, for a field, and for a word that the code only cuts or extends.
func TestNumbersInEveryPlace(t *testing.T) {
	const integer, integers, doubles = "int arg0", "int arg0, int arg1", "double farg0, double farg1"
	for _, c := range []struct{ params, right, wrong, arm64, x64 string }{
		{
			integers, "arg1 > 5 ? arg0 >> 3 : arg0 >>> 3", "arg1 > 5 ? arg0 >> 3 : arg0 >> 3",
			"5f1400f16d00005420fc4393c0035fd620fc43d3c0035fd6", "4889f84883fe057e0548c1f803c348c1e803c3",
		},
		{integers, "(arg0 + arg1) ~/ 2", "(arg0 + arg1) >> 1", "2100028b20fc418b00fc4193c0035fd6", "4801f74889f848c1e83f4801f848d1f8c3"},
		{
			integers, "arg0 > arg1 ? 7 : 3", "arg0 - arg1 > 0 ? 7 : 3",
			"3f0002ebe00080d2630080d200c0839ac0035fd6", "b807000000b9030000004839f7480f4ec1c3",
		},
		{
			doubles, "identical(farg0, farg1) ? 7 : 3", "farg0 == farg1 ? 7 : 3",
			"0300669e2400669e7f0004ebe00080d2630080d20000839ac0035fd6", "66480f7eca66480f7ed3b807000000b9030000004839da480f45c1c3",
		},
		{integer, "arg0 & 0xffffffff", "arg0", "e003012ac0035fd6", "89f8c3"},
		{integer, "arg0.toSigned(8)", "arg0 & 0xff", "201c4093c0035fd6", "480fbec7c3"},
		{"dynamic arg0", "arg0.f15 >> 3", "arg0.f15 >>> 3", "22f040f840fc4393c0035fd6", "488b470f48c1f803c3"},
	} {
		t.Run(c.right, func(t *testing.T) {
			numberVerdicts(t, c.params, c.arm64, c.x64, map[string]judge.Verdict{c.right: judge.Equal, c.wrong: judge.Differs})
		})
	}
}

// The code masks its argument with 0xff, so the double that it compares is never negative. The
// text that says so means the same for every number. The one without the mask does not: 256 is
// more than 8.
func TestSignThatTheCodeCannotMake(t *testing.T) {
	numberVerdicts(t, "int arg0",
		"211c40922000629e0110641e0020611ee0b79f9a00f47ed3000c0091c0035fd6",
		"4881e7ff000000f2480f2acf48b9000000000000204066480f6ed1660f2fca0f93c00fb6c048c1e0024883c003c3",
		map[string]judge.Verdict{"(arg0 & 0xff).toDouble() >= 8.0 ? 7 : 3": judge.Equal, "arg0.toDouble() >= 8.0 ? 7 : 3": judge.Differs})
}
