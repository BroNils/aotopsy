//go:build semoracle

package run

import (
	"fmt"
	"maps"
	"math"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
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
		// The least integer is its own negative, and one less than it is the largest one.
		{
			integer, "arg0.abs() > 5 ? 7 : 3", "arg0 > 5 || arg0 < -5 ? 7 : 3",
			"3f0000f121a481da3f1400f1e0d79f9a00f47ed3000c0091c0035fd6", "4889f948f7d94883ff00480f4cf94883ff050f9fc00fb6c048c1e0024883c003c3",
		},
		{
			integer, "-arg0 < 0 ? 7 : 3", "arg0 > 0 ? 7 : 3",
			"e10301cb3f0000f1e0a79f9a00f47ed3000c0091c0035fd6", "48f7df4883ff000f9cc00fb6c048c1e0024883c003c3",
		},
		{
			integers, "arg0 - 1 < arg1 ? 7 : 3", "arg0 <= arg1 ? 7 : 3",
			"210400d13f0002ebe0a79f9a00f47ed3000c0091c0035fd6", "4883ef014839f70f9cc00fb6c048c1e0024883c003c3",
		},
		// The product of two negative numbers is positive.
		{
			integers, "arg0 * arg1 > 0 ? 7 : 3", "arg0 > 0 && arg1 > 0 ? 7 : 3",
			"217c029b3f0000f1e0d79f9a00f47ed3000c0091c0035fd6", "480faffe4883ff000f9fc00fb6c048c1e0024883c003c3",
		},
		// 33 & 31 is 1.
		{integers, "arg0 >> (arg1 & 63)", "arg0 >> (arg1 & 31)", "2028c29ac0035fd6", "4889f14889f848d3f8c3"},
		{integers, "arg0 >>> (arg1 & 63)", "arg0 >> (arg1 & 63)", "2024c29ac0035fd6", "4889f14889f848d3e8c3"},
		// From 2^53 on two integers can be the same double.
		{
			integers, "arg0.toDouble() == arg1.toDouble() ? 7 : 3", "arg0 == arg1 ? 7 : 3",
			"2000629e4100629e0020611ee0179f9a00f47ed3000c0091c0035fd6", "f2480f2acff2480f2ad6660f2fca0f94c00fb6c048c1e0024883c003c3",
		},
		// x - x is 0.0, and -(x - x) is -0.0.
		{
			doubles, "1.0 / (farg0 - farg1) > 0.0 ? 7 : 3", "1.0 / -(farg1 - farg0) > 0.0 ? 7 : 3",
			"0038611e01106e1e2018601e0820601ee0d79f9a00f47ed3000c0091c0035fd6",
			"f20f5cca48b9000000000000f03f66480f6ed1f20f5ed10f57c9660f2fd10f97c00fb6c048c1e0024883c003c3",
		},
		// Zero times infinity is NaN, and so is the difference of infinity and itself.
		{
			doubles, "farg0 * farg1 == 0.0 ? 7 : 3", "farg0 == 0.0 || farg1 == 0.0 ? 7 : 3",
			"0008611e0820601ee0179f9a00f47ed3000c0091c0035fd6", "f20f59ca0f57d2660f2fca0f94c00f9bc120c80fb6c048c1e0024883c003c3",
		},
		{
			doubles, "farg0 - farg1 == 0.0 ? 7 : 3", "farg0 == farg1 ? 7 : 3",
			"0038611e0820601ee0179f9a00f47ed3000c0091c0035fd6", "f20f5cca0f57d2660f2fca0f94c00f9bc120c80fb6c048c1e0024883c003c3",
		},
	} {
		t.Run(c.right, func(t *testing.T) {
			numberVerdicts(t, c.params, c.arm64, c.x64, map[string]judge.Verdict{c.right: judge.Equal, c.wrong: judge.Differs})
		})
	}
}

// A function without branches can have many numbers. The text is that of
// vector_math-2.4.3/lib/src/vector_math_64/matrix4.dart:1112-1131, with the elements of the list
// of 16 doubles at f7 where they lie in it.
func TestManyNumbers(t *testing.T) {
	text := `dynamic determinant(dynamic arg0) {
  final m = arg0.f7;
  final a = m.E0 * m.E5 - m.E1 * m.E4;
  final b = m.E0 * m.E6 - m.E2 * m.E4;
  final c = m.E0 * m.E7 - m.E3 * m.E4;
  final d = m.E1 * m.E6 - m.E2 * m.E5;
  final e = m.E1 * m.E7 - m.E3 * m.E5;
  final f = m.E2 * m.E7 - m.E3 * m.E6;
  final p = m.E8 * d - m.E9 * b + m.E10 * a;
  final q = m.E8 * e - m.E9 * c + m.E11 * a;
  final r = m.E8 * f - m.E10 * c + m.E11 * b;
  final s = m.E9 * f - m.E10 * e + m.E11 * d;
  return -s * m.E12 + r * m.E13 - q * m.E14 + p * m.E15;
}
`
	for n := 15; n >= 0; n-- {
		text = strings.ReplaceAll(text, fmt.Sprint("m.E", n), fmt.Sprint("m.f", 23+8*n))
	}
	for _, sample := range []string{"dart-2.19.0-arm64", "dart-3.13.0-arm64", "dart-3.13.0-x64"} {
		img, fn := function(t, sample, "Matrix4.determinant")
		for seed := uint64(1); seed <= 5; seed++ {
			t.Run(fmt.Sprint(sample, "/", seed), func(t *testing.T) {
				t.Parallel()
				if r := Function(img, text, fn, Config{Seed: seed}); r.Finding.Verdict != judge.Equal {
					t.Errorf("%s %s %s, %d vectors", r.Finding.Verdict, r.Finding.Reason, r.Finding.Detail, r.Vectors)
				}
			})
		}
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
		{ // that shows only if both are NaN
			doubles, "farg0 == farg1 ? 7 : 3", "farg0 == farg1 || farg0.isNaN && farg1.isNaN ? 7 : 3",
			"0020611ee0179f9a00f47ed3000c0091c0035fd6", "660f2fca0f94c00f9bc120c80fb6c048c1e0024883c003c3",
		},
		{ // and that for minus infinity
			"double farg0", "farg0.abs() > 1e300 ? 7 : 3", "farg0 > 1e300 ? 7 : 3",
			"00c0601e83b38ed20300b1f28387dcf2e3c6eff26100679e0020611ee0d79f9a00f47ed3000c0091c0035fd6",
			"66480f7ec848d1e048d1e866480f6ec848b99c7500883ce4377e66480f6ed1660f2fca0f97c00fb6c048c1e0024883c003c3",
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

// What a place cannot hold is no class of it: no compressed Smi has more than 31 bits, and what is
// in a _Mint fits no Smi. The replay cannot read all integers in a build with compressed pointers,
// see inputs.fits, so the least one there is a little more.
func TestNumbersThatAPlaceCanHold(t *testing.T) {
	const remainder = 720720 * 1000 // of 720720000 and all that divides it, -1 and the like have one
	inField := func(width int) mem.Loc {
		return mem.Loc{Kind: mem.MemSlot, Addr: mem.HeapBase + mem.ImageSize + 8, Width: width}
	}
	for _, c := range []struct {
		name       string
		compressed bool
		f          form
		at         mem.Loc
		want       map[numberClass]int64
	}{
		{"integer", false, anyNumber, mem.Loc{N: 1}, map[numberClass]int64{zero: 0, negative: -1, tooWide: 1<<40 + lowerHalf, least: math.MinInt64, most: math.MaxInt64}},
		{"integer, compressed", true, anyNumber, mem.Loc{N: 1}, map[numberClass]int64{zero: 0, negative: -1, tooWide: 1<<40 + lowerHalf, least: math.MinInt64 + lowerHalf, most: math.MaxInt64}},
		{"Smi", false, smi, inField(8), map[numberClass]int64{zero: 0, negative: -1, tooWide: 1<<40 + lowerHalf, least: -1 << 62, most: 1<<62 - 1}},
		{"Smi, compressed", true, smi, inField(4), map[numberClass]int64{zero: 0, negative: -1, least: -1 << 30, most: 1<<30 - 1}},
		{"_Mint", false, inMint, inField(8), map[numberClass]int64{negative: -(1<<62/remainder+1)*remainder - 1, tooWide: 1<<62 + lowerHalf, least: math.MinInt64, most: math.MaxInt64}},
		{"_Mint, compressed", true, inMint, inField(8), map[numberClass]int64{negative: -2*remainder - 1, tooWide: 1<<40 + lowerHalf, least: math.MinInt64, most: math.MaxInt64}},
	} {
		img, fn := assembledFor(t, map[bool]string{false: "2.12.0", true: "3.13.0"}[c.compressed], binfmt.ArchARM64, c.compressed, "c0035fd6")
		s, _ := newSearch(img, "dynamic f() {\n  return null;\n}\n", fn, Config{}.withDefaults())
		got := map[numberClass]int64{}
		for _, class := range classesOfIntegers {
			word, ok := s.numberOf(class, c.f, c.at)
			if !ok {
				continue
			}
			source := machine.Source{At: c.at, Word: word}
			if got[class] = s.integer(c.f, source); !s.isOf(class, c.f, source) {
				t.Errorf("%s: %#x is not of the class %d that it has been made for", c.name, word, class)
			}
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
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
