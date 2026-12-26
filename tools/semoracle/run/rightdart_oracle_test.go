//go:build semoracle

package run

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/judge"
)

// ofFourVersions are the samples in which a rule is proved: one with whole words, one with
// compressed pointers and all arguments on the stack, and two with arguments in registers.
var ofFourVersions = []string{
	"dart-2.12.0-arm64", "dart-2.12.0-x64", "dart-2.19.0-arm64", "dart-2.19.0-x64",
	"dart-3.13.0-arm64", "dart-3.13.0-x64", "dart-3.14.0-bw-arm64", "dart-3.14.0-bw-x64",
}

// These texts say what the source of the reference binaries says (backward_a.dart and
// backward_n.dart), and their twins something else. The compiler has put in calls that Dart does
// not write: of the String's ==, of a late initialiser, of the lookup inside Map.[].
func TestRightTextOfTheSourceIsNotAccused(t *testing.T) {
	const notDiffers = "not differs"
	// Here bwSwitchStr returns the Smis 2, 4 and 6, and neither its code nor what a caller does
	// with them says that they are Smis, so that `return 1` agrees in one reading only (R1).
	smiResults := []string{"dart-2.12.0-x64", "dart-2.19.0-arm64", "dart-2.19.0-x64"}
	for _, c := range []struct {
		name, source, params string
		texts                map[string]string // body to verdict and reason
	}{
		{
			"bwSwitchStr", "switch (s) { case 'alpha': return 1; case 'beta': return 2; case 'gamma': return 3; default: return 0; }", "dynamic arg0",
			map[string]string{
				`switch (arg0) { case "alpha": return 1; case "beta": return 2; case "gamma": return 3; default: return 0; }`:       "equal",
				`switch (arg0) { case "alpha": return 1; case "beta": return 3; case "gamma": return 3; default: return 0; }`:       "differs",
				`if (arg0 == "alpha") { return 1; } if (arg0 == "beta") { return 2; } if (arg0 == "gamma") { return 3; } return 0;`: "equal",
				`if ("alpha" == arg0) { return 1; } if ("beta" == arg0) { return 2; } if ("gamma" == arg0) { return 3; } return 0;`: "equal",
				`if (arg0 != "alpha") { if (arg0 != "beta") { return arg0 == "gamma" ? 3 : 0; } return 2; } return 1;`:              "equal",
				`if (arg0 == "alpha") { return 1; } if (arg0 == "beta") { return 3; } if (arg0 == "gamma") { return 3; } return 0;`: "differs",
				`if (arg0 == "alpha") { return 1; } if (arg0 == "gamma") { return 3; } if (arg0 == "beta") { return 2; } return 0;`: "differs",
				`if (arg0 == "alpha") { return 2; } if (arg0 == "beta") { return 4; } if (arg0 == "gamma") { return 6; } return 0;`: "differs",
			},
		},
		{
			// The code tests a bit of the address of true. A bool has no bits, however they are named.
			"bwPick", "c ? x : y", "dynamic arg0, dynamic arg1, dynamic arg2",
			map[string]string{
				"return arg0 ? arg1 : arg2;":                                notDiffers,
				"return (arg0 >> 4 & 1) == 0 ? arg1 : arg2;":                "honest",
				"return (arg0.toSigned(32) >> 4 & 1) == 0 ? arg1 : arg2;":   "honest",
				"return ((arg0 & 0xffffffff) >> 4 & 1) == 0 ? arg1 : arg2;": "honest",
				"return arg0.toUnsigned(5) >> 4 == 0 ? arg1 : arg2;":        "honest",
				"return (arg0 ~/ 16 & 1) == 0 ? arg1 : arg2;":               "honest",
			},
		},
		{
			"bwHashPair", "a.hashCode ^ (b.hashCode * 31)", "dynamic arg0, dynamic arg1",
			map[string]string{
				"return arg0.hashCode ^ (arg1.hashCode * 31);": notDiffers,
				"return arg0.hashCode ^ (arg1.hashCode * 30);": "differs",
			},
		},
		{
			// Nobody has modelled what Map.[] does with the result of its lookup, so what stands for
			// a missing key is open.
			"bwMapLookup", "m[k] ?? -1", "dynamic arg0, dynamic arg1",
			map[string]string{
				"return arg0[arg1] ?? -1;": "honest callee-open",
				"return arg0[arg1] ?? -2;": "honest callee-open",
				"return arg1[arg0] ?? -1;": "differs", // looks up the map in the key
			},
		},
		{
			"bwNReadLateFinal", "o.label, a late final with an initialiser", "dynamic arg0",
			map[string]string{"return arg0.label;": notDiffers, "return null;": "differs"},
		},
		{
			"bwNReadLateFinalTop", "bwNLateFinalTop[i & 7], a late final static with an initialiser", "int arg0",
			map[string]string{
				"return bwNLateFinalTop[arg0 & 7];":        notDiffers,
				"return global.bwNLateFinalTop[arg0 & 7];": notDiffers,
				"return 0;": "differs",
			},
		},
		{
			"bwFromCode", "String.fromCharCode(c)", "int arg0",
			map[string]string{
				"return new String.fromCharCode(arg0);":     "equal",
				"return String.fromCharCode(arg0);":         "equal",
				"return new String.fromCharCode(arg0 + 1);": "differs",
			},
		},
	} {
		for _, sample := range ofFourVersions {
			t.Run(c.name+"/"+sample, func(t *testing.T) {
				t.Parallel()
				img, fn := function(t, sample, c.name)
				for body, want := range c.texts {
					if c.name == "bwSwitchStr" && slices.Contains(smiResults, sample) && (want == "equal" || strings.Contains(body, "return 6;")) {
						want = "honest smi-notation"
					}
					src := "dynamic f(" + c.params + ") {\n  " + body + "\n}\n"
					for seed := uint64(1); seed <= 5; seed++ {
						f := Function(img, src, fn, Config{Seed: seed}).Finding
						got := strings.TrimSpace(string(f.Verdict) + " " + f.Reason)
						if want == notDiffers && f.Verdict != judge.Differs || want != notDiffers && (got == want || string(f.Verdict) == want) {
							continue
						}
						t.Errorf("seed %d: %s: %s: %s, want %s; the source: %s", seed, body, got, f.Detail, want, c.source)
					}
				}
			})
		}
	}
}

// The code of an == that is contained: it rejects a second argument that is a Smi or not of the
// class of the first, and then compares a field of both. A Smi and null are equal to themselves,
// but not to this code, which only a program with another first argument comes to.
func TestInlinedEqualityWithAClassCheck(t *testing.T) {
	// if (arg1 is a Smi || classId(arg1) != 500 || arg0.f7 != arg1.f7) return 41; return 61;
	const (
		arm64 = "6201003643f05fb8637c4cd37fd007f1e1000054247040b8457040b89f00056b61000054a00780d2c0035fd6200580d2c0035fd6"
		x64   = "40f6c601741e8b4effc1e90c81f9f401000075108b47078b560739d07506b83d000000c3b829000000c3"
	)
	stack := map[binfmt.Arch]string{binfmt.ArchARM64: "e10540f9e20140f9", binfmt.ArchX86_64: "488b7c2410488b742408"}
	for _, version := range []string{"2.19.0", "3.13.0", "3.14.0"} {
		for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: arm64, binfmt.ArchX86_64: x64} {
			t.Run(fmt.Sprint(version, " ", arch), func(t *testing.T) {
				t.Parallel()
				if version == "2.19.0" {
					code = stack[arch] + code
				}
				img, fn := assembledFor(t, version, arch, true, code)
				verdicts := func(body string) map[judge.Verdict]int {
					return verdictsBySeed(img, "dynamic f(dynamic arg0, dynamic arg1) {\n  "+body+"\n}\n", fn)
				}
				for _, right := range []string{"return arg0 == arg1 ? 61 : 41;", "return arg0 != arg1 ? 41 : 61;"} {
					if got := verdicts(right); got[judge.Differs] > 0 || got[judge.Equal] > 0 {
						t.Errorf("%s: %v", right, got)
					}
				}
				if got := verdicts("return arg0 == arg1 ? 61 : 42;"); got[judge.Differs] != 30 {
					t.Errorf("42 for 41: %v", got)
				}
			})
		}
	}
}

// The code calls a function and tests its result, a bool, by the bit in which true and false
// differ. No other reading of the result hides a text that is wrong behind that.
func TestBitOfABoolThatACallReturns(t *testing.T) {
	// return Box.==(arg0, arg1) ? 4 : 3;
	for arch, code := range map[binfmt.Arch]string{
		binfmt.ArchARM64:  "fd79bfa9fd030faafe0f009460002037800080d202000014600080d2ef031daafd79c1a8c0035fd6",
		binfmt.ArchX86_64: "554889e5e8f73f0000a8107507b804000000eb05b8030000004889ec5dc3",
	} {
		img, fn := assembled(t, arch, code)
		for body, want := range map[string]judge.Verdict{
			"return (t1 >> 4 & 1) != 0 ? 3 : 7;":                judge.Differs,
			"return ((t1 & 0xffffffff) >> 4 & 1) != 0 ? 3 : 7;": judge.Differs,
			"return t1 ? 7 : 3;":                                judge.Differs,
			"return (t1 >> 4 & 1) != 0 ? 3 : 4;":                judge.Honest,
		} {
			src := "dynamic f(dynamic arg0, dynamic arg1) {\n  final t1 = Box.==(arg0, arg1);\n  " + body + "\n}\n"
			if got := verdictsBySeed(img, src, fn); got[want] != 30 {
				t.Errorf("%s, %s: %v, want %s", arch, body, got, want)
			}
		}
	}
}

// A comparison with a literal, or of two numbers, is certain whatever the class check does.
func TestCertainEqualities(t *testing.T) {
	const arm64, x64 = "600080d2c0035fd6", "b803000000c3" // return 3
	for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: arm64, binfmt.ArchX86_64: x64} {
		img, fn := assembled(t, arch, code)
		for text, want := range map[string]judge.Verdict{
			"int arg0|return arg0 == arg0 ? 7 : 3;":                          judge.Differs,
			"int arg0|return arg0 + 1 == arg0 + 1 ? 7 : 3;":                  judge.Differs,
			"dynamic arg0|return null == null ? 7 : 3;":                      judge.Differs,
			"dynamic arg0|return 5 == 5 ? 7 : 3;":                            judge.Differs,
			"dynamic arg0|return arg0 == null ? 3 : (arg0 == null ? 7 : 3);": judge.Equal,
			"dynamic arg0|return arg0 == null ? 7 : 3;":                      judge.Differs,
		} {
			params, body, _ := strings.Cut(text, "|")
			if got := verdictsBySeed(img, "dynamic f("+params+") {\n  "+body+"\n}\n", fn); want == judge.Differs && got[want] != 30 || got[judge.Differs] > 0 && want != judge.Differs {
				t.Errorf("%s, %s: %v, want %s", arch, text, got, want)
			}
		}
	}
}
