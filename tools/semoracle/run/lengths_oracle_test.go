//go:build semoracle

package run

import (
	"encoding/hex"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
)

// assembled is a function of a 3.13.0 build with compressed pointers.
func assembled(t *testing.T, arch binfmt.Arch, code string, pool ...facts.PoolSlot) (*facts.Image, facts.Func) {
	t.Helper()
	return assembledFor(t, "3.13.0", arch, true, code, pool...)
}

// assembledFor is a function made of hexadecimal bytes at 0x1000, with a caller that adds 1 to
// what it returns, so that the result is known to be in X0 or RAX. It can call Box.== at 0x5000.
func assembledFor(t *testing.T, version string, arch binfmt.Arch, compressed bool, code string, pool ...facts.PoolSlot) (*facts.Image, facts.Func) {
	t.Helper()
	caller, equals := "fd79bfa9fff7ff9700040091fd79c1a8c0035fd6", "c0035fd6"
	if arch == binfmt.ArchX86_64 {
		caller, equals = "e8fbdfffff4883c001c3", "c3"
	}
	var funcs []facts.Func
	for n, text := range []string{code, caller, equals} {
		bytes, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		funcs = append(funcs, facts.Func{VA: uint64(0x1000 + n*0x2000), Size: len(bytes), Name: []string{"f", "caller", "Box.=="}[n], Code: bytes})
	}
	return facts.Synthetic(version, arch, compressed, funcs, nil, pool), funcs[0]
}

// verdictsBySeed are the verdicts on a text with the seeds 1 to 30.
func verdictsBySeed(img *facts.Image, src string, fn facts.Func) map[judge.Verdict]int {
	var verdicts [30]judge.Verdict
	var next atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for n := next.Add(1) - 1; n < int64(len(verdicts)); n = next.Add(1) - 1 {
				verdicts[n] = Function(img, src, fn, Config{Seed: uint64(n) + 1}).Finding.Verdict
			}
		})
	}
	wg.Wait()
	out := map[judge.Verdict]int{}
	for _, v := range verdicts {
		out[v]++
	}
	return out
}

// The length of a list is never negative, but another number at that place can be. A text that
// has lost the sign of such a number is wrong.
func TestNumbersThatOnlyLookLikeLengths(t *testing.T) {
	for _, c := range []struct {
		name       string
		arm64, x64 string
		text       string // with > for the comparison
		// wrong is the verdict on the text with != instead
		wrong judge.Verdict
	}{
		// final n = o.limit ?? o.list.length; return n > 0 ? 61 : 41;
		{
			name:  "limit at f7, list at f11",
			arm64: "227040b85f00166b6101005423b040b863801c8b64b040b8857c4193a50000b4a60400d17008068b07f240b827f000b8e203042a427c41935f0000f16d000054a00780d2c0035fd6200580d2c0035fd6",
			x64:   "8b4707413b868800000075218b4f0b49034e588b410b4863d048d1fa4883fa00740b4883ea018b74910f89770f4863c048d1f84883f8007e06b83d000000c3b829000000c3",
			text:  limitOrLength("arg0.f7", "arg0.f11", "arg0.f15"),
			wrong: judge.Differs,
		},
		// The limit has the place in its object that the length has in the list.
		{
			name:  "limit at f11, list at f19",
			arm64: "22b040b85f00166b61010054233041b863801c8b64b040b8857c4193a50000b4a60400d17008068b07f240b827f000b8e203042a427c41935f0000f16d000054a00780d2c0035fd6200580d2c0035fd6",
			x64:   "8b470b413b868800000075218b4f1349034e588b410b4863d048d1fa4883fa00740b4883ea018b74910f89770f4863c048d1f84883f8007e06b83d000000c3b829000000c3",
			text:  limitOrLength("arg0.f11", "arg0.f19", "arg0.f15"),
			wrong: judge.Differs,
		},
		// if (o.list.length != 0) o.last = o.list[o.list.length - 1]; return o.count > 0 ? 61 : 41;
		// A growable list has its length at f11 and its elements at f15 too, so nobody knows.
		{
			name:  "count at f11, list at f15",
			arm64: "23f040b863801c8b64b040b8857c4193a50000b4a60400d17008068b07f240b8273001b822b040b8427c41935f0000f16d000054a00780d2c0035fd6200580d2c0035fd6",
			x64:   "8b4f0f49034e588b410b4863d048d1fa4883fa00740b4883ea018b74910f8977138b470b4863c048d1f84883f8007e06b83d000000c3b829000000c3",
			text: "int f(dynamic arg0) {\n" + takesLast("arg0.f15", "arg0.f19") +
				"  if ((arg0.f11.toSigned(32) >> 1) > 0) {\n    return 61;\n  }\n  return 41;\n}\n",
			wrong: judge.Honest,
		},
	} {
		for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: c.arm64, binfmt.ArchX86_64: c.x64} {
			img, fn := assembled(t, arch, code)
			// On x86-64 the limit stays thin: the code asks twice in a row whether the length is 0,
			// so two ways to the second question are impossible.
			if got := verdictsBySeed(img, c.text, fn); got[judge.Differs] > 0 || arch == binfmt.ArchARM64 && got[judge.Equal] != 30 {
				t.Errorf("%s, %s, the right text: %v", c.name, arch, got)
			}
			if got := verdictsBySeed(img, strings.Replace(c.text, ") > 0)", ") != 0)", 1), fn); got[c.wrong] != 30 {
				t.Errorf("%s, %s, != for >: %v", c.name, arch, got)
			}
		}
	}
}

// The object with the count at f11 and a list at f15 is the first argument of a member. If a
// growable list can have the class of that, nobody knows more than without it.
func TestClassesThatAreNoLists(t *testing.T) {
	const code = "23f040b863801c8b64b040b8857c4193a50000b4a60400d17008068b07f240b8273001b822b040b8427c41935f0000f16d000054a00780d2c0035fd6200580d2c0035fd6"
	text := "int f(dynamic arg0) {\n" + takesLast("arg0.f15", "arg0.f19") +
		"  if ((arg0.f11.toSigned(32) >> 1) != 0) {\n    return 61;\n  }\n  return 41;\n}\n"
	const box, list = 9000, 9001
	growable := int32(snapshot.ProfileForVersion("3.13.0").CIDs.GrowableObjectArray)
	_, fn := assembled(t, binfmt.ArchARM64, code)
	caller, _ := hex.DecodeString("fd79bfa9fff7ff9700040091fd79c1a8c0035fd6")
	for receiver, want := range map[int32]judge.Verdict{box: judge.Differs, list: judge.Honest} {
		fn.Receiver = receiver
		img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{fn, {VA: 0x3000, Size: len(caller), Name: "caller", Code: caller}}, []facts.Class{
			{ID: box, Name: "Box", Super: -1, SizeBytes: 24}, {ID: list, Name: "Listlike", Super: -1, SizeBytes: 24},
			{ID: growable, Name: "_GrowableList", Super: list, SizeBytes: 24},
		}, nil)
		if got := verdictsBySeed(img, text, fn); got[want] != 30 {
			t.Errorf("receiver %d: %v, want only %s", receiver, got, want)
		}
	}
}

// No list has a negative length, so `length ~/ 2` means the same as the `length >> 1` of this code
// if the first argument is known to be a list. For an object of another class it does not: -1 ~/ 2
// is 0. The compiler makes no such shift of `~/ 2` itself, whatever it knows about the number (SDK
// @3.13.0 runtime/vm/compiler/aot/aot_call_specializer.cc:449-454).
func TestLengthOfAKnownList(t *testing.T) {
	const box = 9000
	ct := snapshot.ProfileForVersion("3.13.0").CIDs
	for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: "22b040b8427c419340fc4193c0035fd6", binfmt.ArchX86_64: "4863470b48d1f848d1f8c3"} {
		_, fn := assembled(t, arch, code)
		for receiver, want := range map[int]judge.Verdict{ct.GrowableObjectArray: judge.Equal, ct.Array: judge.Equal, ct.ImmutableArray: judge.Equal, box: judge.Differs} {
			all, _ := assembled(t, arch, code)
			fn.Receiver = int32(receiver)
			img := facts.Synthetic("3.13.0", arch, true, append([]facts.Func{fn}, all.Funcs()[1:]...), []facts.Class{{ID: int32(receiver), Name: "C", Super: -1, SizeBytes: 24}}, nil)
			if got := verdictsBySeed(img, "dynamic f(dynamic arg0) {\n  return (arg0.f11.toSigned(32) >> 1) ~/ 2;\n}\n", fn); got[want] != 30 {
				t.Errorf("%s, receiver %d: %v, want only %s", arch, receiver, got, want)
			}
		}
	}
}

// takesLast stores the last element of a list, if it has one.
func takesLast(list, to string) string {
	length := list + ".f11.toSigned(32) >> 1"
	return "  if (" + length + " != 0) {\n    " + to + " = " + list + "[(" + length + ") - 1];\n  }\n"
}

func limitOrLength(limit, list, last string) string {
	return "int f(dynamic arg0) {\n  var n;\n  if (" + limit + " != null) {\n    n = " + limit + ";\n  } else {\n" +
		takesLast(list, last) + "    n = " + list + ".f11;\n  }\n  if ((n.toSigned(32) >> 1) > 0) {\n    return 61;\n  }\n  return 41;\n}\n"
}

// An integer that is only compared as a double has a sign too. That it is lost shows only if
// the number is at least as large as the one that it is compared with.
func TestSignOfAnIntegerAsADouble(t *testing.T) {
	for _, c := range []struct{ limit, arm64, x64 string }{
		{
			"8.0", "2000629e0110641e0020611e6a000054200580d2c0035fd6a00780d2c0035fd6",
			"f2480f2ac7b808000000f20f2ac8660f2fc17306b829000000c3b83d000000c3",
		},
		{
			"1000000000000.0", "2000629e030082d2a394baf2031dc0f26100629e0020611e6a000054200580d2c0035fd6a00780d2c0035fd6",
			"f2480f2ac748b80010a5d4e8000000f2480f2ac8660f2fc17306b829000000c3b83d000000c3",
		},
	} {
		for arch, code := range map[binfmt.Arch]string{binfmt.ArchARM64: c.arm64, binfmt.ArchX86_64: c.x64} {
			img, fn := assembled(t, arch, code)
			text := func(x string) string {
				return "int f(int arg0) {\n  if (" + x + " >= " + c.limit + ") {\n    return 61;\n  }\n  return 41;\n}\n"
			}
			if got := verdictsBySeed(img, text("arg0.toDouble()"), fn); got[judge.Equal] != 30 {
				t.Errorf("%s, limit %s, the right text: %v", arch, c.limit, got)
			}
			for _, wrong := range []string{
				"arg0.toDouble().abs()", "(arg0 & 0x7fffffffffffffff).toDouble()", "(arg0 & 0xffffffff).toDouble()", "(arg0 * arg0).toDouble()",
			} {
				if got := verdictsBySeed(img, text(wrong), fn); got[judge.Differs] != 30 {
					t.Errorf("%s, limit %s, %s: %v", arch, c.limit, wrong, got)
				}
			}
		}
	}
}
