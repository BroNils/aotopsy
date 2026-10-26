package sdk

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// SDK drift gate for SmiConstantStoreReg / X64DirectSmiStoreBytes:
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/sdk/ -run SmiConstantStoreRegMatchesSDK
//
// ARM64: the register the `const Object& value` overloads of the no-barrier
// object stores load the constant into (LoadObject(<reg>, value) up to 3.4.3,
// `src = <reg>; LoadObject(src, value)` from 3.5.0) must be the one the table
// names. x86_64: TMP must be R11 and be what movl(Address, Immediate),
// MoveImmediate's wide path and the compressed object store go through, and
// StoreObject must store a Smi as MoveImmediate of its raw bits.

var (
	reLoadObjectValue = regexp.MustCompile(`LoadObject\((\w+),\s*value\)`)
	reSrcAssign       = regexp.MustCompile(`\bsrc = (\w+);`)
)

func TestSmiConstantStoreRegMatchesSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)
	for _, tag := range snapshot.SupportedVersions() {
		tag := tag
		t.Run(tag+"/arm64", func(t *testing.T) {
			src, err := sdktest.SDKFileAtTag("runtime/vm/compiler/assembler/assembler_arm64.cc", tag)
			if err != nil {
				t.Fatal(err)
			}
			consts, err := sdktest.SDKFileAtTag("runtime/vm/constants_arm64.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			regs := map[string]bool{}
			bodies := 0
			for _, name := range []string{"StoreIntoObjectNoBarrier", "StoreCompressedIntoObjectNoBarrier", "StoreObjectIntoObjectNoBarrier"} {
				for _, fn := range assemblerFunctions(src, name) {
					if !strings.Contains(fn.params, "const Object& value") {
						continue
					}
					bodies++
					for _, m := range reLoadObjectValue.FindAllStringSubmatch(fn.body, -1) {
						if m[1] != "src" {
							regs[m[1]] = true
						}
					}
					for _, m := range reSrcAssign.FindAllStringSubmatch(fn.body, -1) {
						if m[1] != "ZR" && m[1] != "NULL_REG" && m[1] != "kNoRegister" {
							regs[m[1]] = true
						}
					}
				}
			}
			if bodies == 0 || len(regs) != 1 {
				t.Fatalf("%s: %d constant-object store bodies, scratch registers %v; want exactly one", tag, bodies, sortedKeys(regs))
			}
			var reg string
			for r := range regs {
				reg = r
			}
			n, ok := sdkRegisterNumber(reg, true, sdkRegisterAliases(consts))
			if !ok {
				t.Fatalf("%s: cannot resolve %s in constants_arm64.h", tag, reg)
			}
			got, ok := SmiConstantStoreReg(tag, true)
			if !ok || got != ARM64RegName(n) {
				t.Fatalf("%s: SmiConstantStoreReg = %q (ok=%v), SDK stores the constant through %s = %s", tag, got, ok, reg, ARM64RegName(n))
			}
		})
		t.Run(tag+"/x64", func(t *testing.T) {
			src, err := sdktest.SDKFileAtTag("runtime/vm/compiler/assembler/assembler_x64.cc", tag)
			if err != nil {
				t.Fatal(err)
			}
			consts, err := sdktest.SDKFileAtTag("runtime/vm/constants_x64.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			n, ok := sdkRegisterNumber("TMP", false, sdkRegisterAliases(consts))
			got, okReg := SmiConstantStoreReg(tag, false)
			if !ok || !okReg || got != X86RegName(n) {
				t.Fatalf("%s: SmiConstantStoreReg = %q (ok=%v), constants_x64.h TMP = %s", tag, got, okReg, X86RegName(n))
			}
			movl := oneBody(t, src, "movl", "const Address& dst, const Immediate& imm")
			requireSDKText(t, movl, "movl(TMP, imm);", tag+" movl(Address, Immediate)")
			requireSDKText(t, movl, "movl(dst, TMP);", tag+" movl(Address, Immediate)")
			move := oneBody(t, src, "MoveImmediate", "const Address& dst")
			requireSDKText(t, move, "LoadImmediate(TMP, imm);", tag+" MoveImmediate wide path")
			if !strings.Contains(move, "movq(dst, imm);") {
				t.Errorf("%s: MoveImmediate no longer stores an int32 immediate straight into an 8-byte slot (X64DirectSmiStoreBytes)", tag)
			}
			store := oneBody(t, src, "StoreObject", "const Address& dst")
			requireSDKText(t, store, "MoveImmediate(dst, Immediate(target::ToRawSmi(object))", tag+" StoreObject Smi case")
			for _, fn := range assemblerFunctions(src, "StoreCompressedIntoObjectNoBarrier") {
				if strings.Contains(fn.params, "const Object& value") {
					requireSDKText(t, fn.body, "LoadObject(TMP, value);", tag+" StoreCompressedIntoObjectNoBarrier(Object)")
				}
			}
		})
	}
}

type assemblerFunction struct{ params, body string }

// assemblerFunctions returns every `void Assembler::<name>(...) { ... }`
// definition in src: its parameter list and its body up to the closing brace
// at column 0.
func assemblerFunctions(src, name string) []assemblerFunction {
	var out []assemblerFunction
	head := "void Assembler::" + name + "("
	for rest := src; ; {
		i := strings.Index(rest, head)
		if i < 0 {
			return out
		}
		rest = rest[i+len(head):]
		open := strings.Index(rest, ") {")
		end := strings.Index(rest, "\n}\n")
		if open < 0 || end < 0 || end < open {
			return out
		}
		out = append(out, assemblerFunction{params: rest[:open], body: rest[open:end]})
		rest = rest[end:]
	}
}

func oneBody(t *testing.T, src, name, paramsContain string) string {
	t.Helper()
	var bodies []string
	for _, fn := range assemblerFunctions(src, name) {
		if strings.Contains(fn.params, paramsContain) {
			bodies = append(bodies, fn.body)
		}
	}
	if len(bodies) != 1 {
		t.Fatalf("Assembler::%s(%s...): %d definitions, want 1", name, paramsContain, len(bodies))
	}
	return bodies[0]
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
