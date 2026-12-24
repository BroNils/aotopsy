package cluster

import (
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// The words the cluster parser takes apart bit by bit. TestClusterShapesMatchSDK
// proves that a word is read with the right width; it cannot see that a field
// inside it moved, which is what broke Dart 3.14.0 (Code::state_bits_). These
// positions are chains of BitField<..., Previous::kNextBit, ...>, so inserting
// one field moves every later one; they are evaluated here from the source.
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/cluster/ -run WordLayoutsMatchSDK
func TestWordLayoutsMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)

	for _, tag := range snapshot.SupportedVersions() {
		t.Run(tag, func(t *testing.T) {
			profile := snapshot.ProfileForVersion(tag)
			file := func(path string) string {
				src, err := sdktest.SDKFileAtTag(path, tag)
				if err != nil {
					t.Fatal(err)
				}
				return aotPreprocess(t, src)
			}
			sh := &shapeReader{t: t, raw: file("runtime/vm/raw_object.h")}

			// Type: where the class id starts in the packed flags word.
			if !profile.OldTypeScalars {
				abstract := sh.classBody(sh.raw, "UntaggedAbstractType")
				typ := sh.classBody(sh.raw, "UntaggedType")
				f := newBitFields(t, abstract+typ)
				f.consts["kClassIdTagSize"] = profile.ClassIdTagSize
				f.consts["UntaggedObject::ClassIdTag::bitsize()"] = profile.ClassIdTagSize
				f.consts["Utils::BitLength(TypeState::kFinalizedUninstantiated)"] = typeStateBits(t, abstract)
				if got, want := typeClassIDShift(tag), f.field("TypeClassIdBits").shift; got != want {
					t.Errorf("typeClassIDShift = %d, SDK TypeClassIdBits is at %d", got, want)
				}
			}

			// FunctionType: the parameter counts.
			if sdkClassRe("UntaggedFunctionType").MatchString(sh.raw) {
				f := newBitFields(t, sh.classBody(sh.raw, "UntaggedFunctionType"))
				// 2.13 borrows its widths from UntaggedFunction.
				for _, m := range reIntConst.FindAllStringSubmatch(sh.classBody(sh.raw, "UntaggedFunction"), -1) {
					if v, err := strconv.Atoi(m[2]); err == nil {
						f.consts["UntaggedFunction::"+m[1]] = v
					}
				}
				fixed, optional := f.field("PackedNumFixedParameters"), f.field("PackedNumOptionalParameters")
				want := PackedParamLayout{
					ImplicitShift: f.field("PackedNumImplicitParameters").shift,
					NamedShift:    f.field("PackedHasNamedOptionalParameters").shift,
					FixedShift:    fixed.shift, FixedMask: 1<<fixed.width - 1,
					OptionalShift: optional.shift, OptionalMask: 1<<optional.width - 1,
				}
				if got := packedParamLayoutFor(tag); got != want {
					t.Errorf("packedParamLayoutFor = %+v, SDK %+v", got, want)
				}
			}

			// Class: ids at or above this offset have no unboxed-field bitmap.
			offset := regexp.MustCompile(`kTopLevelCidOffset = ([^;]+);`).FindStringSubmatch(file("runtime/vm/class_table.h"))
			if offset == nil {
				t.Fatal("ClassTable::kTopLevelCidOffset not found")
			}
			wantOffset := map[string]int{"(1 << 16)": 1 << 16, "kClassIdTagMax + 1": 1 << profile.ClassIdTagSize}[offset[1]]
			if got := map[bool]int{true: 1 << 16, false: 1 << 20}[profile.TopLevelCid16]; got != wantOffset {
				t.Errorf("top-level CID offset = %#x, SDK %s = %#x", got, offset[1], wantOffset)
			}

			// The header words written before the first cluster.
			ser := aotPreprocess(t, sdkSerializerSource(t, tag))
			start := strings.Index(ser, "WriteUnsigned(num_base_objects_);")
			if start < 0 {
				t.Fatal("snapshot header writes not found")
			}
			header := ser[start:]
			header = header[:strings.Index(header, "for (")]
			// The field table length is written on both sides of an if/else.
			header = strings.Replace(header, "WriteUnsigned(0);", "", 1)
			if got, want := profile.HeaderFields, strings.Count(header, "WriteUnsigned("); got != want {
				t.Errorf("HeaderFields = %d, SDK writes %d:\n%s", got, want, header)
			}

			oneBased := strings.Contains(ser, "code_index -= 1;")
			if profile.CodeIndexOneBased != oneBased {
				t.Errorf("CodeIndexOneBased = %v, SDK reserves index 0 = %v", profile.CodeIndexOneBased, oneBased)
			}
		})
	}
}

// typeStateBits is Utils::BitLength(TypeState::<last>).
func typeStateBits(t *testing.T, class string) int {
	t.Helper()
	m := regexp.MustCompile(`(?s)enum TypeState \{(.*?)\};`).FindStringSubmatch(class)
	if m == nil {
		t.Fatal("enum TypeState not found")
	}
	return bits.Len(uint(len(regexp.MustCompile(`\bk\w+`).FindAllString(m[1], -1)) - 1))
}

type bitField struct{ shift, width uint }

// bitFields evaluates the BitField declarations of a class body.
type bitFields struct {
	t      *testing.T
	args   map[string][]string // name -> template arguments
	consts map[string]int
}

var (
	reBitFieldUsing   = regexp.MustCompile(`using (\w+)\s*=\s*BitField<`)
	reBitFieldTypedef = regexp.MustCompile(`typedef BitField<([^>]*)>\s*(\w+);`)
	reIntConst        = regexp.MustCompile(`constexpr intptr_t (\w+)\s*=\s*([^;]+);`)
)

func newBitFields(t *testing.T, body string) *bitFields {
	f := &bitFields{t: t, args: map[string][]string{}, consts: map[string]int{}}
	split := func(s string) []string {
		var out []string
		depth, from := 0, 0
		for i := 0; i <= len(s); i++ {
			if i == len(s) || s[i] == ',' && depth == 0 {
				out = append(out, strings.TrimSpace(s[from:i]))
				from = i + 1
				continue
			}
			switch s[i] {
			case '(', '<':
				depth++
			case ')', '>':
				depth--
			}
		}
		return out
	}
	for _, m := range reBitFieldUsing.FindAllStringSubmatchIndex(body, -1) {
		end := m[1]
		for depth := 1; depth > 0; end++ {
			switch body[end] {
			case '<':
				depth++
			case '>':
				depth--
			}
		}
		f.args[body[m[2]:m[3]]] = split(body[m[1] : end-1])
	}
	for _, m := range reBitFieldTypedef.FindAllStringSubmatch(body, -1) {
		f.args[m[2]] = split(m[1])
	}
	for _, m := range reIntConst.FindAllStringSubmatch(body, -1) {
		f.args["="+m[1]] = []string{strings.Join(strings.Fields(m[2]), " ")}
	}
	return f
}

// field evaluates BitField<S, T, position = 0, size = bits of T>.
func (f *bitFields) field(name string) bitField {
	f.t.Helper()
	args, ok := f.args[name]
	if !ok {
		f.t.Fatalf("BitField %s not found", name)
	}
	var out bitField
	if len(args) > 2 {
		out.shift = f.eval(args[2])
	}
	if len(args) > 3 {
		out.width = f.eval(args[3])
	} else {
		width, ok := map[string]uint{"bool": 1, "uint8_t": 8, "uint16_t": 16}[args[1]]
		if !ok {
			f.t.Fatalf("BitField %s: default width of %s unknown", name, args[1])
		}
		out.width = width
	}
	return out
}

func (f *bitFields) eval(expr string) uint {
	f.t.Helper()
	if v, ok := f.consts[expr]; ok {
		return uint(v)
	}
	if v, err := strconv.Atoi(expr); err == nil {
		return uint(v)
	}
	if prev, ok := strings.CutSuffix(expr, "::kNextBit"); ok {
		p := f.field(prev)
		return p.shift + p.width
	}
	if def, ok := f.args["="+expr]; ok {
		return f.eval(def[0])
	}
	f.t.Fatalf("cannot evaluate %q", expr)
	return 0
}
