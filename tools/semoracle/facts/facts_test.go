package facts

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf16"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
	"aotopsy/tools/semoracle/mem"
)

const (
	arm313 = "dart-3.13.0-arm64.so"
	x64313 = "dart-3.13.0-x64.so"
	arm210 = "dart-2.10.0-arm64.so"
)

var binaries = []string{arm313, x64313, arm210}

var opened = map[string]*Image{}

func samplePath(t *testing.T, name string) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "dev", "backward_gt", "out", name)
	if _, err := os.Stat(path); err != nil {
		t.Skipf("sample %s is absent", path)
	}
	return path
}

// open returns the facts of a sample. An Image never changes, so the tests share
// it, and the process ends before the file needs closing.
func open(t *testing.T, name string) *Image {
	t.Helper()
	path := samplePath(t, name)
	if opened[name] == nil {
		img, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		opened[name] = img
	}
	return opened[name]
}

func eachBinary(t *testing.T, names []string, f func(t *testing.T, img *Image)) {
	for _, name := range names {
		t.Run(name, func(t *testing.T) { f(t, open(t, name)) })
	}
}

func classNamed(t *testing.T, img *Image, name string) Class {
	t.Helper()
	for _, c := range img.classes {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no class %s", name)
	return Class{}
}

func funcNamed(t *testing.T, img *Image, name string) Func {
	t.Helper()
	for _, f := range img.Funcs() {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("no function %s", name)
	return Func{}
}

func layoutOf(img *Image) mem.Layout {
	return mem.Layout{Compressed: img.Compressed, WordSize: img.WordSize, DartVersion: img.Version}
}

func populated(img *Image, seed uint64) *mem.Memory {
	m := mem.New(seed, layoutOf(img))
	img.Populate(m)
	return m
}

func read(m *mem.Memory, addr uint64, width int) uint64 { return m.Load(addr, width, 0, mem.Machine) }

func TestSplitName(t *testing.T) {
	for printed, want := range map[string]struct {
		name   string
		offset uint64
		ok     bool
	}{
		"Duration.*_32c":     {"Duration.*", 0x32c, true},
		"C_b4":               {"C", 0xb4, true},
		"_f_0_deadbeef":      {"_f_0", 0xdeadbeef, true},
		"f_1":                {"f_1", 0, false},
		"f_xyz":              {"f_xyz", 0, false},
		"_Future._complete":  {"_Future._complete", 0, false},
		"f_1123456789abcdef": {"f_1123456789abcdef", 0, false},
		"f_1ad65c_e39b38470a4c357ff7fecd09dbe4e88f": {"f", 0x1ad65c, true},
	} {
		if name, offset, ok := SplitName(printed); name != want.name || offset != want.offset || ok != want.ok {
			t.Errorf("%s: %s, %#x, %v", printed, name, offset, ok)
		}
	}
}

// Whoever explains a function of a malicious file has to get an error, not a crash.
func TestClosureInsideItself(t *testing.T) {
	file, err := os.ReadFile(samplePath(t, arm313))
	if err != nil {
		t.Fatal(err)
	}
	// The parent_function of a ClosureData, which becomes the closure itself.
	const at = 0xa6499
	if parent := []byte{0x01, 0x54, 0xff}; !bytes.Equal(file[at:at+len(parent)], parent) {
		t.Fatalf("%x at %#x: not the binary that this test knows", file[at:at+len(parent)], at)
	}
	copy(file[at:], []byte{0x01, 0x55, 0x81})
	path := filepath.Join(t.TempDir(), "cycle-arm64.so")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "closure") {
		t.Errorf("error %v", err)
	}
}

func TestArraysInArrays(t *testing.T) {
	for depth, fits := range map[int]bool{10: true, maxNesting + 10: false} {
		profile := *snapshot.ProfileForVersion("3.13.0")
		profile.CompressedPointers, profile.BuildMode = true, snapshot.BuildProduct
		l := &loader{
			img: newImage(&profile, binfmt.ArchARM64), profile: &profile, ct: profile.CIDs,
			iso:    &cluster.Result{Pool: []cluster.PoolEntry{{Kind: cluster.PoolTagged, RefID: 1000}}},
			arrays: map[int]cluster.ArrayInfo{}, cids: map[int]int{}, ints: map[int]int64{},
		}
		for n := range depth {
			l.arrays[1000+n] = cluster.ArrayInfo{RefID: 1000 + n, TypeArgsRefID: cluster.RefNull, ElementRefIDs: []int{1001 + n}}
			l.cids[1000+n] = l.ct.Array
		}
		if err := l.addPool(); (err == nil) != fits || err != nil && !strings.Contains(err.Error(), "array") {
			t.Errorf("%d arrays: %v", depth, err)
		}
	}
}

func TestEntriesMatchSymtab(t *testing.T) {
	eachBinary(t, []string{arm313, x64313}, func(t *testing.T, img *Image) {
		sizes := symbolSizes(t, img)
		starts := map[uint64]bool{}
		for _, f := range img.Funcs() {
			starts[f.VA] = true
		}
		matched := 0
		for va, name := range img.Symtab() {
			if !starts[va] {
				t.Errorf("symbol %s at %#x starts no code range", name, va)
				continue
			}
			f, ok := img.Func(va)
			if !ok || f.VA != va {
				t.Errorf("Func(%#x) = %#x, %v for symbol %s", va, f.VA, ok, name)
				continue
			}
			matched++
			size := int(sizes[va])
			pad := f.Size - size
			switch {
			case len(f.Code) != f.Size:
				t.Errorf("%s: %d bytes of code, size %d", name, len(f.Code), f.Size)
			case img.Arch == binfmt.ArchARM64 && pad != 0, pad < 0, pad > 3:
				t.Errorf("%s: size %d, symbol says %d", name, f.Size, size)
			case bytes.Count(f.Code[size:], []byte{0xCC}) != pad:
				t.Errorf("%s: padding %x", name, f.Code[size:])
			}
			for _, inside := range []uint64{va + 1, va + uint64(f.Size) - 1} {
				if g, ok := img.Func(inside); !ok || g.VA != va {
					t.Errorf("Func(%#x) = %#x, %v, want %s", inside, g.VA, ok, name)
				}
			}
		}
		if matched < 8000 || matched != len(img.Funcs()) {
			t.Errorf("%d symbols matched, %d functions", matched, len(img.Funcs()))
		}
		if _, ok := img.Func(img.Funcs()[0].VA - 1); ok {
			t.Error("there is a function in front of the first one")
		}
	})
}

// The instructions of a snapshot start at a symbol, on a page in some versions only.
func TestOffsetsCountFromTheInstructionsSymbol(t *testing.T) {
	dir := filepath.Dir(samplePath(t, arm313))
	paths, err := filepath.Glob(filepath.Join(dir, "*.so"))
	if err != nil || len(paths) < 46 {
		t.Fatalf("%d samples, %v", len(paths), err)
	}
	aligned := 0
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			file, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			symbols, err := file.DynamicSymbols()
			if err != nil {
				t.Fatal(err)
			}
			var starts []uint64
			for _, s := range symbols {
				if slices.Contains([]string{"_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions", "_kDartSnapshotText"}, s.Name) {
					starts = append(starts, s.Value)
				}
			}
			slices.Sort(starts)
			if len(starts) == 0 {
				t.Fatal("no symbol")
			}
			if starts[len(starts)-1]%0x1000 == 0 {
				aligned++
			}
			img, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer img.Close()
			for _, f := range img.Funcs() {
				n, exact := slices.BinarySearch(starts, f.VA)
				if !exact {
					n--
				}
				if n < 0 || f.Offset != f.VA-starts[n] {
					t.Fatalf("%s at %#x has the offset %#x from %#x", f.Name, f.VA, f.Offset, starts)
				}
			}
		})
	}
	if aligned == 0 || aligned == len(paths) {
		t.Errorf("%d of %d start on a page", aligned, len(paths))
	}
}

func symbolSizes(t *testing.T, img *Image) map[uint64]uint64 {
	t.Helper()
	symbols, err := img.file.StaticExecutableSymbols()
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[uint64]uint64{}
	for _, s := range symbols {
		sizes[s.Addr] = s.Size
	}
	return sizes
}

// userVisible spells an internal name like the symbol table does: the class by
// Class::GenerateUserVisibleName, a mixin application by its mixin, the member by
// String::ScrubName (SDK @3.13.0 runtime/vm/object.cc:206-343, 5642-5770,
// 11357-11367).
func userVisible(name string) string {
	if class, member, ok := strings.Cut(name, "."); ok && !strings.HasPrefix(name, "new ") {
		if n := strings.LastIndexByte(class, '&'); n >= 0 {
			class = class[n+1:]
		}
		public := map[string]string{
			"_Smi": "int", "_Mint": "int", "_IntegerImplementation": "int", "_Double": "double",
			"_OneByteString": "String", "_TwoByteString": "String", "_List": "List", "_GrowableList": "List",
			"_LibraryPrefix": "LibraryPrefix", "_Float32x4": "Float32x4", "_Int32x4": "Int32x4", "_Float64x2": "Float64x2",
			"FixedLengthListBase": "FixedLengthListMixin",                                   // a named mixin application
			"ListMixin":           "ListBase", "SetMixin": "SetBase", "MapMixin": "MapBase", // typedefs of dart:collection
		}
		if external := strings.TrimPrefix(class, "_External"); external != class && strings.HasSuffix(external, "Array") {
			class = "_" + strings.TrimSuffix(external, "Array") + "List"
		}
		if typedList.MatchString(class) {
			public[class] = class[1:]
		}
		if p, ok := public[class]; ok {
			class = p
		}
		name = class + "." + member
	}
	name = strings.Replace(strings.Replace(name, "|get#", ".", 1), "|", ".", 1) // extension members
	for _, prefix := range []string{"get:", "init:", "dyn:"} {
		name = strings.ReplaceAll(name, prefix, "")
	}
	if before, after, ok := strings.Cut(name, "set:"); ok {
		if member, closure, inner := strings.Cut(after, "."); inner {
			return before + member + "=." + closure
		}
		return before + after + "="
	}
	return name
}

var typedList = regexp.MustCompile(`^_(Int|Uint|Float)\d+(x\d|Clamped)?List$`)

func TestFuncNamesMatchSymtab(t *testing.T) {
	eachBinary(t, []string{arm313, x64313}, func(t *testing.T, img *Image) {
		named, wrong, unnamed := 0, 0, 0
		for _, f := range img.Funcs() {
			if _, isStub := img.stubs[f.VA]; isStub {
				if f.Name != "" && img.stubs[f.VA].Name != "UnknownDartCode" {
					t.Errorf("stub at %#x has the function name %q", f.VA, f.Name)
				}
				continue
			}
			want := img.Symtab()[f.VA]
			switch {
			case f.Name == "":
				unnamed++
			case userVisible(f.Name) == want:
				named++
			default:
				if wrong++; wrong <= 20 {
					t.Logf("%#x: %q, symbol table says %q", f.VA, f.Name, want)
				}
			}
		}
		t.Logf("%d names agree, %d differ, %d functions without a name", named, wrong, unnamed)
		if wrong > 0 || unnamed > 100 {
			t.Errorf("%d names differ, %d functions without a name", wrong, unnamed)
		}
	})
}

func TestStubNamesMatchSymtab(t *testing.T) {
	eachBinary(t, []string{arm313, x64313}, func(t *testing.T, img *Image) {
		stubs, typeTests := 0, 0
		seen := map[string]bool{}
		for va, symbol := range img.Symtab() {
			s, ok := img.StubAt(va)
			want, isStub := strings.CutPrefix(symbol, "stub ")
			if !ok {
				if isStub || strings.HasPrefix(symbol, "assert type is ") {
					t.Errorf("%q at %#x is no stub", symbol, va)
				}
				continue
			}
			switch {
			case s.TypeRef >= 0 && s.Name == "":
				typeTests++
				if !strings.HasPrefix(symbol, "assert type is ") {
					t.Errorf("type-testing stub at %#x, symbol table says %q", va, symbol)
				}
			case s.Name == "UnknownDartCode":
				// Its owner pretends that it is a function (SDK @3.13.0
				// runtime/vm/stub_code.cc:67-86), hence no "stub ".
				if symbol != "void.<optimized out>" {
					t.Errorf("UnknownDartCode is %q", symbol)
				}
			case s.Name != want:
				t.Errorf("stub at %#x is %q, symbol table says %q", va, s.Name, symbol)
			case isStub:
				stubs++
				seen[s.Name] = true
			}
		}
		if stubs < 100 {
			t.Errorf("only %d stubs named", stubs)
		}
		for _, name := range []string{"AllocateObject", "WriteBarrier", "InitAsync", "SwitchableCallMiss"} {
			if !seen[name] {
				t.Errorf("no stub %s", name)
			}
		}
		t.Logf("%d stubs, %d type-testing stubs without a spelling", stubs, typeTests)
	})
}

// Below 3.13 the VM's stubs lie in an image of their own.
func TestStubsOfTheVMSnapshot(t *testing.T) {
	img := open(t, arm210)
	// The isolate has its own copy of some of them, which is named too.
	count := map[string]int{}
	for _, s := range img.stubs {
		count[s.Name]++
	}
	for name, want := range map[string]int{"SwitchableCallMiss": 1, "WriteBarrier": 1, "AllocateObject": 2, "NullErrorSharedWithoutFPURegs": 2} {
		if count[name] != want {
			t.Errorf("%d stubs %s, want %d", count[name], name, want)
		}
	}
	// GetCStackPointer: the first of VM_STUB_CODE_LIST lies last (SDK @2.10.0
	// runtime/vm/stub_code_list.h), and is `mov x0, csp; ret`.
	va := img.stubVA("GetCStackPointer")
	f, ok := img.Func(va)
	want := []byte{0xe0, 0x03, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6}
	if !ok || !bytes.HasPrefix(f.Code, want) {
		t.Errorf("GetCStackPointer at %#x: % x", va, f.Code)
	}
}

// From 2.18 to 3.12 the snapshot names some of the isolate's stub copies nowhere;
// the symbol table does: "_iso_stub_InitAsyncStub".
func TestIsolateStubNamesMatchSymtab(t *testing.T) {
	eachBinary(t, []string{"dart-3.12.2-arm64.so", "dart-3.12.2-x64.so"}, func(t *testing.T, img *Image) {
		copies := 0
		for va, symbol := range img.Symtab() {
			s, ok := img.StubAt(va)
			name, isStub := strings.CutPrefix(symbol, "stub ")
			if isolate, isCopy := strings.CutPrefix(name, "_iso_stub_"); isCopy {
				copies++
				name = strings.TrimSuffix(isolate, "Stub")
			}
			plain := ok && s.Class < 0 && s.TypeRef < 0
			switch {
			case isStub && s.Name != name:
				t.Errorf("stub at %#x is %q, symbol table says %q", va, s.Name, symbol)
			case !isStub && plain && s.Name != "UnknownDartCode":
				t.Errorf("%s at %#x is taken for the stub %q", symbol, va, s.Name)
			}
		}
		if copies < 80 {
			t.Errorf("only %d stub copies in the symbol table", copies)
		}
	})
}

// In 2.18.0 the isolate's InitAsync loads its descriptor from another pool slot
// than the VM's: LDR X4, [PP, #0x38] and [PP, #0x30].
func TestIsolateStubsWithOtherPoolSlots(t *testing.T) {
	eachBinary(t, []string{"dart-2.18.0-arm64.so", "dart-2.18.0-x64.so"}, func(t *testing.T, img *Image) {
		count := map[string]int{}
		for _, s := range img.stubs {
			count[s.Name]++
		}
		for _, name := range []string{"InitAsync", "InitAsyncStar", "InitSyncStar", "Await", "ReturnAsync", "YieldSyncStar", "Resume"} {
			if count[name] != 2 {
				t.Errorf("%d stubs %s, want the VM's and the isolate's", count[name], name)
			}
		}
	})
}

// A copy may load its objects from other pool slots, and nothing else may differ.
func TestVMStubByCode(t *testing.T) {
	words := func(ws ...uint32) []byte {
		var out []byte
		for _, w := range ws {
			out = binary.LittleEndian.AppendUint32(out, w)
		}
		return out
	}
	const ret = 0xd65f03c0
	for _, x := range []struct {
		name  string
		arch  binfmt.Arch
		stubs map[string][]byte
		code  []byte
		want  string
	}{
		{"the same code", binfmt.ArchARM64, map[string][]byte{"A": words(0xd2800000, ret)}, words(0xd2800000, ret), "A"},
		{"another pool slot", binfmt.ArchARM64, map[string][]byte{"A": words(0xf9401b64, ret)}, words(0xf9401f64, ret), "A"},
		{"another register", binfmt.ArchARM64, map[string][]byte{"A": words(0xf9401b64, ret)}, words(0xf9401f65, ret), ""},
		{"another Thread slot", binfmt.ArchARM64, map[string][]byte{"A": words(0xf943235e, ret)}, words(0xf943275e, ret), ""},
		{"one more instruction", binfmt.ArchARM64, map[string][]byte{"A": words(ret)}, words(ret, ret), ""},
		{"two stubs fit", binfmt.ArchARM64, map[string][]byte{
			"A": words(0xf9401b64, ret), "B": words(0xf9401f64, ret),
		}, words(0xf9402364, ret), ""},
		// mov r10, [r15+0x2f]; ret, with another slot, register, base and opcode.
		{"another pool slot", binfmt.ArchX86_64, map[string][]byte{"A": {0x4d, 0x8b, 0x57, 0x2f, 0xc3}}, []byte{0x4d, 0x8b, 0x57, 0x37, 0xc3}, "A"},
		{"another register", binfmt.ArchX86_64, map[string][]byte{"A": {0x4d, 0x8b, 0x57, 0x2f, 0xc3}}, []byte{0x4d, 0x8b, 0x5f, 0x37, 0xc3}, ""},
		{"another Thread slot", binfmt.ArchX86_64, map[string][]byte{"A": {0x4d, 0x8b, 0x56, 0x2f, 0xc3}}, []byte{0x4d, 0x8b, 0x56, 0x37, 0xc3}, ""},
		{"a store", binfmt.ArchX86_64, map[string][]byte{"A": {0x4d, 0x89, 0x57, 0x2f, 0xc3}}, []byte{0x4d, 0x89, 0x57, 0x37, 0xc3}, ""},
	} {
		img := &Image{Arch: x.arch, vmStubs: map[string]uint64{}}
		for name, code := range x.stubs {
			va := uint64(0x1000 * (len(img.funcs) + 1))
			img.vmStubs[name] = va
			img.funcs = append(img.funcs, Func{VA: va, Size: len(code), Code: code})
		}
		if got := img.vmStubByCode(x.code); got != x.want {
			t.Errorf("%s, %s: %q, want %q", x.arch, x.name, got, x.want)
		}
	}
}

// The entries that switchable calls load hold a code address, whichever way the
// loader gets it there; bwDynCall is such a call.
func TestSwitchableCallEntries(t *testing.T) {
	names := []string{arm210, "dart-2.10.0-x64.so", "dart-2.12.0-arm64.so", "dart-2.14.0-x64.so", "dart-2.15.0-arm64.so", arm313}
	eachBinary(t, names, func(t *testing.T, img *Image) {
		entries := 0
		for idx, s := range img.pool {
			if stub, _ := img.StubAt(s.StubVA); stub.Name != "SwitchableCallMiss" && stub.Name != "MegamorphicCall" {
				continue
			}
			entries++
			if s.Kind == cluster.PoolTagged || img.PoolWord(idx) != s.StubVA {
				t.Errorf("pool entry %d is %+v and holds %#x", idx, s, img.PoolWord(idx))
			}
		}
		if entries == 0 {
			t.Error("no entry for a switchable call")
		}
	})
}

func TestStubClass(t *testing.T) {
	img := open(t, arm313)
	const newBwVec = 0x2cf570 // the target of the BL at 0x2cf530 in BwVec.plus
	for _, va := range []uint64{newBwVec, newBwVec + 4} {
		s, ok := img.StubAt(va)
		if !ok {
			t.Fatalf("no stub at %#x", va)
		}
		// The stub loads the tags of the new object, 0xbc21c.
		if c := classNamed(t, img, "BwVec"); s.Class != c.ID || c.ID != 0xbc21c>>12 || s.Name != "new BwVec" {
			t.Errorf("stub %+v, BwVec has id %d", s, c.ID)
		}
	}
	if s, ok := img.StubAt(funcNamed(t, img, "BwVec.plus").VA); ok {
		t.Errorf("a function is the stub %+v", s)
	}
}

func TestPoolStringsAreInTheImage(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		file, err := os.ReadFile(samplePath(t, sampleOf(img)))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for idx := range img.pool {
			s, _ := img.Pool(idx)
			if !s.IsStr {
				continue
			}
			n++
			var one, two []byte
			for _, u := range utf16.Encode([]rune(s.Str)) {
				one = append(one, byte(u))
				two = append(two, byte(u), byte(u>>8))
			}
			oneByte := int(s.Class) == snapshot.ProfileForVersion(img.Version).CIDs.OneByteString
			if raw := map[bool][]byte{true: one, false: two}[oneByte]; !bytes.Contains(file, raw) {
				t.Errorf("pool entry %d: %q is not in the file", idx, s.Str)
			}
		}
		if n < 2000 {
			t.Errorf("only %d strings", n)
		}
	})
}

func sampleOf(img *Image) string {
	return "dart-" + img.Version + "-" + img.Arch.String() + ".so"
}

func TestBwVecLayout(t *testing.T) {
	eachBinary(t, []string{arm313, x64313}, func(t *testing.T, img *Image) {
		c := classNamed(t, img, "BwVec")
		if c.SizeBytes != 32 || len(c.Fields) != 0 {
			t.Errorf("BwVec has %d bytes and fields %v", c.SizeBytes, c.Fields)
		}
		if want := map[int]bool{8: true, 16: true}; !reflect.DeepEqual(c.Unboxed, want) {
			t.Errorf("BwVec has raw slots %v, want %v", c.Unboxed, want)
		}
		// _GrowableList is GrowableObjectArray, whose type arguments come first
		// (sdk.CoreVMLayout.GrowableTypeArgsOff).
		if list := classNamed(t, img, "_GrowableList"); c.TypeArgs != 0 || list.TypeArgs != 8 {
			t.Errorf("type arguments of BwVec at %d, of _GrowableList at %d", c.TypeArgs, list.TypeArgs)
		}
		if super, ok := img.Class(c.Super); !ok || super.Name != "Object" || super.Super != -1 {
			t.Errorf("BwVec extends %+v", super)
		}
		square, shape, vec := classNamed(t, img, "BwSquare"), classNamed(t, img, "BwShape"), c
		for _, x := range []struct {
			id, of int32
			want   bool
		}{{square.ID, shape.ID, true}, {square.ID, square.ID, true}, {shape.ID, square.ID, false}, {vec.ID, shape.ID, false}} {
			if got := img.IsSubclass(x.id, x.of); got != x.want {
				t.Errorf("IsSubclass(%d, %d) = %v", x.id, x.of, got)
			}
		}
		if _, ok := img.Class(1 << 30); ok {
			t.Error("there is a class with id 1<<30")
		}
		for name, want := range map[string]bool{"BwShape": true, "_IntegerImplementation": true, "BwSquare": false, "_Mint": false, "_GrowableList": false} {
			if c := classNamed(t, img, name); c.Abstract != want {
				t.Errorf("%s is abstract: %v", name, c.Abstract)
			}
		}
	})
}

// Without compressed pointers the slots are 8 bytes and one bit each.
func TestLayoutWithoutCompressedPointers(t *testing.T) {
	img := open(t, arm210)
	c := classNamed(t, img, "BwVec")
	if want := map[int]bool{8: true, 16: true}; c.SizeBytes != 32 || !reflect.DeepEqual(c.Unboxed, want) {
		t.Errorf("BwVec: %+v", c)
	}
}

// Field objects that survive name their slots, inside the instance and not on a
// raw slot's upper half.
func TestFields(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		n := 0
		for _, c := range img.classes {
			for off, name := range c.Fields {
				n++
				if name == "" || off < 8 || c.SizeBytes > 0 && off >= c.SizeBytes || off%img.slotSize() != 0 {
					t.Errorf("%s: field %q at %d of %d bytes", c.Name, name, off, c.SizeBytes)
				}
			}
		}
		if n < 10 {
			t.Errorf("only %d fields", n)
		}
	})
}

func TestStaticNames(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		for idx, name := range img.statics {
			if name == "" || !slices.Contains(img.StaticNamed(name), idx) {
				t.Errorf("static %d has name %q, which is static %v", idx, name, img.StaticNamed(name))
			}
		}
		if name, ok := img.statics[-1]; ok {
			t.Errorf("static -1 is %q", name)
		}
	})
	// bwNReadLateTop loads [table, #0x11c0] at 0x2cdb14 and bwNReadLateFinalTop
	// [table, #0x11c8] at 0x2cdab0. The Field of BwRegistry.hits is gone in 3.13.0.
	for offset, want := range map[int]string{0x11c0: "bwNLateTop", 0x11c8: "bwNLateFinalTop"} {
		if got := open(t, arm313).statics[offset/sdk.FieldTableSlotBytes]; got != want {
			t.Errorf("the static at %#x is %q, want %q", offset, got, want)
		}
		if got := open(t, arm313).StaticNamed(want); !slices.Equal(got, []int{offset / sdk.FieldTableSlotBytes}) {
			t.Errorf("%s is static %v", want, got)
		}
	}
	if got := open(t, arm313).StaticNamed("no such field"); got != nil {
		t.Errorf("a name without a static has slots %v", got)
	}
	found := false
	for _, name := range open(t, arm210).statics {
		found = found || name == "BwRegistry.hits"
	}
	if !found {
		t.Error("no static BwRegistry.hits in 2.10.0")
	}
}

func TestEntryOffset(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		want, _ := sdk.CodeEntryOffsets(img.Version, img.Arch == binfmt.ArchARM64, 1)
		mono := 0
		for _, f := range img.Funcs() {
			if f.Entry == 0 {
				continue
			}
			mono++
			if f.Entry != uint64(want) {
				t.Fatalf("%s enters at %d, want %d", f.Name, f.Entry, want)
			}
			if g, ok := img.Func(f.VA + f.Entry); !ok || g.VA != f.VA {
				t.Fatalf("Func(%#x) = %#x, want %#x", f.VA+f.Entry, g.VA, f.VA)
			}
		}
		if mono == 0 {
			t.Error("no Code with a monomorphic entry")
		}
	})
	// The method bwDynCall reaches through a switchable call; its body starts at
	// 0x2d0528, after the class check.
	if f, _ := open(t, arm313).Func(0x2d0510); f.Entry != 24 || f.Name != "BwA.dyn:compute" {
		t.Errorf("%s enters at %d", f.Name, f.Entry)
	}
}

// The payload at 0x2958d8 returns null for 42 call sites, which mean different functions.
func TestSharedCode(t *testing.T) {
	for name, va := range map[string]uint64{arm313: 0x2958d8, x64313: 0x2afe1c} {
		if f, _ := open(t, name).Func(va); f.VA != va || !f.Shared {
			t.Errorf("%s: %+v is not shared", name, f)
		}
	}
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		for _, name := range []string{"bwDot", "bwHelper", "BwVec.plus"} {
			if funcNamed(t, img, name).Shared {
				t.Errorf("%s is shared", name)
			}
		}
		shared, all := 0, 0
		for _, f := range img.Funcs() {
			if _, isStub := img.stubs[f.VA]; !isStub {
				all++
				if f.Shared {
					shared++
				}
			}
		}
		t.Logf("%d of %d", shared, all)
		if shared == 0 && img.Version == "3.13.0" || shared > all/10 {
			t.Errorf("%d of %d functions are shared", shared, all)
		}
	})
}

// The first argument of a member is an instance of the class that declares it, that of a
// closure is the closure, and that of a static or top-level function can be anything.
func TestReceivers(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		for name, class := range map[string]string{
			"BwVec.plus": "BwVec", "BwB.compute": "BwB", "new _GrowableList": "", "bwDot": "", "bwAdder.<anonymous closure>": "_Closure",
			"new _StreamController": "_StreamController", "RangeError.checkValidRange": "",
		} {
			if !slices.ContainsFunc(img.Funcs(), func(f Func) bool { return f.Name == name }) {
				continue // inlined, or never called
			}
			f := funcNamed(t, img, name)
			got, _ := img.Class(f.Receiver)
			if class == "" && f.Receiver != 0 || got.Name != class {
				t.Errorf("the first argument of %s is a %d %q", name, f.Receiver, got.Name)
			}
		}
		// The tear-off of a method has the method's name, and gets a closure too.
		var receivers []string
		for _, f := range img.Funcs() {
			if f.Name == "BwBox.scale" {
				c, _ := img.Class(f.Receiver)
				receivers = append(receivers, c.Name)
			}
		}
		if slices.Contains(receivers, "BwBox") && len(receivers) == 1 || len(receivers) == 0 {
			t.Errorf("the first arguments of BwBox.scale are %q", receivers)
		}
	})
}

func TestHandlers(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		for name, want := range map[string]bool{"bwMultiCatch": true, "bwRethrow": true, "bwDot": false, "bwSwitchDense": false} {
			if f := funcNamed(t, img, name); f.HasHandlers != want {
				t.Errorf("%s: handlers %v", name, f.HasHandlers)
			}
		}
	})
}

func TestDispatchTargets(t *testing.T) {
	img := open(t, arm313)
	origin, _ := sdk.DispatchTableOriginElement(img.Version, true)
	// bwCastShape calls area(): SUB X30, X0, #0xfda at 0x2d0580. The getter has the
	// same selector offset, and no class has both.
	got := img.DispatchTargets(origin - 0xfda)
	var want []uint64
	for _, name := range []string{"BwCircle.area", "BwRect.area", "RenderMouseRegion.get:validForMouseTracker"} {
		want = append(want, funcNamed(t, img, name).VA)
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("area() reaches %#x, want %#x", got, want)
	}
	if got := img.DispatchTargets(1 << 40); got != nil {
		t.Errorf("a selector outside the table reaches %#x", got)
	}
}

// Only concrete classes have slots of their own; in the slot of an abstract one
// lies whatever fitted there. In each of these rows such a class inherits the
// member and finds a stranger.
func TestDispatchTargetsBelowAbstractClasses(t *testing.T) {
	img := open(t, arm313)
	origin, _ := sdk.DispatchTableOriginElement(img.Version, true)
	for _, x := range []struct {
		call   uint64
		offset int
		target uint64
		name   string
	}{
		{0x2aaea8, origin - 0xf01, 0x2a5300, "_IntegerImplementation._addFromInteger"},
		{0x1e033c, origin + 0xaff, 0x241834, "DragGestureRecognizer.addAllowedPointer"},
		{0x151bf4, origin + 0x746, 0x251508, "_IntegerImplementation.compareTo"},
	} {
		if f, _ := img.Func(x.target); f.Name != x.name {
			t.Errorf("%#x is %q, want %s", x.target, f.Name, x.name)
		}
		if got := img.DispatchTargets(x.offset); !slices.Contains(got, x.target) {
			t.Errorf("the call at %#x does not reach %s: %#x", x.call, x.name, got)
		}
	}
}

// calledOffsets are the selector offsets of the dispatch table calls in ARM64 code
// from 2.13 on: LR = class id + immediate, then LDR LR, [X21, LR, LSL #3] (SDK
// @3.13.0 runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:618-642).
func calledOffsets(t *testing.T, img *Image) map[int]bool {
	t.Helper()
	origin, _ := sdk.DispatchTableOriginElement(img.Version, true)
	offsets := map[int]bool{}
	for _, f := range img.Funcs() {
		word := func(at int) uint32 { return binary.LittleEndian.Uint32(f.Code[at:]) }
		for at := 12; at+4 <= len(f.Code); at += 4 {
			if word(at) != 0xf87e7abe {
				continue
			}
			def := word(at - 4)
			if rd, _, imm, ok := arm64.ADD64Immediate(def); ok && rd == 30 {
				offsets[origin+imm] = true
			} else if rd, _, imm, ok := arm64.SUB64Immediate(def); ok && rd == 30 {
				offsets[origin-imm] = true
			} else if rd, _, ok := arm64.MOVOrr(def); ok && rd == 30 {
				offsets[origin] = true
			} else if _, _, rm, _, _, ok := arm64.ADD64Register(def); ok {
				high, shift := 0, 0
				at := at - 8
				if rd, imm, s, ok := arm64.MOVK64(word(at)); ok && rd == rm {
					high, shift = imm, s
					at -= 4
				}
				if rd, imm, s, ok := arm64.MOVZ64Shifted(word(at)); ok && rd == rm {
					offsets[origin+imm<<s+high<<shift] = true
					continue
				}
				if rd, imm, ok := arm64.ORR64ImmediateFromZR(word(at)); ok && rd == rm {
					offsets[origin+int(imm)] = true
					continue
				}
				t.Fatalf("%s+%#x: the offset is not a constant", f.Name, at)
			} else {
				t.Fatalf("%s+%#x: LR is not set in front of the load", f.Name, at)
			}
		}
	}
	return offsets
}

// The precompiler makes rows only for selectors that are called through the table,
// so the calls in the code have to list nearly all of its code between them. What
// they do not list is of two sorts, 1 to 2 percent together: rows whose calls are
// no longer in the binary (InkFeature.dispose has offset 419 in 3.13.0, which no
// instruction adds), and slots of classes that the snapshot no longer has, which
// no object can be of (OneSequenceGestureRecognizer.addAllowedPointer lies in the
// slot of class 1002). A few of the latter have no possible offset left at all:
// ShapeBorder.lerpTo only has slots of the missing classes 522 to 529.
func TestDispatchCallsReachTheTable(t *testing.T) {
	names := []string{arm313, "dart-3.12.2-arm64.so", "dart-3.4.3-arm64.so", "dart-2.19.0-arm64.so", "dart-2.13.0-arm64.so"}
	eachBinary(t, names, func(t *testing.T, img *Image) {
		offsets := calledOffsets(t, img)
		listed := map[uint64]bool{}
		most := 0
		for offset := range offsets {
			targets := img.DispatchTargets(offset)
			most = max(most, len(targets))
			for _, va := range targets {
				listed[va] = true
			}
		}
		anywhere := map[uint64]bool{}
		for offset := -1 << 13; offset < len(img.dispatch); offset++ {
			for _, va := range img.DispatchTargets(offset) {
				anywhere[va] = true
			}
		}
		table, lost, nowhere := map[uint64]bool{}, 0, 0
		for _, s := range img.dispatch {
			if s.va == 0 || table[s.va] {
				continue
			}
			table[s.va] = true
			if !listed[s.va] {
				lost++
			}
			if !anywhere[s.va] {
				nowhere++
				t.Logf("no offset lists %#x %+v", s.va, s.members)
			}
		}
		if len(table) < 1000 || len(offsets) < 300 || lost*50 > len(table) || nowhere > 6 {
			t.Errorf("%d targets, %d of them listed by none of the %d offsets, %d by no offset at all", len(table), lost, len(offsets), nowhere)
		}
		t.Logf("%d offsets, %d targets, %d of them not called, %d nowhere, at most %d for one offset", len(offsets), len(table), lost, nowhere, most)
	})
}

// Which entries make a function a target at offset 10. Class 500 declares m, 501
// and 502 extend it, 503 only implements it.
func TestDispatchRows(t *testing.T) {
	classes := []Class{
		{ID: 500, Name: "A", Super: -1}, {ID: 501, Name: "B", Super: 500}, {ID: 502, Name: "C", Super: 500},
		{ID: 503, Name: "Impl", Super: -1},
	}
	slot := func(va uint64, members ...member) dispatchSlot { return dispatchSlot{va, members} }
	aM, bM, stranger := member{500, "m"}, member{501, "m"}, member{503, "other"}
	for _, x := range []struct {
		name     string
		dispatch map[int]dispatchSlot
		abstract map[int]bool
		idle     map[int32]bool
		want     []uint64
	}{
		{"inherited and overridden", map[int]dispatchSlot{510: slot(1, aM), 511: slot(2, bM), 512: slot(1, aM)}, nil, nil, []uint64{1, 2}},
		{"an implementor inherits nothing", map[int]dispatchSlot{513: slot(1, aM)}, nil, nil, nil},
		{"the declaring class has something else", map[int]dispatchSlot{510: slot(3), 512: slot(1, aM)}, nil, nil, []uint64{3}},
		{"it is abstract", map[int]dispatchSlot{510: slot(3), 512: slot(1, aM)}, map[int]bool{500: true}, nil, []uint64{1}},
		{"an override lies elsewhere", map[int]dispatchSlot{511: slot(1, aM), 512: slot(1, aM), 530: slot(2, bM)}, map[int]bool{500: true}, nil, nil},
		{"its class is never allocated", map[int]dispatchSlot{511: slot(1, aM), 512: slot(1, aM), 530: slot(2, bM)}, map[int]bool{500: true}, map[int32]bool{501: true}, []uint64{1}},
		{"an override without a Function shares a stranger's code", map[int]dispatchSlot{510: slot(1, aM), 511: slot(4, stranger)}, nil, nil, []uint64{1}},
	} {
		img := Synthetic("3.13.0", binfmt.ArchARM64, true, nil, classes, nil)
		img.hierarchy.Parents[503] = []int{500}
		img.hierarchy.Abstract, img.idle = x.abstract, x.idle
		img.dispatch = make([]dispatchSlot, 600)
		for n, s := range x.dispatch {
			img.dispatch[n] = s
		}
		img.indexDispatch()
		if got := img.DispatchTargets(10); !slices.Equal(got, x.want) {
			t.Errorf("%s: %#x, want %#x", x.name, got, x.want)
		}
	}
}

// extent is the size of the object at the tagged address w, from its length in
// memory or its class.
func extent(img *Image, m *mem.Memory, w uint64, s PoolSlot) uint64 {
	ct := snapshot.ProfileForVersion(img.Version).CIDs
	core, _ := sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	length := func(off int64) uint64 { return read(m, w-1+uint64(off), img.slotSize()) >> 1 }
	switch {
	case s.IsStr && s.Class == int32(ct.TwoByteString):
		return uint64(core.TwoByteStringData) + 2*length(core.StringLengthOff)
	case s.IsStr:
		return uint64(core.OneByteStringData) + length(core.StringLengthOff)
	case s.Data != nil:
		return 24 + uint64(len(s.Data))
	case s.Class == int32(ct.Array) || s.Class == int32(ct.ImmutableArray):
		return uint64(core.ArrayDataOff) + uint64(img.slotSize())*length(core.ArrayLengthOff)
	}
	return max(16, uint64(img.classes[s.Class].SizeBytes))
}

// The first word of a page in the heap window is a header, and stays random until
// it is written. No object of the image may have a field there.
func TestPagesStartWithObjects(t *testing.T) {
	big := Class{ID: 500, Name: "Big", Super: -1, SizeBytes: 272}
	img := Synthetic("3.13.0", binfmt.ArchARM64, true, nil, []Class{big}, slices.Repeat([]PoolSlot{{Class: 500}, {Class: 7}}, 40))
	for _, img := range []*Image{img, open(t, arm313), open(t, arm210)} {
		next := uint64(opaqueBase)
		for _, o := range img.opaque {
			if o.addr < next || o.addr/mem.PageSize != (o.addr+o.size-1)/mem.PageSize && o.addr%mem.PageSize != 0 {
				t.Fatalf("%s: an object of %d bytes at %#x, the one before ends at %#x", img.Version, o.size, o.addr, next)
			}
			next = o.addr + o.size
		}
		if next > FreshBase {
			t.Errorf("%s: objects of the image reach %#x, into the run's", img.Version, next)
		}
	}
}

func TestAddressMapRoundTrips(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		strs, arrays, tables := 0, 0, 0
		for idx, want := range img.pool {
			w := img.PoolWord(idx)
			if want.Kind != cluster.PoolTagged || want.IsSmi {
				continue
			}
			got, ok := img.ObjectAt(w)
			if !ok || got.Ref != want.Ref || want.IsStr && !reflect.DeepEqual(got, want) {
				t.Fatalf("ObjectAt(PoolWord(%d)) = %+v, %v, want %+v", idx, got, ok, want)
			}
			if w < mem.HeapBase || w >= mem.HeapBase+mem.ImageSize || w%16 != 1 {
				t.Fatalf("pool entry %d lies at %#x", idx, w)
			}
			if want.IsStr {
				strs++
			}
			if want.ArgsDesc != nil {
				arrays++
			}
			if want.Data != nil {
				tables++
			}
		}
		if strs < 2000 || arrays < 3 || tables == 0 {
			t.Errorf("%d strings, %d descriptors, %d typed data in the pool", strs, arrays, tables)
		}
		if _, ok := img.ObjectAt(mem.HeapBase + mem.ImageSize + 1); ok {
			t.Error("a latent object is in the image")
		}

		for name, w := range map[string]uint64{"Null": img.Null(), "bool": img.Bool(true)} {
			s, ok := img.ObjectAt(w)
			if c, known := img.Class(s.Class); !ok || !known || c.Name != name {
				t.Errorf("the object at %s is %+v", name, s)
			}
		}

		// null, true and false: 16, then two times 16 bytes from null + 32.
		type region struct {
			name     string
			from, to uint64
		}
		regions := []region{
			{"null", img.Null() - 1, img.Null() + 15},
			{"true", img.Bool(true) - 1, img.Bool(true) + 15},
			{"false", img.Bool(false) - 1, img.Bool(false) + 15},
			{"THR", img.ThrBase(), img.ThrBase() + thrSize},
			{"pool", img.PoolBase(), img.PoolBase() + uint64(img.PoolOffset(len(img.pool)))},
			{"statics", img.StaticBase(), img.StaticBase() + sdk.FieldTableSlotBytes*(1+uint64(slices.Max(slices.Collect(maps.Keys(img.statics)))))},
		}
		m := populated(img, 5)
		for w, s := range img.objects {
			if w != img.Null() && w != img.Bool(true) && w != img.Bool(false) {
				regions = append(regions, region{fmt.Sprintf("%+v", s), w - 1, w - 1 + extent(img, m, w, s)})
			}
		}
		code := img.Funcs()[len(img.Funcs())-1]
		regions = append(regions, region{"code", img.Funcs()[0].VA, code.VA + uint64(code.Size)})
		slices.SortFunc(regions, func(a, b region) int { return int(int64(a.from - b.from)) })
		for n := 1; n < len(regions); n++ {
			if a, b := regions[n-1], regions[n]; a.to > b.from {
				t.Errorf("%s [%#x, %#x) overlaps %s at %#x", a.name, a.from, a.to, b.name, b.from)
			}
		}
	})
}

// The switch table of bwSwitchDense, followed by the first case's string: LDR X1,
// [X27, #0x65c8] at 0x2cffb0 and LDR X0, [X27, #0x65d0] at 0x2cffc8 on arm64.
func TestJumpTable(t *testing.T) {
	img := open(t, arm313)
	const idx = 3255
	if img.PoolOffset(idx) != 0x65c8 {
		t.Fatalf("PoolOffset(%d) = %#x", idx, img.PoolOffset(idx))
	}
	table, _ := img.Pool(idx)
	f := funcNamed(t, img, "bwSwitchDense")
	if len(table.Data) != 18*4 {
		t.Fatalf("the jump table has %d bytes", len(table.Data))
	}
	if first := binary.LittleEndian.Uint32(table.Data); f.VA+uint64(first) != 0x2cffc8 {
		t.Errorf("case 0 is at %#x", f.VA+uint64(first))
	}
	if s, _ := img.Pool(idx + 1); s.Str != "zero" {
		t.Errorf("case 0 returns %+v", s)
	}

	// As the code reads it: LDURSW X1, [table, #0x17 + 4*case].
	m := populated(img, 1)
	w := read(m, img.PoolBase()+uint64(img.PoolOffset(idx)), 8)
	for n := range 18 {
		off := read(m, w+0x17+4*uint64(n), 4)
		if off != uint64(binary.LittleEndian.Uint32(table.Data[4*n:])) || off >= uint64(f.Size) {
			t.Errorf("case %d jumps to %#x", n, off)
		}
	}
}

// What generated code finds in memory: headers, lengths and payloads at the
// offsets the SDK gives.
func TestPopulate(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		m := populated(img, 7)
		ct := snapshot.ProfileForVersion(img.Version).CIDs
		core, _ := sdk.CoreVMObjectLayout(img.Version, img.Compressed)
		pos, size, _ := snapshot.ClassIdTagLayout(img.Version)
		slot := img.slotSize()
		classAt := func(w uint64) int32 {
			return int32(read(m, w-1, 8) >> pos & (1<<size - 1))
		}
		pointer := func(at uint64) uint64 {
			w := read(m, at, slot)
			if slot == 4 {
				w |= mem.HeapBase
			}
			return w
		}
		if n := read(m, img.PoolBase()+8, 8); n != uint64(len(img.pool)) || classAt(img.PoolBase()+1) != int32(ct.ObjectPool) {
			t.Errorf("the pool has length %d", n)
		}
		var doubles, mints, descriptors, arrays, codes, types int
		for idx, s := range img.pool {
			w := read(m, img.PoolBase()+uint64(img.PoolOffset(idx)), 8)
			if w != img.PoolWord(idx) {
				t.Fatalf("pool entry %d holds %#x, PoolWord says %#x", idx, w, img.PoolWord(idx))
			}
			switch {
			case s.IsSmi:
				if int64(w)>>1 != s.Smi || w&1 != 0 {
					t.Fatalf("Smi %d is %#x", s.Smi, w)
				}
				continue
			case s.Kind == cluster.PoolImmediate:
				if w != uint64(s.Imm) {
					t.Fatalf("immediate %d is %#x", s.Imm, w)
				}
				continue
			case s.Kind != cluster.PoolTagged:
				continue
			}
			if s.Class > 0 && classAt(w) != s.Class {
				t.Fatalf("pool entry %d has class %d in memory, want %d", idx, classAt(w), s.Class)
			}
			if tags := read(m, w-1, 1); tags != 0 {
				t.Fatalf("pool entry %d has GC bits %#x", idx, tags)
			}
			at := w - 1
			switch {
			case s.IsStr:
				units := utf16.Encode([]rune(s.Str))
				if n := read(m, at+uint64(core.StringLengthOff), slot); n != uint64(len(units))<<1 {
					t.Fatalf("%q has length %#x", s.Str, n)
				}
				width := 1
				if s.Class == int32(ct.TwoByteString) {
					width = 2
				}
				for n, u := range units {
					if got := read(m, at+uint64(core.OneByteStringData)+uint64(n*width), width); got != uint64(u) {
						t.Fatalf("%q[%d] = %#x", s.Str, n, got)
					}
				}
			case s.ArgsDesc != nil:
				descriptors++
				d := s.ArgsDesc
				want := []uint64{uint64(d.TypeArgs), uint64(d.Count), uint64(d.Size), uint64(d.Positional)}
				for n, v := range want {
					if got := read(m, at+uint64(core.ArrayDataOff)+uint64(n*slot), slot); got != v<<1 {
						t.Fatalf("%+v[%d] = %#x", d, n, got)
					}
				}
				for n, name := range d.Names {
					at := at + uint64(core.ArrayDataOff) + uint64((4+2*n)*slot)
					if got, ok := img.ObjectAt(pointer(at)); !ok || got.Str != name {
						t.Fatalf("%+v: name %d is %+v", d, n, got)
					}
				}
				length := 5 + 2*len(d.Names)
				if n := read(m, at+uint64(core.ArrayLengthOff), slot); n != uint64(length)<<1 {
					t.Fatalf("%+v has length %#x", d, n)
				}
				if last := pointer(at + uint64(core.ArrayDataOff) + uint64((length-1)*slot)); last != img.Null() {
					t.Fatalf("%+v ends with %#x", d, last)
				}
			case s.Class == int32(ct.Double):
				doubles++
				if got := read(m, at+uint64(core.DoubleValueOff), 8); got != uint64(s.Imm) {
					t.Fatalf("double %#x is %#x in memory", s.Imm, got)
				}
			case s.Class == int32(ct.Mint):
				mints++
				if got := read(m, at+uint64(core.MintValueOff), 8); got != uint64(s.Imm) || isSmi(s.Imm, img.Compressed) {
					t.Fatalf("Mint %d is %#x in memory", s.Imm, got)
				}
			case s.Class == int32(ct.ImmutableArray) || s.Class == int32(ct.Array):
				arrays++
				length := read(m, at+uint64(core.ArrayLengthOff), slot)
				if length&1 != 0 || length > 1<<16 {
					t.Fatalf("pool entry %d: an array of length %#x", idx, length)
				}
				for n := range length >> 1 {
					e := pointer(at + uint64(core.ArrayDataOff) + n*uint64(slot))
					if _, ok := img.ObjectAt(e); e&1 == 1 && !ok {
						t.Fatalf("pool entry %d[%d] is %#x, no object", idx, n, e)
					}
				}
			case s.Class == int32(ct.Code):
				codes++
				f, _ := img.Func(s.StubVA)
				if got := read(m, at+8, 8); f.VA != s.StubVA || got != f.VA+f.Entry {
					t.Fatalf("pool entry %d: a Code at %#x with entry %#x", idx, s.StubVA, got)
				}
			case img.typeTests[s.Ref] != 0:
				types++
				if stub, _ := img.StubAt(read(m, at+8, 8)); stub.TypeRef < 0 {
					t.Fatalf("pool entry %d: a type tested by %+v", idx, stub)
				}
			}
		}
		for name, n := range map[string]int{
			"doubles": doubles, "Mints": mints, "descriptors": descriptors, "arrays": arrays, "Codes": codes, "types": types,
		} {
			if n == 0 {
				t.Errorf("no %s in the pool", name)
			}
		}

		target := vmtables.TargetProfile{
			DartVersion: img.Version, Architecture: vmtables.ArchitectureARM64,
			CompressedPointers: img.Compressed, BuildMode: snapshot.BuildProduct,
		}
		if img.Arch == binfmt.ArchX86_64 {
			target.Architecture = vmtables.ArchitectureX64
		}
		seen := map[string]bool{}
		for off, field := range vmtables.THRFields(target) {
			w := read(m, img.ThrBase()+uint64(off), 8)
			seen[field] = true
			switch field {
			case "object_null":
				if w != img.Null() {
					t.Errorf("THR.%s = %#x", field, w)
				}
			case "field_table_values":
				if w != img.StaticBase() {
					t.Errorf("THR.%s = %#x", field, w)
				}
			case "heap_base":
				if img.Compressed && w != mem.HeapBase {
					t.Errorf("THR.%s = %#x", field, w)
				}
			case "object_sentinel":
				if s, ok := img.ObjectAt(w); !ok || s.Ref == 0 {
					t.Errorf("THR.%s = %#x, %+v", field, w, s)
				}
			case "switchable_call_miss_entry":
				if s, _ := img.StubAt(w); s.Name != "SwitchableCallMiss" {
					t.Errorf("THR.%s = %#x, %+v", field, w, s)
				}
			}
		}
		if !seen["object_null"] || !seen["field_table_values"] {
			t.Errorf("no such Thread fields: %v", seen)
		}
	})
}

// The pool, its objects and the Thread stay in every epoch, for both sides;
// static fields do not.
// Derived makes a value once, however many ask for it, and one per key.
func TestDerived(t *testing.T) {
	img := Synthetic("3.13.0", binfmt.ArchARM64, true, nil, nil, nil)
	type key string
	var made atomic.Int32
	var askers sync.WaitGroup
	for range 8 {
		askers.Go(func() {
			if v := img.Derived(key("a"), func() any { return made.Add(1) }); v != int32(1) {
				t.Errorf("got %v", v)
			}
		})
	}
	askers.Wait()
	if v := img.Derived(key("b"), func() any { return "b" }); v != "b" || made.Load() != 1 {
		t.Errorf("another key gives %v, made %d times", v, made.Load())
	}
}

func TestImageDoesNotMutate(t *testing.T) {
	img := open(t, arm313)
	m := populated(img, 11)
	addrs := []uint64{img.Null() - 1, img.ThrBase() + 0x48, img.ThrBase() + 0x700}
	for idx, s := range img.pool {
		addrs = append(addrs, img.PoolBase()+uint64(img.PoolOffset(idx)))
		if s.Kind == cluster.PoolTagged && !s.IsSmi {
			addrs = append(addrs, img.PoolWord(idx)-1, img.PoolWord(idx)+7)
		}
	}
	before := map[uint64]uint64{}
	for _, a := range addrs {
		before[a] = m.Load(a, 8, 0, mem.Machine)
	}
	for range 4 {
		m.Mutate()
	}
	for _, a := range addrs {
		for _, side := range []mem.Side{mem.Machine, mem.Text} {
			if got := m.Load(a, 8, 4, side); got != before[a] {
				t.Fatalf("%#x changed from %#x to %#x", a, before[a], got)
			}
		}
	}
	changed := false
	for n := range uint64(16) {
		a := img.StaticBase() + 8*n
		changed = changed || m.Load(a, 8, 0, mem.Machine) != m.Load(a, 8, 4, mem.Machine)
	}
	if !changed {
		t.Error("no static field changed in four calls")
	}
}

func TestDoublesAreRead(t *testing.T) {
	// bwPiTimes loads pi: as an object of the pool in 2.10.0, a raw word later.
	found := false
	for _, s := range open(t, arm210).pool {
		found = found || uint64(s.Imm) == math.Float64bits(math.Pi)
	}
	if !found {
		t.Error("pi is not in the pool of 2.10.0")
	}
}

// The Thread points at a table of the strings of one character. A constant of the pool is the
// same object.
func TestOneCharacterStrings(t *testing.T) {
	for _, version := range []string{"2.10.0", "3.13.0"} {
		for _, arch := range []binfmt.Arch{binfmt.ArchARM64, binfmt.ArchX86_64} {
			img := Synthetic(version, arch, version == "3.13.0", nil, nil, []PoolSlot{{IsStr: true, Str: "b", Ref: 40, Class: -1}})
			profile := *snapshot.ProfileForVersion(version)
			profile.CompressedPointers, profile.BuildMode = img.Compressed, snapshot.BuildProduct
			target, _ := vmtables.TargetProfileFromVersion(&profile, arch == binfmt.ArchARM64)
			m, table := populated(img, 3), uint64(0)
			for off, field := range vmtables.THRFields(target) {
				if field == "predefined_symbols_address" {
					table = read(m, img.ThrBase()+uint64(off), 8)
				}
			}
			if at := read(m, table+8*'b', 8); at != img.PoolWord(0) {
				t.Errorf("%s %s: the string b is at %#x, the constant at %#x", version, arch, at, img.PoolWord(0))
			}
			for c := range uint64(256) {
				if s, ok := img.ObjectAt(read(m, table+8*c, 8)); !ok || !s.IsStr || s.Str != string(rune(c)) {
					t.Fatalf("%s %s: string %#x is %+v", version, arch, c, s)
				}
			}
		}
	}
}

func TestSynthetic(t *testing.T) {
	desc := &ArgsDescriptor{Count: 3, Size: 3, Positional: 1, Names: []string{"x", "y"}}
	pool := []PoolSlot{
		{IsStr: true, Str: "héllo", Ref: 40, Class: -1},
		{IsStr: true, Str: "π", Class: -1},
		{IsSmi: true, Smi: -5, Class: -1},
		{Kind: cluster.PoolImmediate, Imm: 77, Class: -1},
		{Kind: cluster.PoolNative, StubVA: 0x5000, Class: -1},
		{Kind: cluster.PoolNative, Class: -1},
		{ArgsDesc: desc, Class: -1},
		{Data: []byte{1, 0, 0, 0, 2, 0, 0, 0}, Class: -1},
		{IsStr: true, Str: "héllo", Ref: 40, Class: -1},
		{Ref: 1, Class: -1},
	}
	funcs := []Func{{VA: 0x2000, Size: 16, Name: "g"}, {VA: 0x1000, Size: 8, Name: "f"}}
	classes := []Class{
		{ID: 500, Name: "A", Super: -1, SizeBytes: 16}, {ID: 501, Name: "B", Super: 500, SizeBytes: 16},
		{ID: 502, Name: "A", Super: -1, SizeBytes: 16}, // of another library
	}
	for _, version := range []string{"2.10.0", "3.13.0"} {
		for _, arch := range []binfmt.Arch{binfmt.ArchARM64, binfmt.ArchX86_64} {
			compressed := version == "3.13.0"
			img := Synthetic(version, arch, compressed, funcs, classes, pool)
			m := populated(img, 3)
			if f, ok := img.Func(0x1007); !ok || f.Name != "f" {
				t.Errorf("Func(0x1007) = %+v", f)
			}
			if _, ok := img.Func(0x1008); ok {
				t.Error("a gap between functions is a function")
			}
			if !img.IsSubclass(501, 500) || img.IsSubclass(500, 501) {
				t.Error("B extends A is not known")
			}
			if ids := img.ClassesNamed("A"); !slices.Equal(ids, []int32{500, 502}) || img.ClassesNamed("C") != nil {
				t.Errorf("classes A are %v", ids)
			}
			if s, ok := img.ObjectAt(img.PoolWord(0)); !ok || !reflect.DeepEqual(s, pool[0]) {
				t.Errorf("entry 0 is %+v", s)
			}
			if got := read(m, img.PoolWord(0)-1+16, 2); got != 'h'|0xe9<<8 {
				t.Errorf("a Latin-1 string starts with %#x", got)
			}
			if got := read(m, img.PoolWord(1)-1+16, 2); got != 'π' {
				t.Errorf("a UTF-16 string starts with %#x", got)
			}
			if w := img.PoolWord(2); int64(w) != -10 {
				t.Errorf("Smi -5 is %#x", w)
			}
			if img.PoolWord(3) != 77 || img.PoolWord(4) != 0x5000 || img.PoolWord(8) != img.PoolWord(0) || img.PoolWord(9) != img.Null() {
				t.Errorf("words %#x", img.words)
			}
			if _, ok := img.Func(img.PoolWord(5)); ok || img.PoolWord(5) == 0 {
				t.Errorf("a native entry is %#x", img.PoolWord(5))
			}
			if s, ok := img.ObjectAt(img.PoolWord(6)); !ok || !reflect.DeepEqual(s.ArgsDesc, desc) {
				t.Errorf("entry 6 is %+v", s)
			}
			if got := read(m, img.PoolWord(7)-1+24, 8); got != 1|2<<32 {
				t.Errorf("typed data holds %#x", got)
			}
			if err := img.Close(); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestOpenRejects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "libapp.so")
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("a missing file gives %v", err)
	}
	if err := os.WriteFile(path, []byte("no ELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("a text file gives %v", err)
	}
}
