//go:build semoracle

package machine

import (
	"cmp"
	"encoding/hex"
	"math"
	"reflect"
	"slices"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/mem"
)

// from are the sources that had a part in one side of a comparison.
func from(tr *Trace, o Operand) []Source {
	var out []Source
	for n, s := range tr.Sources {
		if o.From>>n&1 == 1 {
			out = append(out, s)
		}
	}
	return out
}

func locations(sources []Source) []mem.Loc {
	var out []mem.Loc
	for _, s := range sources {
		out = append(out, s.At)
	}
	return out
}

func TestDecisions(t *testing.T) {
	reg := func(img *facts.Image) mem.Loc { return mem.Loc{Kind: mem.Reg, N: arg(img, 0)} }
	each(t, both, func(t *testing.T, img *facts.Image) {
		for _, c := range []struct {
			name        string
			in          int64
			left, right uint64
		}{
			{"bwPickPow2", 5, 5, 10},
			{"bwPickConst", 12, 12, 10},
		} {
			tr := runTo(t, Returned, img, c.name, memory(img, 1), ints(img, c.in))
			if len(tr.Decisions) == 0 {
				t.Fatalf("%s: no decision", c.name)
			}
			d := tr.Decisions[0]
			if d.Left.Bits != c.left || d.Right.Bits != c.right || d.Unsigned || d.Width != 8 ||
				!slices.Equal(locations(from(tr, d.Left)), []mem.Loc{reg(img)}) || d.Right.From != 0 {
				t.Errorf("%s(%d): %+v from %+v", c.name, c.in, d, tr.Sources)
			}
		}

		// The comparison is behind a loop with a call, so both sides come from the stack.
		tr := runTo(t, Returned, img, "bwLoopWithCall", memory(img, 1), ints(img, 3))
		n := slices.IndexFunc(tr.Decisions, func(d Decision) bool { return d.Right.Bits == 3 && d.Left.Bits == 2 })
		if n < 0 || !slices.Contains(locations(from(tr, tr.Decisions[n].Right)), reg(img)) {
			t.Errorf("bwLoopWithCall: %+v from %+v", tr.Decisions, tr.Sources)
		}

		fp := func(v float64) Input { return Input{FP: map[int]uint64{fpArg(img, 0): math.Float64bits(v)}} }
		tr = runTo(t, Returned, img, "bwDoubleLess", memory(img, 1), fp(1.25))
		n = slices.IndexFunc(tr.Decisions, func(d Decision) bool {
			x, y := d.Left, d.Right
			if y.From != 0 { // the code compares 1.5 with the argument, or the other way round
				x, y = y, x
			}
			return d.Kind == Doubles && x.Bits == math.Float64bits(1.25) && y.Bits == math.Float64bits(1.5) &&
				slices.Equal(from(tr, x), []Source{{At: mem.Loc{Kind: mem.FPReg, N: fpArg(img, 0)}, Word: math.Float64bits(1.25), FP: true}})
		})
		if n < 0 {
			t.Errorf("bwDoubleLess: %+v from %+v", tr.Decisions, tr.Sources)
		}

		m := memory(img, 1)
		m.SetKind(mem.Loc{Kind: mem.CallResult, N: 0}, mem.SlotBool)
		tr = runTo(t, Returned, img, "bwSwitchStr", m, Input{})
		n = slices.IndexFunc(tr.Decisions, func(d Decision) bool { return d.Kind == Bits && d.Right.Bits == 16 })
		if n < 0 || !slices.Contains(locations(from(tr, tr.Decisions[n].Left)), mem.Loc{Kind: mem.CallResult, N: 0}) {
			t.Errorf("bwSwitchStr: %+v from %+v", tr.Decisions, tr.Sources)
		}

		// A jump through a table comes from the word that the index was made of.
		tr = runTo(t, Returned, img, "bwSwitchDense", memory(img, 1), ints(img, 5))
		n = slices.IndexFunc(tr.Decisions, func(d Decision) bool { return d.Kind == Table })
		if n < 0 || !tr.Blocks[tr.Decisions[n].Left.Bits] || !slices.Equal(locations(from(tr, tr.Decisions[n].Left)), []mem.Loc{reg(img)}) {
			t.Errorf("bwSwitchDense: %+v from %+v", tr.Decisions, tr.Sources)
		}

		// The check of an index asks for "at least", that of a shift for "above".
		for name, above := range map[string]bool{"bwCodeAt": false, "bwRUshr": true} {
			tr = runTo(t, Threw, img, name, memory(img, 1), ints(img, -1, -1))
			n = slices.IndexFunc(tr.Decisions, func(d Decision) bool {
				return d.Unsigned && d.Kind == Integers && int64(d.Left.Bits) == -1 && d.Left.From != 0 && d.Right.From == 0
			})
			if n < 0 || tr.Decisions[n].Above != above || !tr.Decisions[n].Held {
				t.Errorf("%s: %+v", name, tr.Decisions)
			}
		}

		// A stub compares, and leaves the answer in the flags.
		m = memory(img, 1)
		in := Input{Regs: map[int]uint64{arg(img, 0): m.Pointer(1), arg(img, 1): m.Pointer(2)}}
		tr = runTo(t, Returned, img, "bwSame", m, in)
		if len(tr.Decisions) == 1 && !tr.Decisions[0].Equality || slices.ContainsFunc(runTo(t, Returned, img, "bwPickConst", memory(img, 1), ints(img, 3)).Decisions,
			func(d Decision) bool { return d.Equality }) {
			t.Error("what asks for equality, and what for an order")
		}
		if len(tr.Decisions) != 1 || tr.Decisions[0].Kind != Integers || tr.Decisions[0].Left.From+tr.Decisions[0].Right.From != 3 || len(tr.Sources) != 2 {
			t.Errorf("bwSame: %+v from %+v", tr.Decisions, tr.Sources)
		}
	})
}

// What the code does with a word says what it is.
func TestSources(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		tr := runTo(t, Returned, img, "bwDot", m, Input{Regs: map[int]uint64{arg(img, 0): m.Pointer(1), arg(img, 1): m.Pointer(2)}})
		doubles := 0
		for _, s := range tr.Sources {
			switch s.At.Kind {
			case mem.Reg:
				if !s.Address || s.Number || s.FP {
					t.Errorf("%+v", s)
				}
			case mem.MemSlot:
				if !s.FP || s.At.Width != 8 {
					t.Errorf("%+v", s)
				}
				doubles++
			}
		}
		if len(tr.Sources) != 6 || doubles != 4 {
			t.Errorf("%+v", tr.Sources)
		}

		tr = runTo(t, Returned, img, "bwBits", memory(img, 1), ints(img, 77))
		if len(tr.Sources) != 1 || !tr.Sources[0].Number || tr.Sources[0].Address || tr.Sources[0].Word != 77 {
			t.Errorf("bwBits: %+v", tr.Sources)
		}
		// One is computed with, the other only compared.
		for name, computed := range map[string]bool{"bwBits": true, "bwPickConst": false} {
			tr = runTo(t, Returned, img, name, memory(img, 1), ints(img, 77))
			if s := tr.Sources[0]; !s.Number || s.Computed != computed {
				t.Errorf("%s: %+v", name, tr.Sources)
			}
		}
		// The tag of a bool is tested, and the others are passed on.
		tr = runTo(t, Returned, img, "bwPick", memory(img, 1), Input{Regs: map[int]uint64{arg(img, 0): img.Bool(true)}})
		for _, s := range tr.Sources {
			if s.Number || s.Address {
				t.Errorf("bwPick: %+v", s)
			}
		}
	})
	each(t, []string{arm210, x64210}, func(t *testing.T, img *facts.Image) {
		tr := runTo(t, Returned, img, "bwDivVar", memory(img, 1), Input{Stack: []uint64{7, 100}})
		var got []uint64
		for _, s := range tr.Sources {
			if s.At.Kind == mem.StackSlot && s.Number {
				got = append(got, s.Word)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, []uint64{7, 100}) {
			t.Errorf("bwDivVar: %+v", tr.Sources)
		}
	})
}

// A load into its own base register leaves only what it has loaded there. One that writes the
// address back leaves only that.
func TestLoadIntoItsBase(t *testing.T) {
	for _, c := range []struct {
		name string
		arch binfmt.Arch
		code string
		kind mem.LocKind
	}{
		{"w1 = [x1 + 11]", binfmt.ArchARM64, "21b040b83f14007121000054c0035fd6", mem.MemSlot},
		{"edi = [rdi + 11]", binfmt.ArchX86_64, "8b7f0b83ff057500c3", mem.MemSlot},
		{"w3, w1 = [x1 + 8]", binfmt.ArchARM64, "230441293f14007121000054c0035fd6", mem.MemSlot},
		{"w3 = [x1 += 7]", binfmt.ArchARM64, "237c40b83f1400f121000054c0035fd6", mem.Reg},
	} {
		code, err := hex.DecodeString(c.code)
		if err != nil {
			t.Fatal(err)
		}
		img, f := synthetic(c.arch, code)
		m := memory(img, 1)
		tr, err := Run(img, f, m, Input{Regs: map[int]uint64{1: m.Pointer(3), 7: m.Pointer(3)}}, steps)
		if err != nil {
			t.Fatal(err)
		}
		if len(tr.Decisions) != 1 {
			t.Fatalf("%s: %s %q, %+v", c.name, tr.Exit, tr.Reason, tr.Decisions)
		}
		// Nobody follows which of two loads is in which register.
		if got := locations(from(tr, tr.Decisions[0].Left)); len(got) == 0 || slices.ContainsFunc(got, func(at mem.Loc) bool { return at.Kind != c.kind }) {
			t.Errorf("%s: from %+v", c.name, got)
		}
	}
}

// Register 31 is zero in the operands of a comparison, or the stack pointer, of which nobody
// follows what it is compared with.
func TestComparisonWithRegister31(t *testing.T) {
	for _, c := range []struct {
		name, code string
		kind       Comparison
	}{
		{"negs x3, x1", "e30301eb2b000054c0035fd6", Integers},
		{"ccmp xzr, #5, #0, al", "e0eb45fa2b000054c0035fd6", Integers},
		{"cmp sp, x1", "ff6321eb2b000054c0035fd6", Other},
		{"cmp sp, #5", "ff1700f12b000054c0035fd6", Other},
	} {
		code, err := hex.DecodeString(c.code)
		if err != nil {
			t.Fatal(err)
		}
		tr, _ := runSynthetic(t, binfmt.ArchARM64, code, 1, Input{Regs: map[int]uint64{1: 70}})
		if len(tr.Decisions) != 1 || tr.Exit != Returned {
			t.Fatalf("%s: %s %q, %+v", c.name, tr.Exit, tr.Reason, tr.Decisions)
		}
		if d := tr.Decisions[0]; d.Kind != c.kind || d.Left != (Operand{}) || d.Kind == Integers && !d.Held {
			t.Errorf("%s: %s %q, %+v", c.name, tr.Exit, tr.Reason, tr.Decisions)
		}
	}
}

// A source says which other one the code has computed or compared it with, as long as these are
// two. A move is no computation, but one that extends the sign is.
func TestComputedTogether(t *testing.T) {
	for _, c := range []struct {
		name       string
		arm64, x64 string
		// numbers and pairs are by the value of the argument.
		numbers          []uint64
		pairs, asDoubles [][2]uint64
	}{
		{"a + b", "2000028bc0035fd6", "488d0437c3", []uint64{70, 90}, [][2]uint64{{70, 90}, {90, 70}}, nil},
		{"compare a with b", "3f0002ebc0035fd6", "4839f7c3", []uint64{70, 90}, [][2]uint64{{70, 90}, {90, 70}}, nil},
		{"a + b + c", "2000028b0000038bc0035fd6", "4801f74801d7c3", []uint64{70, 90, 110}, [][2]uint64{{70, 90}, {90, 70}}, nil},
		{"a, b + 1", "e00301aa43040091c0035fd6", "4889f84883c601c3", []uint64{90}, nil, nil},
		{"the lowest byte of a, extended", "201c4093c0035fd6", "480fbec7c3", []uint64{70}, nil, nil},
		{"compare a with b as doubles", "2000629e4100629e0020611ec0035fd6", "f2480f2acff2480f2ad6660f2fcac3", []uint64{70, 90}, nil, [][2]uint64{{70, 90}, {90, 70}}},
		{"a - b as doubles", "2000629e4100629e0038611ec0035fd6", "f2480f2acff2480f2ad6f20f5ccac3", []uint64{70, 90}, nil, [][2]uint64{{70, 90}, {90, 70}}},
	} {
		for arch, text := range map[binfmt.Arch]string{binfmt.ArchARM64: c.arm64, binfmt.ArchX86_64: c.x64} {
			code, err := hex.DecodeString(text)
			if err != nil {
				t.Fatal(err)
			}
			regs := map[int]uint64{1: 70, 2: 90, 3: 110}
			if arch == binfmt.ArchX86_64 {
				regs = map[int]uint64{7: 70, 6: 90, 2: 110}
			}
			tr, _ := runSynthetic(t, arch, code, 1, Input{Regs: regs})
			var numbers []uint64
			var pairs, asDoubles [][2]uint64
			for _, a := range tr.Sources {
				if a.Number {
					numbers = append(numbers, a.Word)
				}
				for m, b := range tr.Sources {
					if a.With>>m&1 == 1 {
						pairs = append(pairs, [2]uint64{a.Word, b.Word})
					}
					if a.WithAsDouble>>m&1 == 1 {
						asDoubles = append(asDoubles, [2]uint64{a.Word, b.Word})
					}
				}
			}
			slices.Sort(numbers)
			for _, p := range [][][2]uint64{pairs, asDoubles} {
				slices.SortFunc(p, func(a, b [2]uint64) int { return cmp.Compare(a[0], b[0]) })
			}
			if tr.Exit != Returned || !slices.Equal(numbers, c.numbers) || !slices.Equal(pairs, c.pairs) || !slices.Equal(asDoubles, c.asDoubles) {
				t.Errorf("%s, %s: %s, numbers %v, pairs %v, as doubles %v", c.name, arch, tr.Exit, numbers, pairs, asDoubles)
			}
		}
	}
}

// Code that computes with the outcome of a comparison does not compute with what it has
// compared, whether the outcome stays in registers or lies on the stack in between.
func TestComputedWithTheOutcome(t *testing.T) {
	for _, c := range []struct {
		name     string
		arch     binfmt.Arch
		code     string
		computed bool
	}{
		{"x0 = (x1 == x2) * 4 + 3", binfmt.ArchARM64, "3f0002ebe0179f9a00f47ed3000c0091c0035fd6", false},
		{"rax = (rdi == rsi) * 4 + 3", binfmt.ArchX86_64, "31c04839f70f94c048c1e0024883c003c3", false},
		{"the same with rdi in rax before", binfmt.ArchX86_64, "4889f84839f00f94c00fb6c048c1e0024883c003c3", false},
		{"over the stack", binfmt.ArchARM64, "3f0002ebe0179f9ae08d1ff8e08540f8000c0091c0035fd6", false},
		{"rdx = rdi, cleared, = (rdi == rsi) * 4 + 3", binfmt.ArchX86_64, "4889fa4831d24839f70f94c248c1e2024883c2034889d0c3", false},
		{"rax = (rdi == rsi) + rdi + rsi", binfmt.ArchX86_64, "31c04839f70f94c04801f84801f0c3", true},
		{"x0 = (x1 == x2 ? x1 : x2) + 3", binfmt.ArchARM64, "3f0002eb2000829a000c0091c0035fd6", true},
	} {
		code, err := hex.DecodeString(c.code)
		if err != nil {
			t.Fatal(err)
		}
		regs := map[int]uint64{1: 70, 2: 90}
		if c.arch == binfmt.ArchX86_64 {
			regs = map[int]uint64{7: 70, 6: 90}
		}
		tr, _ := runSynthetic(t, c.arch, code, 1, Input{Regs: regs})
		seen := 0
		for _, s := range tr.Sources {
			if _, isGiven := regs[s.At.N]; !isGiven {
				continue // sete reads the rest of its register
			}
			if seen++; s.Computed != c.computed {
				t.Errorf("%s: %+v", c.name, s)
			}
		}
		if seen != 2 || tr.Exit != Returned {
			t.Errorf("%s: %s %q, %+v", c.name, tr.Exit, tr.Reason, tr.Sources)
		}
	}
}

// bwListGet adds the index to what it takes for the array before it goes through it. If the
// field holds a Smi or null, there is no array, wherever the sum leads.
func TestFaultBehindAnIndex(t *testing.T) {
	each(t, []string{arm313, x64313, arm210, x64210}, func(t *testing.T, img *facts.Image) {
		length, data, width := uint64(11), uint64(15), 4
		if !img.Compressed {
			length, data, width = 15, 23, 8
		}
		for _, kind := range []mem.SlotKind{mem.SlotSmi, mem.SlotNull} {
			m := memory(img, 1)
			list := m.Pointer(1)
			m.Set(list+length, width, 200)
			field := mem.Loc{Kind: mem.MemSlot, Addr: list + data, Width: width}
			m.SetKind(field, kind)
			in := Input{Stack: []uint64{3 << 1, list}}
			if img.Compressed {
				in = Input{Regs: map[int]uint64{arg(img, 0): list, arg(img, 1): 3}}
			}
			tr := runTo(t, Fault, img, "bwListGet", m, in)
			if !slices.Equal(tr.BadBase.From, []mem.Loc{field}) {
				t.Errorf("kind %d: %+v, want %+v", kind, tr.BadBase, field)
			}
		}
	})
}

// Another argument that happens to hold the same word has nothing to do with a fault.
func TestFaultNamesOnlyWhatTheCodeWentThrough(t *testing.T) {
	each(t, []string{arm313, x64313}, func(t *testing.T, img *facts.Image) {
		in := ints(img, 14, 14) // the list and the index, which is read too
		tr := runTo(t, Fault, img, "bwListGet", memory(img, 1), in)
		if want := []mem.Loc{{Kind: mem.Reg, N: arg(img, 0)}}; !slices.Equal(tr.BadBase.From, want) {
			t.Errorf("%+v, want %+v", tr.BadBase, want)
		}
	})
	each(t, []string{arm210, x64210}, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		list := m.Pointer(1)
		m.Set(list+15, 8, 20)
		m.Set(list+23, 8, 6)
		tr := runTo(t, Fault, img, "bwListGet", m, Input{Stack: []uint64{6, list}})
		if want := []mem.Loc{{Kind: mem.MemSlot, Addr: list + 23, Width: 8}}; !slices.Equal(tr.BadBase.From, want) {
			t.Errorf("%+v, want %+v", tr.BadBase, want)
		}
	})
}

// An address with an index shows where the elements of an object start, for any index. A
// field, and an element with a constant index, show nothing.
func TestElements(t *testing.T) {
	each(t, []string{arm313, x64313, arm210, x64210}, func(t *testing.T, img *facts.Image) {
		length, data, width, first := uint64(11), uint64(15), 4, int64(16)
		if !img.Compressed {
			length, data, width, first = 15, 23, 8, 24
		}
		for _, index := range []uint64{0, 3} {
			m := memory(img, 1)
			list, array := m.Pointer(1), m.Pointer(2)
			m.Set(list+length, width, 200)
			m.Set(list+data, width, array)
			m.Set(array-1+uint64(first)+index*uint64(width), width, 10)
			in := Input{Stack: []uint64{index << 1, list}}
			if img.Compressed {
				in = Input{Regs: map[int]uint64{arg(img, 0): list, arg(img, 1): index}}
			}
			tr := runTo(t, Returned, img, "bwListGet", m, in)
			if want := map[uint64][]Elements{array: {{Start: first, Width: width, Loaded: true}}}; !reflect.DeepEqual(tr.Elements, want) {
				t.Errorf("index %d: %+v, want %+v", index, tr.Elements, want)
			}
		}

		// The untagged pointer to the elements is a field of the list.
		m := memory(img, 1)
		list := m.Pointer(1)
		m.Set(list+19, 4, 3<<1)
		if !img.Compressed {
			m.Set(list+15, 8, 3<<1)
		}
		m.Set(list+7, 8, list+23)
		tr := runTo(t, Returned, img, "bwSumBytes", m, Input{Stack: []uint64{list}, Regs: map[int]uint64{1: list, 7: list}})
		if want := map[uint64][]Elements{list: {{Start: 24, Width: 1, Loaded: true}}}; !reflect.DeepEqual(tr.Elements, want) {
			t.Errorf("bytes: %+v, want %+v", tr.Elements, want)
		}

		a, b := m.Pointer(1), m.Pointer(2)
		tr = runTo(t, Returned, img, "bwDot", memory(img, 1), Input{Stack: []uint64{b, a}, Regs: map[int]uint64{1: a, 2: b, 7: a, 6: b}})
		if len(tr.Elements) != 0 {
			t.Errorf("fields: %+v", tr.Elements)
		}
	})
}

// The last way out of the switch in bwRArea is for no class of the sealed one. The code goes
// through its own null there, which no input can change, and which is not the null that an
// argument happens to hold.
func TestFaultOfTheCodeItself(t *testing.T) {
	each(t, []string{arm313, x64313}, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		shape := m.Pointer(1)
		m.SetClass(shape, uint32(classNamed(t, img, "BwVec").ID))
		tr := runTo(t, Fault, img, "bwRArea", m, Input{Regs: map[int]uint64{arg(img, 0): shape}})
		b := tr.BadBase
		if b.Base != mem.Null || len(b.From) != 0 || !slices.ContainsFunc(tr.Decisions, func(d Decision) bool { return d.Outcome == b.After }) {
			t.Errorf("%+v behind %+v", b, tr.Decisions)
		}
		last := tr.Decisions[len(tr.Decisions)-1]
		if b.After != last.Outcome || last.Kind != Integers {
			t.Errorf("behind %+v, the last decision is %+v", b.After, last)
		}
	})
}

// A vector can say what a call returns, in either register.
func TestResultsOfAVector(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		m.SetValue(mem.Loc{Kind: mem.CallResult, N: 0}, 41)
		m.SetValue(mem.Loc{Kind: mem.CallResult, N: FPResult}, math.Float64bits(2.5))
		tr := runTo(t, Returned, img, "bwLoopWithCall", m, ints(img, 1))
		if e := tr.Events[0]; e.Result != 41 || e.ResultFP != math.Float64bits(2.5) {
			t.Errorf("results %#x and %#x", e.Result, e.ResultFP)
		}
	})
}

// Run itself compares every decision of a branch with where the code goes on, and
// returns an error if they do not fit. Every executed condition has a decision.
func TestDecisionsFitTheFlow(t *testing.T) {
	each(t, []string{arm313, x64313, arm210, x64210}, func(t *testing.T, img *facts.Image) {
		decisions := 0
		for _, fn := range bwFuncs(img) {
			all := outcomes(t, img, fn)
			ways, err := Ways(img, fn)
			if err != nil {
				t.Fatal(err)
			}
			for seed := range uint64(4) {
				tr := relearn(t, img, fn, memory(img, seed), Input{Seed: seed, InlineAlloc: seed&2 == 0, StackLimitHit: seed&1 == 1})
				for _, d := range tr.Decisions {
					if from := ways[d.PC]; (d.Via == 0) != (len(from) == 0) || d.Via != 0 && !slices.Contains(from, d.Via) {
						t.Errorf("%s: %+v has come from none of %#x", fn.Name, d, from)
					}
					if d.Kind == Table {
						continue
					}
					decisions++
					has, other := slices.Contains(all, d.Outcome), slices.Contains(all, Outcome{d.PC, !d.Held})
					if !has && !other {
						t.Errorf("%s: %+v is no outcome", fn.Name, d)
					}
					// The only operation whose flags matter but whose operands nobody can choose is
					// the addition that makes a Smi: if it overflows, a slow path makes a box.
					if d.Kind == Other && has && other {
						t.Errorf("%s: %+v is about something unknown", fn.Name, d)
					}
				}
			}
		}
		if decisions < 500 {
			t.Errorf("only %d decisions", decisions)
		}
	})
}

// A run lists a comparison once for each relation of its operands. One without sign says the
// same about 100 and about -1, but a text that has lost that says something else.
func TestNegativeOperandWithoutSign(t *testing.T) {
	img, fn := synthetic(binfmt.ArchARM64, words(
		0xF100203F, // CMP X1, #8
		0x54000042, // B.CS .+8
		retLR,
		0xD1019421, // SUB X1, X1, #101
		0xF1000442, // SUBS X2, X2, #1
		0x54FFFF61, // B.NE to the start
		retLR,
	))
	tr, err := Run(img, fn, memory(img, 1), Input{Regs: map[int]uint64{1: 302, 2: 4}}, steps)
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, d := range tr.Decisions {
		if d.Unsigned && d.Held {
			got = append(got, int64(d.Left.Bits))
		}
	}
	// 302 comes from the entry, and 201 is as far above 8 as 100 is.
	if !slices.Equal(got, []int64{302, 201, -1}) {
		t.Errorf("%v in %+v", got, tr.Decisions)
	}
}

func TestMinimumIsADecision(t *testing.T) {
	img, fn := synthetic(binfmt.ArchARM64, words(0x1E612800, 0x1E625820, retLR)) // FADD D0, D0, D1; FMIN D0, D1, D2
	for in, want := range map[[2]float64][]bool{{1, 2}: {true}, {2, 1}: {false}, {1, 1}: nil, {math.NaN(), 1}: nil} {
		tr, err := Run(img, fn, memory(img, 1), Input{FP: map[int]uint64{1: math.Float64bits(in[0]), 2: math.Float64bits(in[1])}}, steps)
		if err != nil {
			t.Fatal(err)
		}
		var got []bool
		for _, d := range tr.Decisions {
			got = append(got, d.Held)
		}
		if !slices.Equal(got, want) {
			t.Errorf("fmin of %v: %+v", in, tr.Decisions)
		}
	}
}
