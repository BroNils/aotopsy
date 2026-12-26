package machine

import (
	"math"
	"slices"
	"testing"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/facts"
)

// outcomes are those of everything but the slow paths.
func outcomes(t *testing.T, img *facts.Image, fn facts.Func) []Outcome {
	t.Helper()
	reachable, slow, err := Blocks(img, fn)
	if err != nil {
		t.Fatalf("%s: %v", fn.Name, err)
	}
	blocks := slices.DeleteFunc(reachable, func(va uint64) bool { return slices.Contains(slow, va) })
	all, err := Outcomes(img, fn, blocks)
	if err != nil {
		t.Fatalf("%s: %v", fn.Name, err)
	}
	return all
}

// What an instruction compares, with X1 = 0x1_0000_0008 and X2 = 3 (RCX and RDX), and
// whether it needs the flags of an unsigned comparison.
func TestComparisons(t *testing.T) {
	img, fn := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, nil, nil, nil), facts.Func{}
	arm := &code{img: img, fn: fn}
	x64 := &code{img: facts.Synthetic("3.13.0", binfmt.ArchX86_64, true, nil, nil, nil)}
	side := func(o operand) uint64 {
		v := o.imm
		if o.in == inGPR {
			v = map[int]uint64{1: 0x1_0000_0008, 2: 3}[o.reg]
		}
		if o.extend != nil {
			v = o.extend(v)
		}
		return v
	}
	for name, c := range map[string]struct {
		c           *code
		raw         uint32
		x           []byte
		kind        Comparison
		width       int
		left, right uint64
	}{
		"cmp x1, #0x3f":       {c: arm, raw: 0xF100FC3F, kind: Integers, width: 8, left: 0x1_0000_0008, right: 63},
		"cmn w1, #1":          {c: arm, raw: 0x3100043F, kind: Integers, width: 4, left: 0x1_0000_0008, right: math.MaxUint64},
		"cmp x1, x2, lsl #2":  {c: arm, raw: 0xEB02083F, kind: Integers, width: 8, left: 0x1_0000_0008, right: 12},
		"cmp x1, w2, sxtw #1": {c: arm, raw: 0xEB22C43F, kind: Integers, width: 8, left: 0x1_0000_0008, right: 6},
		"tst x1, #0xff":       {c: arm, raw: 0xF2401C3F, kind: Bits, width: 8, left: 0x1_0000_0008, right: 0xff},
		"tst x1, x1":          {c: arm, raw: 0xEA01003F, kind: Integers, width: 8, left: 0x1_0000_0008},
		"bics xzr, x1, x2":    {c: arm, raw: 0xEA22003F, kind: Bits, width: 8, left: 0x1_0000_0008, right: ^uint64(3)},
		"cbz w2":              {c: arm, raw: 0x34000042, kind: Integers, width: 4, left: 3},
		"tbnz x2, #33":        {c: arm, raw: 0xB7080042, kind: Bits, width: 8, left: 3, right: 1 << 33},
		"ccmp x1, #5, #0, eq": {c: arm, raw: 0xFA450820, kind: Integers, width: 8, left: 0x1_0000_0008, right: 5},
		"cmp rcx, rdx":        {c: x64, x: []byte{0x48, 0x39, 0xD1}, kind: Integers, width: 8, left: 0x1_0000_0008, right: 3},
		"test cl, 16":         {c: x64, x: []byte{0xF6, 0xC1, 0x10}, kind: Bits, width: 1, left: 0x1_0000_0008, right: 16},
		"test ecx, ecx":       {c: x64, x: []byte{0x85, 0xC9}, kind: Integers, width: 4, left: 0x1_0000_0008},
		"sar rdx, 1":          {c: x64, x: []byte{0x48, 0xD1, 0xFA}, kind: Bits, width: 8, left: 3, right: 1},
		"add rdx, rcx":        {c: x64, x: []byte{0x48, 0x01, 0xCA}, kind: Other, width: 8, left: 3, right: 0x1_0000_0008},
	} {
		i := &insn{raw: c.raw}
		if c.c == x64 {
			i, _ = decodeX64(c.x, 0x1000)
		}
		got, ok := c.c.comparisonOf(i)
		if l, r := side(got.left), side(got.right); !ok || got.kind != c.kind || got.width != c.width || l != c.left || r != c.right {
			t.Errorf("%s: %v, kind %d, %d bytes, %#x with %#x", name, ok, got.kind, got.width, l, r)
		}
	}
	for name, raw := range map[string]uint32{"mov x0, x1": 0xAA0103E0, "add x0, x1, x2": 0x8B020020, "ldr x0, [x1]": 0xF9400020} {
		if c, ok := arm.comparisonOf(&insn{raw: raw}); ok {
			t.Errorf("%s compares %+v", name, c)
		}
	}

	// After 3 against 0x1_0000_0008 the flags say less, also when unsigned.
	for _, c := range []struct {
		c     *code
		flags uint64
		holds []uint8
	}{{arm, 1 << 31, []uint8{1, 3, 4, 7, 9, 11, 13}}, {x64, 1<<0 | 1<<7, []uint8{1, 2, 5, 6, 8, 11, 12, 14}}} {
		var got []uint8
		for cond := range uint8(16) {
			if c.c == arm && cond >= 14 {
				break
			}
			if c.c.holds(cond, c.flags) {
				got = append(got, cond)
			}
		}
		if !slices.Equal(got, c.holds) {
			t.Errorf("conditions %v hold, want %v", got, c.holds)
		}
	}
	for raw, want := range map[uint32]bool{0x54000048: true, 0x5400004A: false, 0x34000042: false} { // b.hi, b.ge, cbz
		if arm.isUnsigned(conditionARM64(raw)) != want {
			t.Errorf("%#x is unsigned: %v", raw, !want)
		}
	}
	minimum := &insn{x: x86asm.Inst{Op: x86asm.MINSD}}
	if !x64.isMinimum(minimum) || !arm.isMinimum(&insn{raw: 0x4EE2F420}) || arm.isMinimum(&insn{raw: 0x4E62F420}) || arm.isMinimum(&insn{raw: 0x1E624820}) {
		t.Error("minima and maxima are mixed up")
	}
}

func TestOutcomes(t *testing.T) {
	for _, c := range []struct {
		sample, name string
		want         []Outcome
	}{
		// The check for a stack overflow has only one way that is no slow path.
		{arm313, "bwFib", []Outcome{{0x2d0a10, false}, {0x2d0a18, false}, {0x2d0a18, true}}},
		{x64313, "bwDoubleLess", nil},
		{arm313, "bwPick", []Outcome{{0x2cf6c4, false}, {0x2cf6c4, true}}},
	} {
		t.Run(c.sample+" "+c.name, func(t *testing.T) {
			img := open(t, c.sample)
			got := outcomes(t, img, funcNamed(t, img, c.name))
			if c.want != nil && !slices.Equal(got, c.want) {
				t.Errorf("%v, want %v", got, c.want)
			}
			if len(got) == 0 {
				t.Error("none")
			}
		})
	}

	arm := func(ws ...uint32) (*facts.Image, facts.Func) {
		fn := facts.Func{VA: 0x1000, Name: "f", Code: words(ws...), Size: 4 * len(ws)}
		return facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{fn}, nil, nil), fn
	}
	const ret, cmpX1X2 = 0xD65F03C0, 0xEB02003F
	twoWays := []Outcome{{0x1004, false}, {0x1004, true}}
	for name, c := range map[string]struct {
		select_ uint32
		want    []Outcome
	}{
		"csel x0, x1, x2, lt":        {0x9A82B020, twoWays},
		"cset x0, lt":                {0x9A9FA7E0, twoWays},
		"csel x0, x1, x1, lt":        {0x9A81B020, nil}, // the same either way
		"fcsel d0, d1, d2, lt":       {0x1E62BC20, twoWays},
		"fmin d0, d1, d2":            {0x1E625820, twoWays},
		"fmin v0.2d, v1.2d, v2.2d":   {0x4EE2F420, twoWays},
		"ccmp x1, x2, #0, lt":        {0xFA42B020, twoWays},
		"add x0, x1, x2":             {0x8B020020, nil},
		"fadd v0.2d, v1.2d, v2.2d":   {0x4E62D420, nil},
		"mov x0, x1, which no flags": {0xAA0103E0, nil},
	} {
		img, fn := arm(cmpX1X2, c.select_, ret)
		if got := outcomes(t, img, fn); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}

	x64 := func(code ...byte) (*facts.Image, facts.Func) {
		fn := facts.Func{VA: 0x1000, Name: "f", Code: code, Size: len(code)}
		return facts.Synthetic("3.13.0", binfmt.ArchX86_64, true, []facts.Func{fn}, nil, nil), fn
	}
	for name, code := range map[string][]byte{
		"setl al":          {0x0F, 0x9C, 0xC0},
		"cmovl rax, rcx":   {0x48, 0x0F, 0x4C, 0xC1},
		"minsd xmm0, xmm1": {0xF2, 0x0F, 0x5D, 0xC1},
	} {
		img, fn := x64(append(append([]byte{0x48, 0x39, 0xC8, 0x90}, code...), 0xC3)...)
		if got := outcomes(t, img, fn); !slices.Equal(got, twoWays) {
			t.Errorf("%s: %v", name, got)
		}
	}

	// With all blocks, the way to a check that throws counts as well.
	each(t, both, func(t *testing.T, img *facts.Image) {
		fn, reachable, _ := blocks(t, img, "bwSmiConstStore")
		all, err := Outcomes(img, fn, reachable)
		if err != nil {
			t.Fatal(err)
		}
		if some := outcomes(t, img, fn); len(some) >= len(all) || len(all)%2 != 0 {
			t.Errorf("%d outcomes with the checks, %d without", len(all), len(some))
		}
	})
}

// The ways into a block with a condition are the blocks in front of it. A slow path in
// between is none.
func TestWays(t *testing.T) {
	const (
		cbzX1   = 0xB4000061 // cbz x1, +12
		setX2   = 0xD2800022 // mov x2, #1
		jump    = 0x14000002 // b +8
		clearX2 = 0xD2800002 // mov x2, #0
		cbzX2   = 0xB4000042 // cbz x2, +8
		nop     = 0xAA0103E0 // mov x0, x1
		ret     = 0xD65F03C0
	)
	code := words(cbzX1, setX2, jump, clearX2, cbzX2, nop, ret)
	fn := facts.Func{VA: 0x1000, Name: "f", Code: code, Size: len(code)}
	img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{fn}, nil, nil)
	got, err := Ways(img, fn)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !slices.Equal(got[0x1010], []uint64{0x1004, 0x100C}) {
		t.Errorf("%#x", got)
	}

	// bwFib enters its loop from the front and from its end. The check for a stack overflow at
	// the start of the loop calls its stub and comes back.
	each(t, both, func(t *testing.T, img *facts.Image) {
		fn, reachable, slow := blocks(t, img, "bwFib")
		ways, err := Ways(img, fn)
		if err != nil {
			t.Fatal(err)
		}
		several := 0
		for pc, from := range ways {
			for _, va := range from {
				if !slices.Contains(reachable, va) || slices.Contains(slow, va) {
					t.Errorf("a way to %#x from %#x", pc, va)
				}
			}
			if len(from) == 2 {
				several++
			}
		}
		if several == 0 || len(ways) != several {
			t.Errorf("ways %#x", ways)
		}
	})
}

var both = []string{arm313, x64313}
