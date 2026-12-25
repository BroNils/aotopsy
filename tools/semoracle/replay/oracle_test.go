//go:build semoracle

package replay

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/text"
	"aotopsy/tools/semoracle/text/source"
)

// real is a function of a compiled sample with the text the decompiler prints today,
// run by the machine and replayed.
type real struct {
	img *facts.Image
	fn  facts.Func
	src string
}

// opened are the samples that a test has loaded; they stay open.
var opened = map[string]struct {
	img   *facts.Image
	texts *source.Texts
}{}

func open(t *testing.T, sample, name string) real {
	t.Helper()
	s, ok := opened[sample]
	if !ok {
		s.img, s.texts = load(t, sample)
		opened[sample] = s
	}
	n := slices.IndexFunc(s.img.Funcs(), func(f facts.Func) bool { return f.Name == name })
	if n < 0 {
		t.Fatalf("no function %s", name)
	}
	f := real{img: s.img, fn: s.img.Funcs()[n]}
	var err error
	if f.src, err = s.texts.Emit(f.fn.VA); err != nil {
		t.Fatal(err)
	}
	return f
}

func load(t *testing.T, sample string) (*facts.Image, *source.Texts) {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "dev", "backward_gt", "out", sample+".so")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("sample %s is absent", path)
	}
	img, err := facts.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	texts, err := source.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return img, texts
}

func (f real) memory(seed uint64) *mem.Memory {
	m := mem.New(seed, mem.Layout{Compressed: f.img.Compressed, WordSize: f.img.WordSize, DartVersion: f.img.Version})
	f.img.Populate(m)
	return m
}

// vector puts the arguments where either calling convention looks for them.
func (f real) vector(args ...any) machine.Input {
	in := machine.Input{Regs: map[int]uint64{}, FP: map[int]uint64{}, Stack: make([]uint64, len(args))}
	cc, _ := sdk.DartRegisterCallingConvention(f.img.Version, f.img.Arch == binfmt.ArchARM64)
	general, fp := cc.GPR, 0
	if f.img.Arch == binfmt.ArchX86_64 {
		fp = 1
	}
	for n, a := range args {
		var w uint64
		switch a := a.(type) {
		case float64:
			w = math.Float64bits(a)
			in.FP[fp] = w
			fp++
		case uint64:
			w = a
		case int:
			w = uint64(int64(a))
		}
		if _, double := a.(float64); !double && len(general) > 0 {
			in.Regs[general[0]] = w
			general = general[1:]
		}
		in.Stack[len(args)-1-n] = w
	}
	return in
}

func (f real) run(t *testing.T, m *mem.Memory, in machine.Input) (*machine.Trace, Outcome) {
	t.Helper()
	ast, err := text.Parse(f.src)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := machine.Run(f.img, f.fn, m, in, 20000)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Exit != machine.Returned {
		t.Fatalf("the machine %v %s %s %+v", tr.Exit, tr.Reason, tr.ExitStub, tr.BadBase)
	}
	return tr, Run(ast, tr, m, f.img, in, 0)
}

var samples = []string{"dart-2.10.0-arm64", "dart-3.13.0-arm64", "dart-3.13.0-x64"}

// What the text of these functions computes from raw integers and doubles is what
// the code returns.
func TestResultsOfRealFunctions(t *testing.T) {
	for _, sample := range samples {
		for name, vectors := range map[string][][]any{
			"bwDivConst":     {{100}, {-7}, {math.MinInt64}},
			"bwModConst":     {{123}, {-7}},
			"bwDivVar":       {{100, 7}, {-100, 7}, {math.MinInt64, -1}},
			"bwModVar":       {{-7, 3}, {7, -3}},
			"bwSignOf":       {{0}, {5}, {-5}},
			"bwFib":          {{0}, {1}, {20}},
			"bwBits":         {{0x1234}, {-1}},
			"bwRotl32":       {{0x80000001, 5}, {1, 32}},
			"bwHelper":       {{11}},
			"bwLoopWithCall": {{7}},
			"bwIsNaN":        {{math.NaN()}, {1.5}},
			"bwDoubleLess":   {{1.0}, {math.NaN()}, {1.5}},
			"bwDoubleBranch": {{1.0, 2.0}, {2.0, 1.0}, {0.0, math.Copysign(0, -1)}, {math.NaN(), 1.0}},
		} {
			t.Run(sample+"/"+name, func(t *testing.T) {
				f := open(t, sample, name)
				for _, args := range vectors {
					tr, o := f.run(t, f.memory(1), f.vector(args...))
					want := tr.X0
					if name == "bwFib" && sample == samples[0] {
						want >>= 1 // 2.10 keeps the sums as Smis, and the text prints the integers
					}
					if o.Exit != machine.Returned || o.Ret.Kind == Tainted || o.Ret.Bits != want {
						t.Errorf("%v: %v, the machine returns %#x\n%s", args, o, tr.X0, f.src)
					}
				}
			})
		}
	}
}

// bwSwitchStr compares its argument with three strings, one call each, and stops at
// the first that is equal. The scripted results take both sides and all vectors every
// way out.
func TestScriptedBoolsOnBothSides(t *testing.T) {
	for _, sample := range samples {
		t.Run(sample, func(t *testing.T) {
			f := open(t, sample, "bwSwitchStr")
			ways := map[uint64]int{}
			for seed := uint64(1); seed <= 40; seed++ {
				m := f.memory(seed)
				for n := range 3 {
					m.SetKind(mem.Loc{Kind: mem.CallResult, N: n}, mem.SlotBool)
				}
				tr, o := f.run(t, m, f.vector(m.Pointer(1)))
				if o.Exit != machine.Returned || o.Ret.Bits != tr.X0 || len(o.Effects) != len(tr.Events) {
					t.Errorf("seed %d: %v, the machine makes %d calls and returns %d", seed, o, len(tr.Events), tr.X0)
				}
				ways[tr.X0]++
			}
			if len(ways) != 4 {
				t.Errorf("the results are %v, want four different ones", ways)
			}
		})
	}
}

// bwDot takes two objects: from the stack in 2.10, from registers in 3.13. Their
// fields are doubles because the code reads them as such.
func TestDotProductOfRealObjects(t *testing.T) {
	for _, sample := range samples {
		t.Run(sample, func(t *testing.T) {
			f := open(t, sample, "bwDot")
			m := f.memory(1)
			a, b := m.Pointer(1), m.Pointer(2)
			for n, v := range []float64{1.5, -2, 0.25, 8} {
				m.Set([]uint64{a, b}[n/2]+7+8*uint64(n%2), 8, math.Float64bits(v))
			}
			tr, o := f.run(t, m, f.vector(a, b))
			if o.Ret.Kind != Double || o.Ret.Bits != tr.D0 || o.Ret.float() != 1.5*0.25-16 {
				t.Errorf("%v, the machine returns %v", o, math.Float64frombits(tr.D0))
			}
		})
	}
}

// A field that the text has lost is noticed, whether or not the vector says which
// class the objects have.
func TestLostFieldIsNoticed(t *testing.T) {
	for _, sample := range samples {
		for _, name := range []string{"bwDot", "bwNPointSum", "bwCastLen"} {
			if name == "bwNPointSum" && sample == samples[0] {
				continue // 2.10 has no such function
			}
			f := open(t, sample, name)
			whole := f.src
			for seed := uint64(1); seed <= 12; seed++ {
				for _, class := range []string{"", "BwVec", "_Double", "_Mint"} {
					run := func(src string) (agree bool, o Outcome) {
						m := f.memory(seed)
						a, b := m.Pointer(1), m.Pointer(2)
						if class != "" { // which is the name of some classes too
							for _, id := range f.img.ClassesNamed(class) {
								m.SetClass(a, uint32(id))
								m.SetClass(b, uint32(id))
							}
						}
						f.src = src
						tr, o := f.run(t, m, f.vector(a, b))
						if o.Ret.Kind == Tainted {
							return false, o
						}
						for _, x := range append(o.Ret.Alts, o.Ret.Bits) {
							agree = agree || o.Ret.Kind == Double && x == tr.D0 || o.Ret.Kind != Double && (x == tr.X0 || x<<1 == tr.X0)
						}
						return agree, o
					}
					lost := strings.ReplaceAll(whole, ".f7", "")
					if agree, o := run(lost); agree && o.BoxFrom != 0 {
						t.Errorf("%s %s seed %d class %q: %v agrees, BoxFrom %d", sample, name, seed, class, o, o.BoxFrom)
					}
					// The same through a box of the text.
					box, one := "AllocateMint", "1"
					if name == "bwDot" {
						box, one = "AllocateDouble", "1.0"
					}
					inBox := strings.Replace(lost, "return ", "final t1 = "+box+"(); t1.f7 = ", 1)
					inBox = strings.Replace(inBox, ";\n}", "; return t1 * "+one+";\n}", 1)
					if agree, o := run(inBox); agree && o.BoxFrom != 0 {
						t.Errorf("%s %s seed %d class %q in a box: %v agrees, BoxFrom %d\n%s", sample, name, seed, class, o, o.BoxFrom, inBox)
					}
					if agree, o := run(whole); !agree || o.BoxFrom != -1 {
						t.Errorf("%s %s seed %d class %q, the whole text: %v, BoxFrom %d", sample, name, seed, class, o, o.BoxFrom)
					}
				}
			}
		}
	}
}

// The calls of a loop see each other's results, and memory is stored where the code
// stores it.
func TestEffectsOfRealFunctions(t *testing.T) {
	for _, sample := range samples {
		t.Run(sample, func(t *testing.T) {
			f := open(t, sample, "bwLoopWithCall")
			tr, o := f.run(t, f.memory(3), f.vector(4))
			if len(o.Effects) != 4 || len(tr.Events) != 4 {
				t.Fatalf("%v, the machine makes %d calls", o, len(tr.Events))
			}
			for n, e := range o.Effects {
				if e.Callee != "bwHelper" || e.Args[0].Bits != uint64(n) {
					t.Errorf("call %d is %+v", n, e)
				}
			}

			f = open(t, sample, "bwSmiConstStore")
			m := f.memory(1)
			list, length := m.Pointer(1), uint64(11)
			if f.img.Version == "2.10.0" {
				length = 15
			}
			m.Set(list+length, 4, 6) // three elements
			m.Set(list+length+4, 4, uint64(uint32(m.Pointer(2))))
			if f.img.Version == "2.10.0" {
				m.Set(list+length, 8, 6)
				m.Set(list+length+8, 8, m.Pointer(2))
			}
			tr, o = f.run(t, m, f.vector(list))
			stores := ofKind(o, machine.Store)
			events := slices.DeleteFunc(slices.Clone(tr.Events), func(e machine.Event) bool { return e.Kind != machine.Store })
			if len(stores) != 2 || len(events) != 2 {
				t.Fatalf("%v, the machine makes %d stores", o, len(events))
			}
			for n, e := range stores {
				// The text prints the integers, the code stores Smis.
				if e.Base.Bits+uint64(e.Offset) != events[n].Addr || uint32(2*e.Val.Bits) != uint32(events[n].Value) {
					t.Errorf("store %d is %+v, the machine's %#x = %#x", n, e, events[n].Addr, events[n].Value)
				}
			}
			if o.Ret.Bits != 3 {
				t.Errorf("returns %v", o.Ret)
			}
		})
	}
}

// Static fields go by name where the Field object is in the snapshot, else by their
// place in the table.
func TestStaticFieldsOfRealFunctions(t *testing.T) {
	for _, sample := range samples {
		t.Run(sample, func(t *testing.T) {
			f := open(t, sample, "bwRegister")
			var tr *machine.Trace
			var o Outcome
			for seed := uint64(1); tr == nil; seed++ { // hits must not be null
				m := f.memory(seed)
				if in := f.vector(m.Pointer(3)); f.returns(t, m, in) {
					tr, o = f.run(t, m, in)
				}
			}
			var want []uint64
			for _, e := range tr.Events {
				if e.Kind == machine.Store && (e.Addr < facts.FreshBase || e.Addr >= f.img.StaticBase()) {
					want = append(want, e.Addr)
				}
			}
			var got []uint64
			for _, e := range ofKind(o, machine.Store) {
				if e.Base.Kind != Fresh {
					got = append(got, e.Base.Bits+uint64(e.Offset))
				}
			}
			if len(want) != 2 || !slices.Equal(got, want) || o.Exit != machine.Returned {
				t.Errorf("%v\nstores to %#x, the machine to %#x", o, got, want)
			}
		})
	}
	f := open(t, samples[0], "bwRegister")
	f.src = "String f(dynamic arg0) {\n  return BwRegistry.hits.f7;\n}\n"
	m := f.memory(1)
	at := f.img.StaticBase() + uint64(f.img.StaticNamed("BwRegistry.hits")[0]*sdk.FieldTableSlotBytes)
	m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: at, Width: 8}, mem.SlotPointer)
	_, o := f.run(t, m, f.vector(0))
	if want := m.Load(m.Load(at, 8, 0, mem.Text)+7, 8, 0, mem.Text); o.Ret.Bits != want || o.Ret.Kind == Tainted {
		t.Errorf("the value behind a static field is %v, want %#x", o.Ret, want)
	}
}

func (f real) returns(t *testing.T, m *mem.Memory, in machine.Input) bool {
	t.Helper()
	tr, err := machine.Run(f.img, f.fn, m, in, 20000)
	if err != nil {
		t.Fatal(err)
	}
	return tr.Exit == machine.Returned
}

func ofKind(o Outcome, k machine.EventKind) []Effect {
	return slices.DeleteFunc(slices.Clone(o.Effects), func(e Effect) bool { return e.Kind != k })
}
