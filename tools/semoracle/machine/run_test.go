//go:build semoracle

package machine

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/mem"
)

const steps = 20000

func memory(img *facts.Image, seed uint64) *mem.Memory {
	m := mem.New(seed, mem.Layout{Compressed: img.Compressed, WordSize: img.WordSize, DartVersion: img.Version})
	img.Populate(m)
	return m
}

func run(t *testing.T, img *facts.Image, name string, m *mem.Memory, in Input) *Trace {
	t.Helper()
	tr, err := Run(img, funcNamed(t, img, name), m, in, steps)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return tr
}

// runTo is run for a function that has to end in a certain way.
func runTo(t *testing.T, want ExitKind, img *facts.Image, name string, m *mem.Memory, in Input) *Trace {
	t.Helper()
	tr := run(t, img, name, m, in)
	if tr.Exit != want {
		t.Fatalf("%s %s: %s %q %q, bad base %+v", name, img.Arch, tr.Exit, tr.Reason, tr.ExitStub, tr.BadBase)
	}
	return tr
}

// arg is the register of integer argument n from 3.4.3 on.
func arg(img *facts.Image, n int) int {
	cc, _ := sdk.DartRegisterCallingConvention(img.Version, img.Arch == binfmt.ArchARM64)
	return cc.GPR[n]
}

// fpArg is the same for doubles: V0 and XMM1 come first.
func fpArg(img *facts.Image, n int) int {
	if img.Arch == binfmt.ArchARM64 {
		return n
	}
	return n + 1
}

func ints(img *facts.Image, vs ...int64) Input {
	in := Input{Regs: map[int]uint64{}}
	for n, v := range vs {
		in.Regs[arg(img, n)] = uint64(v)
	}
	return in
}

func ofKind(tr *Trace, k EventKind) []Event {
	return slices.DeleteFunc(slices.Clone(tr.Events), func(e Event) bool { return e.Kind != k })
}

func TestRunLeaf(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		for in, want := range map[int64]int64{100: 14, -7: -1, 6: 0, math.MinInt64: math.MinInt64 / 7} {
			tr := runTo(t, Returned, img, "bwDivConst", memory(img, 1), ints(img, in))
			if int64(tr.X0) != want || len(tr.Events) != 0 || tr.Instructions < 7 {
				t.Errorf("bwDivConst(%d) = %d, %d events, %d instructions", in, int64(tr.X0), len(tr.Events), tr.Instructions)
			}
		}
	})
}

// Dart passes everything on the stack before 3.4.
func TestStackArguments(t *testing.T) {
	each(t, []string{arm210, x64210}, func(t *testing.T, img *facts.Image) {
		// bwDivVar(a, b): the last argument lies lowest.
		in := Input{Stack: []uint64{7, 100}}
		if tr := runTo(t, Returned, img, "bwDivVar", memory(img, 1), in); tr.X0 != 14 {
			t.Errorf("100 ~/ 7 = %d", tr.X0)
		}
		m := memory(img, 1)
		m.SetKind(mem.Loc{Kind: mem.StackSlot, N: 0}, mem.SlotSmi)
		tr := runTo(t, Returned, img, "bwDivConst", m, Input{})
		if v := m.Value(mem.Loc{Kind: mem.StackSlot, N: 0}); tr.X0 != v/7 {
			t.Errorf("the seeded argument %d gives %d", v, tr.X0)
		}
	})
}

func TestRunFMin(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		for in, want := range map[float64]float64{1: 1, 9: 2.5} {
			tr := runTo(t, Returned, img, "bwDoubleMin", memory(img, 1), Input{FP: map[int]uint64{fpArg(img, 0): math.Float64bits(in)}})
			if got := math.Float64frombits(tr.D0); got != want {
				t.Errorf("bwDoubleMin(%v) = %v", in, got)
			}
		}
		// The x86-64 code reads NaN from an address in the Thread.
		tr := runTo(t, Returned, img, "bwDoubleMin", memory(img, 1), Input{FP: map[int]uint64{fpArg(img, 0): math.Float64bits(math.NaN())}})
		if got := math.Float64frombits(tr.D0); !math.IsNaN(got) {
			t.Errorf("bwDoubleMin(NaN) = %v", got)
		}
	})
}

func TestRunLoopWithCall(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		m := memory(img, 3)
		tr := runTo(t, Returned, img, "bwLoopWithCall", m, ints(img, 3))
		if len(tr.Events) != 3 {
			t.Fatalf("%d events", len(tr.Events))
		}
		var sum uint64
		for n, e := range tr.Events {
			callee, _ := img.Func(e.Target.VA)
			if e.Kind != Call || callee.Name != "bwHelper" || e.Target.VA != callee.VA || e.Target.Indirect || e.Target.Stub != "" || e.Target.Slot != -1 {
				t.Errorf("event %d: %+v", n, e.Target)
			}
			if e.Regs[arg(img, 0)] != uint64(n) || e.Epoch != n {
				t.Errorf("call %d has argument %d at epoch %d", n, e.Regs[arg(img, 0)], e.Epoch)
			}
			if e.Result != m.Value(mem.Loc{Kind: mem.CallResult, N: n}) {
				t.Errorf("call %d returns %#x", n, e.Result)
			}
			sum += e.Result
		}
		// h = h * 3 & 0xffff from 1, then sum ^ h.
		if tr.X0 != sum^27 || m.Epoch() != 3 {
			t.Errorf("returns %#x, want %#x", tr.X0, sum^27)
		}
	})
}

func TestStackLimitBothWays(t *testing.T) {
	for name, slow := range map[string]uint64{arm313: 0x2d0a38, x64313: 0x2ebe55} {
		img := open(t, name)
		in := ints(img, 10)
		plain := runTo(t, Returned, img, "bwFib", memory(img, 1), in)
		in.StackLimitHit = true
		hit := runTo(t, Returned, img, "bwFib", memory(img, 1), in)
		if plain.X0 != 55 || hit.X0 != 55 || len(hit.Events) != 0 {
			t.Errorf("%s: bwFib(10) = %d and %d", name, plain.X0, hit.X0)
		}
		if plain.Blocks[slow] || !hit.Blocks[slow] {
			t.Errorf("%s: slow path run: %v without, %v with a hit", name, plain.Blocks[slow], hit.Blocks[slow])
		}
		_, reachable, _ := blocks(t, img, "bwFib")
		for _, va := range reachable {
			if !hit.Blocks[va] {
				t.Errorf("%s: block %#x was not run", name, va)
			}
		}
		if len(hit.Blocks) != len(reachable) {
			t.Errorf("%s: ran %d blocks of %d", name, len(hit.Blocks), len(reachable))
		}
	}
}

func classNamed(t *testing.T, img *facts.Image, name string) facts.Class {
	t.Helper()
	for id := range int32(1 << 13) {
		if c, ok := img.Class(id); ok && c.Name == name {
			return c
		}
	}
	t.Fatalf("no class %s", name)
	return facts.Class{}
}

func TestAllocEvents(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		in := Input{Regs: map[int]uint64{arg(img, 0): m.Pointer(1), arg(img, 1): m.Pointer(2)}}
		for obj, xy := range map[uint64][2]float64{m.Pointer(1): {1, 2}, m.Pointer(2): {10, 20}} {
			m.Set(obj+7, 8, math.Float64bits(xy[0]))
			m.Set(obj+15, 8, math.Float64bits(xy[1]))
		}
		tr := runTo(t, Returned, img, "BwVec.plus", m, in)
		allocs, stores := ofKind(tr, Alloc), ofKind(tr, Store)
		if len(allocs) != 1 || len(stores) != 2 || len(tr.Events) != 3 {
			t.Fatalf("events %+v", tr.Events)
		}
		a := allocs[0]
		if a.AllocClass != classNamed(t, img, "BwVec").ID || a.AllocLen != -1 || a.Addr != tr.X0 || a.Target.Stub != "new BwVec" {
			t.Errorf("allocation %+v, the function returns %#x", a, tr.X0)
		}
		for n, want := range []float64{11, 22} {
			s := stores[n]
			if s.Addr != a.Addr+7+8*uint64(n) || s.Width != 8 || !s.FPValue || math.Float64frombits(s.Value) != want {
				t.Errorf("store %d: %+v", n, s)
			}
		}
		if m.Epoch() != 0 {
			t.Error("an allocation changed memory")
		}
	})
}

// The code allocates by itself while there is room, and calls a stub when there is
// not. The events are the same.
func TestInlineAllocation(t *testing.T) {
	each(t, []string{arm313, x64313, arm210, x64210}, func(t *testing.T, img *facts.Image) {
		in := Input{FP: map[int]uint64{}, Stack: []uint64{math.Float64bits(0.5), mem.Null, 7}}
		if img.Version == "3.13.0" {
			in = ints(img, 7, int64(mem.Null))
			in.FP = map[int]uint64{fpArg(img, 0): math.Float64bits(0.5)}
		}
		ct := snapshot.ProfileForVersion(img.Version).CIDs
		core, _ := sdk.CoreVMObjectLayout(img.Version, img.Compressed)
		for _, inline := range []bool{false, true} {
			m := memory(img, 1)
			in.InlineAlloc = inline
			tr := runTo(t, Returned, img, "bwInterp", m, in)
			allocs, stores, calls := ofKind(tr, Alloc), ofKind(tr, Store), ofKind(tr, Call)
			if len(allocs) != 1 || len(stores) != 6 || len(calls) != 1 {
				t.Fatalf("inline %v: %d allocations, %d stores, %d calls", inline, len(allocs), len(stores), len(calls))
			}
			if a := allocs[0]; a.AllocClass != int32(ct.Array) || a.AllocLen != 6 {
				t.Errorf("inline %v: allocation of class %d, length %d", inline, a.AllocClass, a.AllocLen)
			}
			// The last element is the box of 0.5.
			box := stores[5].Value
			if img.Compressed {
				box |= mem.HeapBase
			}
			pos, size, _ := snapshot.ClassIdTagLayout(img.Version)
			class := m.Load(box-1, 4, 0, mem.Machine) >> pos & (1<<size - 1)
			if v := m.Load(box-1+uint64(core.DoubleValueOff), 8, 0, mem.Machine); class != uint64(ct.Double) || math.Float64frombits(v) != 0.5 {
				t.Errorf("inline %v: element 5 is %#x, class %d, value %#x", inline, box, class, v)
			}
			if stores[1].Value != 14 {
				t.Errorf("inline %v: element 1 is %#x", inline, stores[1].Value)
			}
		}
	})
}

// An Alloc has its length, and only stores that change a new object are events.
func TestAllocatedLists(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		tr := runTo(t, Returned, img, "bwMakeTable", m, Input{})
		allocs := ofKind(tr, Alloc)
		if len(allocs) == 0 || allocs[0].AllocLen != 8 {
			t.Fatalf("allocations %+v", allocs)
		}
		core, _ := sdk.CoreVMObjectLayout(img.Version, img.Compressed)
		var got []uint64
		for _, s := range ofKind(tr, Store) {
			if at := s.Addr - (allocs[0].Addr - 1); at >= uint64(core.ArrayDataOff) && at < uint64(core.ArrayDataOff)+32 {
				got = append(got, s.Value>>1)
			}
		}
		if want := []uint64{3, 1, 4, 1, 5, 9, 2, 6}; !slices.Equal(got, want) {
			t.Errorf("elements %v, want %v", got, want)
		}
	})
}

// bwAdder(2, 3) returns a closure over a context with both numbers.
func TestClosureAndContext(t *testing.T) {
	each(t, reference, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		in := Input{Stack: []uint64{3, 2}}
		if sdk.HasDartRegisterCallingConvention(img.Version) {
			in = ints(img, 2, 3)
		} else if img.Version == "2.19.0" {
			in.Stack[1] = 4 // this version passes the first one as a Smi
		}
		tr := runTo(t, Returned, img, "bwAdder", m, in)
		ct := snapshot.ProfileForVersion(img.Version).CIDs
		allocs := ofKind(tr, Alloc)
		if len(allocs) != 2 || allocs[0].AllocClass != int32(ct.Context) || allocs[0].AllocLen != 2 || allocs[1].AllocClass != int32(ct.Closure) || tr.X0 != allocs[1].Addr {
			t.Fatalf("returns %#x, allocations %+v", tr.X0, allocs)
		}
		closure, _ := sdk.ClosureObjectLayout(img.Version, img.Compressed)
		context, _ := sdk.ContextObjectLayout(img.Version, img.Compressed)
		field := func(object uint64, off int64) uint64 {
			if img.Compressed {
				return m.Load(object-1+uint64(off), 4, 0, mem.Machine)
			}
			return m.Load(object-1+uint64(off), 8, 0, mem.Machine)
		}
		at := closure.ContextOff
		if at < 0 {
			at = closure.ElementsStart
		}
		want := allocs[0].Addr
		if img.Compressed {
			want -= mem.HeapBase
		}
		if got := field(tr.X0, at); got != want {
			t.Errorf("the closure's context is %#x, want %#x", got, want)
		}
		if n := m.Load(want|mem.HeapBase-1+uint64(context.NumVarsOff), 4, 0, mem.Machine); n != 2 {
			t.Errorf("the context has %d variables", n)
		}
		for n, want := range []uint64{4, 6} {
			if got := field(allocs[0].Addr, context.HeaderSize+int64(n)*context.ElementSize); got != want {
				t.Errorf("variable %d is %#x", n, got)
			}
		}
		if s, ok := img.ObjectAt(field(tr.X0, closure.FunctionOff) | mem.HeapBase); !ok || s.Class != int32(ct.Function) {
			t.Errorf("the closure's function is %+v", s)
		}
	})
}

func TestDenseSwitchRuns(t *testing.T) {
	each(t, []string{arm313, x64313, "2.19.0-arm64", "2.19.0-x64"}, func(t *testing.T, img *facts.Image) {
		four := uint64(0)
		for n := 0; ; n++ {
			s, ok := img.Pool(n)
			if !ok {
				break
			}
			if s.Str == "four" {
				four = img.PoolWord(n)
			}
		}
		in := Input{Stack: []uint64{4}}
		if img.Version == "3.13.0" {
			in = ints(img, 4)
		}
		if tr := runTo(t, Returned, img, "bwSwitchDense", memory(img, 1), in); four == 0 || tr.X0 != four {
			t.Errorf("bwSwitchDense(4) = %#x, want %#x", tr.X0, four)
		}
	})
}

func TestFaultNamesLocations(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		in := ints(img, 6, 6) // the second one is not read
		tr := runTo(t, Fault, img, "bwCastLen", memory(img, 1), in)
		want := []mem.Loc{{Kind: mem.Reg, N: arg(img, 0)}}
		if b := tr.BadBase; b == nil || b.Base != 6 || !reflect.DeepEqual(b.From, want) || b.PC != funcNamed(t, img, "bwCastLen").VA {
			t.Errorf("bad base %+v, want %+v", b, want)
		}
	})
	// A slot of memory: bwSmiConstStore reads the list's data pointer at 15 as a
	// compressed word, adds the heap base and stores through it.
	each(t, both, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		list := m.Pointer(1)
		m.Set(list+11, 4, 10<<1)
		m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: list + 15, Width: 4}, mem.SlotSmi)
		in := ints(img, int64(list))
		tr := runTo(t, Fault, img, "bwSmiConstStore", m, in)
		want := mem.Loc{Kind: mem.MemSlot, Addr: list + 15, Width: 4}
		if b := tr.BadBase; b == nil || !slices.Equal(b.From, []mem.Loc{want}) {
			t.Fatalf("bad base %+v, want %+v", b, want)
		}
		m.SetKind(tr.BadBase.From[0], mem.SlotPointer)
		if tr := runTo(t, Returned, img, "bwSmiConstStore", m, in); len(ofKind(tr, Store)) != 2 {
			t.Errorf("events %+v", tr.Events)
		}
	})
	// A stack slot, and null.
	img := open(t, arm210)
	tr := runTo(t, Fault, img, "bwCastLen", memory(img, 1), Input{Stack: []uint64{8}})
	if want := []mem.Loc{{Kind: mem.StackSlot, N: 0}}; !reflect.DeepEqual(tr.BadBase.From, want) {
		t.Errorf("bad base %+v", tr.BadBase)
	}
	each(t, both, func(t *testing.T, img *facts.Image) {
		tr := runTo(t, Fault, img, "bwCastLen", memory(img, 1), ints(img, int64(mem.Null)))
		if want := []mem.Loc{{Kind: mem.Reg, N: arg(img, 0)}}; tr.BadBase.Base != mem.Null || !reflect.DeepEqual(tr.BadBase.From, want) {
			t.Errorf("bad base %+v", tr.BadBase)
		}
	})
	// A list as long as a pointer, and ones for which the code asks for -1 and for -2 elements.
	each(t, both, func(t *testing.T, img *facts.Image) {
		for _, length := range []int32{1 << 29, -5, -6} {
			m := memory(img, 1)
			m.Set(m.Pointer(1)+19, 4, uint64(uint32(length<<1)))
			tr := runTo(t, Fault, img, "bwCopyBytes", m, ints(img, int64(m.Pointer(1))))
			if tr.Reason != "allocation-size" || tr.BadBase == nil || len(tr.BadBase.From) != 0 {
				t.Errorf("%d: %q %+v", length, tr.Reason, tr.BadBase)
			}
		}
	})
}

// identical() is a stub that answers in the flags: equal references, or boxes of
// equal numbers.
func TestIdentical(t *testing.T) {
	each(t, reference, func(t *testing.T, img *facts.Image) {
		ct := snapshot.ProfileForVersion(img.Version).CIDs
		m := memory(img, 1)
		box := func(id uint32, class int, v uint64) uint64 {
			m.SetClass(m.Pointer(id), uint32(class))
			m.Set(m.Pointer(id)+7, 8, v)
			return m.Pointer(id)
		}
		d1, d2, d3 := box(1, ct.Double, math.Float64bits(1.5)), box(2, ct.Double, math.Float64bits(1.5)), box(3, ct.Double, math.Float64bits(2.5))
		i1, other := box(4, ct.Mint, math.Float64bits(1.5)), box(5, 1000, math.Float64bits(1.5))
		for _, x := range []struct {
			a, b uint64
			want bool
		}{{d1, d1, true}, {d1, d2, true}, {d1, d3, false}, {d1, i1, false}, {i1, i1, true}, {other, d1, false}, {6, 6, true}, {6, 8, false}, {6, d1, false}} {
			in := Input{Stack: []uint64{x.b, x.a}}
			if sdk.HasDartRegisterCallingConvention(img.Version) {
				in = ints(img, int64(x.a), int64(x.b))
			}
			if tr := runTo(t, Returned, img, "bwSame", m, in); tr.X0 != img.Bool(x.want) || len(tr.Events) != 0 {
				t.Errorf("identical(%#x, %#x) = %#x", x.a, x.b, tr.X0)
			}
		}
	})
}

func TestStepsAndFaults(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		start := time.Now()
		tr := runTo(t, Steps, img, "bwFib", memory(img, 1), ints(img, 1<<62-1))
		if tr.Instructions != steps || time.Since(start) > time.Second {
			t.Errorf("%d instructions in %v", tr.Instructions, time.Since(start))
		}
		// A call takes as long as many instructions, and counts for them.
		tr = runTo(t, Steps, img, "bwLoopWithCall", memory(img, 1), ints(img, 1<<40+1))
		if want := tr.Instructions + CallSteps*len(tr.Events); tr.Steps != want || tr.Steps < steps || tr.Steps > steps+CallSteps || len(tr.Events) < steps/CallSteps/2 {
			t.Errorf("%d steps for %d instructions and %d calls", tr.Steps, tr.Instructions, len(tr.Events))
		}
	})
}

// A range check on a list of length 1 fails behind the first store.
func TestExitThroughImplicitCheck(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		list := m.Pointer(1)
		m.Set(list+11, 4, 1<<1)
		m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: list + 15, Width: 4}, mem.SlotPointer)
		tr := runTo(t, Threw, img, "bwSmiConstStore", m, ints(img, int64(list)))
		if tr.ExitStub != "RangeErrorSharedWithoutFPURegs" || len(tr.Events) != 1 || tr.Events[0].Value != 42 || tr.Events[0].Width != 4 {
			t.Errorf("exit through %q, events %+v", tr.ExitStub, tr.Events)
		}
		if tr := runTo(t, Threw, img, "bwDivVar", memory(img, 1), ints(img, 5, 0)); tr.ExitStub != "IntegerDivisionByZeroException" {
			t.Errorf("5 ~/ 0 ends in %q", tr.ExitStub)
		}
	})
}

// bwCastShape calls area() through the table.
func TestDispatchTableCall(t *testing.T) {
	each(t, reference, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		in := Input{Stack: []uint64{m.Pointer(1)}, Regs: map[int]uint64{}}
		if sdk.HasDartRegisterCallingConvention(img.Version) {
			in.Regs[arg(img, 0)] = m.Pointer(1)
		}
		tr := runTo(t, Returned, img, "bwCastShape", m, in)
		if len(tr.Events) != 1 {
			t.Fatalf("events %+v", tr.Events)
		}
		e := tr.Events[0]
		area := funcNamed(t, img, "BwCircle.area").VA
		if !e.Target.Indirect || e.Target.VA != 0 || !slices.Contains(img.DispatchTargets(int(e.Target.Slot)), area) {
			t.Errorf("target %+v does not reach BwCircle.area", e.Target)
		}
		d, err := Decode(img, funcNamed(t, img, "bwCastShape"))
		if err != nil {
			t.Fatal(err)
		}
		i, _ := d.At(e.PC)
		if offset, dispatches, known := d.Selector(i); offset != e.Target.Slot || !dispatches || !known {
			t.Errorf("the code shows selector %d (%v, %v), called was %d", offset, dispatches, known, e.Target.Slot)
		}
		if img == opened[arm313] && e.Target.Slot != 38 { // SUB X30, X0, #0xfda
			t.Errorf("selector offset %d", e.Target.Slot)
		}
		if tr.D0 != e.ResultFP {
			t.Errorf("returns %#x, the call %#x", tr.D0, e.ResultFP)
		}
	})
}

// A dynamic call goes through a pool entry that the VM fills with the entry of
// SwitchableCallMiss.
func TestSwitchableCall(t *testing.T) {
	each(t, reference, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		in := Input{Stack: []uint64{3, m.Pointer(1)}, Regs: map[int]uint64{}}
		if sdk.HasDartRegisterCallingConvention(img.Version) {
			in = ints(img, int64(m.Pointer(1)), 3)
		}
		m.SetKind(mem.Loc{Kind: mem.CallResult, N: 0}, mem.SlotSmi)
		tr := runTo(t, Returned, img, "bwDynCall", m, in)
		e := tr.Events[0]
		s, _ := img.Pool(int(e.Target.Slot))
		if len(tr.Events) != 1 || e.Target.Stub != "SwitchableCallMiss" || !e.Target.Indirect || s.StubVA != e.Target.VA {
			t.Errorf("target %+v, pool entry %+v", e.Target, s)
		}
		if e.Stack[0] != 6 || e.Stack[1] != m.Pointer(1) || tr.X0 != e.Result>>1 {
			t.Errorf("arguments %#x, returns %#x", e.Stack[:2], tr.X0)
		}
		d, err := Decode(img, funcNamed(t, img, "bwDynCall"))
		if err != nil {
			t.Fatal(err)
		}
		i, _ := d.At(e.PC)
		if _, dispatches, _ := d.Selector(i); dispatches {
			t.Error("a switchable call goes through the dispatch table")
		}
		if e.Passed != 3 {
			t.Errorf("passes stack words %b", e.Passed)
		}
	})
}

// bwCopyBytes(Uint8List a) copies a into a new list at 2, with a loop on ARM64 and
// REP MOVSB on x86-64.
func TestCopyLoop(t *testing.T) {
	each(t, both, func(t *testing.T, img *facts.Image) {
		for _, n := range []int{0, 1, 15, 16, 100} {
			m := memory(img, 7)
			from := m.Pointer(1)
			m.Set(from+19, 4, uint64(n)<<1)
			tr := runTo(t, Returned, img, "bwCopyBytes", m, ints(img, int64(from)))
			allocs := ofKind(tr, Alloc)
			if len(allocs) != 1 || allocs[0].AllocLen != int64(n+4) || tr.X0 != allocs[0].Addr || allocs[0].Target.Stub != "AllocateUint8Array" {
				t.Fatalf("%d bytes: returns %#x, allocations %+v", n, tr.X0, allocs)
			}
			stored := 0
			for _, s := range ofKind(tr, Store) {
				stored += s.Width
			}
			if stored != n {
				t.Errorf("%d bytes: %d stored", n, stored)
			}
			for at := range uint64(n + 4) {
				want := uint64(0)
				if at >= 2 && at < uint64(n)+2 {
					want = m.Load(from+23+at-2, 1, 0, mem.Machine)
				}
				if got := m.Load(tr.X0+23+at, 1, 0, mem.Machine); got != want {
					t.Fatalf("%d bytes: byte %d is %#x, want %#x", n, at, got, want)
				}
			}
		}
	})
}

// bwApply(f, x) boxes x, pushes f and the box, and calls the entry point that it
// finds in f, or in its Function before 2.14.
func TestClosureCall(t *testing.T) {
	names := []string{arm210, x64210, "2.13.0-arm64", "2.14.0-x64", "3.4.3-arm64", "3.4.3-x64", arm313, x64313, arm314, x64314}
	each(t, names, func(t *testing.T, img *facts.Image) {
		m := memory(img, 1)
		f := m.Pointer(1)
		in := Input{Stack: []uint64{21, f}}
		if sdk.HasDartRegisterCallingConvention(img.Version) {
			in = ints(img, int64(f), 21)
		}
		m.SetKind(mem.Loc{Kind: mem.CallResult, N: 0}, mem.SlotSmi)
		if closure, _ := sdk.ClosureObjectLayout(img.Version, img.Compressed); closure.EntryPointOff < 0 {
			m.SetKind(mem.Loc{Kind: mem.MemSlot, Addr: f - 1 + uint64(closure.FunctionOff), Width: 8}, mem.SlotPointer)
		}
		tr := runTo(t, Returned, img, "bwApply", m, in)
		if len(tr.Events) != 1 {
			t.Fatalf("events %+v", tr.Events)
		}
		e := tr.Events[0]
		if want := (Target{Indirect: true, Slot: -1, Closure: true}); e.Kind != Call || e.Target != want {
			t.Errorf("target %+v", e.Target)
		}
		if e.Stack[0] != 42 || e.Stack[1] != f {
			t.Errorf("arguments %#x, want 42 and %#x", e.Stack[:2], f)
		}
		descriptor := sdk.X86ArgsDesc
		if img.Arch == binfmt.ArchARM64 {
			descriptor = sdk.ARM64ArgsDesc
		}
		if s, _ := img.ObjectAt(e.Regs[descriptor]); s.ArgsDesc == nil || s.ArgsDesc.Count != 2 {
			t.Errorf("arguments descriptor %+v", s)
		}
		if fromClosure := snapshot.VersionAtLeast(img.Version, "2.14.0"); (e.Regs[0] == f) != fromClosure {
			t.Errorf("the entry point comes from %#x, the closure is %#x", e.Regs[0], f)
		}
		if tr.X0 != e.Result && tr.X0 != e.Result>>1 || m.Epoch() != 1 {
			t.Errorf("returns %#x, the closure %#x", tr.X0, e.Result)
		}
		// A closure that is none is a bad input, not an unknown target.
		if in.Regs != nil {
			in.Regs[arg(img, 0)] = 6
		} else {
			in.Stack[1] = 6
		}
		if tr := runTo(t, Fault, img, "bwApply", memory(img, 1), in); tr.BadBase.Base != 6 || len(tr.BadBase.From) != 1 {
			t.Errorf("bad base %+v", tr.BadBase)
		}
	})
	// Anything less is a call that may lead anywhere.
	const (
		descriptor = 0xf9400b64 // LDR X4, [X27, #16]
		other      = 0xf9400f64 // LDR X4, [X27, #24]
		entry      = 0xf8407002 // LDUR X2, [X0, #7]
		call       = 0xd63f0040 // BLR X2
	)
	pool := []facts.PoolSlot{{Class: -1, ArgsDesc: &facts.ArgsDescriptor{Count: 1}}, {Class: -1}}
	for _, x := range []struct {
		name    string
		code    []byte
		closure bool
	}{
		{"closure", words(descriptor, entry, call), true},
		{"no descriptor", words(movFrame, entry, call), false},
		{"another pool entry", words(other, entry, call), false},
		{"another field", words(descriptor, 0xf840f002, call), false},                 // LDUR X2, [X0, #15]
		{"another object", words(descriptor, 0xf8407022, call), false},                // LDUR X2, [X1, #7]
		{"another register", words(descriptor, 0xf8407003, 0xd63f0060), false},        // X3
		{"changed after the load", words(descriptor, entry, 0x91000442, call), false}, // ADD X2, X2, #1
	} {
		code := slices.Concat(words(pushFrame, movFrame), x.code, words(leaveFrame, popFrame, retLR))
		f := facts.Func{VA: fVA, Size: len(code), Name: "f", Code: code}
		img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{f}, nil, pool)
		tr, err := Run(img, f, memory(img, 1), Input{Regs: map[int]uint64{0: 0x1_2000_0001, 1: 0x1_2000_0001}}, steps)
		if err != nil {
			t.Fatal(err)
		}
		if x.closure && (tr.Exit != Returned || len(tr.Events) != 1 || !tr.Events[0].Target.Closure) || !x.closure && (tr.Reason != "unknown-target" || len(tr.Events) != 0) {
			t.Errorf("%s: %s %q, events %+v", x.name, tr.Exit, tr.Reason, tr.Events)
		}
	}
}

func TestUnmodelled(t *testing.T) {
	for _, x := range []struct{ sample, fn, reason, stub string }{
		{arm313, "bwMultiCatch", "handlers", ""},
		{x64313, "bwRethrow", "handlers", ""},
		{arm313, "bwEvens", "suspend", "InitSyncStar"},
		{x64313, "bwEvens", "suspend", "InitSyncStar"},
		{"2.18.0-arm64", "bwEvens", "suspend", "InitSyncStar"},
		{arm313, "bwCopyBytes", "thr-content", "MemoryMove_entry_point"}, // from 1 KiB on
	} {
		img := open(t, x.sample)
		m := memory(img, 1)
		in := Input{Regs: map[int]uint64{}, Stack: []uint64{65}}
		if img.Version == "3.13.0" {
			in.Regs[arg(img, 0)] = 65
		}
		if x.fn == "bwCopyBytes" {
			in.Regs[arg(img, 0)] = m.Pointer(3)
			m.Set(m.Pointer(3)+19, 4, 5000<<1)
			m.Set(m.Pointer(3)+7, 8, m.Pointer(4))
		}
		if tr := runTo(t, Unmodelled, img, x.fn, m, in); tr.Reason != x.reason || tr.ExitStub != x.stub {
			t.Errorf("%s of %s: reason %q, stub %q", x.fn, x.sample, tr.Reason, tr.ExitStub)
		}
	}
}

// Synthetic functions. g lies in another page than f.
const (
	fVA, gVA = 0x1000, 0x5010

	movFrame   = 0xaa0f03fd // MOV X29, X15
	leaveFrame = 0xaa1d03ef // MOV X15, X29
	pushFrame  = 0xa9bf79fd // STP X29, X30, [X15, #-16]!
	popFrame   = 0xa8c179fd // LDP X29, X30, [X15], #16
	retLR      = 0xd65f03c0
)

func armCall(at int) uint32 { return 0x94000000 | uint32((gVA-(fVA+4*at))/4) }

func synthetic(arch binfmt.Arch, code []byte) (*facts.Image, facts.Func) {
	f := facts.Func{VA: fVA, Size: len(code), Name: "f", Code: code}
	g := facts.Func{VA: gVA, Size: 4, Name: "g", Code: words(retLR)}
	return facts.Synthetic("3.13.0", arch, true, []facts.Func{f, g}, nil, nil), f
}

func runSynthetic(t *testing.T, arch binfmt.Arch, code []byte, seed uint64, in Input) (*Trace, *mem.Memory) {
	t.Helper()
	img, f := synthetic(arch, code)
	m := memory(img, seed)
	tr, err := Run(img, f, m, in, steps)
	if err != nil {
		t.Fatal(err)
	}
	return tr, m
}

func TestDartCallPoisonsRegisters(t *testing.T) {
	// f keeps 1 in one register across the call and returns it.
	code := func(movTo, movFrom uint32) []byte {
		return words(pushFrame, movFrame, movTo, armCall(3), movFrom, leaveFrame, popFrame, retLR)
	}
	x5 := code(0xd2800025, 0xaa0503e0) // MOV X5, #1; MOV X0, X5
	tr, _ := runSynthetic(t, binfmt.ArchARM64, x5, 1, Input{})
	if tr.Exit != Unmodelled || tr.Reason != "clobbered-register" || tr.ExitStub != "g" || len(tr.Events) != 1 {
		t.Errorf("X5: %s %q %q", tr.Exit, tr.Reason, tr.ExitStub)
	}
	// NULL_REG and THR survive.
	for name, mov := range map[string]uint32{"X22": 0xaa1603e0, "X26": 0xaa1a03e0} {
		if tr, _ := runSynthetic(t, binfmt.ArchARM64, code(0xd2800025, mov), 1, Input{}); tr.Exit != Returned {
			t.Errorf("%s: %s %q", name, tr.Exit, tr.Reason)
		}
	}
	// push rbp; mov rbp, rsp; mov ecx, 1; call g; mov rax, rcx; pop rbp; ret
	x64 := []byte{0x55, 0x48, 0x89, 0xe5, 0xb9, 1, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x48, 0x89, 0xc8, 0x5d, 0xc3}
	binary.LittleEndian.PutUint32(x64[10:], gVA-(fVA+14))
	if tr, _ := runSynthetic(t, binfmt.ArchX86_64, x64, 1, Input{}); tr.Reason != "clobbered-register" {
		t.Errorf("RCX: %s %q", tr.Exit, tr.Reason)
	}
}

// The memory that a run has touched is what its next call changes, and the oracle has to go
// through all of it. So the same call counts more behind many pages than behind one.
func TestACallCostsWhatItChanges(t *testing.T) {
	const pages = 40
	// f reads pages words, each a given distance behind the one before, and calls g.
	arm := words(pushFrame, movFrame,
		0xf9400023, // loop: LDR X3, [X1]
		0x8b020021, // ADD X1, X1, X2
		0xf10004a5, // SUBS X5, X5, #1
		0x54ffffa1, // B.NE loop
		armCall(6), leaveFrame, popFrame, retLR)
	x64 := []byte{
		0x55, 0x48, 0x89, 0xe5, // push rbp; mov rbp, rsp
		0x48, 0x8b, 0x07, // loop: mov rax, [rdi]
		0x48, 0x01, 0xf7, // add rdi, rsi
		0x48, 0x83, 0xe9, 0x01, // sub rcx, 1
		0x75, 0xf4, // jne loop
		0xe8, 0, 0, 0, 0, // call g
		0x5d, 0xc3, // pop rbp; ret
	}
	binary.LittleEndian.PutUint32(x64[17:], gVA-(fVA+21))
	for _, version := range []string{"2.12.0", "2.19.0", "3.13.0", "3.14.0"} {
		for arch, code := range map[binfmt.Arch][]byte{binfmt.ArchARM64: arm, binfmt.ArchX86_64: x64} {
			f := facts.Func{VA: fVA, Size: len(code), Name: "f", Code: code}
			g := facts.Func{VA: gVA, Size: 4, Name: "g", Code: words(retLR)}
			img := facts.Synthetic(version, arch, version != "2.12.0", []facts.Func{f, g}, nil, nil)
			run := func(distance uint64) *Trace {
				m := memory(img, 1)
				in := Input{Regs: map[int]uint64{1: m.Pointer(1) + 15, 2: distance, 5: pages}} // X1, X2, X5
				if arch == binfmt.ArchX86_64 {
					in.Regs = map[int]uint64{7: m.Pointer(1) + 15, 6: distance, 1: pages} // RDI, RSI, RCX
				}
				tr, err := Run(img, f, m, in, steps)
				if err != nil {
					t.Fatal(err)
				}
				if tr.Exit != Returned || len(tr.Events) != 1 {
					t.Fatalf("%s %s: %s %q, %d events", version, arch, tr.Exit, tr.Reason, len(tr.Events))
				}
				return tr
			}
			one, many := run(0), run(mem.PageSize)
			if one.Instructions != many.Instructions {
				t.Fatalf("%s %s: %d and %d instructions", version, arch, one.Instructions, many.Instructions)
			}
			// About half of the 1024 units of a page change, and 64 of them are a step.
			if more := many.Steps - one.Steps; more < (pages-1)*1024/64/3 || more > (pages-1)*1024/64 {
				t.Errorf("%s %s: behind %d pages the call counts %d steps more than behind one", version, arch, pages, more)
			}
		}
	}
}

// f puts 1 into the upper half of V5 or XMM5, calls g and returns that half.
func TestDartCallPoisonsUpperHalves(t *testing.T) {
	arm := words(pushFrame, movFrame,
		0x4e181c25, // INS V5.D[1], X1
		armCall(3),
		0x4e183ca0, // UMOV X0, V5.D[1]
		leaveFrame, popFrame, retLR)
	x64 := []byte{
		0x66, 0x48, 0x0f, 0x6e, 0xef, // movq xmm5, rdi
		0x0f, 0x16, 0xed, // movlhps xmm5, xmm5
		0xe8, 0, 0, 0, 0, // call g
		0x0f, 0x12, 0xed, // movhlps xmm5, xmm5
		0x66, 0x48, 0x0f, 0x7e, 0xe8, // movq rax, xmm5
		0xc3,
	}
	binary.LittleEndian.PutUint32(x64[9:], gVA-(fVA+13))
	for arch, code := range map[binfmt.Arch][]byte{binfmt.ArchARM64: arm, binfmt.ArchX86_64: x64} {
		tr, _ := runSynthetic(t, arch, code, 1, Input{Regs: map[int]uint64{1: 1, 7: 1}})
		if tr.Exit != Returned || tr.X0>>48 != 0xdead {
			t.Errorf("%s: %s %q, the upper half is %#x", arch, tr.Exit, tr.Reason, tr.X0)
		}
	}
}

// Execution that runs out of the end of f is no call of what lies there.
func TestRunsOutOfTheFunction(t *testing.T) {
	const nop, elsewhere = 0xd503201f, 0x9000
	for _, x := range []struct {
		name  string
		code  func(va uint64) []byte
		calls int
	}{
		{"call", func(va uint64) []byte { return words(nop, 0x94000000|uint32(elsewhere-va-4)/4) }, 1},
		{"call of what lies behind", func(uint64) []byte { return words(nop, 0x94000001) }, 1},
		{"no jump", func(uint64) []byte { return words(nop, nop) }, 0},
		{"branch not taken", func(va uint64) []byte { return words(nop, 0xb4000001|uint32(elsewhere-va-4)/4<<5) }, 0}, // CBZ X1
	} {
		for _, va := range []uint64{fVA, 0x1ff8} { // the end of a page too
			f := facts.Func{VA: va, Size: 8, Name: "f", Code: x.code(va)}
			img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{
				f, {VA: va + 8, Size: 4, Name: "g", Code: words(retLR)}, {VA: elsewhere, Size: 4, Name: "h", Code: words(retLR)},
			}, nil, nil)
			tr, err := Run(img, f, memory(img, 1), Input{Regs: map[int]uint64{1: 5}}, 100)
			if err != nil {
				t.Fatal(err)
			}
			if tr.Exit != Unmodelled || tr.Reason != "code" || len(tr.Events) != x.calls {
				t.Errorf("%s at %#x: %s %q, %d events", x.name, va, tr.Exit, tr.Reason, len(tr.Events))
			}
		}
	}
}

func TestCallsThatAreNoBL(t *testing.T) {
	// B g
	tail, _ := runSynthetic(t, binfmt.ArchARM64, words(armCall(0)&^0x80000000), 1, Input{})
	if len(tail.Events) != 1 || tail.Exit != Returned || tail.Events[0].Target.VA != gVA || tail.X0 != tail.Events[0].Result || tail.D0 != tail.Events[0].ResultFP {
		t.Errorf("a tail jump: %s, events %+v", tail.Exit, tail.Events)
	}
	// CBZ X1, g; MOV X0, #1; RET
	cbz := words(0xb4000001|uint32((gVA-fVA)/4)<<5, 0xd2800020, retLR)
	taken, _ := runSynthetic(t, binfmt.ArchARM64, cbz, 1, Input{Regs: map[int]uint64{1: 0}})
	if len(taken.Events) != 1 || taken.Exit != Returned || taken.X0 != taken.Events[0].Result {
		t.Errorf("a conditional tail jump: %s %q, events %+v", taken.Exit, taken.Reason, taken.Events)
	}
	if not, _ := runSynthetic(t, binfmt.ArchARM64, cbz, 1, Input{Regs: map[int]uint64{1: 5}}); len(not.Events) != 0 || not.X0 != 1 {
		t.Errorf("not taken: %s %q, events %+v", not.Exit, not.Reason, not.Events)
	}
	// The same on x86-64: jmp g, and test rdi, rdi; je g; mov eax, 1; ret.
	jmp := []byte{0xe9, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(jmp[1:], gVA-(fVA+5))
	if tr, _ := runSynthetic(t, binfmt.ArchX86_64, jmp, 1, Input{Stack: []uint64{77}}); len(tr.Events) != 1 || tr.Exit != Returned || tr.Events[0].Stack[0] != 77 || tr.Events[0].Passed&1 == 0 {
		t.Errorf("jmp: %s, events %+v", tr.Exit, tr.Events)
	}
	je := []byte{0x48, 0x85, 0xff, 0x0f, 0x84, 0, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3}
	binary.LittleEndian.PutUint32(je[5:], gVA-(fVA+9))
	if tr, _ := runSynthetic(t, binfmt.ArchX86_64, je, 1, Input{Regs: map[int]uint64{7: 0}, Stack: []uint64{77}}); len(tr.Events) != 1 || tr.Events[0].Stack[0] != 77 {
		t.Errorf("je: %s, events %+v", tr.Exit, tr.Events)
	}
	// BR X1 to a function: there is no jump table.
	if tr, _ := runSynthetic(t, binfmt.ArchARM64, words(0xd61f0020), 1, Input{Regs: map[int]uint64{1: gVA}}); tr.Reason != "indirect-jump" {
		t.Errorf("BR X1: %s %q", tr.Exit, tr.Reason)
	}
	// BLR X1, to a function and into nothing.
	blr := words(pushFrame, movFrame, 0xd63f0020, leaveFrame, popFrame, retLR)
	if tr, _ := runSynthetic(t, binfmt.ArchARM64, blr, 1, Input{Regs: map[int]uint64{1: gVA}}); len(tr.Events) != 1 || !tr.Events[0].Target.Indirect || tr.Events[0].Target.VA != gVA {
		t.Errorf("BLR X1: %s, events %+v", tr.Exit, tr.Events)
	}
	if tr, _ := runSynthetic(t, binfmt.ArchARM64, blr, 1, Input{Regs: map[int]uint64{1: 0x7000}}); tr.Reason != "unknown-target" || len(tr.Events) != 0 {
		t.Errorf("BLR to nothing: %s %q", tr.Exit, tr.Reason)
	}
}

// The code trusts an index that it has not checked when the type allows no other,
// as in a switch over an enum. A seeded one can lie behind the table.
func TestIndexBehindTheJumpTable(t *testing.T) {
	code := words(
		0xf9400b61, // LDR X1, [X27, #16]
		0x8b20c430, // ADD X16, X1, W0, SXTW #1
		0xb8817201, // LDURSW X1, [X16, #23]
		0x10ffffa2, // ADR X2, .-12
		0x8b010042, // ADD X2, X2, X1
		0xd61f0040, // BR X2
		0xd2800020, // MOV X0, #1
		retLR,
		0xd2800040, // MOV X0, #2
		retLR,
	)
	f := facts.Func{VA: fVA, Size: len(code), Name: "f", Code: code}
	table := facts.PoolSlot{Class: -1, Data: words(24, 32)}
	img := facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{f}, nil, []facts.PoolSlot{table})
	for smi, want := range map[uint64]uint64{0: 1, 2: 2} {
		tr, err := Run(img, f, memory(img, 1), Input{Regs: map[int]uint64{0: smi}}, steps)
		if err != nil || tr.Exit != Returned || tr.X0 != want {
			t.Errorf("case %d: %+v, %v", smi/2, tr, err)
		}
	}
	tr, err := Run(img, f, memory(img, 1), Input{Regs: map[int]uint64{0: 6}}, steps)
	if err != nil || tr.Exit != Fault || tr.Reason != "indirect-jump" || tr.BadBase == nil || tr.BadBase.PC != fVA+20 {
		t.Errorf("case 3: %+v, %v", tr, err)
	}
}

// Whatever a call returns is in X0, in D0 and, for an unboxed record, in X1, and
// the code goes on with it. The flags do not survive.
func TestAfterACall(t *testing.T) {
	code := words(pushFrame, movFrame, 0xeb01003f, armCall(3), // CMP X1, X1; BL g
		0x9e660002, // FMOV X2, D0
		0x9a9f17e3, // CSET X3, EQ
		leaveFrame, popFrame, retLR)
	tr, m := runSynthetic(t, binfmt.ArchARM64, code, 9, Input{Seed: 4})
	e := tr.Events[0]
	if tr.Exit != Returned || tr.X0 != e.Result || tr.X1 != e.Result2 || tr.D0 != e.ResultFP {
		t.Errorf("%s with %#x, %#x, %#x after %+v", tr.Exit, tr.X0, tr.X1, tr.D0, e)
	}
	if e.Result2 != m.Value(mem.Loc{Kind: mem.CallResult, N: SecondResult}) {
		t.Errorf("second result %#x", e.Result2)
	}
	if d := math.Float64frombits(e.ResultFP); math.IsNaN(d) || math.Abs(d) > 1e6 || math.Abs(d) < 1e-6 && d != 0 {
		t.Errorf("the FP result is %v", d)
	}
	if again, _ := runSynthetic(t, binfmt.ArchARM64, code, 9, Input{Seed: 4}); !reflect.DeepEqual(tr, again) {
		t.Error("the same vector gives another trace")
	}
}

// Pages come into being when they are touched, by loads and by stores, and calls
// change what is in them (R7).
func TestMemoryIsSeededAndMutates(t *testing.T) {
	const obj = 0x1_2000_0001 // a latent object
	// LDUR X3, [X1, #15]; STUR X2, [X1, #23]; LDUR X4, [X1, #23]; ADD X3, X3, X4;
	// STR X3, [X15, #-16]!; STR X1, [X15, #8]; BL g; LDR X1, [X15, #8];
	// LDUR X2, [X1, #15]; LDR X0, [X15], #16
	code := words(pushFrame, movFrame, 0xf840f023, 0xf8017022, 0xf8417024, 0x8b040063,
		0xf81f0de3, 0xf90005e1, armCall(8), 0xf94005e1, 0xf840f022, 0xf84105e0, leaveFrame, popFrame, retLR)
	changed := false
	for seed := range uint64(8) {
		tr, m := runSynthetic(t, binfmt.ArchARM64, code, seed, Input{Regs: map[int]uint64{1: obj, 2: 5}})
		if tr.Exit != Returned {
			t.Fatalf("%s %q %+v", tr.Exit, tr.Reason, tr.BadBase)
		}
		before := m.Load(obj+15, 8, 0, mem.Machine)
		if want := before + 5; tr.X0 != want {
			t.Errorf("seed %d: returns %#x, want %#x", seed, tr.X0, want)
		}
		stores := ofKind(tr, Store)
		if len(stores) != 1 || stores[0].Addr != obj+23 || stores[0].Value != 5 || stores[0].FPValue {
			t.Errorf("stores %+v", stores)
		}
		var loads []mem.Access
		for _, a := range tr.Loads {
			if a.Addr < StackBase {
				loads = append(loads, mem.Access{Addr: a.Addr, Width: a.Width, FP: a.FP, Epoch: a.Epoch})
			}
		}
		want := []mem.Access{{Addr: obj + 15, Width: 8}, {Addr: obj + 23, Width: 8}, {Addr: obj + 15, Width: 8, Epoch: 1}}
		if !slices.Equal(loads, want) {
			t.Errorf("loads %+v, want %+v", loads, want)
		}
		changed = changed || m.Load(obj+15, 8, 1, mem.Machine) != before
	}
	if !changed {
		t.Error("no call changed the slot")
	}
	// The value after the call is what memory holds then: return X2 through X0.
	code = words(pushFrame, movFrame, 0xf840f023, 0xf81f0de1, armCall(4), 0xf84105e1, 0xf840f020, leaveFrame, popFrame, retLR)
	for seed := range uint64(8) {
		tr, m := runSynthetic(t, binfmt.ArchARM64, code, seed, Input{Regs: map[int]uint64{1: obj}})
		if want := m.Load(obj+15, 8, 1, mem.Machine); tr.X0 != want {
			t.Errorf("seed %d: %#x after the call, want %#x", seed, tr.X0, want)
		}
	}
}

// The oracle remembers the history of each byte of a new object, so few instructions of a
// hostile file could take all memory. If the vector has asked for the size, it is no input.
func TestAllocationsAreBounded(t *testing.T) {
	allocate := func(add ...uint32) []byte {
		code := []uint32{0xf9403340} // X0 = THR.top
		return words(append(append(code, add...), 0xf9003341, retLR)...)
	}
	for _, x := range []struct {
		name string
		code []byte
		size uint64 // in X4
		exit ExitKind
	}{
		{"1 MiB", allocate(0x91440001), 0, Returned}, // ADD X1, X0, #256, LSL #12
		{"8 MiB", allocate(0x91600001), 0, Unmodelled},
		{"what the vector says", allocate(0x8b040001), 8 << 20, Fault}, // ADD X1, X0, X4
		{"a little that the vector says", allocate(0x8b040001), 64, Returned},
	} {
		tr, _ := runSynthetic(t, binfmt.ArchARM64, x.code, 1, Input{InlineAlloc: true, Regs: map[int]uint64{4: x.size}})
		if tr.Exit != x.exit || x.exit != Returned && tr.Reason != "allocation-size" {
			t.Errorf("%s: %s %q", x.name, tr.Exit, tr.Reason)
		}
	}
	// A loop that takes 1 MiB in each turn.
	loop := words(0xf9403340, 0x91440001, 0xf9003341, 0x17fffffd)
	if tr, _ := runSynthetic(t, binfmt.ArchARM64, loop, 1, Input{InlineAlloc: true}); tr.Reason != "allocation-size" || tr.Instructions > 12 {
		t.Errorf("a loop: %s %q after %d instructions", tr.Exit, tr.Reason, tr.Instructions)
	}
}

// A new array says how long it is. There has to be room for that.
func TestLengthOfAnInlineArray(t *testing.T) {
	header := uint32(snapshot.ProfileForVersion("3.13.0").CIDs.Array) << 12
	for length, fits := range map[int32]bool{4: true, 5: false, 1 << 29: false, -1: false} {
		code := words(
			0xf9403340, 0x91008001, 0xf9003341, // X0 = THR.top, THR.top += 32
			0xd2800002|header&0xffff<<5, 0xf2a00002|header>>16<<5, 0xf9000002, // the header
			0xb9000c04, // STR W4, [X0, #12]
			retLR)
		tr, _ := runSynthetic(t, binfmt.ArchARM64, code, 1, Input{InlineAlloc: true, Regs: map[int]uint64{4: uint64(uint32(length << 1))}})
		if (tr.Exit == Returned) != fits || !fits && tr.Reason != "inline-allocation" {
			t.Errorf("length %d: %s %q, %+v", length, tr.Exit, tr.Reason, ofKind(tr, Alloc))
		}
	}
}

// A call changes a new object only when it can reach it: as an argument, or through
// an older object.
func TestEscape(t *testing.T) {
	const (
		argNull   = 0xaa1603e1 // MOV X1, X22
		argObject = 0xaa0003e1 // MOV X1, X0
		nop       = 0xd503201f
		push      = 0xf90001e0 // STR X0, [X15]
		publish   = 0xf800f080 // STUR X0, [X4, #15]
	)
	for _, x := range []struct {
		name    string
		arg     uint32
		store   uint32
		changes bool
	}{
		{"kept in a spill slot", argNull, nop, false},
		{"in an argument register", argObject, nop, true},
		{"in an argument slot", argNull, push, true},
		{"stored into an older object", argNull, publish, true},
	} {
		code := words(pushFrame, movFrame,
			0xd10041ef,                         // SUB X15, X15, #16
			0xf9403340, 0x91008001, 0xf9003341, // X0 = THR.top, THR.top += 32
			0xd2880002, 0xf2a003e2, 0xf9000002, // the header of class 500
			0x91000400,             // ADD X0, X0, #1
			0xd2800103, 0xf800f003, // X0[15] = 8
			0xf81f83a0, // STUR X0, [X29, #-8]
			x.arg, x.store, armCall(15),
			0xf85f83a1, 0xf840f020, // X0 = [X29, #-8][15]
			leaveFrame, popFrame, retLR)
		changed := false
		for seed := range uint64(8) {
			tr, _ := runSynthetic(t, binfmt.ArchARM64, code, seed, Input{InlineAlloc: true, Regs: map[int]uint64{4: 0x1_2000_0001}})
			if allocs := ofKind(tr, Alloc); tr.Exit != Returned || len(allocs) != 1 || allocs[0].AllocClass != 500 {
				t.Fatalf("%s: %s %q, allocations %+v", x.name, tr.Exit, tr.Reason, allocs)
			}
			changed = changed || tr.X0 != 8
		}
		if changed != x.changes {
			t.Errorf("an object %s: changed %v", x.name, changed)
		}
	}
}

// A 16-byte access is two of 8.
func TestWideAccesses(t *testing.T) {
	const obj = 0x1_2000_0001
	// LDUR Q0, [X1, #15]; STUR Q0, [X1, #31]; RET, and the same with MOVUPS.
	for arch, code := range map[binfmt.Arch][]byte{
		binfmt.ArchARM64:  words(0x3cc0f020, 0x3c81f020, retLR),
		binfmt.ArchX86_64: {0x0f, 0x10, 0x47, 0x0f, 0x0f, 0x11, 0x47, 0x1f, 0xc3},
	} {
		reg := map[binfmt.Arch]int{binfmt.ArchARM64: 1, binfmt.ArchX86_64: 7}[arch]
		tr, m := runSynthetic(t, arch, code, 2, Input{Regs: map[int]uint64{reg: obj}})
		stores := ofKind(tr, Store)
		if tr.Exit != Returned || len(stores) != 2 {
			t.Fatalf("%s: %s %q, stores %+v", arch, tr.Exit, tr.Reason, stores)
		}
		for n, s := range stores {
			at := uint64(obj + 31 + 8*n)
			if s.Addr != at || s.Width != 8 || !s.FPValue || s.Value != m.Load(at-16, 8, 0, mem.Machine) {
				t.Errorf("%s: store %d %+v", arch, n, s)
			}
		}
	}
}

// An access that crosses the end of a page is one access, whether the pages are
// there already or not, and one that wraps around the address space is a fault.
func TestAccessesAcrossPages(t *testing.T) {
	const end = 0x1_2000_1000
	for arch, x := range map[binfmt.Arch]struct {
		load, store, again []byte
		from, value        int
	}{
		// LDUR X3, [X1, #-4]; STUR X2, [X1, #-4]
		binfmt.ArchARM64: {words(0xf85fc023), words(0xf81fc022), words(retLR), 1, 2},
		// mov rax, [rdi-4]; mov [rdi-4], rsi
		binfmt.ArchX86_64: {[]byte{0x48, 0x8b, 0x47, 0xfc}, []byte{0x48, 0x89, 0x77, 0xfc}, []byte{0xc3}, 7, 6},
	} {
		in := Input{Regs: map[int]uint64{x.from: end, x.value: 0x1122334455667788}}
		for _, code := range [][]byte{
			slices.Concat(x.load, x.store, x.load, x.again), slices.Concat(x.store, x.load, x.load, x.again),
		} {
			tr, m := runSynthetic(t, arch, code, 5, in)
			var loads []mem.Access
			for _, a := range tr.Loads {
				if a.Addr < StackBase {
					loads = append(loads, mem.Access{Addr: a.Addr, Width: a.Width})
				}
			}
			stores := ofKind(tr, Store)
			if want := (mem.Access{Addr: end - 4, Width: 8}); tr.Exit != Returned || !slices.Equal(loads, []mem.Access{want, want}) {
				t.Errorf("%s: %s %q, loads %+v", arch, tr.Exit, tr.Reason, loads)
			}
			if len(stores) != 1 || stores[0].Addr != end-4 || stores[0].Width != 8 || stores[0].Value != in.Regs[x.value] {
				t.Errorf("%s: stores %+v", arch, stores)
			}
			if got := m.Load(end-4, 8, 0, mem.Machine); got != in.Regs[x.value] {
				t.Errorf("%s: memory holds %#x", arch, got)
			}
			if arch == binfmt.ArchX86_64 && tr.X0 != in.Regs[x.value] {
				t.Errorf("loads %#x", tr.X0)
			}
		}
		// The header of Smi 0.
		in.Regs[x.from] = 3
		if tr, _ := runSynthetic(t, arch, slices.Concat(x.load, x.again), 5, in); tr.Exit != Fault || tr.BadBase.Base != 3 {
			t.Errorf("%s: %s %+v", arch, tr.Exit, tr.BadBase)
		}
	}
}

// Every engine is closed: thousands of runs in one process do not grow it.
func TestManyRuns(t *testing.T) {
	img := open(t, arm313)
	f := funcNamed(t, img, "bwLoopWithCall")
	resident := func() int {
		b, err := os.ReadFile("/proc/self/statm")
		if err != nil {
			t.Skip(err)
		}
		pages, err := strconv.Atoi(string(bytes.Fields(b)[1]))
		if err != nil {
			t.Fatal(err)
		}
		return pages * os.Getpagesize() >> 20
	}
	// Runs on different memories can go on at the same time.
	loop := func(n int) {
		var workers sync.WaitGroup
		for w := range uint64(4) {
			workers.Go(func() {
				m := memory(img, w)
				for range n / 4 {
					if tr, err := Run(img, f, m, ints(img, 2), steps); err != nil || tr.Exit != Returned || len(tr.Events) != 2 {
						t.Error(tr, err)
						return
					}
				}
			})
		}
		workers.Wait()
	}
	loop(100)
	before := resident()
	start := time.Now()
	loop(1000)
	t.Logf("%v per run, %d MB before, %d MB after", time.Since(start)/1000, before, resident())
	if after := resident(); after > before+100 {
		t.Errorf("%d MB before 1000 runs, %d MB after", before, after)
	}
}

// relearn runs a vector until the pointers it goes through are pointers.
func relearn(t *testing.T, img *facts.Image, f facts.Func, m *mem.Memory, in Input) *Trace {
	t.Helper()
	for range 8 {
		tr, err := Run(img, f, m, in, steps)
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		if tr.Exit != Fault || len(tr.BadBase.From) == 0 {
			return tr
		}
		for _, loc := range tr.BadBase.From {
			m.SetKind(loc, mem.SlotPointer)
		}
	}
	return &Trace{Exit: Fault}
}

// On the versions whose stubs were read first, no run of a bw function ends for a
// reason that would mean a gap in what this package knows.
func TestReferenceFunctionsNeedNoGuess(t *testing.T) {
	allowed := map[string]bool{"handlers": true, "suspend": true, "thr-content": true}
	each(t, append([]string{arm314, x64314}, reference...), func(t *testing.T, img *facts.Image) {
		done := 0
		for _, f := range bwFuncs(img) {
			finished := false
			for seed := range uint64(6) {
				m := memory(img, seed)
				tr := relearn(t, img, f, m, Input{Seed: seed, StackLimitHit: seed&2 != 0, InlineAlloc: seed&4 != 0})
				if tr.Exit == Unmodelled && !allowed[tr.Reason] {
					t.Errorf("%s: %q %q", f.Name, tr.Reason, tr.ExitStub)
				}
				finished = finished || tr.Exit == Returned || tr.Exit == Threw
			}
			if finished {
				done++
			}
		}
		if all := len(bwFuncs(img)); done*10 < all*7 {
			t.Errorf("only %d of %d functions finished", done, all)
		}
	})
}
