//go:build semoracle

package machine

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/tools/semoracle/facts"
)

// maxElements bounds a new array. A length beyond it comes from a seeded value
// that is no length.
const maxElements = 1 << 16

// maxAllocated bounds the bytes of all new objects of a run, of which the oracle keeps every
// one with its history. The largest list alone has 1 MiB.
const maxAllocated = 2 << 20

// object is something the run has allocated, in [start, stop).
type object struct {
	start, stop uint64
	class       int32 // -1 until an inline allocation writes the header
	event       int   // index of the Alloc, -1 for a box
	box         bool
	escaped     bool
	// initialized are the offsets that the code has written once, in an object
	// that it allocated by itself.
	initialized map[uint64]bool
}

func (o *object) tagged() uint64 { return o.start + sdk.HeapObjectTag }

func (r *runner) objectAt(addr uint64) *object {
	for _, o := range slices.Backward(r.objects) {
		if addr >= o.start && addr < o.stop {
			return o
		}
	}
	return nil
}

// fresh reserves [start, stop), filled with null, which no call changes as long as
// the object has not escaped (R7).
func (r *runner) fresh(start, stop uint64, class int32) *object {
	null := r.img.Null()
	if r.slotSize() == 4 {
		null = null&math.MaxUint32 | null<<32
	}
	for at := start; at < stop; at += 8 {
		r.store(at, 8, null)
	}
	r.m.Protect(start, stop)
	o := &object{start: start, stop: stop, class: class, event: -1}
	o.box = int(class) == r.ct.Mint || int(class) == r.ct.Double
	r.objects = append(r.objects, o)
	return o
}

// hasRoom reports whether the run may allocate size more bytes, and ends it if not. The size
// follows from the register reg, or is a constant if that is -1. If the register holds
// something from outside, the vector has asked for more than a program would.
func (r *runner) hasRoom(size uint64, reg int, stub string) bool {
	if r.allocated += size; r.allocated <= maxAllocated {
		return true
	}
	if reg >= 0 && r.gprFrom(reg) != 0 {
		r.impossibleSize(stub)
	} else {
		r.end(Unmodelled, stub, "allocation-size")
	}
	return false
}

// impossibleSize ends the run at an allocation for which the real stub throws, or for which
// no program asks. The length is a seeded value that no list has.
func (r *runner) impossibleSize(stub string) {
	r.tr.BadBase = &BadBase{PC: r.cur.va}
	r.end(Fault, stub, "allocation-size")
}

// allocate is an allocation by a stub, with a header that asks for no write
// barrier (see facts). reg is that of the length, see hasRoom. If there is no room, the run
// has ended.
func (r *runner) allocate(class int32, size, reg int, stub string) *object {
	size = (size + 15) &^ 15
	if !r.hasRoom(uint64(size), reg, stub) {
		return &object{}
	}
	o := r.fresh(r.next, r.next+uint64(size), class)
	r.next = o.stop
	pos, _, _ := snapshot.ClassIdTagLayout(r.img.Version)
	r.store(o.start, 8, uint64(class)<<pos)
	return o
}

const noLength = -1 // see Event.AllocLen

// alloc records the allocation of o.
func (r *runner) alloc(o *object, t Target, length int64) {
	o.event = len(r.tr.Events)
	r.tr.Events = append(r.tr.Events, Event{
		Kind: Alloc, PC: r.cur.va, Epoch: r.m.Epoch(), Target: t,
		Addr: o.tagged(), Result: o.tagged(), AllocClass: o.class, AllocLen: length,
	})
}

// allocateFor is one of the allocation stubs. Model says where its operands are.
func (r *runner) allocateFor(t Target, s facts.Stub, model StubModel) {
	operand := func(n int) uint64 { return r.e.reg(model.Args[n]) }
	slot := r.slotSize()
	field := func(o *object, off int64, v uint64) { r.store(o.start+uint64(off), slot, v) }
	class, size := s.Class, 0
	length, lengthReg := int64(noLength), -1
	measured := func(n int, l int64) { length, lengthReg = l, model.Args[n] }
	var fill func(o *object)

	switch typed, isTyped := facts.TypedDataAllocatedBy(t.Stub); {
	case s.Class >= 0:
		c, _ := r.img.Class(s.Class)
		size = c.SizeBytes
		typeArgs := operand(0)
		fill = func(o *object) {
			if c.TypeArgs > 0 {
				field(o, int64(c.TypeArgs), typeArgs)
			}
		}
	case isTyped:
		class = r.img.TypedDataClass(typed)
		payload, tagged := r.img.TypedDataPayload(), operand(0)
		measured(0, r.length(tagged))
		size = int(payload) + int(length)*typed.Size
		fill = func(o *object) {
			for at := o.start + uint64(payload); at < o.stop; at += 8 {
				r.store(at, 8, 0)
			}
			r.store(o.start+facts.TypedDataPointerOff, 8, o.start+uint64(payload))
			field(o, r.core.TypedDataBaseLengthOff, tagged)
		}
	case t.Stub == "AllocateArray":
		class = int32(r.ct.Array)
		typeArgs, tagged := operand(0), operand(1)
		measured(1, r.length(tagged))
		size = int(r.core.ArrayDataOff) + int(length)*slot
		fill = func(o *object) {
			field(o, r.core.ArrayTypeArgsOff, typeArgs)
			field(o, r.core.ArrayLengthOff, tagged)
		}
	case t.Stub == "AllocateContext", t.Stub == "CloneContext":
		class = int32(r.ct.Context)
		layout, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
		old := operand(0)
		measured(0, int64(old))
		if t.Stub == "CloneContext" {
			length = int64(r.load(old-sdk.HeapObjectTag+uint64(layout.NumVarsOff), 4))
		}
		size = int(layout.HeaderSize + length*layout.ElementSize)
		fill = func(o *object) {
			r.store(o.start+uint64(layout.NumVarsOff), 4, uint64(length))
			if t.Stub == "CloneContext" {
				for off := layout.ParentOff; off < int64(size); off += layout.ElementSize {
					r.store(o.start+uint64(off), int(layout.ElementSize), r.load(old-sdk.HeapObjectTag+uint64(off), int(layout.ElementSize)))
				}
			}
		}
	case t.Stub == "AllocateGrowableArray":
		class = int32(r.ct.GrowableObjectArray)
		c, _ := r.img.Class(class)
		size = c.SizeBytes
		typeArgs := operand(0)
		fill = func(o *object) { field(o, r.core.GrowableTypeArgsOff, typeArgs) }
	default: // AllocateClosure*
		class = int32(r.ct.Closure)
		layout, _ := sdk.ClosureObjectLayout(r.img.Version, r.img.Compressed)
		function, context, third := operand(0), operand(1), uint64(0)
		if len(model.Args) > 2 {
			third = operand(2)
		}
		size = int(layout.EntryPointOff) + 8
		if layout.ElementsStart >= 0 {
			elements, _ := strconv.Atoi(strings.TrimPrefix(t.Stub, "AllocateClosure"))
			size = int(layout.ElementsStart) + elements*int(layout.ElementSize)
		}
		fill = func(o *object) {
			field(o, layout.FunctionOff, function)
			// AOT_Function_entry_point_offset is 8 (SDK @2.14.0 and @3.13.0
			// runtime/vm/compiler/runtime_offsets_extracted.h).
			r.store(o.start+uint64(layout.EntryPointOff), 8, r.load(function-sdk.HeapObjectTag+8, 8))
			switch {
			case layout.ElementsStart >= 0:
				field(o, layout.LengthAndFlagsOff, third)
				field(o, layout.HashOff, 0)
				r.store(o.start+uint64(size)-uint64(layout.ElementSize), slot, context)
			case t.Stub == "AllocateClosureTA":
				field(o, layout.InstantiatorTAOff, third)
				fallthrough
			default:
				field(o, layout.ContextOff, context)
			}
		}
	}
	switch {
	case lengthReg >= 0 && (length < 0 || length > maxElements):
		r.impossibleSize(t.Stub)
		return
	case size < 16: // a class whose instances vary in size
		r.end(Unmodelled, t.Stub, "allocation-size")
		return
	}
	o := r.allocate(class, size, lengthReg, t.Stub)
	if r.ended {
		return
	}
	if !o.box {
		r.alloc(o, t, length)
	}
	fill(o)
	r.poison(model.Clobbers, model.ClobbersFP, t.Stub)
	r.set(model.Result, o.tagged())
}

// length is the number a Smi operand stands for, or one that no array has.
func (r *runner) length(tagged uint64) int64 {
	if tagged&sdk.SmiTagMask != 0 {
		return math.MinInt32
	}
	if r.img.Compressed { // the upper half is undefined
		return int64(int32(tagged)) >> sdk.SmiTagShift
	}
	return max(math.MinInt32, min(math.MaxInt32, int64(tagged)>>sdk.SmiTagShift))
}

// allocatedInline is a store to Thread::top: the code has taken the memory up to
// there for a new object.
func (r *runner) allocatedInline(top uint64) {
	if top <= r.top || top > facts.FreshBase+areaBytes || (top-r.top)%16 != 0 {
		r.end(Unmodelled, "", "inline-allocation")
		return
	}
	if !r.hasRoom(top-r.top, r.storedRegister(0), "") {
		return
	}
	r.fresh(r.top, top, -1).initialized = map[uint64]bool{}
	r.top = top
}

// sized notes the length that the code gives an object which it has allocated by itself, if
// the object has room for so many elements.
func (r *runner) sized(o *object, length, first, size int64) {
	if length < 0 || length > int64(o.stop-o.start)/size || first+length*size > int64(o.stop-o.start) {
		r.end(Unmodelled, "", "inline-allocation")
		return
	}
	r.tr.Events[o.event].AllocLen = length
}

// initializes reports whether a store only gives a new object what an allocation
// stub would have given it, or fills a box.
func (r *runner) initializes(o *object, off uint64, size int, value uint64) bool {
	if o.class < 0 {
		if off != 0 || size < 4 {
			r.end(Unmodelled, "", "inline-allocation")
			return true
		}
		pos, width, _ := snapshot.ClassIdTagLayout(r.img.Version)
		o.class = int32(value >> pos & (1<<width - 1))
		if o.box = int(o.class) == r.ct.Mint || int(o.class) == r.ct.Double; !o.box {
			r.alloc(o, Target{Slot: -1}, noLength)
		}
		return true
	}
	if o.box || off < 8 {
		return true
	}
	if o.initialized == nil || o.initialized[off] {
		return false
	}
	o.initialized[off] = true
	context, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
	switch class := int(o.class); {
	case class == r.ct.Array && off == uint64(r.core.ArrayTypeArgsOff):
		return true
	case class == r.ct.Array && off == uint64(r.core.ArrayLengthOff):
		r.sized(o, r.length(value), r.core.ArrayDataOff, int64(r.slotSize()))
		return true
	case class == r.ct.Context && off == uint64(context.NumVarsOff):
		r.sized(o, int64(uint32(value)), context.HeaderSize, context.ElementSize)
		return true
	}
	return r.isNull(value, size)
}

func (r *runner) isNull(v uint64, size int) bool {
	null := r.img.Null()
	if size == 4 {
		return v == null&math.MaxUint32
	}
	return v == null || r.slotSize() == 4 && v == null&math.MaxUint32|null<<32
}

// escapeArguments lets go of the new objects that a call can reach through an
// argument register or an outgoing stack argument. Code writes those through the
// stack pointer and its spill slots through the frame pointer. A pointer that is
// left over in an argument register counts too.
func (r *runner) escapeArguments(e *Event) {
	if cc, ok := sdk.DartRegisterCallingConvention(r.img.Version, r.isARM64()); ok {
		for _, n := range cc.GPR {
			r.escape(e.Regs[n])
		}
	}
	at := e.Regs[r.sp()]
	for _, v := range e.Stack {
		if r.outgoing[at] {
			r.escape(v)
		}
		at += 8
	}
}

// escape lets later calls change the object at a tagged address, and everything it
// leads to. What never changes in a live object stays: headers, lengths, type
// arguments, boxes, closures, and the parent and size of a context.
func (r *runner) escape(tagged uint64) {
	o := r.objectAt(tagged - sdk.HeapObjectTag)
	if o == nil || tagged != o.tagged() || o.escaped || o.class < 0 {
		return
	}
	o.escaped = true
	from := uint64(8)
	_, isTyped := r.img.TypedDataOf(o.class)
	switch class := int(o.class); {
	case o.box, class == r.ct.Closure:
		from = o.stop - o.start
	case class == r.ct.Array:
		from = uint64(r.core.ArrayDataOff)
	case isTyped:
		from = uint64(r.img.TypedDataPayload())
	case class == r.ct.Context:
		layout, _ := sdk.ContextObjectLayout(r.img.Version, r.img.Compressed)
		from = uint64(layout.HeaderSize)
	}
	if o.start+from < o.stop {
		r.m.Unprotect(o.start+from, o.stop)
		if c, ok := r.img.Class(o.class); ok && c.TypeArgs > 0 {
			at := o.start + uint64(c.TypeArgs)
			r.m.Protect(at, at+uint64(r.slotSize()))
		}
	}
	for at := o.start + 8; at < o.stop; at += uint64(r.slotSize()) {
		r.escape(r.pointer(r.load(at, r.slotSize()), r.slotSize()))
	}
}
