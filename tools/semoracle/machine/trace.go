// Package machine is the reference side of the execution oracle: it runs the
// machine code of one Dart AOT function in Unicorn on the synthetic memory of
// package mem and records what the code does (tools/semoracle/RULES.md). Only Run needs
// the build tag semoracle; the static half, Blocks and Model, does not.
//
// Calls are not entered. A call to a Dart function or a closure is an event with a
// result from the seed, after which memory changes (R7) and every register a callee may use is
// poisoned (R11). A call to a stub does what Model says the SDK's stub does. A run
// that needs something nobody has read in the SDK ends as Unmodelled.
//
// Addresses. On top of the map of package facts, the code keeps its own addresses,
// the Dart stack lies in [StackBase, StackTop), and the dispatch table register
// points into a region that no text can name. New objects lie behind
// facts.FreshBase.
//
// Reasons of Unmodelled:
//
//	handlers            the function has exception handlers (R12)
//	suspend             a stub of async, async* or sync* (R13), named in ExitStub
//	indirect-jump       a jump through a register without a jump table
//	thr-content         a call to, or an access through, an address in the Thread
//	                    that is not known; ExitStub is the Thread's field
//	unknown-target      a call to any other address without code
//	stub <name>         a stub without a model, named in ExitStub too
//	allocation-size     an allocation whose size facts do not know
//	inline-allocation   an inline allocation that writes no header
//	clobbered-register  the code read a register that the call before it may have
//	                    changed, so what the oracle knows about that call is wrong;
//	                    ExitStub names the call. Only a general-purpose register is
//	                    noticed: an FP register just holds poison
//	return-state        a return with another stack pointer or return address than
//	                    the one at entry
//	code                an instruction that is not on any path from the entry, that
//	                    nobody can decode, or that Unicorn does not execute, whose
//	                    message ExitStub has then; or the end of the function,
//	                    reached without a return or a jump
//
// A Fault means that no program would have made these inputs. Besides an access
// through something that is no pointer it is a jump behind the end of a jump table
// (reason indirect-jump) and an array of an impossible length (allocation-size).
package machine

import (
	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/mem"
)

const (
	// StackBase and StackTop bound the Dart stack.
	StackBase uint64 = 0x2_4000_0000
	StackTop         = StackBase + stackSize

	// StackSlots is the number of incoming stack arguments that have a location of
	// their own: argument slot i is mem.Loc{Kind: mem.StackSlot, N: i}, counted
	// from the lowest address.
	StackSlots = 16

	// SecondResult is what to add to a call's number to get the location of its
	// second result, Event.Result2.
	SecondResult = 1 << 20

	// FPResult is the same for Event.ResultFP. That location has no seeded word: only
	// mem.Memory.SetValue puts one there.
	FPResult = 1 << 21

	// CallSteps is what a call counts, see Trace.Steps.
	CallSteps = 50

	stackSize  = 1 << 16
	frameBytes = 1 << 13 // of the caller, above the stack pointer at entry
)

// Reasons of Unmodelled that a replay gives too, and that make the verdict unmodelled then.
const (
	Handlers = "handlers"
	Suspend  = "suspend"
)

const poison = 0xdead

// IsPoison reports whether a register holds what a run puts into those that a call may have
// changed: a word that is no address and no small number.
func IsPoison(w uint64) bool { return w>>48 == poison }

// StackArguments is the address of incoming stack argument 0: where the stack
// pointer is at entry, behind the return address on x86-64.
func StackArguments(arch binfmt.Arch) uint64 {
	if arch == binfmt.ArchX86_64 {
		return StackTop - frameBytes + 8
	}
	return StackTop - frameBytes
}

// EventKind is the sort of thing the code did.
type EventKind uint8

const (
	Call EventKind = iota
	Store
	Alloc
)

// Target is what a call leads to.
type Target struct {
	// VA is the start of the callee's code, whichever of its entries is called
	// (R20); 0 for a call through the dispatch table or of a closure.
	VA       uint64
	Indirect bool // the address came out of a register or memory
	// Slot is the selector offset of a call through the dispatch table, what
	// facts.Image.DispatchTargets takes, which can be negative; for another
	// indirect call the entry of the object pool that its address was loaded from;
	// and -1 otherwise.
	Slot int64
	Stub string // facts.Stub.Name, "" for a Dart function
	// Closure marks the call of a closure object, whose callee nobody knows: VA is
	// 0, Slot -1 and Stub "". All its arguments are in Event.Stack, last one first;
	// the closure is the first argument, with only a type argument vector behind it.
	// Regs[0] is the closure too, before 2.14.0 its Function. The register of the
	// arguments descriptor (sdk.ARM64ArgsDesc, sdk.X86ArgsDesc) holds the address of
	// one that facts.Image.ObjectAt knows.
	Closure bool
}

// Event is one thing the code did, in order.
//
// A Call has Target, Regs, FP and Stack as they are at the call: Regs by register
// number (X0 to X30, or RAX to R15 as X86RegName counts), FP the low 64 bits, and
// Stack the words from the last outgoing argument up. Bit n of Passed is set if the
// code has put word n of Stack there as an argument: it has written it last through the
// stack pointer, and not through the frame pointer like its own slots (SDK @3.13.0
// runtime/vm/compiler/backend/il_arm64.cc:438-481, or by a push), below the frame; or it
// jumps and leaves its own arguments to the callee. Result, ResultFP and Result2 are what
// X0, D0 and X1 (RAX, XMM0 and RDX) hold afterwards; the n-th Call takes them from
// mem.Loc{Kind: mem.CallResult, N: n} and N: n+SecondResult. A type test
// (StubModel.Effect TypeTest) is a Call that changes no memory.
//
// A Store has the byte address Addr, Width, Value and FPValue. Stores that no
// source statement stands for are left out: to the stack, the allocation area's
// bounds in the Thread, into a box, and what a stub would have written into an
// object that the code allocates itself: the header, the first store to a field if
// it is null, and the first type arguments and length of an array and size of a
// context. The type arguments of any other object are a Store.
//
// An Alloc has the tagged address of the new object in Addr and Result, its class
// in AllocClass, and in AllocLen the number of elements of an array, a typed list
// or a context, -1 for any other object. Boxes (_Mint, _Double) are no Alloc (R2):
// a pointer to one is a value, whose class and payload are in memory.
type Event struct {
	Kind       EventKind
	PC         uint64
	Epoch      int // the memory epoch before the event
	Target     Target
	Regs       [32]uint64
	FP         [16]uint64
	Stack      [16]uint64
	Passed     uint16
	Result     uint64
	ResultFP   uint64
	Result2    uint64
	Addr       uint64
	Width      int
	Value      uint64
	FPValue    bool
	AllocClass int32
	AllocLen   int64
}

// ExitKind is how a run ended.
type ExitKind uint8

const (
	Returned   ExitKind = iota
	Threw               // through the stub or runtime entry ExitStub, "" behind a call that does not return
	Steps               // out of steps
	Fault               // an access to memory that does not exist, see BadBase
	Unmodelled          // see Reason
)

func (k ExitKind) String() string {
	return [...]string{"returned", "threw", "steps", "fault", "unmodelled"}[k]
}

// Trace is what one run did.
type Trace struct {
	Events   []Event
	Exit     ExitKind
	ExitStub string
	// X0, X1 and D0 (RAX, RDX and XMM0) at the end. For a throwing stub they are
	// its operands where those registers hold them.
	X0, X1, D0   uint64
	Reason       string // of Unmodelled, and of a Fault that is no bad access
	Loads        []mem.Access
	Blocks       map[uint64]bool // starts of the executed blocks, as Blocks counts them
	Instructions int
	// Steps is what has counted towards the limit of the run: the instructions, and
	// CallSteps more for each call, behind which half of the memory is new.
	Steps   int
	BadBase *BadBase // of Fault
	// Sources are the words that the run has got from outside of the function and has
	// used, as far as they fit an Operand's From. Decisions are what it has decided, in
	// order. They are for the search for inputs, except that every Outcome is one that
	// the run has had.
	Sources   []Source
	Decisions []Decision
	// Elements are the ways in which the code has gone to elements of latent objects, by
	// tagged address: only of a list, a string or typed data does code compute the address
	// with an index.
	Elements map[uint64][]Elements
}

// Elements is how the elements of an object lie in it: Start is the distance of the first one
// from the start of the object, which the compiler adds as a constant of the class of the list
// (SDK @3.13.0 runtime/vm/compiler/assembler/assembler_arm64.cc:2210-2252, HeapDataOffset).
// Loaded tells loads from stores, and Signed says that the load has extended the sign.
type Elements struct {
	Start              int64
	Width              int
	FP, Loaded, Signed bool
}

// BadBase says which pointer a faulting access went through.
type BadBase struct {
	PC, Addr, Base uint64
	// From is the location that Base came from, if the code has only moved the word or
	// added to it, and the word is no pointer. Otherwise it is every location read so far
	// that holds Base, or its compressed form. A slot of memory is as wide as the load that
	// read it. It is empty when no
	// location explains the value, and when the Fault has a reason.
	From []mem.Loc
	// After is the last decision in front of the access.
	After Outcome
}

// Input is one vector. A register or stack slot that is not given holds
// mem.Memory.Value of its location. The registers that the VM reserves (stack and
// frame pointer, THR, PP, null, the heap base, the dispatch table) have their
// values whatever is given.
type Input struct {
	Regs  map[int]uint64
	FP    map[int]uint64
	Stack []uint64 // incoming stack arguments from the lowest address up
	// StackLimitHit makes every stack overflow check call the runtime.
	StackLimitHit bool
	// InlineAlloc leaves room in the allocation area, so that the code's own
	// allocation succeeds. Without it, it calls the stub.
	InlineAlloc bool
	// Seed picks what no location stands for: poison, FP results of calls that nobody
	// has set, and whether the write barrier is armed (odd).
	Seed uint64
}
