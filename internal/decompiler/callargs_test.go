package decompiler

import "testing"

// Call arguments under the Dart register calling convention (>= 3.4.3) are
// the callee's: Function::MaxNumberOfParametersInRegisters of its fixed
// parameters in registers, the rest on the stack (callArgs). Real encodings.

func callerWithStackArg() []uint32 {
	return []uint32{
		0xD28000A1, // mov x1, #5
		0xD28000C3, // mov x3, #6
		0xF90001E2, // str x2, [x15]      the one stack argument
		0x94000040, // bl callee (0x110c)
		0xD65F03C0, // ret
	}
}

// F-004: a stack-only callee (closure, generic, dispatcher, ...) takes no
// register argument; a register-convention caller's x1..x7 were prepended to
// its stack arguments (`_interpolate(null, t1, local_m16, t1)`).
func TestStackOnlyCalleeTakesOnlyStackArgs(t *testing.T) {
	facts := binaryFacts{
		symbols:    map[uint64]string{0x110C: "_StringBase._interpolate"},
		callees:    map[uint64]CalleeInfo{0x110C: {MustUseStackCC: true}},
		registerCC: true,
	}
	// x2 is the caller's own parameter (it reads it before writing it).
	got := emitA64With(t, "3.9.2", 0x1000, facts, callerWithStackArg()...)
	wantIn(t, "stack-only callee", got, "_StringBase._interpolate(arg0)")
}

// A register-convention callee whose single fixed parameter was forced onto
// the stack (unboxing metadata the snapshot does not carry): one stack
// argument and F = 1 can only be that.
func TestForcedStackCalleeTakesOnlyStackArgs(t *testing.T) {
	facts := binaryFacts{
		symbols:    map[uint64]string{0x110C: "f1"},
		callees:    map[uint64]CalleeInfo{0x110C: {FixedParams: 1}},
		registerCC: true,
	}
	got := emitA64With(t, "3.9.2", 0x1000, facts, callerWithStackArg()...)
	wantIn(t, "forced stack", got, "f1(arg0)")
}

// A callee with an unknown signature: the stack arguments are arguments and
// no register is proven to be one.
func TestUnknownCalleeWithStackArgsTakesOnlyThem(t *testing.T) {
	got := emitA64With(t, "3.9.2", 0x1000, binaryFacts{symbols: map[uint64]string{0x110C: "g"}, registerCC: true}, callerWithStackArg()...)
	wantIn(t, "unknown callee", got, "g(arg0)")
}

// A stub (no Function owner: VM, isolate or allocation stub) takes no Dart
// argument; `Throw(exception, phi_b2_x2, phi_b2_x3)` listed its ABI registers.
func TestStubCalleeTakesNoRegisterArgs(t *testing.T) {
	facts := binaryFacts{
		symbols:    map[uint64]string{0x110C: "Throw"},
		callees:    map[uint64]CalleeInfo{0x110C: {Stub: true}},
		registerCC: true,
	}
	got := emitA64With(t, "3.9.2", 0x1000, facts,
		0xD28000A1, // mov x1, #5
		0xD28000C2, // mov x2, #6
		0xD28000E3, // mov x3, #7
		0x94000040, // bl Throw (0x110c)
		0xD65F03C0, // ret
	)
	wantIn(t, "stub callee", got, "Throw()")
}

// Two fixed parameters in registers: x3 holds a leftover, not an argument.
func TestRegisterCalleeTakesItsFixedParams(t *testing.T) {
	facts := binaryFacts{
		symbols: map[uint64]string{0x110C: "f2"},
		callees: map[uint64]CalleeInfo{0x110C: {FixedParams: 2}},
	}
	got := emitA64With(t, "3.9.2", 0x1000, facts,
		0xD28000A1, // mov x1, #5
		0xD28000C2, // mov x2, #6
		0xD28000E3, // mov x3, #7
		0x94000040, // bl f2
		0xD65F03C0, // ret
	)
	wantIn(t, "register callee", got, "f2(5, 6)")
}

// F-016: an argument the function never wrote -- here the register's entry
// value -- is still the callee's argument when the callee takes it; it was
// dropped by text match (`int.parse(input)` -> `int.parse()`).
func TestUnwrittenArgumentOfKnownCalleeIsKept(t *testing.T) {
	facts := binaryFacts{
		symbols: map[uint64]string{0x1100: "int.parse"},
		callees: map[uint64]CalleeInfo{0x1100: {FixedParams: 1, OptionalParams: 1}},
	}
	got := emitA64With(t, "3.9.2", 0x1000, facts,
		0x94000040, // bl int.parse
		0xD65F03C0, // ret
	)
	wantIn(t, "forwarded argument", got, "int.parse(x1)")
}
