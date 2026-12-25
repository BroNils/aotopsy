package machine

import (
	"slices"
	"strings"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
)

// Effect is what a stub does as far as the oracle is concerned.
type Effect uint8

const (
	Omitted   Effect = iota // bookkeeping of the VM; a Result register receives null
	Allocates               // a new object in Result
	Box                     // a new _Mint or _Double in Result, whose value the caller stores
	Throws                  // does not return
	TypeTest                // a pure test: passes, or puts a bool from the seed into Result
	Compares                // sets the equality flag when its two stack operands are identical
	Opaque                  // may run any Dart code, like a call to a function
)

// StubModel is what the SDK's sources say about one stub.
type StubModel struct {
	Effect Effect
	// Clobbers are the general-purpose registers the caller must not expect to
	// keep. ClobbersFP says the same about all FP registers.
	Clobbers   []int
	ClobbersFP bool
	Args       []int // the registers of the operands; their order is at each model
	Result     int   // sdk.AbsentRegister when there is none
	// Implicit marks a check that the emitter leaves out by design (R21).
	Implicit bool
	Cite     string
}

// x64TMP is TMP, R11 (SDK @3.13.0 runtime/vm/constants_x64.h:120).
const x64TMP = 11

// Model is the model of a stub, by the name facts gives it or, for a runtime entry
// that is called through CallToRuntime, by the entry's name. ok is false for a stub
// without a model.
//
// The bodies of the generators and the register lists in constants_{arm64,x64}.h
// were compared over all versions from 2.10.0 to 3.14.0; a citation names the
// versions where they were read, and a version test below stands where they differ.
// What the registers hold afterwards is what the caller's compiler relies on:
//
//   - a shared slow-path stub saves every allocatable register (SDK @3.13.0
//     runtime/vm/compiler/stub_code_compiler_arm64.cc:287-312, _x64.cc:266-301);
//   - an instruction whose LocationSummary is kCall loses all of them, whatever the
//     stub's fast path leaves alone, because its slow path runs C++ code (SDK
//     @3.13.0 runtime/vm/compiler/backend/linearscan.cc:1644-1656).
func Model(version string, arch binfmt.Arch, stub string) (m StubModel, ok bool) {
	all, supported := callClobbers(version, arch)
	if !supported {
		return StubModel{}, false
	}
	isARM64 := arch == binfmt.ArchARM64
	regs := func(arm64, x64 []int) []int {
		if isARM64 {
			return arm64
		}
		return x64
	}
	scratch := regs([]int{sdk.ARM64TMP, sdk.ARM64TMP2}, []int{x64TMP})
	atLeast := func(v string) bool { return snapshot.VersionAtLeast(version, v) }
	// call is a stub that an instruction with a kCall summary calls. The result of
	// every such stub is in R0 or RAX.
	call := func(e Effect, args []int, cite string) (StubModel, bool) {
		return StubModel{Effect: e, Clobbers: all, ClobbersFP: true, Args: args, Result: 0, Cite: cite}, true
	}
	throws := func(implicit bool, args []int, cite string) (StubModel, bool) {
		return StubModel{Effect: Throws, Args: args, Result: sdk.AbsentRegister, Implicit: implicit, Cite: cite}, true
	}

	switch {
	case strings.HasPrefix(stub, "new "):
		// Args: the type arguments, of a generic class. Every field becomes null.
		return call(Allocates, regs([]int{1}, []int{2}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:2204-2427, backend/il_arm64.cc:6282-6299; @2.10.0 stub_code_compiler_arm64.cc:2088, 2232")
	case strings.HasPrefix(stub, "assert type is "):
		stub = "DefaultTypeTest" // all type testing stubs have one calling convention
	case slices.Contains(typedDataStubs, stub) && atLeast("2.12.0"):
		// Args: the length as a Smi. The elements are zero.
		return call(Allocates, regs([]int{4}, []int{0}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:3815-3930, backend/il.cc:998-1015; @2.12.0 stub_code_compiler_x64.cc:3505, constants_x64.h:273-276")
	}

	switch stub {
	case "WriteBarrier", "WriteBarrierWrappers":
		return StubModel{
			Effect: Omitted, Clobbers: scratch, Result: sdk.AbsentRegister,
			Cite: "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:1997-2198, _x64.cc:2001-2172",
		}, true
	case "ArrayWriteBarrier":
		// Card marking uses up the slot register, kWriteBarrierSlotReg.
		return StubModel{
			Effect: Omitted, Clobbers: append(scratch, regs([]int{25}, []int{13})...), Result: sdk.AbsentRegister,
			Cite: "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:2164-2202, constants_arm64.h:165-167, constants_x64.h:139-141",
		}, true
	case "AllocateMint", "AllocateDouble":
		// BoxAllocationSlowPath saves its live registers around the call.
		return call(Box, nil, "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:1763-1786, backend/il.cc:6380-6404; @2.14.0 stub_code_list.h:32-33")
	case "AllocateArray":
		// Args: the type arguments, the length as a Smi. The elements are null.
		return call(Allocates, regs([]int{1, 2}, []int{3, 10}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:1271-1438, constants_x64.h:328-332, backend/il_arm64.cc:2648-2653; @2.10.0 stub_code_compiler_arm64.cc:1187, _x64.cc:1118")
	case "AllocateContext":
		// Args: the number of variables, not tagged. Parent and variables are null.
		return call(Allocates, regs([]int{1}, []int{10}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:1772-1919, backend/il_arm64.cc:2826-2831; @2.10.0 stub_code_compiler_x64.cc:1609-1689")
	case "CloneContext":
		// Args: the context to copy.
		return call(Allocates, regs([]int{5}, []int{9}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:1921-1995, backend/il_arm64.cc:2847-2852; @2.10.0 stub_code_compiler_x64.cc:1752-1810")
	case "AllocateGrowableArray":
		// Args: the type arguments, as for "new C". The caller fills in the rest.
		return call(Allocates, regs([]int{1}, []int{2}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:1362-1394; @2.17.6 stub_code_compiler.cc:905")
	case "AllocateClosure", "AllocateClosureTA", "AllocateClosure1":
		// Args: the function, the context, and the instantiator type arguments
		// (AllocateClosureTA, there from 3.4.3 on) or the length and flags (from 3.13).
		// AllocateClosure stores null in their place. The other variants store the empty
		// type arguments vector, whose address facts does not know.
		switch {
		case atLeast("3.13.0"):
			return call(Allocates, regs([]int{1, 3, 2}, []int{3, 1, 2}),
				"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:1243-1348, constants_arm64.h:341-347, constants_x64.h:307-313, backend/il.cc:959-975")
		case atLeast("2.14.0"):
			args := regs([]int{1, 2, 3}, []int{3, 2, 1})
			if stub == "AllocateClosure" {
				args = args[:2]
			}
			return call(Allocates, args,
				"SDK @3.12.2 runtime/vm/compiler/stub_code_compiler.cc:1246-1362, constants_arm64.h:341-347, constants_x64.h:307-313; @3.4.3 stub_code_compiler.cc:1191-1321; @3.1.0 stub_code_compiler.cc:1177-1258; @2.14.0 stub_code_compiler.cc:767,constants_arm64.h:298-303, constants_x64.h:270-275")
		}
	case "Throw":
		// Args: the exception.
		return throws(false, []int{0}, "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:306-312; @2.10.0 stub_code_compiler.cc:144")
	case "ReThrow":
		// Args: the exception, the stack trace.
		return throws(false, regs([]int{0, 1}, []int{0, 3}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:314-322, constants_arm64.h:322-325, constants_x64.h:288-291; @2.10.0 stub_code_compiler.cc:152")
	case "InitStaticField", "InitLateStaticField", "InitLateFinalStaticField":
		// Args: the Field. The initializer is Dart code. The caller is kCall or
		// saves its registers in a slow path.
		field := 0
		if atLeast("2.16.0") {
			field = 2 // R2 or RDX, both number 2
		}
		return call(Opaque, []int{field},
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:42-198, backend/il.cc:4559-4574; @2.10.0 stub_code_compiler.cc:39, constants_arm64.h:182-185; @2.16.0 constants_arm64.h:253-256")
	case "InitInstanceField", "InitLateInstanceField", "InitLateFinalInstanceField":
		// Args: the instance, the Field.
		return call(Opaque, regs([]int{1, 2}, []int{3, 2}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:200-304, backend/il.cc:4680-4702; @2.10.0 stub_code_compiler.cc:50-141, constants_arm64.h:188-192, constants_x64.h:169-173")
	case "SwitchableCallMiss", "MegamorphicCall":
		// Args: the receiver, the UnlinkedCall or MegamorphicCache. Finds the
		// method and jumps to it with the caller's arguments, so the caller sees an
		// ordinary call.
		return call(Opaque, regs([]int{0, 5}, []int{2, 3}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:3571-3657, 3733-3755, backend/flow_graph_compiler_arm64.cc:533-576; @2.10.0 stub_code_compiler_arm64.cc:3737, 3905, _x64.cc:3675, 3826")
	case "InstanceOf":
		// Args: the instance, the type, the instantiator's and the function's type
		// arguments, the cache. The runtime answers.
		return call(TypeTest, regs([]int{0, 8, 2, 1, 3}, []int{0, 3, 2, 1, 9}),
			"SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:732-746, backend/il_arm64.cc:2624-2646; @2.10.0 stub_code_compiler.cc:169, constants_arm64.h:155-170")
	case "DefaultTypeTest", "DefaultNullableTypeTest", "TopTypeTypeTest", "TypeParameterTypeTest", "NullableTypeParameterTypeTest",
		"SlowTypeTest", "LazySpecializeTypeTest", "LazySpecializeNullableTypeTest":
		// Args: the instance, the type, the instantiator's and the function's type
		// arguments. They are all that survives: AssertAssignableInstr reserves
		// every other register.
		args := regs([]int{0, 8, 2, 1}, []int{0, 3, 2, 1})
		return StubModel{
			Effect: TypeTest, ClobbersFP: true, Result: sdk.AbsentRegister, Args: args,
			Clobbers: slices.DeleteFunc(all, func(r int) bool { return slices.Contains(args, r) }),
			Cite:     "SDK @3.13.0 runtime/vm/constants_arm64.h:237-261, constants_x64.h:203-228, backend/il_arm64.cc:845-925; @2.10.0 backend/il_arm64.cc:656-719",
		}, true
	case "Subtype1TestCache", "Subtype2TestCache", "Subtype3TestCache", "Subtype4TestCache", "Subtype5TestCache", "Subtype6TestCache", "Subtype7TestCache":
		// Args as for InstanceOf. A cache is empty at first, so a lookup misses and
		// the answer comes from InstanceOf. In 2.10.0 the result is in R1 on ARM64.
		clobbers := regs([]int{3, 4, 5, 6, 9, 10, sdk.ARM64CodeReg}, []int{6, 7, 9, 10, sdk.X86CodeReg, 13})
		found := regs([]int{7}, []int{8})[0]
		switch {
		case isARM64 && atLeast("3.1.0"):
			clobbers = append(clobbers, 11, 12, 13)
		case isARM64 && !atLeast("2.12.0"):
			clobbers, found = append(clobbers, 7), 1
		}
		return StubModel{
			Effect: Omitted, Clobbers: append(clobbers, scratch...), Result: found,
			Args: regs([]int{0, 8, 2, 1, 3}, []int{0, 3, 2, 1, 9}),
			Cite: "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:3286-3327, _x64.cc:3224-3302, constants_arm64.h:218-256, constants_x64.h:192-223; @2.12.0 constants_arm64.h:185-230, constants_x64.h:172-200; @2.10.0 stub_code_compiler_arm64.cc:3123, _x64.cc:3072, backend/flow_graph_compiler_arm64.cc:220-259, _x64.cc:229-267",
		}, true
	case "OptimizedIdenticalWithNumberCheck":
		// The operands are the two words on the stack: equal references, or boxes
		// of one class with equal bits. StrictCompareInstr is kCall.
		return StubModel{
			Effect: Compares, Clobbers: all, ClobbersFP: true, Result: sdk.AbsentRegister,
			Cite: "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:3486-3576, _x64.cc:3452-3531, backend/flow_graph_compiler_arm64.cc:636-693, backend/il_arm64.cc:6175-6186; @2.10.0 stub_code_compiler_arm64.cc:3647",
		}, true
	case "IntegerDivisionByZeroException":
		return throws(true, nil, "SDK @3.13.0 runtime/vm/runtime_entry.cc:483-486")
	case "ArgumentErrorUnboxedInt64":
		// A negative shift count, which the Dart operators reject too.
		return throws(false, nil, "SDK @3.13.0 runtime/vm/runtime_entry.cc:457-462")
	}

	name, variant, shared := strings.Cut(stub, "SharedWith")
	if !shared {
		return StubModel{}, false
	}
	clobbersFP := variant == "outFPURegs" // the caller has no live FP register
	switch name {
	case "StackOverflow":
		return StubModel{
			Effect: Omitted, Clobbers: scratch, ClobbersFP: clobbersFP, Result: sdk.AbsentRegister,
			Cite: "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:1689-1701; @2.10.0 stub_code_compiler_arm64.cc:656, _x64.cc:602",
		}, true
	case "AllocateMint":
		// AllocateMintABI::kTempReg is what the fast path changes.
		return StubModel{
			Effect: Box, Clobbers: append(scratch, regs([]int{1}, []int{3})...), ClobbersFP: clobbersFP, Result: 0,
			Cite: "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler_arm64.cc:1440-1477, constants_arm64.h:350-353, constants_x64.h:316-319; @2.10.0 stub_code_compiler_arm64.cc:1348, constants_arm64.h:224-227",
		}, true
	case "RangeError", "NullError", "NullArgError", "NullCastError", "LateInitializationError", "WriteError":
		return throws(true, nil, "SDK @3.13.0 runtime/vm/compiler/stub_code_compiler.cc:1622-1717, stub_code_compiler_arm64.cc:591-665; @2.10.0 stub_code_compiler_arm64.cc:551-650")
	}
	return StubModel{}, false
}

// callClobbers are the registers an ordinary Dart call may change (R11): the ones
// the register allocator hands out, and the assembler's scratch registers.
func callClobbers(version string, arch binfmt.Arch) ([]int, bool) {
	isARM64 := arch == binfmt.ArchARM64
	if !isARM64 && arch != binfmt.ArchX86_64 {
		return nil, false
	}
	regs, ok := sdk.DartCallClobberedGPRs(version, isARM64)
	if !ok {
		return nil, false
	}
	if isARM64 {
		return append(regs, sdk.ARM64TMP, sdk.ARM64TMP2), true
	}
	return append(regs, x64TMP), true
}

// typedDataStubs are the allocation stubs of CLASS_LIST_TYPED_DATA, in the order of
// the class ids (SDK @2.10.0 runtime/vm/class_id.h:107-121, @3.13.0 :138-152).
var typedDataStubs = []string{
	"AllocateInt8Array", "AllocateUint8Array", "AllocateUint8ClampedArray", "AllocateInt16Array", "AllocateUint16Array",
	"AllocateInt32Array", "AllocateUint32Array", "AllocateInt64Array", "AllocateUint64Array", "AllocateFloat32Array",
	"AllocateFloat64Array", "AllocateFloat32x4Array", "AllocateInt32x4Array", "AllocateFloat64x2Array",
}
