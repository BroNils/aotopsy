package decompiler

import (
	"fmt"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
	"aotopsy/internal/strutil"
)

// namedIndirectTarget maps well-known ABI registers to a readable alias,
// mirroring flutterdec's named_indirect_target (dispatchTarget for the
// link/return-address register a Dart dispatch-table call often reuses,
// cachedTarget for a second common slot, else a numbered generic name).
func namedIndirectTarget(reg string, fir *FuncIR) string {
	reg = strings.ToLower(reg)
	switch reg {
	case fir.LinkReg:
		return "dispatchTarget"
	case fir.ArgRegAt(2):
		return "cachedTarget"
	}
	return "indirectTarget_" + strutil.SanitizeDartIdent(reg)
}

// ArgRegAt returns the i'th calling-convention argument register name,
// or "" if out of range.
func (f *FuncIR) ArgRegAt(i int) string {
	if i < 0 || i >= len(f.ArgRegs) {
		return ""
	}
	return f.ArgRegs[i]
}

// callArgs binds the arguments of a call: the ones its callee receives in
// registers, followed by the stack ones (already in source order).
//
// The Dart register calling convention (>= 3.4.3, dart_calling_conventions.cc
// ComputeCallingConvention) passes the first MaxNumberOfParametersInRegisters
// arguments in DartCallingConvention::kCpuRegistersForArgs and the rest on the
// stack, and that number is a property of the CALLEE: num_fixed_parameters,
// or 0 for closures, generics, dispatchers and the other stack-only kinds
// (Function::MaxNumberOfParametersInRegisters, object.cc). Keeping every
// register in front of the stack arguments (as this did) prepended register
// junk to every call into a stack-only callee: `_interpolate(null, t1,
// local_m16, t1)` for `_interpolate(t1)` (F-004).
func (e *emitter) callArgs(calleeVA uint64, stub bool, stack []string) []string {
	regs := e.fir.CallArgRegs
	if len(regs) == 0 {
		return stack // < 3.4.3: every argument is on the stack
	}
	if k, known := e.registerParamCount(calleeVA, len(stack)); known {
		return append(e.callRegValues(k), stack...)
	}
	if len(stack) > 0 || stub {
		// The callee is unknown: its stack arguments are arguments, and nothing
		// proves any register is. A stub's registers are its own ABI
		// (allocation, write barrier, runtime entry), not Dart arguments.
		return stack
	}
	out := e.callRegValues(len(regs))
	// An indirect call is a switchable/dynamic call, and those pass their
	// arguments on the STACK. The register at the index returned by
	// sdk.ICDataArgRegIndex holds the UnlinkedCall/MegamorphicCache the call
	// sequence just loaded, so it is provably not an argument -- and arguments
	// being positional, nothing above it is either.
	if calleeVA == 0 {
		if idx, ok := sdk.ICDataArgRegIndex(e.fir.DartVersion, e.fir.LinkReg != ""); ok && len(out) > idx {
			out = out[:idx]
		}
	}
	// A trailing register this function never wrote -- still its own name, or
	// still the parameter it held on entry -- was given nothing for this call.
	// That is decided from the lift state: matching the text `arg<i>`, as this
	// did, also dropped a parameter the function moved into the register to
	// forward it (`int.parse(input)` -> `int.parse()`, F-016). A known callee
	// never reaches here; its count is exact.
	for len(out) > 0 {
		i := len(out) - 1
		if out[i] != regs[i] && out[i] != e.entryParams[canonReg(regs[i])] {
			break
		}
		out = out[:i]
	}
	return out
}

// callRegValues returns the current values of the first n call-argument
// registers.
func (e *emitter) callRegValues(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n && i < len(e.fir.CallArgRegs); i++ {
		out = append(out, e.state.lookupReg(e.fir.CallArgRegs[i]))
	}
	return out
}

// registerParamCount returns how many arguments the direct callee at calleeVA
// receives in registers, given the n stack arguments the call site wrote.
//
// A callee that may use the register convention takes min(F, registers) of
// its F fixed parameters in registers and the rest of them, plus the optional
// parameters passed, on the stack: n in [F - k, F - k + optionals]. Unboxing
// metadata the full AOT snapshot does not carry can still force it onto the
// stack entirely: n in [F, F + optionals]. The observed n decides; when it
// fits neither, the callee is treated as unknown.
func (e *emitter) registerParamCount(calleeVA uint64, n int) (int, bool) {
	if calleeVA == 0 || e.fir.CalleeAt == nil {
		return 0, false
	}
	ci, ok := e.fir.CalleeAt(calleeVA)
	if !ok || ci.ParamsUnknown {
		return 0, false
	}
	if ci.MustUseStackCC || ci.Stub {
		return 0, true
	}
	k := min(ci.FixedParams, len(e.fir.CallArgRegs))
	overflow := ci.FixedParams - k
	switch {
	case n >= overflow && n <= overflow+ci.OptionalParams:
		return k, true
	case n >= ci.FixedParams && n <= ci.FixedParams+ci.OptionalParams:
		return 0, true
	}
	return 0, false
}

// sniffSelectorHint looks for a quoted string literal among the given
// expressions and returns its content as a candidate Dart selector name
// -- a best-effort stand-in for flutterdec's much richer
// selector_context_expr/selector_hint_from_expr pool-object traversal,
// which aotopsy does not have live-memory access to reconstruct here
// (this operates on static pool-string values only).
func sniffSelectorHint(exprs []string) string {
	for _, ex := range exprs {
		if len(ex) >= 2 && strings.HasPrefix(ex, `"`) && strings.HasSuffix(ex, `"`) {
			return ex[1 : len(ex)-1]
		}
	}
	return ""
}

// emitCall resolves and emits one call instruction, matching
// flutterdec's emit_call resolution-priority chain: direct-VA symbol
// name decoding, else indirect-target naming + selector/intent fallback
// chain, else a generic dynamicCall(...).
func (e *emitter) emitCall(ins Instr, indent int) {
	e.stats.TotalCalls++
	e.callIdx++
	tmpName := fmt.Sprintf("t%d", e.callIdx)
	// Even though CALL/BL itself need not modify flags, arbitrary callee code may.
	// Never let a comparison from before a call feed a branch after it.
	e.state.clearCmp()

	if entry, argc, ok := runtimeEntryCall(e.fir, e.state, ins); ok {
		if args, ok := e.takeRuntimeArgs(argc); ok {
			e.emitRuntimeCall(tmpName, entry, args, indent)
			return
		}
	}

	// Resolve the target first: the callee's identity is what bounds the
	// argument list.
	calleeVA, isDirect := parseHexVA(ins.Target)
	if !isDirect {
		calleeVA = 0
	}
	// Stack-passed arguments (MoveArgument model, >= 3.0.5): the slots written
	// since the previous call. The callee's name bounds what may be bound.
	calleeName := ""
	if isDirect && e.symbols != nil {
		if sym, ok := e.symbols(calleeVA); ok {
			calleeName = cleanCalleeName(sym)
		}
	}
	// A stub is not a Dart call; its registers are the stub's own ABI.
	stub := e.isStubCall(ins)
	stackArgs := e.takeOutgoingStackArgs(calleeName)
	args := e.callArgs(calleeVA, stub, stackArgs)
	boundArgs := stackArgs // stack/pushed arguments bound to this call (switchable.go)
	if pushed := e.takePushedArgs(calleeName); len(pushed) > 0 {
		// <= 2.19.0: every argument is pushed.
		args = pushed
		boundArgs = pushed
	}
	selectorHint := sniffSelectorHint(args)
	argsText := strings.Join(args, ", ")

	// Check bool-returning and SubtypeTestCache calls before clobbering state.
	isSTC := isSubtypeTestCacheCall(e.fir, e.state, ins)
	returnsBool := isBoolReturningCall(e.fir, ins)

	// A call overwrites the return register with a result of unknown class;
	// drop any stale tracked type. emitDirectCall re-establishes it only when the
	// callee is an allocation stub (`new <Class>`).
	e.state.clearRegClass(e.fir.ReturnReg)

	var bound bool
	if ins.IsDispatchCall {
		// A DispatchTable call dispatches on `selector_offset + receiver cid`.
		// The cid is a runtime value, so there is no single callee to name --
		// but the selector offset is right there in the instruction, it is
		// stable, and two sites sharing one call the same selector. Saying
		// that beats `dynamicCall(indirectTarget__rax_8_rcx_0x200a8_, ...)`,
		// which named the addressing mode.
		if ins.DispatchSelector == dispatchSelectorUnknown {
			e.emit(indent, "final %s = dispatchCall([%s]);", tmpName, argsText)
		} else {
			e.emit(indent, "final %s = dispatchCall(selector: %d, [%s]);",
				tmpName, ins.DispatchSelector, argsText)
		}
		e.stats.IndirectCalls++
		bound = true
	} else if text, ok := e.switchableCallExpr(boundArgs); !isDirect && ok {
		e.stats.IndirectCalls++
		e.stats.SemanticIndirectCalls++
		e.emit(indent, "final %s = %s;", tmpName, text)
		bound = true
	} else if isDirect {
		bound = e.emitDirectCall(tmpName, calleeVA, argsText, selectorHint, indent)
	} else {
		bound = e.emitIndirectCall(tmpName, ins.Target, argsText, selectorHint, indent)
	}
	// Calls clobber volatile registers; drop register bool and VM-object proofs
	// before re-establishing the callee's own return / SubtypeTestCache result.
	e.state.clearVolatileBoolRegs()
	e.state.clearVolatileVMObjs()
	// The call clobbers the return register. If it bound a result temp, the
	// return register now holds that temp's value, so make reads of it render as
	// the temp (this is the single largest source of raw-register leakage: every
	// call result used afterwards was rendering as the bare return register).
	// Otherwise the register holds an untracked/void result -- drop any stale
	// value so it is not read as a prior expression.
	switch {
	case bound && e.callReturnsPair:
		e.bindPairResult(tmpName)
	case bound:
		e.bindReturnReg(tmpName)
	default:
		e.clobberReturnReg()
	}
	if returnsBool && !e.callReturnsPair {
		e.state.setBoolReg(e.fir.ReturnReg)
	}
	if allocKind := callAllocVMObj(ins, e.symbols); allocKind != vmObjNone && !e.callReturnsPair {
		e.state.setVMObj(e.fir.ReturnReg, allocKind)
	}
	if isSTC {
		// Consume the SubtypeTestCache marker so a later unrelated indirect
		// call cannot re-trigger isSubtypeTestCacheCall, and clobber any stale
		// expression in SubtypeTestCacheResultReg before marking it bool.
		delete(e.state.Regs, canonReg(e.fir.SubtypeTestCacheReg))
		if e.fir.SubtypeTestCacheResultReg != "" {
			e.state.clobberReg(e.fir.SubtypeTestCacheResultReg)
			e.state.setBoolReg(e.fir.SubtypeTestCacheResultReg)
		}
	}
	// A Dart call leaves nothing in the second return register unless it
	// returned a record there; the value from before the call is gone. Left in
	// place, it read as the record's second field: `"$t3 $arg0"` for
	// `'${p.$1} ${p.$2}'` (F-034). Only a call known to enter Dart code says
	// so: a stub may preserve the register (pairreturn.go).
	if knownDartCall(e.fir, ins) && e.fir.SecondReturnReg != "" && !(bound && e.callReturnsPair) {
		e.state.clobberReg(e.fir.SecondReturnReg)
	}
}

// takeRuntimeArgs returns the top argc pushed values, the arguments of a
// runtime call in source order, and removes their push statements.
func (e *emitter) takeRuntimeArgs(argc int) ([]string, bool) {
	pushed := e.state.Pushed
	if argc > len(pushed) {
		return nil, false
	}
	top := pushed[len(pushed)-argc:]
	args := make([]string, argc)
	for i, p := range top {
		if p.opaque || p.bytes != 8 {
			return nil, false
		}
		args[i] = p.val
	}
	for i := range top {
		if top[i].line != "" {
			e.dropEmittedLine(top[i].line)
			top[i].line = ""
		}
	}
	return args, true
}

// emitRuntimeCall emits a call into the runtime by its entry's name. A runtime
// entry returns its result in the stack slot the caller pushed (as null) under
// the arguments; that slot becomes the result. One that does not return (the
// code after it traps) throws: the registers saved for it
// (SaveLiveRegisters, ThrowErrorSlowPathCode) are never restored, so their
// pushes are not statements either.
func (e *emitter) emitRuntimeCall(tmpName, entry string, args []string, indent int) {
	e.stats.IndirectCalls++
	e.stats.SemanticIndirectCalls++
	argsText := strings.Join(args, ", ")
	pushed := e.state.Pushed
	if e.callNoReturn {
		for i := range pushed {
			if pushed[i].line != "" {
				e.dropEmittedLine(pushed[i].line)
				pushed[i].line = ""
			}
		}
		e.emit(indent, "%s(%s); // runtime entry, does not return", entry, argsText)
		e.state.clearVolatileBoolRegs()
		e.state.clearVolatileVMObjs()
		e.clobberReturnReg()
		return
	}
	e.emit(indent, "final %s = %s(%s); // runtime entry", tmpName, entry, argsText)
	if slot := len(pushed) - len(args) - 1; slot >= 0 && !pushed[slot].opaque && pushed[slot].val == "null" {
		if pushed[slot].line != "" {
			e.dropEmittedLine(pushed[slot].line)
			pushed[slot].line = ""
		}
		pushed[slot].val = tmpName
		pushed[slot].reg = ""
	}
	e.state.clearVolatileBoolRegs()
	e.state.clearVolatileVMObjs()
	e.clobberReturnReg()
}

// isTrapInstr reports the trap the compiler puts after a call that does not
// return: arm64 BRK (Assembler::Breakpoint) / x64 int3; HLT, UDF and UD2 trap
// the same way.
func isTrapInstr(ins Instr) bool {
	mn, ops := instrText(ins)
	switch mn {
	case "brk", "hlt", "udf", "ud2", "int3":
		return true
	case "int":
		if len(ops) == 1 {
			v, ok := parseImm(ops[0])
			return ok && v == 3
		}
	}
	return false
}

// bindReturnReg makes subsequent reads of the return register render as name
// (a just-declared temp), with the ARM64 w/x alias kept in sync.
func (e *emitter) bindReturnReg(name string) {
	rr := e.fir.ReturnReg
	if rr == "" {
		return
	}
	// setReg keys by canonical physical register, so the ARM64 w/x (and
	// x86 sub-register) views are updated by this single write.
	e.state.setReg(rr, name)
}

// clobberReturnReg drops any tracked value for the return register (a void or
// untracked call result must not be read as a stale prior expression).
func (e *emitter) clobberReturnReg() {
	rr := e.fir.ReturnReg
	if rr == "" {
		return
	}
	cr := canonReg(rr)
	delete(e.state.Regs, cr)
	delete(e.state.ClassIDRegs, cr)
	delete(e.state.BoolRegs, cr)
	delete(e.state.VMObj, cr)
}

// isStubCall reports whether a call enters a stub rather than a Dart
// function: by the callee table (a Code without a Function owner), by its
// symbol's name, or through a Thread-cached stub entry point.
func (e *emitter) isStubCall(ins Instr) bool {
	va, direct := parseHexVA(ins.Target)
	if !direct {
		_, thr := e.thrStubTarget(ins.Target)
		return thr
	}
	if e.fir.CalleeAt != nil {
		if ci, ok := e.fir.CalleeAt(va); ok {
			return ci.Stub
		}
	}
	if e.symbols != nil {
		if name, ok := e.symbols(va); ok {
			return isStubLikeCallee(cleanCalleeName(name))
		}
	}
	return false
}

// thrStubTarget names the runtime stub an indirect call enters through a
// Thread-cached entry point: a register just loaded from a known THR stub
// offset (ARM64 `ldr x30, [THR, #off]; blr x30`), or x64's direct
// `call [THR+off]`.
func (e *emitter) thrStubTarget(targetText string) (string, bool) {
	return thrStubTargetIn(e.fir, e.state, targetText)
}

func thrStubTargetIn(fir *FuncIR, s *LiftState, targetText string) (string, bool) {
	if v, ok := s.Regs[canonReg(targetText)]; ok && strings.HasPrefix(v, thrStubSentinelPrefix) {
		return strings.TrimPrefix(v, thrStubSentinelPrefix), true
	}
	if fir.ThreadStubOffsets == nil {
		return "", false
	}
	if memOp := parseOperand(targetText); memOp.isMem && memOp.hasDisp && strings.ToLower(memOp.memBase) == fir.ThreadReg {
		name, ok := fir.ThreadStubOffsets[memOp.memDisp]
		return name, ok
	}
	return "", false
}

// runtimeEntryCall names the runtime entry a call of the CallToRuntime stub
// enters, and its argument count: the entry's Thread-cached address is in
// RuntimeEntryReg (`THR.<Name>_entry_point`, RUNTIME_ENTRY_LIST in
// runtime_entry_list.h) and the count in RuntimeArgcReg (Assembler::
// CallRuntime). The arguments are the top argc words of the Dart stack.
func runtimeEntryCall(fir *FuncIR, s *LiftState, ins Instr) (name string, argc int, ok bool) {
	if ins.Op != OpCall || fir.RuntimeEntryReg == "" {
		return "", 0, false
	}
	if stub, isStub := thrStubTargetIn(fir, s, ins.Target); !isStub || stub != "CallToRuntime" {
		return "", 0, false
	}
	name, ok = strings.CutPrefix(s.lookupReg(fir.RuntimeEntryReg), "THR.")
	if !ok {
		return "", 0, false
	}
	if name, ok = strings.CutSuffix(name, "_entry_point"); !ok || name == "" {
		return "", 0, false
	}
	n, ok := parseImm(s.lookupReg(fir.RuntimeArgcReg))
	if !ok || n < 0 {
		return "", 0, false
	}
	return name, int(n), true
}

func parseHexVA(target string) (uint64, bool) {
	if !strings.HasPrefix(target, "0x") {
		return 0, false
	}
	v, err := strconv.ParseUint(target[2:], 16, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// markSuspendableStubRole records the Dart function kind proved by a VM
// suspendable-function stub. Async, async*, and sync* share low-level suspend
// machinery, but only the first two are async Dart functions and only the
// ordinary async Await stub corresponds to an `await` expression.
func markSuspendableStubRole(fir *FuncIR, role sdk.StubRole) bool {
	if fir.SuspendModifierKnown {
		switch role {
		case sdk.StubRoleAsyncInit, sdk.StubRoleAsyncAwait, sdk.StubRoleAsyncReturn,
			sdk.StubRoleAsyncStarInit, sdk.StubRoleAsyncStarYield, sdk.StubRoleAsyncStarReturn,
			sdk.StubRoleSyncStarInit, sdk.StubRoleSyncStarSuspend, sdk.StubRoleSyncStarReturn,
			sdk.StubRoleSuspendResume:
			return true
		default:
			return false
		}
	}
	switch role {
	case sdk.StubRoleAsyncInit, sdk.StubRoleAsyncAwait, sdk.StubRoleAsyncReturn:
		fir.IsAsync = true
		return true
	case sdk.StubRoleAsyncStarInit, sdk.StubRoleAsyncStarYield, sdk.StubRoleAsyncStarReturn:
		fir.IsAsync = true
		fir.IsAsyncStar = true
		return true
	case sdk.StubRoleSyncStarInit, sdk.StubRoleSyncStarSuspend, sdk.StubRoleSyncStarReturn:
		fir.IsSyncStar = true
		return true
	case sdk.StubRoleSuspendResume:
		return true
	default:
		return false
	}
}

// emitAsyncStubSemantics handles only ordinary async stub calls whose source
// meaning is established: init and await. Generator stubs still mark
// async*/sync* above, but fall through to a normal call so we do not fabricate
// an `await` or `yield` from runtime suspension bookkeeping. ReturnAsync also
// falls through: normal DartReturn lowering TAIL-JUMPS to that stub rather than
// calling it, so seeing it as a call is not proof of a source `return`.
func (e *emitter) emitAsyncStubSemantics(role sdk.StubRole, tmpName, argsText string, indent int) (handled, bound bool) {
	markSuspendableStubRole(e.fir, role)
	// Exact FunctionModifierNone/sync* metadata contradicts an async source
	// interpretation. Keep the low-level call visible rather than rewriting it
	// into `await` on the strength of a symbol alone.
	if e.fir.SuspendModifierKnown && !e.fir.IsAsync {
		return false, false
	}
	switch role {
	case sdk.StubRoleAsyncInit:
		e.emit(indent, "// async function entry (InitAsync stub)")
		return true, false
	case sdk.StubRoleAsyncAwait:
		// SuspendStubABI::kArgumentReg is R0 on ARM64 and RAX on x64 in
		// every compact-suspendable release (2.18+), i.e. the ordinary Dart
		// return register. It is NOT a Dart parameter register: from 3.4.0 the
		// latter are R1... / RDI..., so using generic argsText here reads the
		// wrong machine value. AwaitWithTypeCheck has an additional kTypeArgsReg
		// (R1 / RDX), but the source `await` operand is still kArgumentReg. SDK
		// constants_{arm64,x64}.h SuspendStubABI. The exact-source SDK drift
		// gate checks every supported release: AwaitWithTypeCheckStub is absent
		// before 3.0.5 and present from that supported release onward.
		awaited := e.state.lookupReg(e.fir.ReturnReg)
		if awaited == "" {
			awaited = e.fir.ReturnReg
		}
		e.emit(indent, "final %s = await %s;", tmpName, awaited)
		return true, true
	default:
		return false, false
	}
}

// emitDirectCall emits the call and returns true when it bound the result into
// `tmpName` (a `final tmpName = …` form), so the caller can make the return
// register read as `tmpName` afterwards instead of the raw register.
func (e *emitter) emitDirectCall(tmpName string, va uint64, argsText, selectorHint string, indent int) bool {
	name := fmt.Sprintf("sub_%x", va)
	if e.symbols != nil {
		if sym, ok := e.symbols(va); ok && sym != "" {
			name = sym
		}
	}
	name = cleanCalleeName(name)
	// If this call allocates a `new <Class>`, the return register now holds a
	// fresh instance of that class -- record it so subsequent field accesses on
	// the object resolve to real field names (audit-driven P2 / value typing).
	if cid := e.fir.AllocatedClassID(name); cid > 0 {
		e.state.setRegClass(e.fir.ReturnReg, cid)
	}
	// P7: Async/await detection. Calls to suspend_state_init_async_ep or
	// suspend_state_await_ep indicate this is an async function. Mark it
	// so the signature gets `async`. Await calls are rendered as `await`
	// rather than a regular call.
	//
	// Name matching lives in asyncStubRole (asyncstub.go), shared with the
	// pre-pass in emit.go so the two cannot drift apart.
	if handled, bound := e.emitAsyncStubSemantics(sdk.ClassifyStubRole(e.fir.DartVersion, name), tmpName, argsText, indent); handled {
		return bound
	}
	intent := resolveCallIntent(name, selectorHint)
	if intent != "" {
		e.stats.SemanticDirectCalls++
		e.emit(indent, "final %s = %s(%s); // %s", tmpName, name, argsText, intent)
		return true
	}
	e.emit(indent, "final %s = %s(%s);", tmpName, name, argsText)
	return true
}

// emitIndirectCall emits the indirect call and returns true when it bound the
// result into `tmpName` (see emitDirectCall).
func (e *emitter) emitIndirectCall(tmpName, targetText, argsText, selectorHint string, indent int) bool {
	e.stats.IndirectCalls++

	// A structural signal, checked before selector hints: the target register was
	// just stored into Thread::vm_tag by TransitionGeneratedToNative. This proves
	// a generated->native transition, but not its FFI direction: the same VM
	// sequence is used by outbound FfiCall code and by NativeReturn when a
	// native-to-Dart callback returns to native code.
	if e.state.Regs[canonReg(targetText)] == nativeTransitionTargetSentinel {
		e.stats.SemanticIndirectCalls++
		argCount := countArgs(argsText)
		e.emit(indent, "final %s = %s%s); // generated-to-native transition (%d args, Thread vm_tag bookkeeping; direction requires metadata)", tmpName, nativeTransitionCallMarker, argsText, argCount)
		return true
	}

	// A second structural signal, same priority as the native-transition check above:
	// the target register was just loaded from a KNOWN Thread-cached stub
	// entry-point offset (see lift.go's ldr/mov THR-stub-offset check) --
	// Dart AOT's fast path for calling a small set of extremely hot
	// runtime stubs (WriteBarrier, AllocateObject, StackOverflow checks,
	// etc.) without going through the object pool. Verified on a real
	// sample: the resolved offset for
	// call_native_through_safepoint_entry_point_ matched the single most
	// frequent THR-relative ldr+blr pattern found in an FFI-heavy
	// function, cross-checked against dart-lang/sdk's generated
	// runtime_offsets_extracted.h (ground truth, not a guess).
	if stubName, ok := e.thrStubTarget(targetText); ok && !parseOperand(targetText).isMem {
		// P7: Detect async/await stubs loaded from THR. Same classifier as
		// emitDirectCall -- this is the path that actually sees the
		// snake_case Thread-table spellings.
		if handled, bound := e.emitAsyncStubSemantics(sdk.ClassifyStubRole(e.fir.DartVersion, stubName), tmpName, argsText, indent); handled {
			return bound
		}
		e.stats.SemanticIndirectCalls++
		e.emit(indent, "final %s = %s(%s); // Dart AOT runtime stub call (Thread cached entry point)", tmpName, stubName, argsText)
		return true
	}

	// x86_64-specific variant of the same check: unlike ARM64 (BLR always
	// takes a register, so the THR-cached load is always a separate prior
	// "ldr"), x86_64's CALL can address memory directly
	// ("call [r14+0x240]") -- confirmed on a real sample
	// (StringTools.countVowels, compare_sample x86_64/Dart 3.9.2): the
	// stack-overflow-check prologue calls THR-cached
	// stack_overflow_shared_without_fpu_regs_entry_point_ this way, which
	// the register-mediated check above cannot see since no register ever
	// holds the loaded value. Checked structurally on targetText itself,
	// not via e.state.Regs.
	if stubName, ok := e.thrStubTarget(targetText); ok {
		e.stats.SemanticIndirectCalls++
		e.emit(indent, "final %s = %s(%s); // Dart AOT runtime stub call (Thread cached entry point)", tmpName, stubName, argsText)
		return true
	}

	named := namedIndirectTarget(targetText, e.fir)

	intent := resolveCallIntent("", selectorHint)
	if intent != "" {
		e.stats.SemanticIndirectCalls++
		callName := "call"
		if selectorHint != "" {
			callName = strutil.SanitizeDartIdent(selectorHint)
		}
		e.emit(indent, "final %s = %s(%s); // %s, indirect via: %s", tmpName, callName, argsText, intent, named)
		return true
	}
	if selectorHint != "" {
		if fallback := fallbackCallNameFromSelector(selectorHint); fallback != "" {
			e.emit(indent, "final %s = %s(%s); // indirect via: %s", tmpName, fallback, argsText, named)
			return true
		}
	}
	e.stats.RawRegisterCalls++
	e.emit(indent, "final %s = dynamicCall(%s, [%s]);", tmpName, named, argsText)
	return true
}

// countArgs counts the number of comma-separated arguments in an args string.
// Handles nested parentheses and brackets.
func countArgs(argsText string) int {
	if strings.TrimSpace(argsText) == "" {
		return 0
	}
	depth := 0
	count := 1
	for _, c := range argsText {
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				count++
			}
		}
	}
	return count
}

// CallTargetsOf extracts every resolved direct-call target VA from a
// FuncIR's blocks -- used by --from-main's reachability walk to
// discover callees without re-running EmitPseudocode's full
// text-emission pipeline just to find call sites.
func CallTargetsOf(fir *FuncIR) []uint64 {
	var out []uint64
	for _, blk := range fir.Blocks {
		for _, ins := range blk.Instrs {
			if ins.Op != OpCall || ins.Target == "" {
				continue
			}
			if va, err := strconv.ParseUint(strings.TrimPrefix(ins.Target, "0x"), 16, 64); err == nil {
				out = append(out, va)
			}
		}
	}
	return out
}
