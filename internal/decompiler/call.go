package decompiler

import (
	"fmt"
	"strconv"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/decompiler/stmt"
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
	if args, known := e.knownCalleeRegArgs(calleeVA, stack); known {
		return args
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
	// DartCallingConvention::SimpleAllocator allocates kCpuRegistersForArgs
	// sequentially from index 0 with no gaps (SDK @3.9.2 runtime/vm/compiler/
	// backend/dart_calling_conventions.cc:28). An unwritten raw register at
	// index j therefore proves any written register above j (e.g. x64 rbx/r8
	// scratch) is not a positional call argument.
	for j := range out {
		if out[j] == regs[j] {
			out = out[:j]
			break
		}
	}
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

// knownCalleeRegArgs returns the full ordered argument list (register + stack)
// for a known direct callee at calleeVA given observed stack arguments. When
// the callee is proven to take unboxed `double` parameters (CalleeInfo.FpuParamCount > 0)
// and the caller has established non-speculative values in the corresponding
// FpuArgRegs, CPU, FPU, and overflow stack arguments are placed in exact
// declared parameter order matching ComputeCallingConvention
// (SDK @3.12.2 dart_calling_conventions.cc:49-132).
func (e *emitter) knownCalleeRegArgs(calleeVA uint64, stack []string) ([]string, bool) {
	if calleeVA == 0 || e.fir.CalleeAt == nil {
		return nil, false
	}
	ci, ok := e.fir.CalleeAt(calleeVA)
	if !ok || ci.ParamsUnknown {
		return nil, false
	}
	if ci.MustUseStackCC || ci.Stub {
		return stack, true
	}
	n := len(stack)
	// Check interleaved CPU + FPU register allocation when callee has non-nullable double params.
	if ci.FpuParamCount > 0 && ci.FixedParams <= 64 && len(e.fir.FpuArgRegs) > 0 {
		cpuUsed, fpuUsed := 0, 0
		for i := 0; i < ci.FixedParams; i++ {
			if ci.FpuParamMask&(uint64(1)<<i) != 0 {
				if fpuUsed < len(e.fir.FpuArgRegs) {
					fpuUsed++
				}
			} else if cpuUsed < len(e.fir.CallArgRegs) {
				cpuUsed++
			}
		}
		overflow := ci.FixedParams - (cpuUsed + fpuUsed)
		if fpuUsed > 0 && n >= overflow && n <= overflow+ci.OptionalParams {
			fpuReady := true
			for fi := 0; fi < fpuUsed; fi++ {
				freg := e.fir.FpuArgRegs[fi]
				if (freg == e.fir.FpuReturnReg && e.state.FpuRetSpeculative) ||
					e.state.lookupReg(freg) == freg {
					fpuReady = false
					break
				}
			}
			if fpuReady {
				out := make([]string, 0, ci.FixedParams+(n-overflow))
				cIdx, fIdx, sIdx := 0, 0, 0
				for i := 0; i < ci.FixedParams; i++ {
					if ci.FpuParamMask&(uint64(1)<<i) != 0 {
						if fIdx < fpuUsed {
							out = append(out, e.state.lookupReg(e.fir.FpuArgRegs[fIdx]))
							fIdx++
						} else if sIdx < n {
							out = append(out, stack[sIdx])
							sIdx++
						}
					} else if cIdx < cpuUsed {
						out = append(out, e.state.lookupReg(e.fir.CallArgRegs[cIdx]))
						cIdx++
					} else if sIdx < n {
						out = append(out, stack[sIdx])
						sIdx++
					}
				}
				if sIdx < n {
					out = append(out, stack[sIdx:]...)
				}
				return out, true
			}
		}
	}
	k := min(ci.FixedParams, len(e.fir.CallArgRegs))
	overflow := ci.FixedParams - k
	switch {
	case n >= overflow && n <= overflow+ci.OptionalParams:
		return append(e.callRegValues(k), stack...), true
	case n >= ci.FixedParams && n <= ci.FixedParams+ci.OptionalParams:
		return stack, true
	}
	return nil, false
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
			e.escapeFreshAllocsInArgs(args)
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
	} else if !isDirect {
		if codeName, ok := e.resolvePoolCodeCallTarget(ins.Target); ok {
			calleeName = cleanCalleeName(codeName)
		}
	}
	// OptimizedIdenticalWithNumberCheck / UnoptimizedIdenticalWithNumberCheck
	// returns identical(left, right) in CPU Z flag (EQ = identical, NE = not)
	// with the two operands pushed on the stack before the call and popped
	// immediately after.
	// SDK @3.9.2 runtime/vm/compiler/backend/flow_graph_compiler_x64.cc:618-662,
	// runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:632-676.
	if calleeName == "OptimizedIdenticalWithNumberCheck" || calleeName == "UnoptimizedIdenticalWithNumberCheck" {
		e.callIdx--
		var idArgs []ir.CallArg
		if n := len(e.state.Pushed); n >= 2 {
			a, b := e.state.Pushed[n-2].val, e.state.Pushed[n-1].val
			if a != nil && b != nil {
				idArgs = []ir.CallArg{{Value: a}, {Value: b}}
			}
		}
		// GenerateIdenticalWithNumberCheckStub overwrites R0/R1 (ARM64) or
		// RAX/RDX (x64); the subsequent pop/ldp restores any popped register.
		e.clobberReturnReg()
		e.state.clobberReg(e.fir.SecondReturnReg)
		e.state.Cmp = ir.CmpState{
			Valid: true,
			Kind:  ir.CmpInt,
			BoolExpr: &ir.Call{
				Kind:    ir.CallDirect,
				Target:  "identical",
				Args:    idArgs,
				ValType: ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true},
			},
		}
		return
	}
	// Resolve THR stub name when calleeName isn't already known from direct/pool Code.
	if calleeName == "" && !isDirect {
		if stubName, ok := e.thrStubTarget(ins.Target); ok {
			calleeName = cleanCalleeName(stubName)
		}
	}
	// AllocateRecord2/3[Named] -> Dart record literal `(v0, v1)` / `(x: v0, y: v1)`.
	if handled, bound, recShape, hasShape := e.tryEmitAllocateRecord(tmpName, calleeName, indent); handled {
		e.state.clearVolatileBoolRegs()
		e.state.clearVolatileVMObjs()
		e.state.clearRegClass(e.fir.ReturnReg)
		if bound {
			e.bindReturnReg(tmpName, true)
			e.state.setVMObj(e.fir.ReturnReg, ir.VMObjRecord)
			if hasShape {
				e.state.setRecordShape(e.fir.ReturnReg, recShape)
			}
		} else {
			e.clobberReturnReg()
		}
		return
	}
	// A stub is not a Dart call; its registers are the stub's own ABI.
	stub := e.isStubCall(ins)
	stackArgs, stackRecvCID := e.takeOutgoingStackArgs(calleeName)
	args := e.callArgs(calleeVA, stub, stackArgs)
	boundArgs := stackArgs // stack/pushed arguments bound to this call (switchable.go)
	pushed, pushedRecvCID := e.takePushedArgs(calleeName)
	if len(pushed) > 0 {
		// <= 2.19.0: every argument is pushed.
		args = pushed
		boundArgs = pushed
	}
	dispatchRecvCID := 0
	switch {
	case len(pushed) > 0:
		dispatchRecvCID = pushedRecvCID
	case len(stackArgs) > 0:
		dispatchRecvCID = stackRecvCID
	case !stub && len(args) > 0 && len(e.fir.CallArgRegs) > 0:
		dispatchRecvCID = e.state.regClassAt(e.fir.CallArgRegs[0])
	}

	// Check bool-returning and SubtypeTestCache calls before clobbering state.
	isSTC := isSubtypeTestCacheCall(e.fir, e.state, ins)
	isNamedSTC := isSubtypeTestCacheStubName(calleeName) && e.fir.SubtypeTestCacheResultReg != ""
	isInstOf := isInstanceOfStubName(calleeName)
	returnsBool := isBoolReturningCall(e.fir, ins) || isInstOf
	if isNamedSTC || isInstOf {
		if ttArgs, ok := e.typeTestCallArgs(isInstOf); ok {
			args = ttArgs
		}
	}
	selectorHint := sniffSelectorHint(args)
	argsText := strings.Join(args, ", ")
	e.escapeFreshAllocsInArgs(args)

	// Capture AllocateRecord shape before clobbering state so VMObjRecord keeps it.
	var allocRecShape int64
	hasAllocRecShape := false
	if calleeName == "AllocateRecord" {
		allocRecShape, hasAllocRecShape = e.allocateRecordShape(false)
	}

	// A call overwrites the return register with a result of unknown class;
	// drop any stale tracked type. emitDirectCall re-establishes it only when the
	// callee is an allocation stub (`new <Class>`).
	if !isNamedSTC {
		e.state.clearRegClass(e.fir.ReturnReg)
	}

	var bound bool
	if ins.IsDispatchCall {
		// If whole-program typetrack resolved this dispatch site to a single
		// concrete callee, emit that exact target; otherwise preserve the
		// honest selector offset.
		if e.fir.IndirectTargetAt != nil && ins.Addr != 0 {
			if target, ok := e.fir.IndirectTargetAt(ins.Addr); ok && target != "" {
				target = cleanCalleeName(target)
				if cid := e.fir.AllocatedClassID(target); cid > 0 {
					e.state.setRegClass(e.fir.ReturnReg, cid)
				}
				e.stats.IndirectCalls++
				e.stats.SemanticIndirectCalls++
				if expr, okOp := formatCoreOperatorCall(target, args); okOp {
					e.emit(indent, "final %s = %s;", tmpName, expr)
				} else {
					e.emit(indent, "final %s = %s(%s);", tmpName, target, argsText)
				}
				bound = true
			}
		}
		if !bound && e.fir.DispatchSelectorAt != nil && ins.DispatchSelector >= 0 {
			if sel, ok := e.fir.DispatchSelectorAt(ins.DispatchSelector, dispatchRecvCID); ok && sel.Name != "" {
				if sel.ReturnClassID > 0 && !e.fir.ClassIsImplemented[sel.ReturnClassID] {
					e.state.setRegClass(e.fir.ReturnReg, sel.ReturnClassID)
				}
				if sel.ReturnsBool {
					returnsBool = true
				}
				e.stats.IndirectCalls++
				e.stats.SemanticIndirectCalls++
				if expr, okExpr := formatDispatchSelectorCall(sel, args); okExpr {
					e.emit(indent, "final %s = %s;", tmpName, expr)
				} else {
					e.emit(indent, "final %s = dispatchCall(selector: %d /* %s */, [%s]);",
						tmpName, ins.DispatchSelector, sel.Name, argsText)
				}
				bound = true
			}
		}
		if !bound {
			if ins.DispatchSelector == dispatchSelectorUnknown {
				e.emit(indent, "final %s = dispatchCall([%s]);", tmpName, argsText)
			} else {
				e.emit(indent, "final %s = dispatchCall(selector: %d, [%s]);",
					tmpName, ins.DispatchSelector, argsText)
			}
			e.stats.IndirectCalls++
			bound = true
		}
	} else if text, ok := e.switchableCallExpr(boundArgs); !isDirect && ok {
		e.stats.IndirectCalls++
		e.stats.SemanticIndirectCalls++
		e.emit(indent, "final %s = %s;", tmpName, text)
		bound = true
	} else if isDirect {
		bound = e.emitDirectCall(tmpName, calleeVA, args, argsText, selectorHint, indent)
	} else {
		bound = e.emitIndirectCall(tmpName, ins.Addr, ins.Target, args, argsText, selectorHint, indent)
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
	case isNamedSTC && bound:
		// Named Subtype*TestCache stub returns bool? in SubtypeTestCacheResultReg
		// (x7 ARM64 / r8 x64), preserving InstanceReg (x0 / rax).
		e.state.setRegFull(e.fir.SubtypeTestCacheResultReg, ir.TempVar(tmpName, ir.ValType{Repr: ir.ReprTaggedPtr, IsBool: true}))
	case bound && e.callReturnsPair:
		e.bindPairResult(tmpName)
	case bound:
		e.bindReturnReg(tmpName, stub)
	default:
		e.clobberReturnReg()
		if !stub && e.fir.FpuReturnReg != "" {
			e.state.clobberReg(e.fir.FpuReturnReg)
		}
	}
	if returnsBool && !e.callReturnsPair && !isNamedSTC {
		e.state.setBoolReg(e.fir.ReturnReg)
	}
	if allocKind := callAllocVMObj(ins, e.symbols); allocKind != ir.VMObjNone && !e.callReturnsPair && !isNamedSTC {
		e.state.setVMObj(e.fir.ReturnReg, allocKind)
		if bound {
			if e.state.FreshAllocs == nil {
				e.state.FreshAllocs = map[string]bool{}
			}
			e.state.FreshAllocs[tmpName] = true
		}
	}
	if hasAllocRecShape && bound && !e.callReturnsPair && !isNamedSTC {
		e.state.setRecordShape(e.fir.ReturnReg, allocRecShape)
	}
	if isSTC || isNamedSTC {
		delete(e.state.Regs, canonReg(e.fir.SubtypeTestCacheReg))
		if !isNamedSTC && e.fir.SubtypeTestCacheResultReg != "" {
			e.state.clobberReg(e.fir.SubtypeTestCacheResultReg)
			e.state.setBoolReg(e.fir.SubtypeTestCacheResultReg)
		}
	}
	if knownDartCall(e.fir, ins) && e.fir.SecondReturnReg != "" && !(bound && e.callReturnsPair) {
		e.state.clobberReg(e.fir.SecondReturnReg)
	}
}

// escapeFreshAllocsInArgs drops the fresh allocations passed to a call: the
// callee may store them anywhere. Arguments are rendered text here, and the
// allocation temps are plain identifiers, so an identifier match is exact.
func (e *emitter) escapeFreshAllocsInArgs(args []string) {
	for name := range e.state.FreshAllocs {
		for _, a := range args {
			if stmt.ReferencesIdent(a, name) {
				delete(e.state.FreshAllocs, name)
				break
			}
		}
	}
}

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
		args[i] = ir.Render(p.val)
	}
	for i := range top {
		if top[i].line != "" {
			e.dropEmittedLine(top[i].line)
			top[i].line = ""
		}
	}
	return args, true
}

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
	if slot := len(pushed) - len(args) - 1; slot >= 0 && !pushed[slot].opaque {
		if c, ok := pushed[slot].val.(*ir.Const); ok && c.Kind == ir.ConstNull {
			if pushed[slot].line != "" {
				e.dropEmittedLine(pushed[slot].line)
				pushed[slot].line = ""
			}
			pushed[slot].val = ir.TempVar(tmpName, ir.ValType{})
			pushed[slot].reg = ""
		}
	}
	e.state.clearVolatileBoolRegs()
	e.state.clearVolatileVMObjs()
	e.clobberReturnReg()
}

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

func (e *emitter) bindReturnReg(name string, stub bool) {
	rr := e.fir.ReturnReg
	if rr != "" {
		// Preserve any ClassID established by emitDirectCall (`new <Class>`).
		var vt ir.ValType
		if cid := e.state.regClassAt(rr); cid > 0 {
			vt.ClassID = cid
			vt.Repr = ir.ReprTaggedPtr
		}
		e.state.setRegFull(rr, ir.TempVar(name, vt))
	}
	// SDK constants_{arm64,x64}.h: V0 / XMM0 is caller-saved volatile across
	// every non-stub Dart call and carries unboxed double return values. Mark
	// this binding speculative so downstream FP ops consume `name`, while
	// `OpReturn` will never let an unconsumed speculative copy override a
	// boxed/integer ReturnReg write or leak across unrelated calls.
	if !stub && e.fir.FpuReturnReg != "" {
		e.state.setRegFull(e.fir.FpuReturnReg, ir.TempVar(name, ir.ValType{Repr: ir.ReprDouble}))
		e.state.FpuRetSpeculative = true
		e.state.LastReturnIsFpu = false
	}
}

func (e *emitter) clobberReturnReg() {
	if rr := e.fir.ReturnReg; rr != "" {
		delete(e.state.Regs, canonReg(rr))
	}
	e.state.LastReturnIsFpu = false
	if e.state.FpuRetSpeculative && e.fir.FpuReturnReg != "" {
		delete(e.state.Regs, canonReg(e.fir.FpuReturnReg))
		e.state.FpuRetSpeculative = false
	}
}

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

func (e *emitter) thrStubTarget(targetText string) (string, bool) {
	return thrStubTargetIn(e.fir, e.state, targetText)
}

func thrStubTargetIn(fir *FuncIR, s *LiftState, targetText string) (string, bool) {
	if s != nil {
		if v := s.Regs[canonReg(targetText)]; v != nil && v.Type().THRStub != "" {
			return v.Type().THRStub, true
		}
	}
	if memOp := parseOperand(targetText); memOp.isMem && memOp.hasDisp && strings.ToLower(memOp.memBase) == fir.ThreadReg {
		return thrStubAtOffset(fir, memOp.memDisp)
	}
	return "", false
}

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
	n, ok := ir.IntValOf(s.lookupRegExpr(fir.RuntimeArgcReg))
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

func (e *emitter) emitAsyncStubSemantics(role sdk.StubRole, stubName, tmpName, argsText string, indent int) (handled, bound bool) {
	markSuspendableStubRole(e.fir, role)
	if e.fir.SuspendModifierKnown && !e.fir.IsAsync {
		return false, false
	}
	switch role {
	case sdk.StubRoleAsyncInit:
		e.emit(indent, "// async function entry (InitAsync stub)")
		return true, false
	case sdk.StubRoleAsyncAwait:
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

// emitAsyncReturnTailJump translates DartReturnInstr's tail-jump to
// ReturnAsyncStub / ReturnAsyncNotFutureStub / ReturnAsyncStarStub /
// ReturnSyncStar into a Dart `return` statement using CallingConventions::kReturnReg.
// SDK @3.9.2 runtime/vm/compiler/backend/il_arm64.cc:530-536, il_x64.cc:432-438.
func (e *emitter) emitAsyncReturnTailJump(role sdk.StubRole, indent int) bool {
	if e.fir.SuspendModifierKnown && !e.fir.IsAsync && !e.fir.IsAsyncStar && !e.fir.IsSyncStar {
		return false
	}
	switch role {
	case sdk.StubRoleAsyncReturn:
		retExpr := e.state.lookupReg(e.fir.ReturnReg)
		if retExpr == "" || retExpr == e.fir.ReturnReg {
			e.emit(indent, "return;")
		} else {
			e.emit(indent, "return %s;", retExpr)
		}
		return true
	case sdk.StubRoleAsyncStarReturn, sdk.StubRoleSyncStarReturn:
		e.emit(indent, "return;")
		return true
	default:
		return false
	}
}

func (e *emitter) emitDirectCall(tmpName string, va uint64, args []string, argsText, selectorHint string, indent int) bool {
	name := fmt.Sprintf("sub_%x", va)
	if e.symbols != nil {
		if sym, ok := e.symbols(va); ok && sym != "" {
			name = sym
		}
	}
	name = cleanCalleeName(name)
	if cid := e.fir.AllocatedClassID(name); cid > 0 {
		e.state.setRegClass(e.fir.ReturnReg, cid)
	} else if e.fir.CalleeAt != nil {
		if ci, ok := e.fir.CalleeAt(va); ok && ci.ReturnClassID > 0 {
			e.state.setRegClass(e.fir.ReturnReg, ci.ReturnClassID)
		}
	}
	if handled, bound := e.emitAsyncStubSemantics(sdk.ClassifyStubRole(e.fir.DartVersion, name), name, tmpName, argsText, indent); handled {
		return bound
	}
	if expr, ok := formatCoreOperatorCall(name, args); ok {
		e.emit(indent, "final %s = %s;", tmpName, expr)
		return true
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

func (e *emitter) emitIndirectCall(tmpName string, callAddr uint64, targetText string, args []string, argsText, selectorHint string, indent int) bool {
	e.stats.IndirectCalls++

	if tv := e.state.Regs[canonReg(targetText)]; tv != nil && tv.Type().NativeTransition {
		e.stats.SemanticIndirectCalls++
		argCount := countArgs(argsText)
		e.emit(indent, "final %s = %s%s); // generated-to-native transition (%d args, Thread vm_tag bookkeeping; direction requires metadata)", tmpName, nativeTransitionCallMarker, argsText, argCount)
		return true
	}

	// Thread-cached VM/function stub entry points (ARM64 ldr+blr and x64 call [r14+off]).
	if stubName, ok := e.thrStubTarget(targetText); ok {
		if handled, bound := e.emitAsyncStubSemantics(sdk.ClassifyStubRole(e.fir.DartVersion, stubName), stubName, tmpName, argsText, indent); handled {
			return bound
		}
		e.stats.SemanticIndirectCalls++
		e.emit(indent, "final %s = %s(%s); // Dart AOT runtime stub call (Thread cached entry point)", tmpName, stubName, argsText)
		return true
	}

	// Pool-loaded Code object call (Assembler::BranchLink / CallCodeThroughPool).
	// SDK @3.9.2 runtime/vm/compiler/assembler/assembler_arm64.cc:756-768,
	// runtime/vm/compiler/assembler/assembler_x64.cc:66-76.
	if codeName, ok := e.resolvePoolCodeCallTarget(targetText); ok {
		if cid := e.fir.AllocatedClassID(codeName); cid > 0 {
			e.state.setRegClass(e.fir.ReturnReg, cid)
		}
		if handled, bound := e.emitAsyncStubSemantics(sdk.ClassifyStubRole(e.fir.DartVersion, codeName), codeName, tmpName, argsText, indent); handled {
			return bound
		}
		if strings.HasPrefix(codeName, "TypeTestingStub") {
			typeName := strings.TrimPrefix(codeName, "TypeTestingStub_")
			if typeName == codeName {
				typeName = ""
			}
			return e.emitTTSSemanticCall(tmpName, typeName, "", indent)
		}
		e.stats.SemanticIndirectCalls++
		if expr, okOp := formatCoreOperatorCall(codeName, args); okOp {
			e.emit(indent, "final %s = %s;", tmpName, expr)
		} else {
			e.emit(indent, "final %s = %s(%s);", tmpName, codeName, argsText)
		}
		return true
	}

	// AssertAssignableInstr / TypeTestingStub indirect call:
	// ARM64: ldr x9, [x8/x4, #7]; blr x9
	// x64:   call [rbx/rsi + 0x7]
	// SDK @3.9.2 runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:190-201,
	// runtime/vm/compiler/backend/flow_graph_compiler_x64.cc:192-200.
	if typeName, dstTypeExpr, ok := e.resolveTTSCallTarget(targetText); ok {
		return e.emitTTSSemanticCall(tmpName, typeName, dstTypeExpr, indent)
	}

	// ClosureCallInstr:
	// ARM64: ldr x2, [x0, #Closure::entry_point_offset()-1]; blr x2
	// x64:   mov rcx, [rax + #Closure::entry_point_offset()-1]; call rcx
	// SDK @3.9.2 runtime/vm/compiler/backend/il_arm64.cc:639-676,
	// runtime/vm/compiler/backend/il_x64.cc:6414-6454.
	if tv := e.state.Regs[canonReg(targetText)]; tv != nil && tv.Type().IsClosureEntry {
		closureExpr := e.state.lookupReg(e.fir.ReturnReg)
		if closureExpr == "" {
			closureExpr = e.fir.ReturnReg
		}
		callArgs := stripLeadingClosureArg(argsText, closureExpr)
		e.stats.SemanticIndirectCalls++
		e.emit(indent, "final %s = %s.call(%s);", tmpName, wrapClosureReceiver(closureExpr), callArgs)
		return true
	}

	// FfiCallInstr native call (THR.exit_through_ffi == 1).
	// SDK @3.9.2..3.13.0 runtime/vm/compiler/backend/il_{arm64,x64}.cc FfiCallInstr.
	if e.state.InFfiNative {
		targetExpr := e.state.lookupReg(targetText)
		if targetExpr == "" {
			targetExpr = targetText
		}
		e.stats.SemanticIndirectCalls++
		if argsText != "" {
			e.emit(indent, "final %s = ffiCall(%s, %s); // FfiCallInstr native call", tmpName, targetExpr, argsText)
		} else {
			e.emit(indent, "final %s = ffiCall(%s); // FfiCallInstr native call", tmpName, targetExpr)
		}
		return true
	}

	// Whole-program typetrack single-target resolution (monomorphic or stub).
	if e.fir.IndirectTargetAt != nil && callAddr != 0 {
		if target, ok := e.fir.IndirectTargetAt(callAddr); ok && target != "" {
			target = cleanCalleeName(target)
			if cid := e.fir.AllocatedClassID(target); cid > 0 {
				e.state.setRegClass(e.fir.ReturnReg, cid)
			}
			if handled, bound := e.emitAsyncStubSemantics(sdk.ClassifyStubRole(e.fir.DartVersion, target), target, tmpName, argsText, indent); handled {
				return bound
			}
			e.stats.SemanticIndirectCalls++
			if expr, okOp := formatCoreOperatorCall(target, args); okOp {
				e.emit(indent, "final %s = %s;", tmpName, expr)
			} else {
				e.emit(indent, "final %s = %s(%s);", tmpName, target, argsText)
			}
			return true
		}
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

func (e *emitter) resolvePoolCodeCallTarget(targetText string) (string, bool) {
	if tv := e.state.Regs[canonReg(targetText)]; tv != nil && tv.Type().IsCodeEntry && tv.Type().CodeTarget != "" {
		return tv.Type().CodeTarget, true
	}
	op := parseOperand(targetText)
	if op.isMem && op.hasDisp && sdk.IsCodeEntryPointOffset(e.fir.DartVersion, op.memDisp+1) {
		if bv := e.state.Regs[canonReg(op.memBase)]; bv != nil && bv.Type().VMKind == ir.VMObjCode && bv.Type().CodeTarget != "" {
			return bv.Type().CodeTarget, true
		}
	}
	return "", false
}

func (e *emitter) resolveTTSCallTarget(targetText string) (typeName, dstTypeExpr string, ok bool) {
	isARM64 := e.fir.LinkReg != ""
	ttABI, hasABI := sdk.TypeTestRegs(e.fir.DartVersion, isARM64)
	dstTypeReg := ""
	ttScratchReg := ""
	if hasABI {
		dstTypeReg = regNameForABI(isARM64, ttABI.DstTypeReg)
		ttScratchReg = regNameForABI(isARM64, ttABI.ScratchReg)
	}

	// ARM64: register loaded from [AbstractType + 7] into x9.
	if tv := e.state.Regs[canonReg(targetText)]; tv != nil && tv.Type().IsTTSEntry {
		typeName = tv.Type().TTSTypeName
		ok = true
	}
	if !ok && isARM64 {
		if ttsScratch, okS := sdk.TTSInternalScratchReg(e.fir.DartVersion, true); okS &&
			canonReg(targetText) == canonReg(regNameForABI(true, ttsScratch)) {
			if e.fir.SubtypeTestCacheReg != "" {
				if stc := e.state.Regs[canonReg(e.fir.SubtypeTestCacheReg)]; stc != nil && stc.Type().VMKind == ir.VMObjSubtypeTestCache {
					ok = true
				}
			}
		}
	}

	// x64: memory-indirect `call [rbx+0x7]` or `call [rsi+0x7]` (or any VMObjType base).
	if !ok && !isARM64 {
		op := parseOperand(targetText)
		if atOff, hasOff := sdk.AbstractTypeTTSEntryPointOffset(e.fir.DartVersion); hasOff &&
			op.isMem && op.hasDisp && op.memDisp+1 == atOff {
			baseCanon := canonReg(op.memBase)
			bv := e.state.Regs[baseCanon]
			if (bv != nil && bv.Type().VMKind == ir.VMObjType) ||
				(dstTypeReg != "" && baseCanon == canonReg(dstTypeReg)) ||
				(ttScratchReg != "" && baseCanon == canonReg(ttScratchReg)) {
				ok = true
				if bv != nil && bv.Type().TTSTypeName != "" {
					typeName = bv.Type().TTSTypeName
				}
				if bv != nil && typeName == "" {
					dstTypeExpr = ir.Render(bv)
				}
			}
		}
	}
	if !ok {
		return "", "", false
	}

	if typeName == "" && dstTypeReg != "" {
		if dt := e.state.Regs[canonReg(dstTypeReg)]; dt != nil {
			if dt.Type().TTSTypeName != "" {
				typeName = dt.Type().TTSTypeName
			} else if dstTypeExpr == "" {
				dstTypeExpr = ir.Render(dt)
			}
		}
	}
	if dstTypeExpr == "" && ttScratchReg != "" {
		if st := e.state.Regs[canonReg(ttScratchReg)]; st != nil {
			if st.Type().TTSTypeName != "" {
				typeName = st.Type().TTSTypeName
			} else {
				dstTypeExpr = ir.Render(st)
			}
		}
	}
	return typeName, dstTypeExpr, true
}

// emitTTSSemanticCall emits a recovered AssertAssignable / TypeTestingStub call
// as `(instance as Type)` (or `assertAssignable(instance, dstType)` when the
// target type is a runtime TypeParameter). Preserves class provenance when the
// static target type maps to a known class ID.
func (e *emitter) emitTTSSemanticCall(tmpName, typeName, dstTypeExpr string, indent int) bool {
	isARM64 := e.fir.LinkReg != ""
	instReg := e.fir.ReturnReg
	if ttABI, ok := sdk.TypeTestRegs(e.fir.DartVersion, isARM64); ok {
		if rn := regNameForABI(isARM64, ttABI.InstanceReg); rn != "" {
			instReg = rn
		}
	}
	instance := e.state.lookupReg(instReg)
	if instance == "" {
		instance = instReg
	}
	// GenerateTTSCall adds SubtypeTestCache at stcIdx and dst_name String at stcIdx+1
	// (SDK @3.9.2 runtime/vm/compiler/backend/flow_graph_compiler.cc:2820).
	dstComment := ""
	if e.pool != nil && e.fir.SubtypeTestCacheReg != "" {
		if stc := e.state.Regs[canonReg(e.fir.SubtypeTestCacheReg)]; stc != nil && stc.Type().VMKind == ir.VMObjSubtypeTestCache && stc.Type().HasPoolIndex {
			if nextDisp, ok := e.pool(stc.Type().PoolIndex + 1); ok && strings.HasPrefix(nextDisp, `"`) && strings.HasSuffix(nextDisp, `"`) && nextDisp != `""` {
				dstComment = " // dst: " + nextDisp
			}
		}
	}
	e.stats.SemanticIndirectCalls++
	if typeName != "" {
		if e.fir.ClassNameToID != nil {
			baseType := typeName
			if lt := strings.IndexByte(baseType, '<'); lt >= 0 {
				baseType = baseType[:lt]
			}
			baseType = strings.TrimSuffix(baseType, "?")
			if cid := e.fir.ClassNameToID[baseType]; cid > 0 && !e.fir.ClassIsImplemented[cid] {
				e.state.setRegClass(e.fir.ReturnReg, cid)
			}
		}
		e.emit(indent, "final %s = (%s as %s);%s", tmpName, instance, typeName, dstComment)
		return true
	}
	if dstTypeExpr == "" {
		dstTypeExpr = "dynamic"
	}
	e.emit(indent, "final %s = assertAssignable(%s, %s);%s", tmpName, instance, dstTypeExpr, dstComment)
	return true
}

func formatCoreOperatorCall(name string, args []string) (string, bool) {
	if name == "_StringBase.[]" && len(args) == 2 {
		recv := strings.TrimSpace(args[0])
		idx := strings.TrimSpace(args[1])
		if recv != "" && idx != "" {
			return wrapClosureReceiver(recv) + "[" + idx + "]", true
		}
	}
	return "", false
}

// formatDispatchSelectorCall formats a corroborated DispatchTable selector
// call into idiomatic Dart (property get/set, index/binary/unary operator,
// or receiver.method(...)). Returns false if arguments do not match the
// selector's syntactic arity or if the selector name is not a valid Dart
// identifier/operator.
func formatDispatchSelectorCall(sel DispatchSelectorInfo, args []string) (string, bool) {
	if sel.Name == "" || len(args) == 0 {
		return "", false
	}
	recv := strings.TrimSpace(args[0])
	if recv == "" {
		return "", false
	}
	name := strings.TrimPrefix(sel.Name, "dyn:")
	if name == "" {
		return "", false
	}
	wRecv := wrapClosureReceiver(recv)
	if sel.IsGetter {
		if len(args) == 1 && isValidDartMemberIdent(name) {
			return wRecv + "." + name, true
		}
		return "", false
	}
	if sel.IsSetter {
		if len(args) == 2 && isValidDartMemberIdent(name) {
			return wRecv + "." + name + " = " + strings.TrimSpace(args[1]), true
		}
		return "", false
	}
	switch name {
	case "[]":
		if len(args) == 2 {
			return wRecv + "[" + strings.TrimSpace(args[1]) + "]", true
		}
		return "", false
	case "[]=":
		if len(args) == 3 {
			return wRecv + "[" + strings.TrimSpace(args[1]) + "] = " + strings.TrimSpace(args[2]), true
		}
		return "", false
	case "unary-":
		if len(args) == 1 {
			return "-" + wRecv, true
		}
		return "", false
	case "~":
		if len(args) == 1 {
			return "~" + wRecv, true
		}
		return "", false
	case "==", "+", "-", "*", "/", "~/", "%", "<", "<=", ">", ">=", "&", "|", "^", "<<", ">>", ">>>":
		if len(args) == 2 {
			if right := strings.TrimSpace(args[1]); right != "" {
				return stmt.FormatBinaryText(name, recv, right)
			}
		}
		return "", false
	}
	if !isValidDartMemberIdent(name) {
		return "", false
	}
	rest := ""
	if len(args) > 1 {
		rest = strings.Join(args[1:], ", ")
	}
	return wRecv + "." + name + "(" + rest + ")", true
}

func isValidDartMemberIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if i > 0 && !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func wrapClosureReceiver(expr string) string {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return "closure"
	}
	if strings.ContainsAny(expr, " +-*/%&|^<>?=!~") && !hasBalancedOuterParens(expr) {
		return "(" + expr + ")"
	}
	return expr
}

func stripLeadingClosureArg(argsText, closureExpr string) string {
	trimmed := strings.TrimSpace(argsText)
	if trimmed == "" || closureExpr == "" {
		return argsText
	}
	if trimmed == closureExpr {
		return ""
	}
	prefix := closureExpr + ", "
	if strings.HasPrefix(trimmed, prefix) {
		return strings.TrimSpace(trimmed[len(prefix):])
	}
	return argsText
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

func isSubtypeTestCacheStubName(name string) bool {
	if name == "" {
		return false
	}
	return strings.HasPrefix(name, "Subtype") && strings.HasSuffix(name, "TestCache")
}

// typeTestCallArgs reads TypeTestABI registers for Subtype*TestCache and
// InstanceOf stub calls. Subtype*TestCache does not load DstTypeReg until the
// cache-miss path before InstanceOf (flow_graph_compiler.cc GenerateInstanceOf),
// so includeDstType is false for Subtype*TestCache and true for InstanceOf.
func (e *emitter) typeTestCallArgs(includeDstType bool) ([]string, bool) {
	isARM64 := e.fir.LinkReg != ""
	ttABI, ok := sdk.TypeTestRegs(e.fir.DartVersion, isARM64)
	if !ok {
		return nil, false
	}
	instReg := regNameForABI(isARM64, ttABI.InstanceReg)
	if instReg == "" {
		return nil, false
	}
	instance := e.state.lookupReg(instReg)
	if instance == "" {
		instance = instReg
	}
	if !includeDstType {
		return []string{instance}, true
	}
	dstTypeReg := regNameForABI(isARM64, ttABI.DstTypeReg)
	if dstTypeReg == "" {
		return nil, false
	}
	dstType := ""
	if dt := e.state.Regs[canonReg(dstTypeReg)]; dt != nil {
		if dt.Type().TTSTypeName != "" {
			dstType = dt.Type().TTSTypeName
		} else {
			dstType = ir.Render(dt)
		}
	}
	if dstType == "" {
		dstType = e.state.lookupReg(dstTypeReg)
	}
	if dstType == "" {
		return nil, false
	}
	return []string{instance, dstType}, true
}

func (e *emitter) allocateRecordShape(small bool) (int64, bool) {
	isARM64 := e.fir.LinkReg != ""
	shapeRegNum := sdk.AbsentRegister
	if small {
		abi, ok := sdk.AllocateSmallRecordRegs(e.fir.DartVersion, isARM64)
		if !ok {
			return 0, false
		}
		shapeRegNum = abi.ShapeReg
	} else {
		abi, ok := sdk.AllocateRecordRegs(e.fir.DartVersion, isARM64)
		if !ok {
			return 0, false
		}
		shapeRegNum = abi.ShapeReg
	}
	if shapeRegNum == sdk.AbsentRegister {
		return 0, false
	}
	shapeReg := regNameForABI(isARM64, shapeRegNum)
	if shapeReg == "" {
		return 0, false
	}
	// AllocateRecordInstr / AllocateSmallRecordInstr load Smi::RawValue(shape.AsInt())
	// into kShapeReg (SDK @3.0.5..3.13.0 runtime/vm/compiler/backend/il.cc).
	raw, okI := ir.IntValOf(e.state.lookupRegExpr(shapeReg))
	if !okI || raw < 0 || raw%2 != 0 {
		return 0, false
	}
	return raw >> 1, true
}

func (e *emitter) tryEmitAllocateRecord(tmpName, calleeName string, indent int) (handled, bound bool, shape int64, hasShape bool) {
	var arity int
	var isNamed bool
	switch calleeName {
	case "AllocateRecord2":
		arity = 2
	case "AllocateRecord2Named":
		arity, isNamed = 2, true
	case "AllocateRecord3":
		arity = 3
	case "AllocateRecord3Named":
		arity, isNamed = 3, true
	default:
		return false, false, 0, false
	}
	isARM64 := e.fir.LinkReg != ""
	abi, ok := sdk.AllocateSmallRecordRegs(e.fir.DartVersion, isARM64)
	if !ok {
		return false, false, 0, false
	}
	regNums := []int{abi.Value0Reg, abi.Value1Reg}
	if arity == 3 {
		regNums = append(regNums, abi.Value2Reg)
	}
	vals := make([]string, arity)
	for i, rn := range regNums {
		rName := regNameForABI(isARM64, rn)
		v := e.state.lookupReg(rName)
		if v == "" {
			v = rName
		}
		vals[i] = v
	}
	e.stats.SemanticDirectCalls++
	if !isNamed {
		e.emit(indent, "final %s = (%s);", tmpName, strings.Join(vals, ", "))
		return true, true, int64(arity), true
	}
	shape, hasShape = e.allocateRecordShape(true)
	if hasShape && e.fir.RecordFieldNames != nil {
		if numFields, named, okR := e.fir.RecordFieldNames(shape); okR && numFields == arity && len(named) <= arity {
			numPos := arity - len(named)
			parts := make([]string, arity)
			for i := 0; i < arity; i++ {
				if i < numPos {
					parts[i] = vals[i]
				} else {
					parts[i] = named[i-numPos] + ": " + vals[i]
				}
			}
			e.emit(indent, "final %s = (%s);", tmpName, strings.Join(parts, ", "))
			return true, true, shape, true
		}
	}
	e.emit(indent, "final %s = (%s); // named record", tmpName, strings.Join(vals, ", "))
	return true, true, shape, hasShape
}
