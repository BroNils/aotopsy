package decompiler

import "aotopsy/internal/decompiler/ir"

// Unboxed two-field record returns (F-034). From 2.19.0 a function the
// precompiler marks has_unboxed_record_return returns its record in two
// registers, ReturnReg and SecondReturnReg (sdk.PairReturnSecondReg). The mark
// is not in the snapshot, so the proof is a call site: every register a Dart
// call does not return a value in is clobbered by it (sdk.DartCallClobberedGPRs),
// so code that reads SecondReturnReg after the call, before writing it, is
// reading the second field.
//
// Only a call known to enter Dart code proves it (knownDartCall). A stub keeps
// its own ABI and many preserve every register -- the write barrier, the shared
// slow paths, the type-testing and subtype-test-cache stubs called through the
// object pool -- so a register read after one is the value from before it.

// knownDartCall reports a call that enters a Dart function: a dispatch-table
// call, or a direct call whose callee the snapshot says is a Function.
func knownDartCall(fir *FuncIR, ins Instr) bool {
	if ins.Op != OpCall {
		return false
	}
	if ins.IsDispatchCall {
		return true
	}
	va, direct := parseHexVA(ins.Target)
	if !direct || fir.CalleeAt == nil {
		return false
	}
	ci, ok := fir.CalleeAt(va)
	return ok && !ci.Stub
}

// readsBeforeWrite reports whether the instructions from `from` on read reg
// before anything writes it, up to the first call or control transfer.
func readsBeforeWrite(instrs []Instr, from int, reg string) bool {
	if reg == "" {
		return false
	}
	want := canonReg(reg)
	for _, ins := range instrs[from:] {
		switch ins.Op {
		case OpCall, OpReturn, OpJump:
			return false
		}
		reads, _ := inspectInstrRegUsage(ins, "")
		for _, r := range reads {
			if canonReg(r) == want {
				return true
			}
		}
		for _, d := range ins.DefRegs {
			if canonReg(d) == want {
				return false
			}
		}
		if ins.Op == OpBranch {
			return false
		}
	}
	return false
}

// callReturnsPair reports whether the call at instrs[i] returns an unboxed
// record: a known Dart call whose callee is known to (CalleeInfo.ReturnsPair),
// or after which the code reads SecondReturnReg.
func callReturnsPair(fir *FuncIR, instrs []Instr, i int) bool {
	ins := instrs[i]
	if fir.SecondReturnReg == "" || !knownDartCall(fir, ins) {
		return false
	}
	if va, direct := parseHexVA(ins.Target); direct {
		if ci, _ := fir.CalleeAt(va); ci.ReturnsPair {
			return true
		}
	}
	return readsBeforeWrite(instrs, i+1, fir.SecondReturnReg)
}

// PairReturnCallTargets returns the direct call targets in fir whose call is
// followed by a read of SecondReturnReg: functions proved to return an unboxed
// record. isFunction reports a target that is a Dart function (knownDartCall's
// test, for a FuncIR built before CalleeAt is wired).
func PairReturnCallTargets(fir *FuncIR, isFunction func(va uint64) bool) []uint64 {
	if fir.SecondReturnReg == "" {
		return nil
	}
	var out []uint64
	for _, blk := range fir.Blocks {
		for i, ins := range blk.Instrs {
			va, direct := parseHexVA(ins.Target)
			if ins.Op != OpCall || !direct || !isFunction(va) {
				continue
			}
			if readsBeforeWrite(blk.Instrs, i+1, fir.SecondReturnReg) {
				out = append(out, va)
			}
		}
	}
	return out
}

// bindPairResult makes the two return registers read as the fields of the
// record the call returned, bound to name.
func (e *emitter) bindPairResult(name string) {
	base := ir.TempVar(name, ir.ValType{VMKind: ir.VMObjRecord})
	e.state.setRegFull(e.fir.ReturnReg, &ir.RecordField{Base: base, Index: 1})
	e.state.setRegFull(e.fir.SecondReturnReg, &ir.RecordField{Base: base, Index: 2})
}
