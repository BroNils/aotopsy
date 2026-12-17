package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/sdk"
)

// vmObjKind tracks proven Dart VM internal heap-object kinds in registers and
// frame spill slots so field loads and stores resolve against the SDK-verified
// UntaggedClosure / UntaggedContext layouts instead of raw `.fNN` offsets
// (F-023).
type vmObjKind uint8

const (
	vmObjNone vmObjKind = iota
	vmObjSelfClosure
	vmObjClosure
	vmObjTearOff
	vmObjContext
	vmObjArray
)

func (s *LiftState) setVMObj(reg string, kind vmObjKind) {
	if s == nil || reg == "" || kind == vmObjNone {
		return
	}
	if s.VMObj == nil {
		s.VMObj = make(map[string]vmObjKind)
	}
	s.VMObj[canonReg(reg)] = kind
}

func (s *LiftState) vmObjAt(reg string) vmObjKind {
	if s == nil || reg == "" || len(s.VMObj) == 0 {
		return vmObjNone
	}
	return s.VMObj[canonReg(reg)]
}

// clearVolatileVMObjs drops register VM-object proofs across a call boundary
// while preserving frame spill slots (`local_*`), which live in the caller's
// stack frame and survive calls.
func (s *LiftState) clearVolatileVMObjs() {
	if s == nil || len(s.VMObj) == 0 {
		return
	}
	for k := range s.VMObj {
		if !isFrameSlotName(k) {
			delete(s.VMObj, k)
		}
	}
}

// vmObjAccessExpr renders a tagged displacement access on a proven VM object
// when the access uses non-dot syntax (currently constant-index Array element
// access `base[k]` via ElementAddressForIntIndex, F-025).
func vmObjAccessExpr(fir *FuncIR, kind vmObjKind, baseExpr string, disp int64) (string, bool) {
	if fir == nil || kind != vmObjArray || disp < 0 {
		return "", false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
	if !ok {
		return "", false
	}
	if idx, okIdx := layout.ArrayElementIndex(disp + 1); okIdx {
		return formatSubscriptExpr(baseExpr, fmt.Sprintf("%d", idx)), true
	}
	return "", false
}

// vmObjFieldName resolves an untagged byte offset (raw disp + 1) on a proven
// Closure, Context, or Array object to its semantic Dart field name, along with
// the VM-object kind (if any) or receiver-class hint carried by the loaded value.
func vmObjFieldName(fir *FuncIR, kind vmObjKind, byteOff int64) (name string, loadedKind vmObjKind, loadReceiverClass bool) {
	if fir == nil || byteOff < 0 {
		return "", vmObjNone, false
	}
	switch kind {
	case vmObjArray:
		layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", vmObjNone, false
		}
		if byteOff == layout.ArrayLengthOff {
			return "length", vmObjNone, false
		}
		return "", vmObjNone, false

	case vmObjContext:
		ctx, ok := sdk.ContextObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", vmObjNone, false
		}
		switch {
		case byteOff == ctx.NumVarsOff:
			return "numVariables", vmObjNone, false
		case byteOff == ctx.ParentOff:
			return "parent", vmObjContext, false
		default:
			if idx, okIdx := ctx.VariableIndex(byteOff); okIdx {
				return fmt.Sprintf("captured_%d", idx), vmObjNone, false
			}
		}
		return "", vmObjNone, false

	case vmObjSelfClosure, vmObjClosure, vmObjTearOff:
		clo, ok := sdk.ClosureObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", vmObjNone, false
		}
		ctxOff := clo.ContextOff
		// On Dart 3.13+ (clo.ContextOff < 0), ClosureContextOffset belongs
		// exclusively to this function's own closure parameter (`arg0`), NOT
		// to any inner closure newly allocated via AllocateClosure* (whose
		// ContextIndex may differ).
		if ctxOff < 0 && fir.ClosureContextOffset > 0 && (kind == vmObjSelfClosure || kind == vmObjTearOff) {
			ctxOff = fir.ClosureContextOffset
		}
		switch {
		case ctxOff > 0 && byteOff == ctxOff:
			if kind == vmObjTearOff && clo.TearOffContextIsReceiver {
				return "receiver", vmObjNone, true
			}
			return "context", vmObjContext, false
		case clo.FunctionOff > 0 && byteOff == clo.FunctionOff:
			return "function", vmObjNone, false
		case clo.HashOff > 0 && byteOff == clo.HashOff:
			return "hash", vmObjNone, false
		case clo.EntryPointOff > 0 && byteOff == clo.EntryPointOff:
			return "entryPoint", vmObjNone, false
		case clo.LengthAndFlagsOff > 0 && byteOff == clo.LengthAndFlagsOff:
			return "lengthAndFlags", vmObjNone, false
		case clo.InstantiatorTAOff > 0 && byteOff == clo.InstantiatorTAOff:
			return "instantiatorTypeArguments", vmObjNone, false
		case clo.FunctionTAOff > 0 && byteOff == clo.FunctionTAOff:
			return "functionTypeArguments", vmObjNone, false
		case clo.DelayedTAOff > 0 && byteOff == clo.DelayedTAOff:
			return "delayedTypeArguments", vmObjNone, false
		}
	}
	return "", vmObjNone, false
}

// allocVMObjForStub identifies Dart VM allocation stubs that return a Context,
// Closure, or Array object in ReturnReg across Dart 2.10..3.13:
//   - Context: AllocateContext, AllocateContext1..8, CloneContext
//   - Closure: AllocateClosure, AllocateClosure1..4, AllocateClosureGeneric,
//     AllocateClosureTA, AllocateClosureTAGeneric, new _Closure,
//     AllocationStub__Closure (with optional ELF `stub `, `_iso_stub_`, `Stub_` prefixes).
//   - Array: AllocateArray (fixed-length VM Array backed by Array::data_offset).
func allocVMObjForStub(symName string) vmObjKind {
	raw := strings.TrimSpace(cleanCalleeName(symName))
	if raw == "new _Closure" {
		return vmObjClosure
	}
	name := strings.TrimPrefix(raw, "stub ")
	if idx := strings.LastIndex(name, "."); idx >= 0 {
		name = name[idx+1:]
	}
	for {
		switch {
		case strings.HasPrefix(name, "_iso_stub_"):
			name = strings.TrimPrefix(name, "_iso_stub_")
			continue
		case strings.HasPrefix(name, "Stub_"):
			name = strings.TrimPrefix(name, "Stub_")
			continue
		case strings.HasPrefix(name, "_"):
			name = strings.TrimPrefix(name, "_")
			continue
		}
		break
	}
	trimmed := strings.TrimSuffix(name, "Stub")
	switch {
	case trimmed == "CloneContext" || isAllocStubWithOptionalDigits(trimmed, "AllocateContext"):
		return vmObjContext
	case trimmed == "AllocationStub__Closure" ||
		trimmed == "AllocateClosureGeneric" ||
		trimmed == "AllocateClosureTA" ||
		trimmed == "AllocateClosureTAGeneric" ||
		isAllocStubWithOptionalDigits(trimmed, "AllocateClosure"):
		return vmObjClosure
	case trimmed == "AllocateArray":
		return vmObjArray
	}
	return vmObjNone
}

func isAllocStubWithOptionalDigits(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// callAllocVMObj returns the VM object kind returned by direct call ins, if
// its symbol resolves to an AllocateContext* or AllocateClosure* stub.
func callAllocVMObj(ins Instr, symbols SymbolLookup) vmObjKind {
	if symbols == nil {
		return vmObjNone
	}
	va, ok := parseHexVA(ins.Target)
	if !ok {
		return vmObjNone
	}
	sym, ok := symbols(va)
	if !ok || sym == "" {
		return vmObjNone
	}
	return allocVMObjForStub(sym)
}
