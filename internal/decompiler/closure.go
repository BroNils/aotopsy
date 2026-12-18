package decompiler

import (
	"fmt"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

func (s *LiftState) setVMObj(reg string, kind ir.VMObjKind) {
	if s == nil || reg == "" || kind == ir.VMObjNone {
		return
	}
	key := canonReg(reg)
	cur := s.Regs[key]
	if cur == nil {
		s.Regs[key] = ir.RawRegVar(key, ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: kind, NonNull: true})
		return
	}
	vt := cur.Type()
	vt.VMKind = kind
	if kind != ir.VMObjRecord {
		vt.RecordShape = 0
		vt.HasRecordShape = false
	}
	if vt.Repr == ir.ReprUnknown {
		vt.Repr = ir.ReprTaggedPtr
	}
	s.Regs[key] = cur.WithType(vt)
}

func (s *LiftState) vmObjAt(reg string) ir.VMObjKind {
	if s == nil || reg == "" {
		return ir.VMObjNone
	}
	e := s.Regs[canonReg(reg)]
	if e == nil {
		return ir.VMObjNone
	}
	return e.Type().VMKind
}

// clearVolatileVMObjs drops register VM-object proofs across a call boundary
// while preserving frame spill slots (`local_*`), which live in the caller's
// stack frame and survive calls.
func (s *LiftState) clearVolatileVMObjs() {
	if s == nil || len(s.Regs) == 0 {
		return
	}
	for k, e := range s.Regs {
		if isFrameSlotName(k) || e == nil {
			continue
		}
		vt := e.Type()
		cleared := vt.ClearVolatileProofs()
		cleared.VMKind = ir.VMObjNone
		if cleared == vt {
			continue
		}
		if !isTrackedValue(k, e) && !cleared.HasSemanticProof() {
			delete(s.Regs, k)
		} else {
			s.Regs[k] = e.WithType(cleared)
		}
	}
}

// vmObjAccessExpr builds an ir.Index node for a constant-index Array or
// TypeArguments element access `base[k]` (F-025).
func vmObjAccessExpr(fir *FuncIR, kind ir.VMObjKind, baseExpr ir.Expr, disp int64) (ir.Expr, bool) {
	if fir == nil || disp < 0 {
		return nil, false
	}
	switch kind {
	case ir.VMObjArray:
		layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return nil, false
		}
		if idx, okIdx := layout.ArrayElementIndex(disp + 1); okIdx {
			return &ir.Index{
				Base:     baseExpr,
				Idx:      ir.IntConst(int64(idx)),
				Scale:    layout.ArrayElemSize,
				DataDisp: layout.ArrayDataOff - 1,
			}, true
		}
	case ir.VMObjTypeArguments:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok || core.TypeArgsTypesOff < 0 || core.TypeArgsElemSize <= 0 {
			return nil, false
		}
		byteOff := disp + 1
		if byteOff >= core.TypeArgsTypesOff && (byteOff-core.TypeArgsTypesOff)%core.TypeArgsElemSize == 0 {
			idx := (byteOff - core.TypeArgsTypesOff) / core.TypeArgsElemSize
			return &ir.Index{
				Base:     baseExpr,
				Idx:      ir.IntConst(idx),
				Scale:    core.TypeArgsElemSize,
				DataDisp: core.TypeArgsTypesOff - 1,
				ValType:  ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjType},
			}, true
		}
	}
	return nil, false
}

func (s *LiftState) setRecordShape(reg string, shape int64) {
	if s == nil || reg == "" || shape <= 0 {
		return
	}
	key := canonReg(reg)
	cur := s.Regs[key]
	if cur == nil {
		s.Regs[key] = ir.RawRegVar(key, ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: ir.VMObjRecord, NonNull: true, RecordShape: shape, HasRecordShape: true})
		return
	}
	vt := cur.Type()
	vt.VMKind = ir.VMObjRecord
	vt.RecordShape = shape
	vt.HasRecordShape = true
	if vt.Repr == ir.ReprUnknown {
		vt.Repr = ir.ReprTaggedPtr
	}
	s.Regs[key] = cur.WithType(vt)
}

// vmObjFieldName resolves an untagged byte offset (raw disp + 1) on a proven
// VM-native Untagged* object to its semantic Dart field name, along with the
// VM-object kind (if any) or receiver-class hint carried by the loaded value.
func vmObjFieldName(fir *FuncIR, baseVT ir.ValType, byteOff int64) (name string, loadedKind ir.VMObjKind, loadReceiverClass bool) {
	if fir == nil || byteOff < 0 {
		return "", ir.VMObjNone, false
	}
	switch baseVT.VMKind {
	case ir.VMObjArray:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch byteOff {
		case core.ArrayTypeArgsOff:
			return "typeArguments", ir.VMObjTypeArguments, false
		case core.ArrayLengthOff:
			return "length", ir.VMObjNone, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjGrowableList:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch byteOff {
		case core.GrowableTypeArgsOff:
			return "typeArguments", ir.VMObjTypeArguments, false
		case core.GrowableLengthOff:
			return "length", ir.VMObjNone, false
		case core.GrowableDataOff:
			return "data", ir.VMObjArray, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjOneByteString, ir.VMObjTwoByteString:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		if byteOff == core.StringLengthOff {
			return "length", ir.VMObjNone, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjMap, ir.VMObjSet:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch byteOff {
		case core.LinkedHashTypeArgsOff:
			return "typeArguments", ir.VMObjTypeArguments, false
		case core.LinkedHashIndexOff:
			return "index", ir.VMObjNone, false
		case core.LinkedHashHashMaskOff:
			return "hashMask", ir.VMObjNone, false
		case core.LinkedHashDataOff:
			return "data", ir.VMObjArray, false
		case core.LinkedHashUsedDataOff:
			return "usedData", ir.VMObjNone, false
		case core.LinkedHashDeletedKeysOff:
			return "deletedKeys", ir.VMObjNone, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjTypedData:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch byteOff {
		case core.PointerBaseDataOff:
			return "data", ir.VMObjNone, false
		case core.TypedDataBaseLengthOff:
			return "length", ir.VMObjNone, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjRecord:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		if core.RecordShapeOff > 0 && byteOff == core.RecordShapeOff {
			return "shape", ir.VMObjNone, false
		}
		if baseVT.HasRecordShape && fir.RecordFieldNames != nil &&
			core.RecordElementsStartOff > 0 && core.RecordFieldSize > 0 &&
			byteOff >= core.RecordElementsStartOff && (byteOff-core.RecordElementsStartOff)%core.RecordFieldSize == 0 {
			idx := int((byteOff - core.RecordElementsStartOff) / core.RecordFieldSize)
			if numFields, named, okR := fir.RecordFieldNames(baseVT.RecordShape); okR && idx >= 0 && idx < numFields {
				numPos := numFields - len(named)
				if idx < numPos {
					return fmt.Sprintf("$%d", idx+1), ir.VMObjNone, false
				}
				return named[idx-numPos], ir.VMObjNone, false
			}
		}
		return "", ir.VMObjNone, false

	case ir.VMObjSuspendState:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch byteOff {
		case core.SuspendStatePCOff:
			return "pc", ir.VMObjNone, false
		case core.SuspendStateFuncDataOff:
			return "functionData", ir.VMObjNone, false
		case core.SuspendStateThenCallbackOff:
			return "thenCallback", ir.VMObjClosure, false
		case core.SuspendStateErrorCallbackOff:
			return "errorCallback", ir.VMObjClosure, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjType:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch byteOff {
		case core.AbstractTypeTTSEntryOff:
			return "typeTestStubEntryPoint", ir.VMObjNone, false
		case core.AbstractTypeFlagsOff:
			return "flags", ir.VMObjNone, false
		case core.TypeArgumentsFieldOff:
			return "typeArguments", ir.VMObjTypeArguments, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjTypeArguments:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch byteOff {
		case core.TypeArgsLengthOff:
			return "length", ir.VMObjNone, false
		case core.TypeArgsHashOff:
			return "hash", ir.VMObjNone, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjIsolateGroup:
		core, ok := sdk.CoreVMObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch {
		case core.IsolateGroupClassTableOff >= 0 && byteOff == core.IsolateGroupClassTableOff:
			return "classTable", ir.VMObjNone, false
		case core.IsolateGroupCachedClassTableOff >= 0 && byteOff == core.IsolateGroupCachedClassTableOff:
			return "cachedClassTable", ir.VMObjNone, false
		case core.IsolateGroupObjectStoreOff >= 0 && byteOff == core.IsolateGroupObjectStoreOff:
			return "objectStore", ir.VMObjNone, false
		}
		return "", ir.VMObjNone, false

	case ir.VMObjContext:
		ctx, ok := sdk.ContextObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		switch {
		case byteOff == ctx.NumVarsOff:
			return "numVariables", ir.VMObjNone, false
		case byteOff == ctx.ParentOff:
			return "parent", ir.VMObjContext, false
		default:
			if idx, okIdx := ctx.VariableIndex(byteOff); okIdx {
				return fmt.Sprintf("captured_%d", idx), ir.VMObjNone, false
			}
		}
		return "", ir.VMObjNone, false

	case ir.VMObjSelfClosure, ir.VMObjClosure, ir.VMObjTearOff:
		clo, ok := sdk.ClosureObjectLayout(fir.DartVersion, fir.CompressedPointers)
		if !ok {
			return "", ir.VMObjNone, false
		}
		ctxOff := clo.ContextOff
		if ctxOff < 0 && fir.ClosureContextOffset > 0 && (baseVT.VMKind == ir.VMObjSelfClosure || baseVT.VMKind == ir.VMObjTearOff) {
			ctxOff = fir.ClosureContextOffset
		}
		switch {
		case ctxOff > 0 && byteOff == ctxOff:
			if baseVT.VMKind == ir.VMObjTearOff && clo.TearOffContextIsReceiver {
				return "receiver", ir.VMObjNone, true
			}
			return "context", ir.VMObjContext, false
		case clo.FunctionOff > 0 && byteOff == clo.FunctionOff:
			return "function", ir.VMObjNone, false
		case clo.HashOff > 0 && byteOff == clo.HashOff:
			return "hash", ir.VMObjNone, false
		case clo.EntryPointOff > 0 && byteOff == clo.EntryPointOff:
			return "entryPoint", ir.VMObjNone, false
		case clo.LengthAndFlagsOff > 0 && byteOff == clo.LengthAndFlagsOff:
			return "lengthAndFlags", ir.VMObjNone, false
		case clo.InstantiatorTAOff > 0 && byteOff == clo.InstantiatorTAOff:
			return "instantiatorTypeArguments", ir.VMObjTypeArguments, false
		case clo.FunctionTAOff > 0 && byteOff == clo.FunctionTAOff:
			return "functionTypeArguments", ir.VMObjTypeArguments, false
		case clo.DelayedTAOff > 0 && byteOff == clo.DelayedTAOff:
			return "delayedTypeArguments", ir.VMObjTypeArguments, false
		}
	}
	return "", ir.VMObjNone, false
}

// allocVMObjForStub identifies Dart VM allocation stubs that return a known
// VM-native Untagged* object in ReturnReg across Dart 2.10..3.13.
func allocVMObjForStub(symName string) ir.VMObjKind {
	raw := strings.TrimSpace(cleanCalleeName(symName))
	if raw == "new _Closure" {
		return ir.VMObjClosure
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
		return ir.VMObjContext
	case trimmed == "AllocationStub__Closure" ||
		trimmed == "AllocateClosureGeneric" ||
		trimmed == "AllocateClosureTA" ||
		trimmed == "AllocateClosureTAGeneric" ||
		isAllocStubWithOptionalDigits(trimmed, "AllocateClosure"):
		return ir.VMObjClosure
	case trimmed == "AllocateArray":
		return ir.VMObjArray
	case trimmed == "AllocateGrowableArray" || trimmed == "AllocationStub__GrowableList":
		return ir.VMObjGrowableList
	case trimmed == "AllocateOneByteString" || trimmed == "allocateOneByteString":
		return ir.VMObjOneByteString
	case trimmed == "AllocateTwoByteString" || trimmed == "allocateTwoByteString":
		return ir.VMObjTwoByteString
	case strings.HasPrefix(trimmed, "AllocateRecord"):
		return ir.VMObjRecord
	case trimmed == "AllocateSuspendState" || trimmed == "CloneSuspendState":
		return ir.VMObjSuspendState
	}
	return ir.VMObjNone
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
// its symbol resolves to an AllocateContext*, AllocateClosure*, or AllocateArray stub.
func callAllocVMObj(ins Instr, symbols SymbolLookup) ir.VMObjKind {
	if symbols == nil {
		return ir.VMObjNone
	}
	va, ok := parseHexVA(ins.Target)
	if !ok {
		return ir.VMObjNone
	}
	sym, ok := symbols(va)
	if !ok || sym == "" {
		return ir.VMObjNone
	}
	return allocVMObjForStub(sym)
}
