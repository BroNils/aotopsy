package decompiler

import (
	"fmt"
	"maps"
	"math"
	"sort"
	"strconv"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/sdk"
)

// LiftState is the per-function symbolic-execution state: registers and frame
// spill slots map to immutable typed SSA expressions (ir.Expr) carrying both
// the AST and its proven ValType lattice metadata (ClassID, IsClassID, IsBool,
// VMKind, THRStub, NativeTransition, TTSTypeName).
type LiftState struct {
	Regs   map[string]ir.Expr // canonical register or frame slot (`local_mN`) -> typed Expr
	Locals map[int64]string   // frame-relative byte offset -> local var name (shared by reference)

	// Cmp records the operands, width, kind, and classId/bool provenance of
	// the last flag-setting comparison instruction.
	Cmp ir.CmpState

	// DivDividend is {RAX value, RDX value} right after an x86 CQO/CDQ.
	DivDividend [2]ir.Expr

	// Pool resolves an object-pool index to its display text.
	Pool PoolLookup

	// OutSlots maps the SP-relative byte offset of an outgoing-argument slot
	// (`[SP + disp]`, disp >= 0) to its value in the CURRENT block (>= 3.0.5).
	OutSlots map[int64]ir.Expr

	// Pushed is the Dart stack pointer as a stack of values pushed in the
	// CURRENT block, deepest first (stackmodel.go).
	Pushed []stackEntry
	// FreshAllocs names the temps bound to an allocation stub's result in the
	// CURRENT block that have not escaped since (stored anywhere but a frame
	// slot, or passed to a call). Only those objects are provably unreachable
	// through any other expression (pinAliasedMemBeforeStore). Per block,
	// because a loop can carry an object that escaped in the previous
	// iteration into a block the walk emits before the escaping store.
	FreshAllocs map[string]bool
	// Restored lists the `push(...)` statements whose value a pop has just
	// taken back: a save/restore, not an argument.
	Restored []string

	// ICSite is the CallSiteData object (UnlinkedCall / MegamorphicCache) a call
	// sequence loaded into IC_DATA_REG in the CURRENT block, nil when none.
	ICSite *CallSite

	// InFfiNative is true between `THR.exit_through_ffi = 1` and
	// `THR.exit_through_ffi = 0` inside FfiCallInstr (SDK @3.9.2..3.13.0
	// il_{arm64,x64}.cc). Preserved across safepoint stub calls and CFG joins.
	InFfiNative bool

	// Spills holds `var _tN = <expr>;` declarations produced by setReg when a
	// forwarded expression outgrew maxForwardedExprLen / maxForwardedExprCost.
	Spills []string
	// spillSeq numbers those temporaries (shared pointer per function).
	spillSeq *int

	// CurrentAddr is the PC of the instruction currently being lifted, used
	// to query per-PC typetrack metadata (FuncIR.FieldReceiverClassAt).
	CurrentAddr uint64

	// FpuRetSpeculative is true when FpuReturnReg only holds a speculative copy
	// of a non-stub call's return temporary (from bindReturnReg) rather than an
	// explicit FP write or seeded FPU parameter.
	FpuRetSpeculative bool
	// LastReturnIsFpu is true when the most recent explicit write to either
	// ReturnReg or FpuReturnReg wrote FpuReturnReg.
	LastReturnIsFpu bool
}

// AttachSpillSink makes this state materialize over-long expressions into named
// temporaries instead of dropping them.
func (s *LiftState) AttachSpillSink(seq *int) { s.spillSeq = seq }

// TakeSpills returns and clears the pending temporary declarations.
func (s *LiftState) TakeSpills() []string {
	if len(s.Spills) == 0 {
		return nil
	}
	out := s.Spills
	s.Spills = nil
	return out
}

// newLiftState seeds the registers that hold a known value for the whole of
// generated code (ARM64 R22 = Object::null()).
func newLiftState(nullReg string) *LiftState {
	s := &LiftState{
		Regs:   make(map[string]ir.Expr),
		Locals: make(map[int64]string),
	}
	if nullReg != "" {
		s.Regs[canonReg(nullReg)] = ir.NullConst()
	}
	return s
}

// Clone returns a snapshot for branch exploration. Locals is intentionally
// shared by reference (frame-global); Regs copies immutable ir.Expr pointers
// directly without re-running setReg.
func (s *LiftState) Clone() *LiftState {
	c := &LiftState{
		Regs:              make(map[string]ir.Expr, len(s.Regs)),
		Locals:            s.Locals,
		Cmp:               s.Cmp,
		DivDividend:       s.DivDividend,
		Pool:              s.Pool,
		ICSite:            s.ICSite,
		InFfiNative:       s.InFfiNative,
		FpuRetSpeculative: s.FpuRetSpeculative,
		LastReturnIsFpu:   s.LastReturnIsFpu,
		spillSeq:          s.spillSeq,
	}
	for k, v := range s.Regs {
		c.Regs[k] = v
	}
	if len(s.OutSlots) > 0 {
		c.OutSlots = make(map[int64]ir.Expr, len(s.OutSlots))
		for k, v := range s.OutSlots {
			c.OutSlots[k] = v
		}
	}
	if len(s.Pushed) > 0 {
		c.Pushed = cloneStack(s.Pushed)
	}
	c.FreshAllocs = maps.Clone(s.FreshAllocs)
	return c
}

// MergeJoin merges two branch states (taken and fallthrough) conservatively:
// a value survives iff both paths prove the same expression, and ValType facts
// are joined via lattice meet. Disagreement drops the value while keeping any
// shared type provenance (e.g. both arms produce a bool or same ClassID).
func (s *LiftState) MergeJoin(taken, fall *LiftState) *LiftState {
	capHint := len(taken.Regs)
	if len(fall.Regs) < capHint {
		capHint = len(fall.Regs)
	}
	merged := &LiftState{
		Regs:              make(map[string]ir.Expr, capHint),
		Locals:            s.Locals,
		Pool:              s.Pool,
		InFfiNative:       taken.InFfiNative && fall.InFfiNative,
		FpuRetSpeculative: taken.FpuRetSpeculative || fall.FpuRetSpeculative,
		LastReturnIsFpu:   taken.LastReturnIsFpu && fall.LastReturnIsFpu,
		spillSeq:          s.spillSeq,
	}
	for reg, tv := range taken.Regs {
		fv, ok := fall.Regs[reg]
		if !ok || tv == nil || fv == nil {
			continue
		}
		joinedVT := tv.Type().Join(fv.Type())
		if isTrackedValue(reg, tv) && isTrackedValue(reg, fv) && ir.EqualValue(tv, fv) {
			merged.Regs[reg] = tv.WithType(joinedVT)
		} else if joinedVT != (ir.ValType{}) {
			merged.Regs[reg] = ir.RawRegVar(reg, joinedVT)
		}
	}
	if taken.Cmp.Valid && fall.Cmp.Valid && taken.Cmp.Equal(fall.Cmp) {
		merged.Cmp = taken.Cmp
	}
	return merged
}

func (s *LiftState) clearCmp() {
	s.Cmp = ir.CmpState{}
}

func (s *LiftState) setCmp(a, b ir.Expr, ok bool, bits int, kind ir.CmpKind) {
	if !ok {
		s.Cmp = ir.CmpState{}
		return
	}
	s.Cmp = ir.CmpState{
		Valid: true,
		LHS:   a,
		RHS:   b,
		Bits:  bits,
		Kind:  kind,
	}
}

func (s *LiftState) setClassIDReg(reg string) {
	if s == nil || reg == "" {
		return
	}
	key := canonReg(reg)
	cur := s.Regs[key]
	if cur == nil {
		s.Regs[key] = ir.RawRegVar(key, ir.ValType{Repr: ir.ReprClassID, IsClassID: true, NonNull: true})
		return
	}
	vt := cur.Type()
	vt.IsClassID = true
	if vt.Repr == ir.ReprUnknown {
		vt.Repr = ir.ReprClassID
	}
	s.Regs[key] = cur.WithType(vt)
}

func (s *LiftState) isClassIDReg(reg string) bool {
	if s == nil || reg == "" {
		return false
	}
	e := s.Regs[canonReg(reg)]
	return e != nil && e.Type().IsClassID
}

func (s *LiftState) setRegClass(reg string, cid int) {
	if s == nil || cid <= 0 || reg == "" {
		return
	}
	key := canonReg(reg)
	cur := s.Regs[key]
	if cur == nil {
		s.Regs[key] = ir.RawRegVar(key, ir.ValType{Repr: ir.ReprTaggedPtr, ClassID: cid})
		return
	}
	vt := cur.Type()
	vt.ClassID = cid
	if vt.Repr == ir.ReprUnknown {
		vt.Repr = ir.ReprTaggedPtr
	}
	s.Regs[key] = cur.WithType(vt)
}

func (s *LiftState) regClassAt(reg string) int {
	if s == nil || reg == "" {
		return 0
	}
	e := s.Regs[canonReg(reg)]
	if e == nil {
		return 0
	}
	return e.Type().ClassID
}

func (s *LiftState) clearRegClass(reg string) {
	if s == nil || reg == "" {
		return
	}
	key := canonReg(reg)
	cur := s.Regs[key]
	if cur == nil {
		return
	}
	vt := cur.Type()
	vt.ClassID = 0
	vt.IsClassID = false
	vt.IsBool = false
	vt.VMKind = ir.VMObjNone
	vt.RecordShape = 0
	vt.HasRecordShape = false
	if vt.Repr == ir.ReprBool || vt.Repr == ir.ReprClassID {
		vt.Repr = ir.ReprUnknown
	}
	if !isTrackedValue(key, cur) && vt == (ir.ValType{}) {
		delete(s.Regs, key)
		return
	}
	s.Regs[key] = cur.WithType(vt)
}

func (s *LiftState) setTHRStub(reg, stubName string) {
	if s == nil || reg == "" || stubName == "" {
		return
	}
	key := canonReg(reg)
	s.Regs[key] = ir.RawRegVar(key, ir.ValType{THRStub: stubName})
}

func (s *LiftState) setNativeTransition(reg string) {
	if s == nil || reg == "" {
		return
	}
	key := canonReg(reg)
	s.Regs[key] = ir.RawRegVar(key, ir.ValType{NativeTransition: true})
}

func cmpBitWidthFromOperand(op string) int {
	op = strings.ToLower(strings.TrimSpace(op))
	op = strings.Trim(op, "[](),")
	if strings.HasPrefix(op, "xmm") ||
		(len(op) > 1 && (op[0] == 'd' || op[0] == 's') && isAllDigits(op[1:])) {
		return 0
	}
	if (strings.HasPrefix(op, "x") || strings.HasPrefix(op, "w")) && len(op) > 1 {
		if op == "xzr" || op == "sp" || op[0] == 'x' {
			return 64
		}
		if op == "wzr" || op[0] == 'w' {
			return 32
		}
	}
	switch op {
	case "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
		"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15":
		return 64
	case "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
		"r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
		"r8l", "r9l", "r10l", "r11l", "r12l", "r13l", "r14l", "r15l":
		return 32
	case "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
		"r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w":
		return 16
	case "al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl",
		"r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b":
		return 8
	}
	return 0
}

func instructionClobbersCmp(fir *FuncIR, mnemonic string) bool {
	mnemonic = strings.ToLower(strings.TrimSpace(mnemonic))
	switch mnemonic {
	case "cmp", "cmn", "tst", "test", "fcmp", "fcmpe", "comisd", "comiss", "ucomisd", "ucomiss":
		return false
	}
	switch mnemonic {
	case "adds", "subs", "ands", "bics", "adcs", "sbcs", "negs":
		return true
	}
	if fir == nil || fir.ThreadReg != sdk.X86ThreadRegStr {
		return false
	}
	switch mnemonic {
	case "add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec", "neg",
		"shl", "sal", "shr", "sar", "rol", "ror", "imul", "mul", "div", "idiv",
		"bt", "btc", "btr", "bts":
		return true
	}
	return false
}

func isInPlacePointerDecompressionInstr(fir *FuncIR, ins Instr) bool {
	if fir == nil || ins.Op != OpOther {
		return false
	}
	mnemonic, ops := instrText(ins)
	if mnemonic != "add" {
		return false
	}
	if len(ops) == 2 {
		return isPointerDecompression(fir, mnemonic, ops[1], "")
	}
	if len(ops) >= 3 && canonReg(ops[0]) == canonReg(ops[1]) {
		shiftTok := ""
		if len(ops) >= 4 {
			shiftTok = ops[3]
		}
		return isPointerDecompression(fir, mnemonic, ops[2], shiftTok)
	}
	return false
}

func (s *LiftState) clearWrittenRegClasses(fir *FuncIR, ins Instr) {
	if len(s.Regs) == 0 || isInPlacePointerDecompressionInstr(fir, ins) {
		return
	}
	if ins.Op == OpOther {
		mn, ops := instrText(ins)
		switch mn {
		case "ldr", "ldur", "ldp", "ldrsw", "ldrb", "ldrh", "ldurb", "ldurh", "ldursw",
			"ldrsb", "ldursb", "ldrsh", "ldursh", "ldar", "ldarb", "ldarh", "ldapr",
			"mov", "movzxb", "movzxw", "movsxb", "movsxw", "movsxd":
			// Modeled loads and moves read their source/base operand (which may
			// alias dst, e.g. `ldr x0, [x0, #7]` or `mov rax, [rax+7]`) before
			// unconditionally overwriting dst via s.setReg (which drops any stale
			// ClassID unless propagateLoadedFieldClass or reg-to-reg mov sets it).
			if len(ops) >= 2 && !strings.HasPrefix(strings.TrimSpace(ops[0]), "[") {
				return
			}
		}
	}
	_, writes := inspectInstrRegUsage(ins, "")
	for _, w := range writes {
		c := canonReg(w)
		cur := s.Regs[c]
		if cur == nil || cur.Type().ClassID == 0 {
			continue
		}
		vt := cur.Type()
		vt.ClassID = 0
		if !isTrackedValue(c, cur) && vt == (ir.ValType{}) {
			delete(s.Regs, c)
		} else {
			s.Regs[c] = cur.WithType(vt)
		}
	}
}

// thrStubAtOffset resolves a Thread-relative byte offset to a VM/cached stub
// name using both ThreadStubOffsets (CACHED_VM_STUBS_ADDRESSES_LIST) and
// ThreadFieldNames (CACHED_FUNCTION_ENTRY_POINTS_LIST such as
// suspend_state_*_entry_point).
func thrStubAtOffset(fir *FuncIR, off int64) (string, bool) {
	if fir == nil {
		return "", false
	}
	if fir.ThreadStubOffsets != nil {
		if name, ok := fir.ThreadStubOffsets[off]; ok {
			return name, true
		}
	}
	if fir.ThreadFieldNames != nil {
		if name, ok := fir.ThreadFieldNames[off]; ok &&
			strings.HasPrefix(name, "suspend_state_") && strings.HasSuffix(name, "_entry_point") {
			return name, true
		}
	}
	return "", false
}

func memBaseValType(s *LiftState, memTok string) ir.ValType {
	if s == nil {
		return ir.ValType{}
	}
	if _, indexed := parseMemIndex(memTok); indexed {
		return ir.ValType{}
	}
	if op := parseOperand(memTok); op.isMem {
		if e := s.Regs[canonReg(op.memBase)]; e != nil {
			return e.Type()
		}
	}
	return ir.ValType{}
}

func regNameForABI(isARM64 bool, reg int) string {
	if reg < 0 {
		return ""
	}
	if isARM64 {
		return sdk.ARM64RegName(reg)
	}
	return sdk.X86RegName(reg)
}

func propagateLoadedFieldClass(fir *FuncIR, s *LiftState, dst, memTok string, baseVT ir.ValType) {
	if _, indexed := parseMemIndex(memTok); indexed {
		return
	}
	op := parseOperand(memTok)
	if !op.isMem {
		return
	}
	disp := int64(0)
	if op.hasDisp {
		disp = op.memDisp
	}
	baseLower := strings.ToLower(op.memBase)
	if baseLower == fir.FrameReg && op.hasDisp {
		slotKey := localName(op.memDisp)
		if se := s.Regs[slotKey]; se != nil {
			svt := se.Type()
			if svt.IsClassID {
				s.setClassIDReg(dst)
			}
			if svt.IsBool || isBoolLiteralExpr(se) {
				s.setBoolReg(dst)
			}
			if svt.VMKind != ir.VMObjNone {
				s.setVMObj(dst, svt.VMKind)
			}
			if svt.ClassID > 0 {
				s.setRegClass(dst, svt.ClassID)
			}
		}
	}
	if baseLower == fir.stackParamBase && baseLower != fir.FrameReg && fir.boolStackSlots[disp] {
		s.setBoolReg(dst)
	}
	if fir.hasClosureParamSlot && baseLower == fir.stackParamBase && baseLower != fir.FrameReg && disp == fir.closureParamSlot {
		if fir.IsTearOff {
			s.setVMObj(dst, ir.VMObjTearOff)
		} else if fir.IsClosure {
			s.setVMObj(dst, ir.VMObjSelfClosure)
		}
		return
	}
	if fir.hasReceiverStackSlot && fir.ReceiverClassID > 0 &&
		baseLower == fir.stackParamBase && disp == fir.receiverStackSlot {
		s.setRegClass(dst, fir.ReceiverClassID)
		return
	}
	if !op.hasDisp || op.memDisp < 0 {
		return
	}
	fieldOff := op.memDisp + 1
	isARM64 := fir.LinkReg != ""

	// 1. Assembler::BranchLink / CallCodeThroughPool: loading Code::entry_point_offset()
	// from a pool-loaded Code object (SDK @3.9.2 assembler_arm64.cc:756-768).
	if baseVT.VMKind == ir.VMObjCode && baseVT.CodeTarget != "" && sdk.IsCodeEntryPointOffset(fir.DartVersion, fieldOff) {
		if cur := s.Regs[canonReg(dst)]; cur != nil {
			vt := cur.Type()
			vt.CodeTarget = baseVT.CodeTarget
			vt.IsCodeEntry = true
			s.Regs[canonReg(dst)] = cur.WithType(vt)
		}
		return
	}

	// 2. ClosureCallInstr: loading Closure::entry_point_offset() from ReturnReg (R0/RAX)
	// into ClosureCallEntryReg (R2/RCX) (SDK @3.9.2 il_arm64.cc:649-672, il_x64.cc:6424-6450).
	if cloLayout, ok := sdk.ClosureObjectLayout(fir.DartVersion, fir.CompressedPointers); ok &&
		cloLayout.EntryPointOff > 0 && fieldOff == cloLayout.EntryPointOff {
		if epReg, ok2 := sdk.ClosureCallEntryReg(fir.DartVersion, isARM64); ok2 &&
			canonReg(dst) == canonReg(regNameForABI(isARM64, epReg)) &&
			canonReg(op.memBase) == canonReg(fir.ReturnReg) {
			if cur := s.Regs[canonReg(dst)]; cur != nil {
				vt := cur.Type()
				vt.IsClosureEntry = true
				s.Regs[canonReg(dst)] = cur.WithType(vt)
			}
			return
		}
	}

	// 3. FlowGraphCompiler::GenerateTTSCall (ARM64): loading
	// AbstractType::type_test_stub_entry_point_offset() (8, disp=7) into
	// TTSInternalRegs::kScratchReg (R9) from TypeTestABI::kDstTypeReg (R8) or
	// TypeTestABI::kScratchReg (R4, TypeParameter) or any proven VMObjType.
	// SDK @3.9.2 flow_graph_compiler_arm64.cc:190-201.
	if atOff, ok := sdk.AbstractTypeTTSEntryPointOffset(fir.DartVersion); ok && fieldOff == atOff {
		isTTSLoad := baseVT.VMKind == ir.VMObjType
		if !isTTSLoad && isARM64 {
			if ttsScratch, okS := sdk.TTSInternalScratchReg(fir.DartVersion, true); okS &&
				canonReg(dst) == canonReg(regNameForABI(true, ttsScratch)) {
				if ttABI, okA := sdk.TypeTestRegs(fir.DartVersion, true); okA {
					bCanon := canonReg(op.memBase)
					if bCanon == canonReg(regNameForABI(true, ttABI.DstTypeReg)) ||
						bCanon == canonReg(regNameForABI(true, ttABI.ScratchReg)) ||
						(fir.DartVersion == "2.10.0" && bCanon == canonReg(regNameForABI(true, ttsScratch))) {
						isTTSLoad = true
					}
				}
			}
		}
		if isTTSLoad {
			if cur := s.Regs[canonReg(dst)]; cur != nil {
				vt := cur.Type()
				vt.IsTTSEntry = true
				if baseVT.TTSTypeName != "" {
					vt.TTSTypeName = baseVT.TTSTypeName
				}
				s.Regs[canonReg(dst)] = cur.WithType(vt)
			}
			return
		}
	}

	if baseVT.VMKind != ir.VMObjNone {
		_, loadedKind, loadRecv := vmObjFieldName(fir, baseVT, fieldOff)
		if loadedKind != ir.VMObjNone {
			s.setVMObj(dst, loadedKind)
		}
		if loadRecv && fir.ReceiverClassID > 0 {
			s.setRegClass(dst, fir.ReceiverClassID)
		}
		return
	}
	cid := baseVT.ClassID
	if cid <= 0 {
		cid = s.regClassAt(op.memBase)
	}
	if cid <= 0 {
		return
	}
	if fir.FieldTypeResolver != nil {
		if ft := fir.FieldTypeResolver(cid, fieldOff); ft > 0 && !fir.ClassIsImplemented[ft] {
			s.setRegClass(dst, ft)
		}
	}
	if fir.FieldIsBool != nil && fir.FieldIsBool(cid, fieldOff) {
		s.setBoolReg(dst)
	}
}

func isClassIDOperand(fir *FuncIR, s *LiftState, opTok string) bool {
	if s == nil {
		return false
	}
	op := parseOperand(opTok)
	if !op.isMem {
		if isRegisterToken(op.raw) {
			return s.isClassIDReg(op.raw)
		}
		return false
	}
	if fir != nil && strings.ToLower(op.memBase) == fir.FrameReg && op.hasDisp {
		if _, indexed := parseMemIndex(opTok); !indexed {
			se := s.Regs[localName(op.memDisp)]
			return se != nil && se.Type().IsClassID
		}
	}
	return false
}

// operand is a parsed instruction operand: either a bare register/immediate
// token, or a "[base+disp]" memory reference.
type operand struct {
	raw     string
	isMem   bool
	memBase string
	memDisp int64
	hasDisp bool
}

func splitOperands(src string) (string, []string) {
	src = strings.TrimSpace(src)
	sp := strings.IndexAny(src, " \t")
	if sp < 0 {
		return src, nil
	}
	mnemonic := src[:sp]
	rest := strings.TrimSpace(src[sp+1:])
	return mnemonic, splitTopLevelCommas(rest)
}

func splitTopLevelCommas(rest string) []string {
	ops := make([]string, 0, 4)
	depth := 0
	start := 0
	for i, c := range rest {
		switch c {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				ops = append(ops, strings.TrimSpace(rest[start:i]))
				start = i + 1
			}
		}
	}
	if start < len(rest) {
		if tail := strings.TrimSpace(rest[start:]); tail != "" {
			ops = append(ops, tail)
		}
	}
	return ops
}

func parseOperand(tok string) operand {
	tok = strings.TrimSpace(tok)
	lb := strings.Index(tok, "[")
	rb := strings.LastIndex(tok, "]")
	if lb < 0 || rb < lb {
		return operand{raw: cleanImmPrefix(tok)}
	}
	inner := tok[lb+1 : rb]
	inner = strings.ReplaceAll(inner, ",", "+")
	parts := splitSignedTerms(inner)
	op := operand{isMem: true}
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if i == 0 {
			op.memBase = strings.TrimPrefix(p, "#")
			continue
		}
		if v, ok := parseSignedImm(p); ok {
			op.memDisp += v
			op.hasDisp = true
		}
	}
	return op
}

type memIndex struct {
	reg    string
	extend string
	shift  int64
	noBase bool
}

func parseMemIndex(tok string) (memIndex, bool) {
	tok = strings.TrimSuffix(strings.TrimSpace(tok), "!")
	lb, rb := strings.Index(tok, "["), strings.LastIndex(tok, "]")
	if lb < 0 || rb < lb {
		return memIndex{}, false
	}
	inner := strings.ToLower(tok[lb+1 : rb])
	if strings.Contains(inner, ",") {
		parts := strings.Split(inner, ",")
		idx := strings.TrimSpace(parts[1])
		if !isRegisterToken(idx) {
			return memIndex{}, false
		}
		mi := memIndex{reg: idx}
		if len(parts) >= 3 {
			name, amount, _ := strings.Cut(strings.TrimSpace(parts[2]), " ")
			mi.extend = name
			if v, ok := parseImm(amount); ok {
				mi.shift = v
			}
		}
		return mi, true
	}
	terms := splitSignedTerms(inner)
	for i, term := range terms {
		term = strings.TrimSpace(strings.TrimLeft(term, "+"))
		if strings.HasPrefix(term, "-") {
			continue
		}
		reg, mult := term, int64(1)
		if a, b, ok := strings.Cut(term, "*"); ok {
			if v, isNum := parseImm(a); isNum {
				reg, mult = b, v
			} else if v, isNum := parseImm(b); isNum {
				reg, mult = a, v
			}
		} else if i == 0 {
			continue
		}
		if !isRegisterToken(reg) {
			continue
		}
		shift := int64(0)
		for m := mult; m > 1; m >>= 1 {
			shift++
		}
		return memIndex{reg: reg, shift: shift, noBase: i == 0}, true
	}
	return memIndex{}, false
}

// addressExpr builds the typed AST for a memory operand's address arithmetic.
func addressExpr(fir *FuncIR, s *LiftState, tok string) ir.Expr {
	op := parseOperand(tok)
	var terms []ir.Expr
	mi, indexed := parseMemIndex(tok)
	intVT := ir.ValType{Repr: ir.ReprInt64, NonNull: true}
	if indexed && !mi.noBase && mi.extend == "" && mi.shift == 0 && canonReg(op.memBase) == canonReg(mi.reg) {
		terms = append(terms, &ir.Binary{Op: ir.BinShl, L: s.lookupRegExpr(mi.reg), R: ir.IntConst(1), ValType: intVT})
		indexed = false
	} else if !indexed || !mi.noBase {
		terms = append(terms, s.lookupRegExpr(strings.ToLower(op.memBase)))
	}
	if indexed {
		idx := s.lookupRegExpr(mi.reg)
		switch mi.extend {
		case "sxtw":
			idx = signExtendExpr(idx, 32)
		case "uxtw":
			idx = ir.Truncate(idx, 32)
		}
		if mi.shift > 0 {
			idx = &ir.Binary{Op: ir.BinShl, L: idx, R: ir.IntConst(mi.shift), ValType: intVT}
		}
		terms = append(terms, idx)
	}
	var expr ir.Expr
	for _, t := range terms {
		if expr == nil {
			expr = t
		} else {
			expr = &ir.Binary{Op: ir.BinAdd, L: expr, R: t, ValType: intVT}
		}
	}
	if expr == nil {
		expr = ir.IntConst(0)
	}
	if op.hasDisp && op.memDisp != 0 {
		if op.memDisp > 0 {
			expr = &ir.Binary{Op: ir.BinAdd, L: expr, R: ir.IntConst(op.memDisp), ValType: intVT}
		} else {
			expr = &ir.Binary{Op: ir.BinSub, L: expr, R: ir.IntConst(-op.memDisp), ValType: intVT}
		}
	}
	return ir.Simplify(expr)
}

func splitSignedTerms(inner string) []string {
	var terms []string
	start := 0
	for i := 1; i < len(inner); i++ {
		c := inner[i]
		if c != '+' && c != '-' {
			continue
		}
		terms = append(terms, strings.TrimSpace(inner[start:i]))
		start = i
	}
	terms = append(terms, strings.TrimSpace(inner[start:]))
	return terms
}

func parseSignedImm(term string) (int64, bool) {
	term = strings.TrimSpace(term)
	neg := false
	if strings.HasPrefix(term, "-") {
		neg = true
		term = term[1:]
	} else if strings.HasPrefix(term, "+") {
		term = term[1:]
	}
	term = strings.TrimSpace(term)
	if strings.Contains(term, "*") {
		return 0, false
	}
	v, ok := parseImm(term)
	if !ok {
		return 0, false
	}
	if neg {
		v = -v
	} else if v > 0x7FFFFFFF && v <= 0xFFFFFFFF {
		v = int64(int32(uint32(v)))
	}
	return v, true
}

func cleanImmPrefix(tok string) string {
	return strings.TrimPrefix(strings.TrimSpace(tok), "#")
}

func parseImm(s string) (int64, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "#"))
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	var v int64
	if strings.HasPrefix(s, "0x") {
		u, err := strconv.ParseUint(s[2:], 16, 64)
		if err != nil {
			return 0, false
		}
		v = int64(u)
	} else {
		var err error
		v, err = strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
	}
	if neg {
		v = -v
	}
	return v, true
}

func shiftedOperand(fir *FuncIR, s *LiftState, ops []string, i int) (ir.Expr, bool) {
	expr := operandExpr(fir, s, ops[i])
	if len(ops) <= i+1 {
		return expr, true
	}
	spec := strings.ToLower(strings.TrimSpace(ops[i+1]))
	idx := strings.Index(spec, "#")
	if idx < 0 {
		return expr, false
	}
	amt, okA := parseImm(strings.TrimSpace(spec[idx+1:]))
	if !okA {
		return expr, false
	}
	intVT := ir.ValType{Repr: ir.ReprInt64, NonNull: true}
	switch {
	case strings.HasPrefix(spec, "lsr"):
		return ir.Simplify(&ir.Binary{Op: ir.BinUshr, L: expr, R: ir.IntConst(amt), ValType: intVT}), true
	case strings.HasPrefix(spec, "asr"):
		return ir.Simplify(&ir.Binary{Op: ir.BinShr, L: expr, R: ir.IntConst(amt), ValType: intVT}), true
	case strings.HasPrefix(spec, "lsl"):
		return ir.Simplify(&ir.Binary{Op: ir.BinShl, L: expr, R: ir.IntConst(amt), ValType: intVT}), true
	}
	return expr, false
}

func negateExpr(e ir.Expr) ir.Expr {
	return ir.Simplify(&ir.Unary{Op: ir.UnNeg, X: e, ValType: ir.ValType{Repr: ir.ReprInt64, NonNull: true}})
}

// lookupRegExpr resolves a register token to its current typed ir.Expr,
// falling back to a RawRegVar of the canonical register when unknown.
func (s *LiftState) lookupRegExpr(tok string) ir.Expr {
	tok = strings.ToLower(strings.TrimSpace(tok))
	if isZeroReg(tok) {
		return ir.IntConst(0)
	}
	key := canonReg(tok)
	if v, ok := s.Regs[key]; ok && v != nil {
		if isInternalSentinel(v) {
			return readRegViewExpr(tok, ir.RawRegVar(key, ir.ValType{}))
		}
		return readRegViewExpr(tok, v)
	}
	return readRegViewExpr(tok, ir.RawRegVar(key, ir.ValType{}))
}

// lookupReg renders the register's current typed ir.Expr to Dart source text.
func (s *LiftState) lookupReg(tok string) string {
	return ir.Render(s.lookupRegExpr(tok))
}

func isZeroReg(tok string) bool {
	return tok == "xzr" || tok == "wzr"
}

// operandExpr resolves any operand (register, immediate, or memory) to a typed
// ir.Expr AST node.
func operandExpr(fir *FuncIR, s *LiftState, tok string) ir.Expr {
	op := parseOperand(tok)
	if !op.isMem {
		if v, ok := parseImm(op.raw); ok {
			return ir.IntConst(v)
		}
		if strings.ContainsAny(op.raw, ".eE") {
			if f, err := strconv.ParseFloat(op.raw, 64); err == nil {
				return ir.DoubleConst(f)
			}
		}
		return s.lookupRegExpr(op.raw)
	}
	base := strings.ToLower(op.memBase)
	if base == fir.FrameReg && op.hasDisp {
		slotKey := localName(op.memDisp)
		name, isParam := fir.StackParamAt(base, op.memDisp)
		if !isParam {
			if l, ok := s.Locals[op.memDisp]; ok {
				name = l
			} else {
				name = slotKey
			}
		}
		if v, known := s.Regs[slotKey]; known && v != nil {
			if isStableSlotExpr(v) {
				return v
			}
			if isParam {
				return ir.ParamVar(name, v.Type())
			}
			return ir.LocalVar(name, op.memDisp, v.Type())
		}
		if isParam {
			return ir.ParamVar(name, ir.ValType{})
		}
		return ir.LocalVar(name, op.memDisp, ir.ValType{})
	}
	if base == fir.PoolReg {
		return poolOperandExpr(fir, s, op)
	}
	if idx, indexed := parseMemIndex(tok); indexed {
		if expr, ok := charCodeSymbolLoad(fir, s, tok); ok {
			return expr
		}
		if expr, ok := staticFieldIndexedExpr(fir, s, base, idx, op.memDisp); ok {
			return expr
		}
		if expr, ok := foldIndexedMemExpr(fir, s, tok); ok {
			return expr
		}
		return &ir.Deref{Addr: addressExpr(fir, s, tok)}
	}
	baseExpr := s.lookupRegExpr(base)
	if ppOff, ok := parsePPOffsetExpr(fir, baseExpr); ok && op.hasDisp {
		return poolOperandDispExpr(fir, s, ppOff+op.memDisp)
	}
	if !op.hasDisp {
		if ppOff, ok := parsePPOffsetExpr(fir, baseExpr); ok {
			return poolOperandDispExpr(fir, s, ppOff)
		}
		if isTHRFieldNamed(baseExpr, "double_nan_address") {
			return ir.DoubleConst(math.NaN())
		}
		if expr, ok := staticFieldExpr(fir, baseExpr, 0); ok {
			return expr
		}
		if expr, ok := stackSlotExpr(fir, base, 0); ok {
			return expr
		}
		if slot, ok := stackComputedSlot(baseExpr); ok {
			return ir.LocalVar(slot, 0, ir.ValType{})
		}
		if expr, _, ok := foldIndexedDeref(fir, baseExpr); ok {
			return expr
		}
		if !isSimpleLvalueAST(baseExpr) {
			return &ir.Deref{Addr: baseExpr}
		}
		return fieldExpr(baseExpr, 0, dartFieldResolver(fir, s, base))
	}
	if op.memDisp == 0 && isTHRFieldNamed(baseExpr, "double_nan_address") {
		return ir.DoubleConst(math.NaN())
	}
	if expr, ok := threadFieldExpr(fir, base, op.memDisp); ok {
		return expr
	}
	if expr, ok := stackSlotExpr(fir, base, op.memDisp); ok {
		return expr
	}
	if expr, ok := staticFieldExpr(fir, baseExpr, op.memDisp); ok {
		return expr
	}
	if s != nil {
		if expr, ok := vmObjAccessExpr(fir, s.vmObjAt(base), baseExpr, op.memDisp); ok {
			return expr
		}
	}
	if expr, ok := foldIndexedBaseDisp(fir, baseExpr, op.memDisp); ok {
		return expr
	}
	return fieldExpr(baseExpr, op.memDisp, dartFieldResolver(fir, s, base))
}

func localName(off int64) string {
	if off < 0 {
		return fmt.Sprintf("local_m%d", -off)
	}
	return fmt.Sprintf("local_%d", off)
}

func isFrameSlotName(key string) bool { return strings.HasPrefix(key, "local_") }

// isStableSlotExpr reports whether a value stored in a frame slot reads the
// same at any later point of the path: a constant literal, a parameter/temp/phi
// variable, or classId(...) of a stable value.
func isStableSlotExpr(e ir.Expr) bool {
	if e == nil {
		return false
	}
	switch n := e.(type) {
	case *ir.Const:
		return true
	case *ir.Var:
		return n.Kind == ir.VarParam || n.Kind == ir.VarTemp || n.Kind == ir.VarPhi
	case *ir.ClassID:
		return isStableSlotExpr(n.X)
	}
	return false
}

func isPointerDecompression(fir *FuncIR, mnemonic, srcTok, shiftTok string) bool {
	if mnemonic != "add" {
		return false
	}
	if sdk.IsARM64PointerDecompression(fir.DartVersion, srcTok, shiftTok) {
		return true
	}
	if fir.ThreadFieldNames != nil {
		if op := parseOperand(srcTok); op.isMem && op.hasDisp &&
			strings.ToLower(op.memBase) == fir.ThreadReg {
			return sdk.IsX86PointerDecompression(op.memBase, op.memDisp, fir.ThreadFieldNames)
		}
	}
	return false
}

func stackSlotExpr(fir *FuncIR, baseReg string, off int64) (ir.Expr, bool) {
	if fir.StackReg == "" || baseReg != fir.StackReg {
		return nil, false
	}
	if name, ok := fir.StackParamAt(baseReg, off); ok {
		vt := ir.ValType{}
		if fir.boolStackSlots[off] {
			vt = ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true}
		}
		if fir.hasClosureParamSlot && off == fir.closureParamSlot {
			if fir.IsTearOff {
				vt.VMKind = ir.VMObjTearOff
			} else if fir.IsClosure {
				vt.VMKind = ir.VMObjSelfClosure
			}
		}
		if fir.hasReceiverStackSlot && fir.ReceiverClassID > 0 && off == fir.receiverStackSlot {
			vt.ClassID = fir.ReceiverClassID
		}
		return ir.ParamVar(name, vt), true
	}
	return ir.LocalVar(sdk.StackSlotName(off), off, ir.ValType{}), true
}

func threadFieldExpr(fir *FuncIR, baseReg string, off int64) (ir.Expr, bool) {
	if baseReg != fir.ThreadReg || fir.ThreadFieldNames == nil {
		return nil, false
	}
	name, ok := fir.ThreadFieldNames[off]
	if !ok {
		return nil, false
	}
	if v, isValue := sdk.CachedVMObjectValue(name); isValue {
		switch v {
		case "null":
			return ir.NullConst(), true
		case "true":
			return ir.BoolConst(true), true
		case "false":
			return ir.BoolConst(false), true
		default:
			return ir.SentinelConst(v), true
		}
	}
	var vt ir.ValType
	switch {
	case name == "isolate_group":
		vt.VMKind = ir.VMObjIsolateGroup
	case name == "field_table_values":
		vt.VMKind = ir.VMObjFieldTable
	case name == "shared_field_table_values":
		vt.VMKind = ir.VMObjSharedFieldTable
	case strings.HasSuffix(name, "_stub"):
		// CACHED_VM_STUBS_LIST holds CodePtr objects (SDK @3.9.2 runtime/vm/thread.h:201),
		// invoked via `mov r11, [THR+off]; mov r11, [r11+7]; call r11`.
		vt.VMKind = ir.VMObjCode
		vt.CodeTarget = name
		vt.NonNull = true
		vt.Repr = ir.ReprTaggedPtr
	}
	return &ir.Field{
		Base:    ir.PinnedVar(sdk.SymTHR, ir.ValType{VMKind: ir.VMObjThread}),
		Offset:  off,
		Name:    name,
		ValType: vt,
	}, true
}

func dartFieldResolver(fir *FuncIR, s *LiftState, baseReg string) func(int64, int64) string {
	if baseReg == fir.ThreadReg || baseReg == fir.PoolReg || baseReg == fir.StackReg {
		return nil
	}
	if s != nil {
		if _, _, isFT := parseFieldTableBaseExpr(s.lookupRegExpr(baseReg)); isFT {
			return nil
		}
		if cur := s.Regs[canonReg(baseReg)]; cur != nil && cur.Type().VMKind != ir.VMObjNone {
			baseVT := cur.Type()
			return func(_ int64, off int64) string {
				if off < 0 {
					return ""
				}
				byteOff := off + 1
				if baseVT.VMKind == ir.VMObjIsolateGroup {
					// IsolateGroup* is a raw C++ pointer (untagged), not a HeapObject.
					byteOff = off
				}
				name, _, _ := vmObjFieldName(fir, baseVT, byteOff)
				return name
			}
		}
	}
	if fir.FieldNameResolver == nil {
		return nil
	}
	cid := 0
	if s != nil {
		cid = s.regClassAt(baseReg)
		if cid <= 0 && fir.FieldReceiverClassAt != nil && s.CurrentAddr != 0 {
			cid = fir.FieldReceiverClassAt(s.CurrentAddr)
		}
	}
	if cid <= 0 {
		return nil
	}
	return func(_ int64, off int64) string {
		if off < 0 {
			return ""
		}
		return fir.FieldNameResolver(cid, off+1)
	}
}

func fieldExpr(base ir.Expr, off int64, resolver func(int64, int64) string) ir.Expr {
	name := ""
	if resolver != nil {
		name = resolver(0, off)
	}
	return &ir.Field{
		Base:   base,
		Offset: off,
		Name:   name,
		IsTag:  name == "" && off == -1,
	}
}

// ApplyOther lifts one OpOther instruction, updating s in-place and returning
// a Dart assignment statement when the instruction stores to non-local memory.
func ApplyOther(fir *FuncIR, s *LiftState, ins Instr) (line string, hasLine bool) {
	if s != nil {
		s.CurrentAddr = ins.Addr
	}
	base, delta, writesBack := memWriteback(fir, ins.Src)
	var old ir.Expr
	if writesBack {
		old = s.lookupRegExpr(base)
	}
	line, hasLine = applyOther(fir, s, ins)
	if writesBack {
		s.setReg(base, addConstExpr(old, delta))
	}
	return line, hasLine
}

func memWriteback(fir *FuncIR, src string) (base string, delta int64, ok bool) {
	if !strings.ContainsRune(src, '[') || (!strings.ContainsRune(src, '!') && !strings.Contains(src, "],")) {
		return "", 0, false
	}
	mn, ops := splitOperands(strings.ToLower(src))
	if !strings.HasPrefix(mn, "ld") && !strings.HasPrefix(mn, "st") {
		return "", 0, false
	}
	for i, tok := range ops {
		tok = strings.TrimSpace(tok)
		op := parseOperand(tok)
		if !op.isMem {
			continue
		}
		base = op.memBase
		switch {
		case strings.HasSuffix(tok, "!") && op.hasDisp:
			delta = op.memDisp
		case i == len(ops)-2 && !op.hasDisp:
			v, isImm := parseImm(strings.TrimSpace(ops[i+1]))
			if !isImm {
				return "", 0, false
			}
			delta = v
		default:
			return "", 0, false
		}
		return base, delta, base != fir.StackReg && delta != 0
	}
	return "", 0, false
}

func addConstExpr(v ir.Expr, c int64) ir.Expr {
	intVT := ir.ValType{Repr: ir.ReprInt64, NonNull: true}
	if c < 0 {
		return ir.Simplify(&ir.Binary{Op: ir.BinSub, L: v, R: ir.IntConst(-c), ValType: intVT})
	}
	return ir.Simplify(&ir.Binary{Op: ir.BinAdd, L: v, R: ir.IntConst(c), ValType: intVT})
}

func applyOther(fir *FuncIR, s *LiftState, ins Instr) (line string, hasLine bool) {
	var mnemonic string
	var ops []string
	if ins.parsed {
		mnemonic = ins.parsedMnemonic
		ops = ins.parsedOps
	} else {
		mnemonic, ops = splitOperands(ins.Src)
		mnemonic = normalizeMnemonic(mnemonic)
	}
	if instructionClobbersCmp(fir, mnemonic) {
		s.clearCmp()
	}
	if line, hasLine, handled := applyStackOp(fir, s, ins); handled {
		return line, hasLine
	}
	if line, hasLine, handled := applyFloat(fir, s, mnemonic, ops); handled {
		return line, hasLine
	}
	if line, hasLine, handled := applyOtherARM64(fir, s, mnemonic, ops); handled {
		return line, hasLine
	}
	if line, hasLine, handled := applyOtherX86(fir, s, mnemonic, ops); handled {
		return line, hasLine
	}

	intVT := ir.ValType{Repr: ir.ReprInt64, NonNull: true}
	switch mnemonic {
	case "lea":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			memOp := parseOperand(ops[1])
			_, indexed := parseMemIndex(ops[1])
			srcIsCID := memOp.isMem && memOp.hasDisp && memOp.memDisp < 0 && !indexed &&
				isRegisterToken(memOp.memBase) && s.isClassIDReg(memOp.memBase)
			s.setReg(dst, addressExpr(fir, s, ops[1]))
			if srcIsCID {
				s.setClassIDReg(dst)
			}
		}
		return "", false
	case "mov", "movz":
		if len(ops) >= 2 {
			if strings.HasPrefix(strings.TrimSpace(ops[0]), "[") {
				return applyStore(fir, s, ops[0], ops[1], ins.MemBytes)
			}
			dst := strings.ToLower(ops[0])
			if memOp := parseOperand(ops[1]); memOp.isMem && memOp.hasDisp && strings.ToLower(memOp.memBase) == fir.ThreadReg {
				if name, ok := thrStubAtOffset(fir, memOp.memDisp); ok {
					s.setTHRStub(dst, name)
					return "", false
				}
			}
			baseVT := memBaseValType(s, ops[1])
			val := operandExpr(fir, s, ops[1])
			if v, ok := gprView(dst); ok && v.zeroExtendWrite && parseOperand(ops[1]).isMem && mnemonic == "mov" {
				s.setRegFull(dst, val)
			} else {
				s.setReg(dst, val)
			}
			if !isRegisterToken(ops[1]) {
				propagateLoadedFieldClass(fir, s, dst, ops[1], baseVT)
			}
		}
	case "add", "sub":
		op := ir.BinAdd
		if mnemonic == "sub" {
			op = ir.BinSub
		}
		if len(ops) >= 3 {
			dst := strings.ToLower(ops[0])
			shiftTok := ""
			if len(ops) >= 4 {
				shiftTok = ops[3]
			}
			if isPointerDecompression(fir, mnemonic, ops[2], shiftTok) {
				s.setReg(dst, operandExpr(fir, s, ops[1]))
				break
			}
			srcIsCID := false
			if mnemonic == "sub" && len(ops) == 3 && isRegisterToken(ops[1]) && s.isClassIDReg(ops[1]) {
				if imm, ok := parseImm(ops[2]); ok && imm > 0 {
					srcIsCID = true
				}
			}
			lhs := operandExpr(fir, s, ops[1])
			rhs := operandExpr(fir, s, ops[2])
			if len(ops) >= 4 {
				shiftSpec := strings.TrimSpace(ops[3])
				if idx := strings.Index(shiftSpec, "#"); idx >= 0 {
					if amt, okA := parseImm(strings.TrimSpace(shiftSpec[idx+1:])); okA {
						var sop ir.BinOp
						switch {
						case strings.HasPrefix(shiftSpec, "lsr"):
							sop = ir.BinUshr
						case strings.HasPrefix(shiftSpec, "asr"):
							sop = ir.BinShr
						default:
							sop = ir.BinShl
						}
						rhs = ir.Simplify(&ir.Binary{Op: sop, L: rhs, R: ir.IntConst(amt), ValType: intVT})
					}
				}
			}
			if v, ok := boolFromNullOffset(fir, mnemonic, lhs, ops[2]); ok {
				s.setReg(dst, v)
				break
			}
			s.setReg(dst, ir.Simplify(&ir.Binary{Op: op, L: lhs, R: rhs, ValType: intVT}))
			if srcIsCID {
				s.setClassIDReg(dst)
			}
		} else if len(ops) == 2 {
			dst := strings.ToLower(ops[0])
			if isPointerDecompression(fir, mnemonic, ops[1], "") {
				break
			}
			srcIsCID := false
			if mnemonic == "sub" && isRegisterToken(dst) && s.isClassIDReg(dst) {
				if imm, ok := parseImm(ops[1]); ok && imm > 0 {
					srcIsCID = true
				}
			}
			lhs := s.lookupRegExpr(dst)
			rhs := operandExpr(fir, s, ops[1])
			if mnemonic == "add" {
				if q, ok := ir.MagicQuotient(lhs, rhs); ok {
					s.setReg(dst, q)
					break
				}
			}
			res := ir.Simplify(&ir.Binary{Op: op, L: lhs, R: rhs, ValType: intVT})
			s.setReg(dst, res)
			if srcIsCID {
				s.setClassIDReg(dst)
			}
			if fir != nil && fir.ThreadReg == sdk.X86ThreadRegStr {
				bits := cmpBitWidthFromOperand(ops[0])
				if mnemonic == "sub" {
					s.setCmp(lhs, rhs, true, bits, ir.CmpInt)
				} else {
					s.setCmp(lhs, rhs, true, bits, ir.CmpAddOverflow)
				}
			}
		}
	case "mul", "imul", "and", "orr", "or", "eor", "xor":
		if bDst, negExpr, ok := tryBoolNegate(fir, s, mnemonic, ops); ok {
			s.setReg(bDst, negExpr)
			s.setBoolReg(bDst)
			break
		}
		op := binOpKind(mnemonic)
		if self, ok := selfOperand(mnemonic, ops); ok {
			dst := strings.ToLower(ops[0])
			var res ir.Expr
			if op == ir.BinBitXor {
				res = ir.IntConst(0)
			} else {
				res = s.lookupRegExpr(self)
			}
			s.setReg(dst, res)
			if fir != nil && fir.ThreadReg == sdk.X86ThreadRegStr && (mnemonic == "and" || mnemonic == "or" || mnemonic == "xor") {
				s.setCmp(res, ir.IntConst(0), true, cmpBitWidthFromOperand(ops[0]), ir.CmpZFSF)
			}
			break
		}
		if len(ops) >= 3 {
			dst := strings.ToLower(ops[0])
			lhs, rhs := operandExpr(fir, s, ops[1]), operandExpr(fir, s, ops[2])
			s.setReg(dst, ir.Simplify(&ir.Binary{Op: op, L: lhs, R: rhs, ValType: intVT}))
		} else if len(ops) == 2 {
			dst := strings.ToLower(ops[0])
			lhs, rhs := s.lookupRegExpr(dst), operandExpr(fir, s, ops[1])
			res := ir.Simplify(&ir.Binary{Op: op, L: lhs, R: rhs, ValType: intVT})
			s.setReg(dst, res)
			if fir != nil && fir.ThreadReg == sdk.X86ThreadRegStr && (mnemonic == "and" || mnemonic == "or" || mnemonic == "xor") {
				s.setCmp(res, ir.IntConst(0), true, cmpBitWidthFromOperand(ops[0]), ir.CmpZFSF)
			}
		}
	case "lsl", "shl":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			idx := 1
			lhs := s.lookupRegExpr(dst)
			if len(ops) >= 3 {
				lhs = operandExpr(fir, s, ops[1])
				idx = 2
			}
			amt := cpuShiftCount(fir, ins, dst, ops[idx], operandExpr(fir, s, ops[idx]))
			res := ir.Simplify(&ir.Binary{Op: ir.BinShl, L: lhs, R: amt, ValType: intVT})
			s.setReg(dst, res)
			if fir != nil && fir.ThreadReg == sdk.X86ThreadRegStr && mnemonic == "shl" {
				if v, okV := ir.IntValOf(amt); okV && v != 0 {
					s.setCmp(res, ir.IntConst(0), true, cmpBitWidthFromOperand(ops[0]), ir.CmpZFSF)
				}
			}
		}
	case "lsr", "asr", "shr", "sar":
		op := ir.BinShr
		if mnemonic == "lsr" || mnemonic == "shr" {
			op = ir.BinUshr
		}
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			idx := 1
			lhs := s.lookupRegExpr(dst)
			if len(ops) >= 3 {
				lhs = operandExpr(fir, s, ops[1])
				idx = 2
			}
			amount := cpuShiftCount(fir, ins, dst, ops[idx], operandExpr(fir, s, ops[idx]))
			if obj, ok := tagWordClassID(fir, mnemonic, lhs, amount, regBits(dst)); ok {
				s.setReg(dst, ir.NewClassID(obj))
				break
			}
			if amt, okA := ir.IntValOf(amount); okA && amt == 1 {
				if cidExpr, okC := ir.UntagClassID(lhs); okC {
					s.setReg(dst, cidExpr)
					break
				}
			}
			res := ir.Simplify(&ir.Binary{Op: op, L: lhs, R: amount, ValType: intVT})
			s.setReg(dst, res)
			if fir != nil && fir.ThreadReg == sdk.X86ThreadRegStr && (mnemonic == "shr" || mnemonic == "sar") {
				if v, okV := ir.IntValOf(amount); okV && v != 0 {
					s.setCmp(res, ir.IntConst(0), true, cmpBitWidthFromOperand(ops[0]), ir.CmpZFSF)
				}
			}
		}
	case "cmp":
		if len(ops) >= 2 {
			rhs, ok := shiftedOperand(fir, s, ops, 1)
			lhs, rhs := ir.FoldTaggedClassIDCompare(operandExpr(fir, s, ops[0]), rhs)
			isCID := isClassIDOperand(fir, s, ops[0]) || lhs.Type().IsClassID
			s.setCmp(lhs, rhs, ok, cmpBitWidthFromOperand(ops[0]), ir.CmpInt)
			if s.Cmp.Valid {
				s.Cmp.IsClassID = isCID
			}
		}
	case "test", "tst":
		if len(ops) >= 2 {
			lhs := operandExpr(fir, s, ops[0])
			rhs, ok := shiftedOperand(fir, s, ops, 1)
			if ir.EqualValue(lhs, rhs) {
				s.setCmp(lhs, ir.IntConst(0), ok, cmpBitWidthFromOperand(ops[0]), ir.CmpInt)
			} else {
				andExpr := ir.Simplify(&ir.Binary{Op: ir.BinBitAnd, L: lhs, R: rhs, ValType: intVT})
				s.setCmp(andExpr, ir.IntConst(0), ok, cmpBitWidthFromOperand(ops[0]), ir.CmpInt)
				if ok && s.Cmp.Valid {
					if mask, okM := sdk.BoolValueMask(fir.DartVersion); okM {
						if v, okImm := ir.IntValOf(rhs); okImm && v == mask {
							if bExpr, isB := isBoolOperand(fir, s, ops[0]); isB {
								s.Cmp.BoolExpr = bExpr
							}
						}
					}
				}
			}
		}
	case "mvn", "not":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			s.setReg(dst, ir.Simplify(&ir.Unary{Op: ir.UnBitNot, X: operandExpr(fir, s, ops[1]), ValType: intVT}))
		} else if len(ops) == 1 && mnemonic == "not" {
			dst := strings.ToLower(ops[0])
			s.setReg(dst, ir.Simplify(&ir.Unary{Op: ir.UnBitNot, X: s.lookupRegExpr(dst), ValType: intVT}))
		}
	case "neg":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			s.setReg(dst, negateExpr(operandExpr(fir, s, ops[1])))
		} else if len(ops) == 1 {
			dst := strings.ToLower(ops[0])
			res := negateExpr(s.lookupRegExpr(dst))
			s.setReg(dst, res)
			if fir != nil && fir.ThreadReg == sdk.X86ThreadRegStr {
				s.setCmp(res, ir.IntConst(0), true, cmpBitWidthFromOperand(ops[0]), ir.CmpZFSF)
			}
		}
	default:
		for _, d := range ins.DefRegs {
			delete(s.Regs, canonReg(d))
		}
	}
	return "", false
}

// nativeTransitionCallMarker is the text emitIndirectCall writes for a call
// whose target was proven by Thread::vm_tag bookkeeping.
const nativeTransitionCallMarker = "native_transition_call("

// applyStore handles a store instruction, keeping frame slots and OutSlots as
// typed ir.Expr nodes and rendering the Dart assignment statement.
func applyStore(fir *FuncIR, s *LiftState, memTok, srcTok string, memBytes int) (string, bool) {
	op := parseOperand(memTok)
	valExpr := operandExpr(fir, s, srcTok)
	if !op.isMem {
		return "", false
	}
	usedSmiConst := false
	if smi, ok := smiConstantStore(fir, s, op, srcTok, memBytes); ok {
		valExpr = smi
		usedSmiConst = true
	}
	base := strings.ToLower(op.memBase)
	if base == fir.ThreadReg && op.hasDisp {
		if fir.ThreadFieldNames != nil {
			if name, ok := fir.ThreadFieldNames[op.memDisp]; ok {
				if name == "vm_tag" {
					s.setNativeTransition(strings.ToLower(srcTok))
					return "", false
				}
				if name == "exit_through_ffi" {
					if v, okV := ir.IntValOf(valExpr); okV {
						s.InFfiNative = v != 0
					}
				}
			}
		}
	}
	if base == fir.FrameReg && op.hasDisp {
		slotKey := localName(op.memDisp)
		name, isParam := fir.StackParamAt(base, op.memDisp)
		if !isParam {
			if l, ok := s.Locals[op.memDisp]; ok {
				name = l
			} else {
				name = slotKey
				s.Locals[op.memDisp] = name
			}
			s.setRegFull(slotKey, valExpr)
		} else {
			srcCanon := ""
			if isRegisterToken(srcTok) {
				srcCanon = canonReg(srcTok)
			}
			for k, v := range s.Regs {
				if k == slotKey || !ir.ReferencesVar(v, name) {
					continue
				}
				if k == srcCanon {
					s.Regs[k] = ir.ParamVar(name, valExpr.Type())
				} else {
					delete(s.Regs, k)
				}
			}
			if ir.ReferencesVar(valExpr, name) {
				if valExpr.Type() != (ir.ValType{}) {
					s.Regs[slotKey] = ir.ParamVar(name, valExpr.Type())
				} else {
					delete(s.Regs, slotKey)
				}
			} else {
				s.setRegFull(slotKey, valExpr)
			}
		}
		return fmt.Sprintf("%s = %s;", name, ir.Render(valExpr)), true
	}
	s.escapeFreshAllocs(valExpr)
	if base == fir.StackReg {
		if op.hasDisp {
			if slot, ok := stackSlotExpr(fir, base, op.memDisp); ok {
				if op.memDisp >= 0 && op.memDisp%8 == 0 {
					if s.OutSlots == nil {
						s.OutSlots = make(map[int64]ir.Expr)
					}
					s.OutSlots[op.memDisp] = valExpr
				}
				return fmt.Sprintf("%s = %s;", ir.Render(slot), ir.Render(valExpr)), true
			}
		}
		if s.OutSlots == nil {
			s.OutSlots = make(map[int64]ir.Expr)
		}
		s.OutSlots[0] = valExpr
		return fmt.Sprintf("stack_sp = %s;", ir.Render(valExpr)), true
	}
	if idx, indexed := parseMemIndex(memTok); indexed {
		if expr, ok := staticFieldIndexedExpr(fir, s, base, idx, op.memDisp); ok {
			s.pinAliasedMemBeforeStore(expr, valExpr)
			return fmt.Sprintf("%s = %s;", ir.Render(expr), ir.Render(valExpr)), true
		}
		if expr, ok := foldIndexedMemExpr(fir, s, memTok); ok {
			if isCompressedArrayStoreDisp(fir, op.memDisp, memBytes) {
				valExpr = compressedPointerStoreVal(fir, s, srcTok, valExpr, usedSmiConst)
			}
			s.pinAliasedMemBeforeStore(expr, valExpr)
			return fmt.Sprintf("%s = %s;", ir.Render(expr), ir.Render(valExpr)), true
		}
		deref := &ir.Deref{Addr: addressExpr(fir, s, memTok)}
		s.pinAliasedMemBeforeStore(deref, valExpr)
		return fmt.Sprintf("%s = %s;", ir.Render(deref), ir.Render(valExpr)), true
	}
	baseExpr := s.lookupRegExpr(base)
	var lhs ir.Expr = baseExpr
	isCompressedObjSlot := false
	if op.hasDisp {
		if ppOff, ok := parsePPOffsetExpr(fir, baseExpr); ok {
			lhs = poolOperandDispExpr(fir, s, ppOff+op.memDisp)
		} else if expr, ok := threadFieldExpr(fir, base, op.memDisp); ok {
			lhs = expr
		} else if expr, ok := stackSlotExpr(fir, base, op.memDisp); ok {
			lhs = expr
		} else if expr, ok := staticFieldExpr(fir, baseExpr, op.memDisp); ok {
			lhs = expr
		} else if s != nil && s.vmObjAt(base) != ir.VMObjNone {
			kind := s.vmObjAt(base)
			if expr, ok := vmObjAccessExpr(fir, kind, baseExpr, op.memDisp); ok {
				lhs = expr
				isCompressedObjSlot = isCompressedVMObjSlot(fir, kind, op.memDisp)
			} else {
				lhs = fieldExpr(baseExpr, op.memDisp, dartFieldResolver(fir, s, base))
				isCompressedObjSlot = isCompressedVMObjSlot(fir, kind, op.memDisp)
			}
		} else if expr, ok := foldIndexedBaseDisp(fir, baseExpr, op.memDisp); ok {
			lhs = expr
			isCompressedObjSlot = isCompressedArrayStoreDisp(fir, op.memDisp, memBytes)
		} else {
			resolver := dartFieldResolver(fir, s, base)
			resolvedName := ""
			if resolver != nil {
				resolvedName = resolver(0, op.memDisp)
			}
			lhs = fieldExpr(baseExpr, op.memDisp, resolver)
			if op.memDisp >= 7 && base != fir.ThreadReg && base != fir.PoolReg && base != fir.StackReg && base != fir.FrameReg && resolvedName != "" {
				isCompressedObjSlot = true
			}
		}
	} else if expr, ok := staticFieldExpr(fir, baseExpr, 0); ok {
		lhs = expr
	} else if slot, ok := stackComputedSlot(baseExpr); ok {
		lhs = ir.LocalVar(slot, 0, ir.ValType{})
	} else if expr, d, ok := foldIndexedDeref(fir, baseExpr); ok {
		lhs = expr
		if isCompressedArrayStoreDisp(fir, d, memBytes) {
			isCompressedObjSlot = true
		}
	} else if !isSimpleLvalueAST(baseExpr) {
		lhs = &ir.Deref{Addr: baseExpr}
	} else {
		lhs = fieldExpr(baseExpr, 0, dartFieldResolver(fir, s, base))
	}
	if isCompressedObjSlot {
		valExpr = compressedPointerStoreVal(fir, s, srcTok, valExpr, usedSmiConst)
	}
	s.pinAliasedMemBeforeStore(lhs, valExpr)
	return fmt.Sprintf("%s = %s;", ir.Render(lhs), ir.Render(valExpr)), true
}

// pinAliasedMemBeforeStore materializes (when spillSeq is attached) or
// invalidates (during fixpoint/lookahead) any deferred memory-read expressions
// held in registers that may alias a heap/array store to lhs. Keys are visited
// in sorted order for strict determinism.
func (s *LiftState) pinAliasedMemBeforeStore(lhs, valExpr ir.Expr) {
	if s == nil || lhs == nil || len(s.Regs) == 0 {
		return
	}
	if _, isVar := lhs.(*ir.Var); isVar {
		return
	}
	if valExpr != nil && ir.EqualValue(lhs, valExpr) {
		// Storing a slot's own unchanged value back into the exact same slot
		// cannot invalidate deferred loads.
		return
	}
	var lhsBase ir.Expr
	lhsIsFresh := false
	storeHasFieldOff := false
	var storeFieldOff int64
	switch l := lhs.(type) {
	case *ir.Field:
		if l.IsTag || isImmutableRuntimeExpr(l.Base) {
			return
		}
		lhsBase = l.Base
		lhsIsFresh = s.isFreshAllocBase(l.Base)
		if l.Offset >= 0 {
			storeHasFieldOff = true
			storeFieldOff = l.Offset
		}
	case *ir.Index:
		lhsBase = l.Base
		lhsIsFresh = s.isFreshAllocBase(l.Base)
	}
	var toPin []string
	for k, v := range s.Regs {
		if v == nil || strings.HasPrefix(k, "local_") || !isTrackedValue(k, v) {
			continue
		}
		if valExpr != nil && ir.EqualValue(v, valExpr) && isSingleLevelPureLoad(v) {
			// Storing v's own value to any lhs either writes to a different
			// slot (leaving v untouched) or writes v back into v's own slot
			// (also leaving v unchanged).
			continue
		}
		if exprMayAliasStore(v, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) {
			toPin = append(toPin, k)
		}
	}
	if len(toPin) == 0 {
		return
	}
	sort.Strings(toPin)
	for _, k := range toPin {
		v := s.Regs[k]
		vt := v.Type()
		if s.spillSeq != nil {
			*s.spillSeq++
			tmp := fmt.Sprintf("_t%d", *s.spillSeq)
			s.Spills = append(s.Spills, fmt.Sprintf("final %s = %s;", tmp, ir.Render(v)))
			s.Regs[k] = ir.TempVar(tmp, vt)
		} else if vt != (ir.ValType{}) {
			s.Regs[k] = ir.RawRegVar(k, vt)
		} else {
			delete(s.Regs, k)
		}
	}
}

// isFreshAllocBase reports whether e is an allocation result no other
// expression can reach. A VM-object type alone proves nothing: spill temps and
// loaded backing stores carry Array types too.
func (s *LiftState) isFreshAllocBase(e ir.Expr) bool {
	v, ok := e.(*ir.Var)
	return ok && v.Kind == ir.VarTemp && s.FreshAllocs[v.Name]
}

// escapeFreshAllocs drops every fresh allocation e references: once the
// object is stored or passed somewhere, loads through that path reach it.
func (s *LiftState) escapeFreshAllocs(e ir.Expr) {
	for name := range s.FreshAllocs {
		if ir.ReferencesVar(e, name) {
			delete(s.FreshAllocs, name)
		}
	}
}

// isSingleLevelPureLoad reports whether e is a single Field or Index load whose
// base (and index) are pure value expressions containing no nested memory reads.
func isSingleLevelPureLoad(e ir.Expr) bool {
	isPureVal := func(x ir.Expr) bool {
		switch x.(type) {
		case *ir.Var, *ir.Const:
			return true
		}
		return false
	}
	switch n := e.(type) {
	case *ir.Field:
		return isPureVal(n.Base)
	case *ir.Index:
		return isPureVal(n.Base) && isPureVal(n.Idx)
	}
	return false
}

func isImmutableRuntimeExpr(e ir.Expr) bool {
	if e == nil {
		return false
	}
	switch n := e.(type) {
	case *ir.Var:
		return n.Kind == ir.VarPinned
	case *ir.Field:
		if n.IsTag {
			return true
		}
		return isImmutableRuntimeExpr(n.Base)
	}
	return false
}

func exprMayAliasStore(e, lhsBase ir.Expr, lhsIsFresh, storeHasFieldOff bool, storeFieldOff int64) bool {
	if e == nil {
		return false
	}
	switch n := e.(type) {
	case *ir.Const, *ir.Var:
		return false
	case *ir.Field:
		if n.IsTag || isImmutableRuntimeExpr(n.Base) {
			return false
		}
		if !storeHasFieldOff || n.Offset < 0 || n.Offset == storeFieldOff {
			if !lhsIsFresh || (lhsBase != nil && ir.EqualValue(n.Base, lhsBase)) {
				return true
			}
		}
		return exprMayAliasStore(n.Base, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.Index:
		if !lhsIsFresh || (lhsBase != nil && ir.EqualValue(n.Base, lhsBase)) {
			return true
		}
		return exprMayAliasStore(n.Base, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) ||
			exprMayAliasStore(n.Idx, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.Deref:
		return true
	case *ir.Unary:
		return exprMayAliasStore(n.X, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.Binary:
		return exprMayAliasStore(n.L, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) || exprMayAliasStore(n.R, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.Ternary:
		return exprMayAliasStore(n.Cond, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) ||
			exprMayAliasStore(n.Then, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) ||
			exprMayAliasStore(n.Else, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.Call:
		if exprMayAliasStore(n.Receiver, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) {
			return true
		}
		for _, a := range n.Args {
			if exprMayAliasStore(a.Value, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) {
				return true
			}
		}
		return false
	case *ir.TypeOp:
		return exprMayAliasStore(n.X, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.ClassID:
		return exprMayAliasStore(n.X, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.RecordField:
		return exprMayAliasStore(n.Base, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.BitField:
		return exprMayAliasStore(n.X, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff)
	case *ir.Alloc:
		for _, a := range n.Args {
			if exprMayAliasStore(a.Value, lhsBase, lhsIsFresh, storeHasFieldOff, storeFieldOff) {
				return true
			}
		}
		return false
	}
	return false
}

func isCompressedVMObjSlot(fir *FuncIR, kind ir.VMObjKind, disp int64) bool {
	if fir == nil || !fir.CompressedPointers || disp < 7 {
		return false
	}
	byteOff := disp + 1
	switch kind {
	case ir.VMObjArray:
		layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, true)
		return ok && layout.ArrayElemSize == 4 && byteOff >= layout.ArrayLengthOff
	case ir.VMObjContext:
		ctx, ok := sdk.ContextObjectLayout(fir.DartVersion, true)
		return ok && ctx.ElementSize == 4 && byteOff != ctx.NumVarsOff && byteOff >= ctx.ParentOff
	case ir.VMObjSelfClosure, ir.VMObjClosure, ir.VMObjTearOff:
		clo, ok := sdk.ClosureObjectLayout(fir.DartVersion, true)
		if !ok || (clo.ContextOff != 24 && clo.ElementSize != 4) {
			return false
		}
		if byteOff == clo.EntryPointOff || byteOff == clo.HashOff || byteOff == clo.LengthAndFlagsOff {
			return false
		}
		return true
	}
	return false
}

func isCompressedArrayStoreDisp(fir *FuncIR, disp int64, memBytes int) bool {
	if fir == nil || !fir.CompressedPointers {
		return false
	}
	if memBytes != 0 && memBytes != 4 {
		return false
	}
	layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, true)
	return ok && layout.ArrayElemSize == 4 && disp == layout.ArrayDataOff-1
}

func compressedPointerStoreVal(fir *FuncIR, s *LiftState, srcTok string, valExpr ir.Expr, usedSmiConst bool) ir.Expr {
	if usedSmiConst || fir == nil || !fir.CompressedPointers || s == nil {
		return valExpr
	}
	if v, ok := gprView(srcTok); ok && v.width == 32 && v.shift == 0 {
		return s.lookupRegExpr(canonReg(srcTok))
	}
	return valExpr
}

// parseFieldTableBaseExpr recognizes `THR.field_table_values`,
// `THR.shared_field_table_values`, and page-offset arithmetic forms directly
// on the ir.Expr AST.
func parseFieldTableBaseExpr(e ir.Expr) (shared bool, baseOff int64, ok bool) {
	cur := e
	for cur != nil {
		if f, isF := cur.(*ir.Field); isF {
			if v, isV := f.Base.(*ir.Var); isV && v.Name == sdk.SymTHR {
				switch f.Name {
				case "field_table_values":
					return false, baseOff, true
				case "shared_field_table_values":
					return true, baseOff, true
				}
			}
			return false, 0, false
		}
		b, isB := cur.(*ir.Binary)
		if !isB || b.Op != ir.BinAdd {
			return false, 0, false
		}
		n, okN := ir.IntValOf(b.R)
		if !okN {
			if sh, isSh := b.R.(*ir.Binary); isSh && sh.Op == ir.BinShl {
				a, okA := ir.IntValOf(sh.L)
				k, okK := ir.IntValOf(sh.R)
				if okA && okK && a >= 0 && k >= 0 && k < 60 {
					n = a << uint(k)
					okN = true
				}
			}
		}
		if !okN || n < 0 {
			return false, 0, false
		}
		baseOff += n
		cur = b.L
	}
	return false, 0, false
}

func staticFieldExpr(fir *FuncIR, baseExpr ir.Expr, disp int64) (ir.Expr, bool) {
	if fir == nil || fir.StaticFieldResolver == nil {
		return nil, false
	}
	shared, baseOff, ok := parseFieldTableBaseExpr(baseExpr)
	if !ok {
		return nil, false
	}
	totalOff := baseOff + disp
	if totalOff < 0 || totalOff%sdk.FieldTableSlotBytes != 0 {
		return nil, false
	}
	name := fir.StaticFieldResolver(int(totalOff/sdk.FieldTableSlotBytes), shared)
	if name == "" {
		return nil, false
	}
	return ir.GlobalVar(name, ir.ValType{}), true
}

func staticFieldIndexedExpr(fir *FuncIR, s *LiftState, baseReg string, idx memIndex, disp int64) (ir.Expr, bool) {
	if fir == nil || fir.StaticFieldResolver == nil || idx.noBase || idx.reg == "" {
		return nil, false
	}
	baseExpr := s.lookupRegExpr(baseReg)
	shared, baseOff, ok := parseFieldTableBaseExpr(baseExpr)
	if !ok {
		return nil, false
	}
	idxVal, okIdx := ir.IntValOf(s.lookupRegExpr(idx.reg))
	if !okIdx {
		return nil, false
	}
	if idx.shift > 0 {
		idxVal <<= uint(idx.shift)
	}
	totalOff := baseOff + idxVal + disp
	if totalOff < 0 || totalOff%sdk.FieldTableSlotBytes != 0 {
		return nil, false
	}
	name := fir.StaticFieldResolver(int(totalOff/sdk.FieldTableSlotBytes), shared)
	if name == "" {
		return nil, false
	}
	return ir.GlobalVar(name, ir.ValType{}), true
}

const objectFirstSlotDisp = 8 - sdk.HeapObjectTag

func smiConstantStore(fir *FuncIR, s *LiftState, op operand, srcTok string, memBytes int) (ir.Expr, bool) {
	base := strings.ToLower(op.memBase)
	if base == "" || base == fir.FrameReg || base == fir.StackReg || base == fir.ThreadReg || base == fir.PoolReg {
		return nil, false
	}
	if !op.hasDisp || op.memDisp < objectFirstSlotDisp {
		return nil, false
	}
	slotBits := 64
	if fir.CompressedPointers {
		slotBits = 32
	}
	src := strings.ToLower(strings.TrimSpace(srcTok))
	var raw int64
	if view, isReg := gprView(src); isReg {
		if fir.SmiStoreReg == "" || canonReg(src) != fir.SmiStoreReg || int(view.width) != slotBits || view.shift != 0 {
			return nil, false
		}
		v, ok := ir.IntValOf(s.Regs[fir.SmiStoreReg])
		if !ok {
			return nil, false
		}
		raw = v
	} else {
		v, ok := parseImm(src)
		if !ok || fir.ThreadReg != sdk.X86ThreadRegStr || fir.CompressedPointers || memBytes != sdk.X64DirectSmiStoreBytes {
			return nil, false
		}
		raw = v
	}
	if slotBits == 32 {
		raw = int64(int32(uint32(raw)))
	}
	if raw&sdk.SmiTagMask != 0 {
		return nil, false
	}
	return ir.SmiConst(raw >> sdk.SmiTagShift), true
}

func isSimpleLvalueAST(e ir.Expr) bool {
	switch e.(type) {
	case *ir.Var, *ir.Field, *ir.Index, *ir.RecordField:
		return true
	}
	return false
}

func normalizeMnemonic(m string) string {
	return strings.ToLower(strings.TrimSpace(m))
}

func selfOperand(mnemonic string, ops []string) (string, bool) {
	switch mnemonic {
	case "and", "orr", "or", "eor", "xor":
	default:
		return "", false
	}
	var a, b string
	switch {
	case len(ops) >= 3:
		a, b = ops[1], ops[2]
	case len(ops) == 2:
		a, b = ops[0], ops[1]
	default:
		return "", false
	}
	ca, cb := canonReg(a), canonReg(b)
	if ca == "" || ca != cb {
		return "", false
	}
	return ca, true
}

func binOpKind(mnemonic string) ir.BinOp {
	switch mnemonic {
	case "mul", "imul":
		return ir.BinMul
	case "and":
		return ir.BinBitAnd
	case "orr", "or":
		return ir.BinBitOr
	case "eor", "xor":
		return ir.BinBitXor
	}
	return ir.BinAdd
}

func boolFromNullOffset(fir *FuncIR, mnemonic string, lhs ir.Expr, imm string) (ir.Expr, bool) {
	if fir.NullReg == "" || mnemonic != "add" {
		return nil, false
	}
	c, ok := lhs.(*ir.Const)
	if !ok || c.Kind != ir.ConstNull {
		return nil, false
	}
	v, okImm := parseImm(imm)
	if !okImm {
		return nil, false
	}
	lit, okB := sdk.BoolFromNullOffset(fir.DartVersion, v)
	if !okB {
		return nil, false
	}
	return ir.BoolConst(lit == "true"), true
}
