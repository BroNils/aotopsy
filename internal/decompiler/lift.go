package decompiler

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
)

// LiftState is the per-function symbolic-execution state: register and
// stack-slot "values" are pseudocode expression FRAGMENTS stored as
// strings (not an expression tree), built via string concatenation --
// this mirrors flutterdec's control_flow/expression_lift.rs LiftState
// exactly (the report's central architectural finding: this decompiler
// family is a string-rewriting system, not an AST-based one).
type LiftState struct {
	Regs   map[string]string // register name -> expr string
	Locals map[int64]string  // frame-relative byte offset -> local var name
	// RegClass maps a register to the Dart class ID of the object it currently
	// holds, when known (0/absent = unknown). It lets fieldExpr resolve `.fNN`
	// on typed non-receiver objects (e.g. a freshly `new`-ed instance), not just
	// the receiver. It is maintained CONSERVATIVELY: a register's class is
	// cleared before every instruction that writes it (clearWrittenRegClasses)
	// and only re-established by an explicit typing event (an allocation call, or
	// a mov from another typed register). A stale class here would fabricate a
	// wrong field name -- exactly the §2 error this project forbids -- so the
	// invariant is "clear by default, set only on proof".
	RegClass map[string]int
	// ClassIDRegs tracks canonical registers whose current value is a classId
	// (or `classId - lo` range offset) loaded from a frame spill slot or
	// computed directly, so annotateClassIDCondition can annotate spilled
	// class-id comparisons without reading mutable frame slots at branch time.
	ClassIDRegs map[string]bool
	// BoolRegs tracks canonical registers and frame spill slots (`local_mN`)
	// whose current value is a proven Dart `bool` (F-009).
	BoolRegs map[string]bool
	// VMObj tracks canonical registers and frame spill slots (`local_mN`)
	// holding proven Dart VM internal objects (Closure, TearOff, Context) so
	// loads and stores resolve SDK field/capture offsets cleanly (F-023).
	VMObj        map[string]vmObjKind
	LastCmp      [2]string
	HasCmp       bool
	CmpBits      int // operand width for integer comparison; 0 when unknown/non-integer
	CmpIsClassID bool
	// CmpBoolExpr holds the full (untruncated) boolean expression tested by
	// `tst`/`test` against kBoolValueMask (0x10) when proven bool (F-009).
	CmpBoolExpr string
	// CmpKind records which instruction family set the flags (cmpInt,
	// cmpFloatA64, cmpFloatX64): a condition code means different things
	// after each. See cond.go.
	CmpKind int
	// DivDividend is {RAX value, RDX value} right after an x86 CQO/CDQ: an
	// IDIV whose operands still read exactly that has RAX as its dividend.
	DivDividend [2]string
	// Pool resolves an object-pool index to its display text. Set by the
	// emitter, which is the only layer that has the deserialized pool; nil
	// in unit tests that lift instructions in isolation, in which case a
	// pool operand renders as `pool[N]` rather than its contents.
	Pool PoolLookup

	// OutSlots maps the SP-relative byte offset of an outgoing-argument slot to
	// the value last stored there in the CURRENT block (store `[SP + disp]`,
	// disp >= 0). From 3.0.5 every stack argument of a call is written by a
	// MoveArgument instruction inserted immediately before the call
	// (FlowGraph::InsertMoveArguments), so the slots written since the previous
	// call are exactly that call's stack arguments (see takeOutgoingStackArgs).
	// Path-local: dropped at block entry and at every call, never merged.
	OutSlots map[int64]string

	// Pushed is the Dart stack pointer as a stack of values pushed in the
	// CURRENT block, deepest first (stackmodel.go). A pop restores the value
	// its push recorded; the values a call leaves for its drop are its
	// arguments (takePushedArgs). Path-local like OutSlots.
	Pushed []stackEntry
	// Restored lists the `push(...)` statements whose value a pop has just
	// taken back: a save/restore, not an argument. The emitter removes them.
	Restored []string

	// ICSite is the CallSiteData object (UnlinkedCall / MegamorphicCache) a call
	// sequence loaded into IC_DATA_REG in the CURRENT block, nil when none; see
	// switchable.go. Immutable, so clones share it.
	ICSite *CallSite

	// Spills holds `var _tN = <expr>;` declarations produced by setReg when a
	// forwarded expression outgrew maxForwardedExprLen. The emitter drains
	// them after every instruction, before the statement that uses the name.
	Spills []string
	// spillSeq numbers those temporaries. It is a POINTER so clones and joins
	// share one sequence per function: two states each minting `_t1` for
	// different expressions would collide in the emitted source. Nil means no
	// sink is attached (the pre-emission fixpoint), and setReg drops an
	// over-long value rather than naming something it cannot declare.
	spillSeq *int
}

// AttachSpillSink makes this state materialize over-long expressions into named
// temporaries instead of dropping them. Only the emitter calls it: it is the
// layer that can actually write the declaration out.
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
// generated code. nullReg is FuncIR.NullReg: on ARM64 the SDK reserves R22 to
// cache Object::null(), so seeding it means every read renders as `null`
// rather than `x22` -- in conditions, arguments and field bases alike. Pass
// "" where the architecture has no such register (x86_64, which loads null
// from the object pool instead).
func newLiftState(nullReg string) *LiftState {
	s := &LiftState{Regs: make(map[string]string), Locals: make(map[int64]string), RegClass: make(map[string]int)}
	if nullReg != "" {
		s.setReg(nullReg, "null")
	}
	return s
}

// Clone returns a deep-enough copy for the emitter's "try branch A with a
// snapshot, then branch B with the same snapshot" flow-sensitive walk
// (flutterdec's emit_block does this per branch instead of a real
// dataflow join across paths).
//
// P4-6 (E-004/E-005): Locals is intentionally shared by reference (not
// deep-copied). emitBranch relies on this sharing for cross-branch local-name
// visibility: when branch A defines a local at frame offset N and branch B
// also accesses offset N, both branches see the same name. Deep-copying
// Locals would break this — branch B would lose names defined in branch A.
// Regs IS deep-copied because register state is path-local (each branch's
// register values diverge after the branch condition), while Locals is
// frame-global (a stack slot is the same slot regardless of which branch
// wrote to it).
func (s *LiftState) Clone() *LiftState {
	// spillSeq is carried before the copy loop below: it decides whether an
	// over-long value survives the clone as a name or is dropped.
	c := &LiftState{Regs: make(map[string]string, len(s.Regs)), Locals: s.Locals, RegClass: make(map[string]int, len(s.RegClass)), LastCmp: s.LastCmp, HasCmp: s.HasCmp, CmpBits: s.CmpBits, CmpIsClassID: s.CmpIsClassID, CmpBoolExpr: s.CmpBoolExpr, CmpKind: s.CmpKind, DivDividend: s.DivDividend, Pool: s.Pool, spillSeq: s.spillSeq}
	for k, v := range s.Regs {
		c.setReg(k, v)
	}
	for k, v := range s.RegClass {
		c.RegClass[k] = v
	}
	if len(s.ClassIDRegs) > 0 {
		c.ClassIDRegs = make(map[string]bool, len(s.ClassIDRegs))
		for k := range s.ClassIDRegs {
			c.ClassIDRegs[k] = true
		}
	}
	if len(s.BoolRegs) > 0 {
		c.BoolRegs = make(map[string]bool, len(s.BoolRegs))
		for k := range s.BoolRegs {
			c.BoolRegs[k] = true
		}
	}
	if len(s.VMObj) > 0 {
		c.VMObj = make(map[string]vmObjKind, len(s.VMObj))
		for k, v := range s.VMObj {
			c.VMObj[k] = v
		}
	}
	if len(s.OutSlots) > 0 {
		c.OutSlots = make(map[int64]string, len(s.OutSlots))
		for k, v := range s.OutSlots {
			c.OutSlots[k] = v
		}
	}
	if len(s.Pushed) > 0 {
		c.Pushed = cloneStack(s.Pushed)
	}
	c.ICSite = s.ICSite
	return c
}

// MergeJoin merges two branch states (taken and fallthrough) into the state at
// their join. A value survives only when BOTH paths prove the same value. Any
// disagreement is unknown and is deliberately dropped; resurrecting the
// pre-branch value, or arbitrarily choosing one branch, fabricates a value that
// is not true on every path. A value that differs by path is a join variable
// (phi.go), bound when the join block is entered.
func (s *LiftState) MergeJoin(taken, fall *LiftState) *LiftState {
	merged := &LiftState{
		Regs:     make(map[string]string),
		Locals:   s.Locals, // Locals is shared by reference (frame-global)
		Pool:     s.Pool,
		spillSeq: s.spillSeq,
	}
	allRegs := make(map[string]bool, len(taken.Regs)+len(fall.Regs))
	for k := range taken.Regs {
		allRegs[k] = true
	}
	for k := range fall.Regs {
		allRegs[k] = true
	}
	for reg := range allRegs {
		takenVal, takenExists := taken.Regs[reg]
		fallVal, fallExists := fall.Regs[reg]
		if takenExists && fallExists && takenVal == fallVal {
			merged.setReg(reg, takenVal)
		}
	}
	// LastCmp: if both branches agree, keep it; otherwise clear.
	if taken.HasCmp && fall.HasCmp && taken.LastCmp == fall.LastCmp && taken.CmpBits == fall.CmpBits && taken.CmpKind == fall.CmpKind && taken.CmpIsClassID == fall.CmpIsClassID && taken.CmpBoolExpr == fall.CmpBoolExpr {
		merged.LastCmp = taken.LastCmp
		merged.HasCmp = true
		merged.CmpBits = taken.CmpBits
		merged.CmpKind = taken.CmpKind
		merged.CmpIsClassID = taken.CmpIsClassID
		merged.CmpBoolExpr = taken.CmpBoolExpr
	} else {
		merged.HasCmp = false
	}
	// RegClass: keep a class only when both branches agree on it. Any
	// disagreement (or presence in only one branch) drops it -- never guess a
	// type across a join.
	merged.RegClass = make(map[string]int, len(s.RegClass))
	for reg, tc := range taken.RegClass {
		if fc, ok := fall.RegClass[reg]; ok && fc == tc {
			merged.RegClass[reg] = tc
		}
	}
	for reg := range taken.ClassIDRegs {
		if fall.ClassIDRegs[reg] {
			merged.setClassIDReg(reg)
		}
	}
	for reg := range taken.BoolRegs {
		if fall.BoolRegs[reg] {
			merged.setBoolReg(reg)
		}
	}
	for reg, tk := range taken.VMObj {
		if fk := fall.VMObj[reg]; fk == tk && tk != vmObjNone {
			merged.setVMObj(reg, tk)
		}
	}
	return merged
}

func (s *LiftState) clearCmp() {
	s.HasCmp = false
	s.LastCmp = [2]string{}
	s.CmpBits = 0
	s.CmpIsClassID = false
	s.CmpBoolExpr = ""
	s.CmpKind = cmpInt
}

// setCmp records the operands of a flag-setting comparison.
func (s *LiftState) setCmp(a, b string, ok bool, bits, kind int) {
	s.LastCmp = [2]string{a, b}
	s.HasCmp = ok
	s.CmpBits = bits
	s.CmpIsClassID = false
	s.CmpBoolExpr = ""
	s.CmpKind = kind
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

// instructionClobbersCmp reports instructions whose architectural flag writes
// invalidate a previously remembered comparison. On ARM64 plain ADD/SUB do not
// set NZCV; their S-suffixed forms do. On x86 the ordinary integer ALU writes
// EFLAGS. Calls are handled separately because the callee may clobber flags.
func instructionClobbersCmp(fir *FuncIR, mnemonic string) bool {
	mnemonic = strings.ToLower(strings.TrimSpace(mnemonic))
	// Fresh compare/test instructions replace LastCmp in their handlers.
	switch mnemonic {
	case "cmp", "cmn", "tst", "test", "fcmp", "fcmpe", "comisd", "comiss", "ucomisd", "ucomiss":
		return false
	}
	// ARM64 condition-setting integer aliases.
	switch mnemonic {
	case "adds", "subs", "ands", "bics", "adcs", "sbcs", "negs":
		return true
	}
	if fir == nil || fir.ThreadReg != sdk.X86ThreadRegStr {
		return false
	}
	// x86 integer instructions that write status flags. MOV/LEA/loads/stores do
	// not appear here; preserving a comparison across them is valid.
	switch mnemonic {
	case "add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec", "neg",
		"shl", "sal", "shr", "sar", "rol", "ror", "imul", "mul", "div", "idiv",
		"bt", "btc", "btr", "bts":
		return true
	}
	return false
}

// clearWrittenRegClasses drops the tracked class of every register an
// instruction writes, BEFORE the instruction is lifted. This is the
// conservative core of the RegClass invariant: after this, a register's class
// is only re-established by an explicit typing event, so a stale class can never
// survive a redefinition and fabricate a wrong field name. The write set is
// derived from the same text analysis the arity liveness uses.
// isInPlacePointerDecompressionInstr reports whether ins is an in-place
// compressed-pointer decompression (`add xN, xN, x28, lsl #32` on ARM64 or
// `add rN, [r14+heap_base]` on x86_64). Those instructions preserve the
// semantic Dart object in dst, so clearWrittenRegClasses must not drop
// dst's tracked RegClass before ApplyOther runs.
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
	if len(s.RegClass) == 0 || isInPlacePointerDecompressionInstr(fir, ins) {
		return
	}
	_, writes := inspectInstrRegUsage(ins, "")
	for _, w := range writes {
		delete(s.RegClass, canonReg(w))
	}
}

// propagateLoadedFieldClass types the destination of a field LOAD: if the load
// reads `[base + off]` where base's class is tracked and that field has a known
// declared type, the destination register now holds an object of that type. This
// is what walks a `this.a.b.c` chain -- each load re-establishes the next class.
// dst's stale class was already cleared before the instruction, so a load with no
// resolvable field type correctly leaves it unknown.
func memBaseVMObj(s *LiftState, memTok string) vmObjKind {
	if s == nil {
		return vmObjNone
	}
	if _, indexed := parseMemIndex(memTok); indexed {
		return vmObjNone
	}
	if op := parseOperand(memTok); op.isMem {
		return s.vmObjAt(op.memBase)
	}
	return vmObjNone
}

func propagateLoadedFieldClass(fir *FuncIR, s *LiftState, dst, memTok string, baseVMObj vmObjKind) {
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
		if v, ok := s.Regs[slotKey]; ok && isClassIDExpr(v) {
			s.setClassIDReg(dst)
		}
		if s.BoolRegs[slotKey] || isBoolLiteral(s.Regs[slotKey]) {
			s.setBoolReg(dst)
		}
		if k := s.vmObjAt(slotKey); k != vmObjNone {
			s.setVMObj(dst, k)
		}
	}
	if baseLower == fir.stackParamBase && baseLower != fir.FrameReg && fir.boolStackSlots[disp] {
		s.setBoolReg(dst)
	}
	if fir.hasClosureParamSlot && baseLower == fir.stackParamBase && baseLower != fir.FrameReg && disp == fir.closureParamSlot {
		if fir.IsTearOff {
			s.setVMObj(dst, vmObjTearOff)
		} else if fir.IsClosure {
			s.setVMObj(dst, vmObjSelfClosure)
		}
		return
	}
	if fir.hasReceiverStackSlot && fir.ReceiverClassID > 0 &&
		baseLower == fir.stackParamBase && disp == fir.receiverStackSlot {
		s.setRegClass(dst, fir.ReceiverClassID)
		return
	}
	if !op.hasDisp {
		return
	}
	if baseVMObj != vmObjNone && op.memDisp >= 0 {
		_, loadedKind, loadRecv := vmObjFieldName(fir, baseVMObj, op.memDisp+1)
		if loadedKind != vmObjNone {
			s.setVMObj(dst, loadedKind)
		}
		if loadRecv && fir.ReceiverClassID > 0 {
			s.setRegClass(dst, fir.ReceiverClassID)
		}
		return
	}
	cid, ok := s.RegClass[canonReg(op.memBase)]
	if !ok || cid <= 0 || op.memDisp < 0 {
		return
	}
	// +1 undoes the tagged-pointer offset, same as dartFieldResolver.
	fieldOff := op.memDisp + 1
	if fir.FieldTypeResolver != nil {
		if ft := fir.FieldTypeResolver(cid, fieldOff); ft > 0 {
			s.setRegClass(dst, ft)
		}
	}
	if fir.FieldIsBool != nil && fir.FieldIsBool(cid, fieldOff) {
		s.setBoolReg(dst)
	}
}

// setClassIDReg marks canonical physical register reg as currently holding a
// classId (or `classId - lo` range offset) value.
func (s *LiftState) setClassIDReg(reg string) {
	if reg == "" {
		return
	}
	if s.ClassIDRegs == nil {
		s.ClassIDRegs = make(map[string]bool)
	}
	s.ClassIDRegs[canonReg(reg)] = true
}

// isClassIDOperand reports whether opTok currently holds a classId (or
// `classId - lo`) value in s at the moment of a compare instruction.
func isClassIDOperand(fir *FuncIR, s *LiftState, opTok string) bool {
	if s == nil {
		return false
	}
	op := parseOperand(opTok)
	if !op.isMem {
		if isRegisterToken(op.raw) {
			return s.ClassIDRegs[canonReg(op.raw)]
		}
		return false
	}
	if fir != nil && strings.ToLower(op.memBase) == fir.FrameReg && op.hasDisp {
		if _, indexed := parseMemIndex(opTok); !indexed {
			return isClassIDExpr(s.Regs[localName(op.memDisp)])
		}
	}
	return false
}

// clearRegClass drops the tracked class of reg (canonical physical register).
func (s *LiftState) clearRegClass(reg string) {
	if reg == "" {
		return
	}
	c := canonReg(reg)
	if len(s.RegClass) > 0 {
		delete(s.RegClass, c)
	}
	if len(s.ClassIDRegs) > 0 {
		delete(s.ClassIDRegs, c)
	}
	if len(s.BoolRegs) > 0 {
		delete(s.BoolRegs, c)
	}
	if len(s.VMObj) > 0 {
		delete(s.VMObj, c)
	}
}

// setRegClass records reg (canonical physical register) as holding class cid.
func (s *LiftState) setRegClass(reg string, cid int) {
	if cid <= 0 || reg == "" {
		return
	}
	s.RegClass[canonReg(reg)] = cid
}

// operand is a parsed instruction operand: either a bare register/
// immediate token, or a "[base+disp]" memory reference.
type operand struct {
	raw     string
	isMem   bool
	memBase string
	memDisp int64
	hasDisp bool
}

// splitOperands splits "mnemonic op1, op2, op3" into (mnemonic, [op1,
// op2, op3]), respecting bracket depth so memory operands with an
// internal comma-free "[base+disp]" shape stay intact as one token.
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

// splitTopLevelCommas splits a comma list while respecting '['/']'
// bracket depth, shared by splitOperands and the ARM64/x86 lifters'
// standalone operand-string splitting needs.
func splitTopLevelCommas(rest string) []string {
	var ops []string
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

// parseOperand recognizes ARM64 "[x1, #0x8]" and x86 "[rbx+0x8]" /
// "qword ptr [rbx+0x8]" memory syntax; everything else is a bare token
// (register or immediate).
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
			// The base register is never itself a signed numeric term
			// (splitSignedTerms only splits on a LATER +/- as a term
			// boundary), so it can't carry a leading sign here.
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

// memIndex is the index term of a register-offset memory operand: the address
// is base + (extend(reg) << shift) + disp. noBase marks the x64 form with no
// base register (`[2*r8+0x8]`).
type memIndex struct {
	reg    string
	extend string // "", "lsl", "sxtw", "uxtw", "sxtx", "uxtx"
	shift  int64
	noBase bool
}

// parseMemIndex returns the index term of a memory operand, if it has one:
// ARM64 `[base, index{, extend #n}]` and x64 `[base+scale*index+disp]`
// (x86asm prints the scale first and omits a scale of 1; `Reg(0)` stands for
// "no index" when a SIB byte is present).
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
			return memIndex{}, false // immediate offset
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
			continue // the base register
		}
		if !isRegisterToken(reg) {
			continue // Reg(0), a displacement
		}
		shift := int64(0)
		for m := mult; m > 1; m >>= 1 {
			shift++
		}
		return memIndex{reg: reg, shift: shift, noBase: i == 0}, true
	}
	return memIndex{}, false
}

// addressExpr renders the address a memory operand denotes: the base
// register's value, the scaled index and the displacement, as arithmetic.
func addressExpr(fir *FuncIR, s *LiftState, tok string) string {
	op := parseOperand(tok)
	var terms []string
	mi, indexed := parseMemIndex(tok)
	if indexed && !mi.noBase && mi.extend == "" && mi.shift == 0 && canonReg(op.memBase) == canonReg(mi.reg) {
		// [v+v*1]: the compressed x64 SmiTag (`leaq(out, Address(value, value,
		// TIMES_1, 0))`, BoxInt64Instr), the arm64 `<< 1`.
		terms = append(terms, fmt.Sprintf("(%s << 1)", s.lookupReg(mi.reg)))
		indexed = false
	} else if !indexed || !mi.noBase {
		terms = append(terms, s.lookupReg(strings.ToLower(op.memBase)))
	}
	if indexed {
		idx := s.lookupReg(mi.reg)
		switch mi.extend {
		case "sxtw":
			idx = signExtendExpr(idx, 32)
		case "uxtw":
			idx = truncateRegExpr(idx, 32)
		}
		if mi.shift > 0 {
			idx = fmt.Sprintf("(%s << %d)", idx, mi.shift)
		}
		terms = append(terms, idx)
	}
	expr := strings.Join(terms, " + ")
	switch {
	case op.hasDisp && op.memDisp > 0:
		expr = fmt.Sprintf("%s + %d", expr, op.memDisp)
	case op.hasDisp && op.memDisp < 0:
		expr = fmt.Sprintf("%s - %d", expr, -op.memDisp)
	}
	if len(terms) > 1 || (op.hasDisp && op.memDisp != 0) {
		return "(" + expr + ")"
	}
	return expr
}

// splitSignedTerms splits an ARM64/x86 memory-operand inner string like
// "rbp-0x8", "x1+0x10", or "rax+rcx*4+0x8" into ["rbp", "-0x8"] /
// ["x1", "+0x10"] / ["rax", "+rcx*4", "+0x8"] -- i.e. every term after
// the first KEEPS its sign, unlike a plain FieldsFunc split on '+' alone
// (which mishandles the far more common x86 "[base-disp]" bare-minus
// shape entirely -- this was a real bug found testing against a real
// libapp.so, see decompiler_test.go's regression coverage).
func splitSignedTerms(inner string) []string {
	var terms []string
	start := 0
	for i := 1; i < len(inner); i++ {
		c := inner[i]
		if c != '+' && c != '-' {
			continue
		}
		// A '-' immediately after 'e'/'E' (e.g. hex digits never produce
		// this, but be defensive) is not a term boundary; in practice
		// our tokens are plain "0x.." or decimal, so this simple rule is
		// sufficient.
		terms = append(terms, strings.TrimSpace(inner[start:i]))
		start = i
	}
	terms = append(terms, strings.TrimSpace(inner[start:]))
	return terms
}

// parseSignedImm parses a term that may itself carry a leading sign
// (from splitSignedTerms) and, for x86's "reg*scale" index terms,
// returns not-ok (scaled-index addressing isn't modeled as a constant
// displacement).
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
		return 0, false // scaled-index register term, not a constant
	}
	v, ok := parseImm(term)
	if !ok {
		return 0, false
	}
	if neg {
		v = -v
	} else if v > 0x7FFFFFFF && v <= 0xFFFFFFFF {
		// x86asm's default Mem.String() renders some negative 32-bit
		// displacements as a raw unsigned hex pattern with a leading
		// '+' instead of a proper minus sign (e.g. "RBP+0xffffff08" for
		// what is really RBP-0xf8) -- confirmed by testing this
		// decompiler against a real libapp.so, where "[RBP-0x8]" used a
		// real minus but "[RBP+0xffffff08]" (a bigger, still-negative
		// displacement) did not. Reinterpret any unsigned term in the
		// int32 negative range as its signed int32 value.
		v = int64(int32(uint32(v))) //nolint:gosec // v is range-checked above to fit in 32 bits before this reinterpret cast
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

// shiftedOperand resolves operand i, applying the ARM64 shifted-register
// suffix that may follow it ("lsr #32", "asr #2", "lsl #3").
//
// ok is false when a suffix is present but is not a shift this can render.
// Callers use it to clear HasCmp, so the emitter falls back to its
// placeholder instead of printing a condition that omits part of what the
// instruction tests -- silence beats a confident wrong answer.
func shiftedOperand(fir *FuncIR, s *LiftState, ops []string, i int) (string, bool) {
	expr := operandExpr(fir, s, ops[i])
	if len(ops) <= i+1 {
		return expr, true
	}
	spec := strings.ToLower(strings.TrimSpace(ops[i+1]))
	idx := strings.Index(spec, "#")
	if idx < 0 {
		return expr, false
	}
	amt := strings.TrimSpace(spec[idx+1:])
	switch {
	case strings.HasPrefix(spec, "lsr"):
		return fmt.Sprintf("(%s >>> %s)", expr, amt), true
	case strings.HasPrefix(spec, "asr"):
		return fmt.Sprintf("(%s >> %s)", expr, amt), true
	case strings.HasPrefix(spec, "lsl"):
		return fmt.Sprintf("(%s << %s)", expr, amt), true
	}
	return expr, false
}

// negateExpr renders the arithmetic negation of an operand expression,
// folding the sign into a literal where it can.
func negateExpr(expr string) string {
	if v, ok := parseImm(expr); ok {
		return strconv.FormatInt(-v, 10)
	}
	return "-" + expr
}

// lookupReg resolves a register token to its current symbolic expression,
// falling back to the register name itself if unknown (matching
// flutterdec's lookup_reg).
func (s *LiftState) lookupReg(tok string) string {
	tok = strings.ToLower(strings.TrimSpace(tok))
	if isZeroReg(tok) {
		return "0"
	}
	viewTok := tok
	key := canonReg(tok)
	if v, ok := s.Regs[key]; ok {
		if v == nativeTransitionTargetSentinel || strings.HasPrefix(v, thrStubSentinelPrefix) {
			// Internal-only markers (see applyStore / the ldr/mov
			// THR-stub-offset check in ApplyOther) -- must never leak into
			// displayed pseudocode. A register can still hold one of these
			// values when it's ALSO used as a regular argument/expression
			// elsewhere (e.g. reused across a nearby call), not just as
			// the one indirect-call target emitIndirectCall specifically
			// checks for (which reads s.Regs directly, bypassing this
			// filter, since it needs the real marker).
			return key
		}
		return readRegView(viewTok, v)
	}
	return readRegView(viewTok, key)
}

func isZeroReg(tok string) bool {
	return tok == "xzr" || tok == "wzr"
}

// operandExpr resolves any operand (register or memory) to an
// expression string, handling frame-relative loads as local-variable
// references (fir.FrameReg) and other base registers as a generic field
// access (fieldExpr) -- mirrors flutterdec's operand_expr.
func operandExpr(fir *FuncIR, s *LiftState, tok string) string {
	op := parseOperand(tok)
	if !op.isMem {
		if v, ok := parseImm(op.raw); ok {
			return strconv.FormatInt(v, 10)
		}
		return s.lookupReg(op.raw)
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
		// A spill slot reloaded on the path that stored it holds what was
		// stored (applyStore records it under the slot's local_N key; a callee
		// never writes the caller's frame).
		if v, known := s.Regs[slotKey]; known && isStableSlotValue(v) {
			return v
		}
		return name
	}
	if base == fir.PoolReg {
		return poolOperandExpr(fir, s, op)
	}
	// A register-offset operand reads memory at base + scaled index + disp;
	// taking it for `[base, #disp]` (as this did) read the wrong address.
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
		return "*" + addressExpr(fir, s, tok)
	}
	baseExpr := s.lookupReg(base)
	// D5: 2-level PP addressing resolution (base register holds PP + offset)
	if ppOff, ok := parsePPOffset(fir, baseExpr); ok && op.hasDisp {
		return poolOperandDispExpr(fir, s, ppOff+op.memDisp)
	}
	if ppOff, ok := parsePPOffset(fir, base); ok && op.hasDisp {
		return poolOperandDispExpr(fir, s, ppOff+op.memDisp)
	}
	if !op.hasDisp {
		// `[reg]` with reg holding PP+N reads pool element N: the LDP that
		// loads a switchable call's {UnlinkedCall, stub} pair is exactly this.
		if ppOff, ok := parsePPOffset(fir, baseExpr); ok {
			return poolOperandDispExpr(fir, s, ppOff)
		}
		if expr, ok := staticFieldExpr(fir, baseExpr, 0); ok {
			return expr
		}
		// `ldr x0, [x1]` is `ldr x0, [x1, #0]`: a load THROUGH x1, rendered
		// the way applyStore renders the store of the same operand. Returning
		// x1's value (as this did) printed the pointer for what it points to.
		if expr, ok := stackSlotExpr(fir, base, 0); ok {
			return expr
		}
		if slot, ok := stackComputedSlot(baseExpr); ok {
			return slot
		}
		if expr, ok := foldIndexedDeref(fir, baseExpr); ok {
			return expr
		}
		if !isSimpleLvalueExpr(baseExpr) {
			return fmt.Sprintf("*(%s)", baseExpr)
		}
		return fieldExpr(baseExpr, 0, dartFieldResolver(fir, s, base))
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

// localName renders a frame-relative byte offset as a valid Dart
// identifier -- found via real-binary testing that a literal minus sign
// (e.g. "local_-8") is not a legal Dart identifier at all, so negative
// offsets use an "m" prefix on the magnitude instead, matching
// fieldExpr's own "-1 => base.m1" convention below.
func localName(off int64) string {
	if off < 0 {
		return fmt.Sprintf("local_m%d", -off)
	}
	return fmt.Sprintf("local_%d", off)
}

// isFrameSlotName reports whether a LiftState.Regs key is a frame slot's
// recorded value rather than a register.
func isFrameSlotName(key string) bool { return strings.HasPrefix(key, "local_") }

// stableIdentRe matches names whose value cannot change while a slot holds
// them: join variables (assigned only on the edges into their block, where the
// slot values are re-derived -- enterJoinBlock), `final` temporaries, and
// parameters.
var stableIdentRe = regexp.MustCompile(`^(?:phi_b\d+_\w+|_?t\d+|arg\d+)$`)

// isStableSlotValue reports whether the value stored in a frame slot reads the
// same at any later point of the path: a literal or a stable name. Anything
// else -- a field read, an expression over registers -- would be re-evaluated
// where the slot is read, after calls and stores that may have changed it.
func isStableSlotValue(v string) bool {
	if _, ok := parseImm(v); ok || isObjectLiteralExpr(v) {
		return true
	}
	if isClassIDExpr(v) {
		inner := v[len("classId(") : len(v)-1]
		return isStableSlotValue(inner)
	}
	return stableIdentRe.MatchString(v)
}

// exprMentionsIdent reports whether expr contains ident as a whole identifier
// token (not as a prefix/suffix of a longer identifier such as arg1 vs arg10).
func exprMentionsIdent(expr, ident string) bool {
	if ident == "" || len(expr) < len(ident) {
		return false
	}
	isIdentChar := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	for off := 0; off <= len(expr)-len(ident); {
		idx := strings.Index(expr[off:], ident)
		if idx < 0 {
			return false
		}
		pos := off + idx
		leftOK := pos == 0 || !isIdentChar(expr[pos-1])
		end := pos + len(ident)
		rightOK := end == len(expr) || !isIdentChar(expr[end])
		if leftOK && rightOK {
			return true
		}
		off = pos + 1
	}
	return false
}

// fieldExpr renders a base+offset expression as a Dart-ish field access,
// mirroring flutterdec's field_expr (including its "-1 => ._tag"
// special-case for the Dart object-header/class-id tag field).
//
// When resolver is non-nil, it is consulted to replace the synthetic
// fNN/mNN name with the real Dart field name from the class layout
// (e.g. base.name instead of base.f8).
// isPointerDecompression recognises the instruction that turns a 32-bit
// compressed pointer back into a full address, so it can be rendered as the
// object it produces rather than as arithmetic.
//
// Both architectures emit it from the same place in dart-lang/sdk, inside
// `#if defined(DART_COMPRESSED_POINTERS)`:
//
//	ARM64  2.13: add(dst, dst, Operand(HEAP_BASE))
//	ARM64  2.14+: add(dst, dst, Operand(HEAP_BITS, LSL, 32))
//	x86_64 assembler_x64.cc   movl(dest, slot);
//	                          addq(dest, Address(THR, heap_base_offset()))
//
// On Dart 2.13 ARM64, HEAP_BASE is a dedicated reserved register. On 2.14+
// HEAP_BITS holds `write_barrier_mask << 32 | heap_base >> 32`; shifting it
// left by 32 drops the mask and recovers the 4GB-aligned heap base. In both
// eras the source register is reserved, so the version-specific ADD shape is
// unambiguous.
//
// On x86_64 it is an add of THR.heap_base, which P-5's Thread field naming
// already renders by name.
//
// Measured before this: 33264 occurrences of `+ (x28 << 32)` in the 3.x
// ARM64 output and 47041 of `THR.heap_base` on x86_64 -- the single largest
// source of noise in either, and it says nothing a reader of Dart wants,
// since compression is invisible at source level.
// srcTok is the added operand and shiftTok its ARM64 shift suffix ("" when
// there is none). The x86_64 form is two-operand (`add dst, [r14+off]`) and
// the ARM64 form three-operand, so both call sites pass their own operands.
func isPointerDecompression(fir *FuncIR, mnemonic, srcTok, shiftTok string) bool {
	if mnemonic != "add" {
		return false
	}
	// ARM64: versioned reserved-register form. Dart 2.13 uses HEAP_BASE (x23)
	// without a shift; 2.14+ uses HEAP_BITS (x28) shifted left by 32.
	if sdk.IsARM64PointerDecompression(fir.DartVersion, srcTok, shiftTok) {
		return true
	}
	// x86_64: an add of the Thread's heap_base field.
	if fir.ThreadFieldNames != nil {
		if op := parseOperand(srcTok); op.isMem && op.hasDisp &&
			strings.ToLower(op.memBase) == fir.ThreadReg {
			return sdk.IsX86PointerDecompression(op.memBase, op.memDisp, fir.ThreadFieldNames)
		}
	}
	return false
}

// cachedVMObjectValues moved to internal/sdk.CachedVMObjectValue — shared
// with disasm (annotation) and signal (classification).

// stackSlotExpr renders a stack-pointer-relative access as a slot rather than
// a field, reporting ok=false when the base is not the Dart stack pointer.
// Uses sdk.StackSlotName for the naming convention (stack_pN/stack_mN/stack_sp).
func stackSlotExpr(fir *FuncIR, baseReg string, off int64) (string, bool) {
	if fir.StackReg == "" || baseReg != fir.StackReg {
		return "", false
	}
	if name, ok := fir.StackParamAt(baseReg, off); ok {
		return name, true
	}
	return sdk.StackSlotName(off), true
}

// threadFieldExpr renders a Thread-relative access using the SDK-derived
// field table, reporting ok=false when the base is not THR or the offset is
// not in the table (in which case the caller falls back to THR.fNN).
func threadFieldExpr(fir *FuncIR, baseReg string, off int64) (string, bool) {
	if baseReg != fir.ThreadReg || fir.ThreadFieldNames == nil {
		return "", false
	}
	name, ok := fir.ThreadFieldNames[off]
	if !ok {
		return "", false
	}
	if v, isValue := sdk.CachedVMObjectValue(name); isValue {
		return v, true
	}
	return "THR." + name, true
}

// dartFieldResolver returns the Dart field-name resolver for a memory access
// off baseReg, or nil when naming that base's offsets as Dart fields would be
// a fabrication.
//
// THR is the case that matters. The Thread structure is a VM struct, not a
// Dart object, so its offsets have nothing to do with any class's field
// layout -- but fieldExpr was handed the resolver for every base, and the
// resolver's offset-only fallback names any offset that happens to carry the
// same field name in every Dart class that has one there. The result was
// confident nonsense: 43528 `THR.radius` in the x86_64 sample, plus
// `THR.orientation` and `THR.tilt`. Thread has no such fields.
//
// Rendering `THR.f88` instead says only what is known. THR offsets that ARE
// identified come from the SDK-derived tables in internal/vmtables
// (thrfields.go / thrfieldsx86.go), applied by the annotator, not from
// class layouts.
func dartFieldResolver(fir *FuncIR, s *LiftState, baseReg string) func(int64, int64) string {
	if baseReg == fir.ThreadReg || baseReg == fir.PoolReg || baseReg == fir.StackReg {
		return nil
	}
	if s != nil {
		if _, _, isFT := parseFieldTableBase(s.lookupReg(baseReg)); isFT {
			return nil
		}
		if kind := s.vmObjAt(baseReg); kind != vmObjNone {
			return func(_ int64, off int64) string {
				if off < 0 {
					return ""
				}
				name, _, _ := vmObjFieldName(fir, kind, off+1)
				return name
			}
		}
	}
	if fir.FieldNameResolver == nil {
		return nil
	}
	// Prefer the base register's TRACKED class (from an allocation the value
	// flowed out of) -- accurate for any object. Fall back to ReceiverClassID
	// (the receiver `this`) only when the base's class is unknown, exactly as
	// before, so this is strictly additive: it improves typed bases and leaves
	// the rest unchanged.
	cid := fir.ReceiverClassID
	if fir.IsTearOff {
		// In an instance tear-off, ReceiverClassID belongs to arg0.receiver
		// (propagated into s.RegClass on load), NOT to arbitrary parameters.
		cid = 0
	}
	if s != nil {
		if c, ok := s.RegClass[canonReg(baseReg)]; ok && c > 0 {
			cid = c
		}
	}
	// The access displacement is a TAGGED-pointer offset: a field at byte offset
	// H in the object is loaded from `[taggedPtr + H - 1]` (kHeapObjectTag = 1),
	// so the raw disp is H-1 while the field layout is keyed by H. Undo the tag
	// (+1) before the lookup -- without this the resolver never matched and every
	// field stayed the raw `.fNN`, which is why field resolution had no effect.
	return func(_ int64, off int64) string {
		if off < 0 {
			return ""
		}
		return fir.FieldNameResolver(cid, off+1)
	}
}

func fieldExpr(base string, off int64, resolver func(int64, int64) string) string {
	if resolver != nil {
		if name := resolver(0, off); name != "" {
			return base + "." + name
		}
	}
	switch {
	case off == -1:
		return base + "._tag"
	case off >= 0:
		return fmt.Sprintf("%s.f%d", base, off)
	default:
		return fmt.Sprintf("%s.m%d", base, -off)
	}
}

// ApplyOther lifts one OpOther instruction: updates register/local
// values in-place and returns an assignment statement line to emit, if
// the instruction is a store to something other than a tracked local
// (matching flutterdec's apply_other_lift's stur/str handling).
func ApplyOther(fir *FuncIR, s *LiftState, ins Instr) (line string, hasLine bool) {
	base, delta, writesBack := memWriteback(fir, ins.Src)
	old := ""
	if writesBack {
		old = s.lookupReg(base)
	}
	line, hasLine = applyOther(fir, s, ins)
	if writesBack {
		s.setReg(base, addConstExpr(old, delta))
	}
	return line, hasLine
}

// memWriteback reports an ARM64 pre- or post-indexed access, which also adds
// its offset to the base register: `ldr w16, [x25], #4` reads [x25] and then
// advances x25 by 4 (the copy loops of _TypedListBase._setRange). The Dart
// stack pointer's pushes and pops are the stack model's (stackmodel.go).
func memWriteback(fir *FuncIR, src string) (base string, delta int64, ok bool) {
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

// addConstExpr renders v + c.
func addConstExpr(v string, c int64) string {
	if n, ok := parseImm(v); ok {
		return strconv.FormatInt(n+c, 10)
	}
	if c < 0 {
		return fmt.Sprintf("(%s - %d)", v, -c)
	}
	return fmt.Sprintf("(%s + %d)", v, c)
}

func applyOther(fir *FuncIR, s *LiftState, ins Instr) (line string, hasLine bool) {
	mnemonic, ops := splitOperands(ins.Src)
	mnemonic = normalizeMnemonic(mnemonic)
	if instructionClobbersCmp(fir, mnemonic) {
		s.clearCmp()
	}
	if line, hasLine, handled := applyStackOp(fir, s, ins); handled {
		return line, hasLine
	}

	// SIMD&FP first: shared across both architectures, and its mnemonics
	// do not overlap the integer ones below.
	if line, hasLine, handled := applyFloat(fir, s, mnemonic, ops); handled {
		return line, hasLine
	}
	// Try arch-specific handlers first (mnemonics are arch-disjoint).
	if line, hasLine, handled := applyOtherARM64(fir, s, mnemonic, ops); handled {
		return line, hasLine
	}
	if line, hasLine, handled := applyOtherX86(fir, s, mnemonic, ops); handled {
		return line, hasLine
	}

	switch mnemonic {
	case "lea":
		// LEA computes the address and reads nothing: `lea r, [rbx-0x3c]` is
		// rbx - 60 (the x64 cid-range test), not the field rbx.m60 it printed,
		// and `lea r, [v+v*1]` (compressed BoxInt64's SmiTag) is v + v.
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			memOp := parseOperand(ops[1])
			_, indexed := parseMemIndex(ops[1])
			srcIsCID := memOp.isMem && memOp.hasDisp && memOp.memDisp < 0 && !indexed &&
				isRegisterToken(memOp.memBase) && s.ClassIDRegs[canonReg(memOp.memBase)]
			s.setReg(dst, addressExpr(fir, s, ops[1]))
			if srcIsCID {
				s.setClassIDReg(dst)
			}
		}
		return "", false
	case "mov", "movz":
		if len(ops) >= 2 {
			// x86_64 uses "mov" for BOTH directions (ARM64 has distinct
			// str/stur mnemonics, handled below) -- "mov [mem], reg" is a
			// STORE and must go through applyStore like str/stur does, not
			// be treated as a register destination. Confirmed a real,
			// previously-silent gap: x86 MOV-to-memory was setting
			// s.Regs["[r14+0x628]"] instead of recognizing the memory
			// write, silently dropping it AND (found while wiring FFI-call
			// detection) never triggering applyStore's THR.vm_tag_offset
			// check for x86_64 at all.
			if strings.HasPrefix(strings.TrimSpace(ops[0]), "[") {
				return applyStore(fir, s, ops[0], ops[1], ins.MemBytes)
			}
			dst := strings.ToLower(ops[0])
			// mirrors the ldr/ldur THR-stub-offset check below -- x86_64
			// uses "mov" for register loads too (no separate ldr mnemonic).
			if fir.ThreadStubOffsets != nil {
				if memOp := parseOperand(ops[1]); memOp.isMem && memOp.hasDisp && strings.ToLower(memOp.memBase) == fir.ThreadReg {
					if name, ok := fir.ThreadStubOffsets[memOp.memDisp]; ok {
						s.setReg(dst, thrStubSentinelPrefix+name)
						return "", false
					}
				}
			}
			srcIsCID := isRegisterToken(ops[1]) && s.ClassIDRegs[canonReg(ops[1])]
			srcIsBool := isRegisterToken(ops[1]) && s.isBoolReg(ops[1])
			srcVMObj := vmObjNone
			if isRegisterToken(ops[1]) {
				srcVMObj = s.vmObjAt(ops[1])
			}
			baseVMObj := memBaseVMObj(s, ops[1])
			if v, ok := gprView(dst); ok && v.zeroExtendWrite && parseOperand(ops[1]).isMem && mnemonic == "mov" {
				// `mov eax, [m]` loads a 32-bit field and zero-extends it: the
				// field already is the 64-bit value (see the ARM64 LDR case).
				s.setReg(canonReg(dst), operandExpr(fir, s, ops[1]))
			} else {
				s.setReg(dst, operandExpr(fir, s, ops[1]))
			}
			if srcIsCID {
				s.setClassIDReg(dst)
			}
			if srcIsBool {
				s.setBoolReg(dst)
			}
			if srcVMObj != vmObjNone {
				s.setVMObj(dst, srcVMObj)
			}
			// A register-to-register move carries the source's tracked class to
			// the destination (the class was cleared for dst just before this).
			if cid, ok := s.RegClass[canonReg(ops[1])]; ok && cid > 0 {
				s.setRegClass(dst, cid)
			} else {
				// x86_64 uses `mov` for memory loads too: type the destination
				// from the loaded field's declared type when known.
				propagateLoadedFieldClass(fir, s, dst, ops[1], baseVMObj)
			}
		}
	case "add", "sub":
		if len(ops) >= 3 {
			dst := strings.ToLower(ops[0])
			shiftTok := ""
			if len(ops) >= 4 {
				shiftTok = ops[3]
			}
			if isPointerDecompression(fir, mnemonic, ops[2], shiftTok) {
				srcIsBool := isRegisterToken(ops[1]) && s.isBoolReg(ops[1])
				srcVMObj := vmObjNone
				srcClass := 0
				if isRegisterToken(ops[1]) {
					srcVMObj = s.vmObjAt(ops[1])
					srcClass = s.RegClass[canonReg(ops[1])]
				}
				s.setReg(dst, operandExpr(fir, s, ops[1]))
				if srcIsBool {
					s.setBoolReg(dst)
				}
				if srcVMObj != vmObjNone {
					s.setVMObj(dst, srcVMObj)
				}
				if srcClass > 0 {
					s.setRegClass(dst, srcClass)
				}
				break
			}
			srcIsCID := false
			if mnemonic == "sub" && len(ops) == 3 && isRegisterToken(ops[1]) && s.ClassIDRegs[canonReg(ops[1])] {
				if imm, ok := parseImm(ops[2]); ok && imm > 0 {
					srcIsCID = true
				}
			}
			lhs := operandExpr(fir, s, ops[1])
			rhs := operandExpr(fir, s, ops[2])
			// ARM64 shifted register operand: add x0, x1, x2, lsl #3
			// The shift in ops[3] must be applied to rhs before the add/sub.
			if len(ops) >= 4 {
				shiftSpec := strings.TrimSpace(ops[3])
				// shiftSpec is like "lsl #3" or "lsr #2" — extract the
				// shift amount after the "#" and apply as left shift
				// (lsl) or right shift (lsr/asr/ror).
				if idx := strings.Index(shiftSpec, "#"); idx >= 0 {
					shiftAmt := strings.TrimSpace(shiftSpec[idx+1:])
					switch {
					case strings.HasPrefix(shiftSpec, "lsr"):
						rhs = fmt.Sprintf("(%s >>> %s)", rhs, shiftAmt)
					case strings.HasPrefix(shiftSpec, "asr"):
						rhs = fmt.Sprintf("(%s >> %s)", rhs, shiftAmt)
					default:
						rhs = fmt.Sprintf("(%s << %s)", rhs, shiftAmt)
					}
				}
			}
			if v, ok := boolFromNullOffset(fir, mnemonic, lhs, ops[2]); ok {
				s.setReg(dst, v)
				break
			}
			s.setReg(dst, simplifyBinExpr(mnemonic, lhs, rhs))
			if srcIsCID {
				s.setClassIDReg(dst)
			}
		} else if len(ops) == 2 {
			// x86 two-operand form: dst is also the first source.
			dst := strings.ToLower(ops[0])
			if isPointerDecompression(fir, mnemonic, ops[1], "") {
				break // dst already holds the compressed pointer
			}
			srcIsCID := false
			if mnemonic == "sub" && isRegisterToken(dst) && s.ClassIDRegs[canonReg(dst)] {
				if imm, ok := parseImm(ops[1]); ok && imm > 0 {
					srcIsCID = true
				}
			}
			lhs := s.lookupReg(dst)
			rhs := operandExpr(fir, s, ops[1])
			if q, ok := magicQuotient(lhs, rhs); ok && mnemonic == "add" {
				s.setReg(dst, q) // the end of a division by a constant
				break
			}
			s.setReg(dst, simplifyBinExpr(mnemonic, lhs, rhs))
			if srcIsCID {
				s.setClassIDReg(dst)
			}
		}
	case "mul", "imul", "and", "orr", "or", "eor", "xor":
		if bDst, negExpr, ok := tryBoolNegate(fir, s, mnemonic, ops); ok {
			s.setReg(bDst, negExpr)
			s.setBoolReg(bDst)
			break
		}
		op := binOpSymbol(mnemonic)
		// A bitwise op on one register with itself is a constant or an
		// identity, and both are worth folding at lift time rather than
		// printing the operation.
		//
		// `xor reg, reg` is THE x86 zeroing idiom -- it is how a compiler
		// writes `0` -- so rendering it as `(rcx ^ rcx)` hides a constant
		// behind an expression AND leaks the register name into the
		// output. It was the third most common raw-register leak on the
		// 3.12.2 x64 sample. ARM64's `eor xd, xn, xn` is the same thing.
		//
		// AND/OR with self are identities; folding them costs nothing and
		// keeps the three cases answered the same way.
		if self, ok := selfOperand(mnemonic, ops); ok {
			dst := strings.ToLower(ops[0])
			if op == "^" {
				s.setReg(dst, "0")
			} else { // & and | with self are identities
				selfIsBool := s.isBoolReg(self)
				s.setReg(dst, s.lookupReg(self))
				if selfIsBool {
					s.setBoolReg(dst)
				}
			}
			break
		}
		if len(ops) >= 3 {
			dst := strings.ToLower(ops[0])
			lhs, rhs := operandExpr(fir, s, ops[1]), operandExpr(fir, s, ops[2])
			if op == "&" {
				s.setReg(dst, formatAndExpr(lhs, rhs))
			} else {
				s.setReg(dst, fmt.Sprintf("(%s %s %s)", lhs, op, rhs))
			}
		} else if len(ops) == 2 {
			dst := strings.ToLower(ops[0])
			lhs, rhs := s.lookupReg(dst), operandExpr(fir, s, ops[1])
			if op == "&" {
				s.setReg(dst, formatAndExpr(lhs, rhs))
			} else {
				s.setReg(dst, fmt.Sprintf("(%s %s %s)", lhs, op, rhs))
			}
		}
	case "lsl", "shl":
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			idx := 1
			lhs := s.lookupReg(dst)
			if len(ops) >= 3 {
				lhs = operandExpr(fir, s, ops[1])
				idx = 2
			}
			s.setReg(dst, fmt.Sprintf("(%s << %s)", lhs, operandExpr(fir, s, ops[idx])))
		}
	case "lsr", "asr", "shr", "sar":
		// LSR/SHR shift in zeros: that is Dart's `>>>`. `>>` on an int is
		// arithmetic (ASR/SAR) and differs for every negative value.
		op := ">>"
		if mnemonic == "lsr" || mnemonic == "shr" {
			op = ">>>"
		}
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			idx := 1
			lhs := s.lookupReg(dst)
			if len(ops) >= 3 {
				lhs = operandExpr(fir, s, ops[1])
				idx = 2
			}
			amount := operandExpr(fir, s, ops[idx])
			if obj, ok := tagWordClassID(fir, mnemonic, lhs, amount, regBits(dst)); ok {
				s.setReg(dst, fmt.Sprintf("classId(%s)", obj))
				break
			}
			if amount == "1" {
				if cidExpr, ok := untagClassIDExpr(lhs); ok {
					s.setReg(dst, cidExpr)
					break
				}
			}
			s.setReg(dst, fmt.Sprintf("(%s %s %s)", lhs, op, amount))
		}
		// The three flag-setting compares. dart-lang/sdk's
		// runtime/vm/compiler/assembler/assembler_arm64.h at 3.9.2 defines each
		// in terms of the operation whose flags it takes:
		//
		//	cmp(rn, o) -> subs(ZR, rn, o)   flags from rn - o   =>  rn == o
		//	cmn(rn, o) -> adds(ZR, rn, o)   flags from rn + o   =>  rn == -o
		//	tst(rn, o) -> ands(ZR, rn, o)   flags from rn & o   =>  (rn & o) == 0
		//
		// `o` is a shifted-register Operand, which is why a third token can be
		// present. Dropping it, or conflating cmn with cmp, states a condition
		// the binary does not test.
	case "cmp":
		if len(ops) >= 2 {
			rhs, ok := shiftedOperand(fir, s, ops, 1)
			lhs, rhs := foldTaggedClassIDCompare(operandExpr(fir, s, ops[0]), rhs)
			isCID := isClassIDOperand(fir, s, ops[0]) || isClassIDExpr(lhs)
			s.setCmp(lhs, rhs, ok, cmpBitWidthFromOperand(ops[0]), cmpInt)
			s.CmpIsClassID = isCID
		}
	case "test", "tst":
		// The condition is `(a & b) == 0`, not `a == 0`. Storing [a, "0"]
		// unconditionally is only right for the self-test idiom `test r, r`,
		// and on this corpus that idiom is the rare case: 878 of 878 ARM64
		// TST and 1556 of 1612 x86_64 TEST instructions have DISTINCT
		// operands, so the second one was being dropped almost everywhere.
		// The write-barrier check
		//
		//	AND X16, X17, X16, LSR #2
		//	TST X16, X28              ; X28 = HEAP_BITS
		//	B EQ, ...
		//
		// rendered as `(x17 & x16) == 0`, losing the `& X28` that is the
		// whole point of the test.
		if len(ops) >= 2 {
			lhs := operandExpr(fir, s, ops[0])
			rhs, ok := shiftedOperand(fir, s, ops, 1)
			if rhs == lhs {
				// `x & x` is zero exactly when x is; say that instead.
				s.setCmp(lhs, "0", ok, cmpBitWidthFromOperand(ops[0]), cmpInt)
			} else {
				s.setCmp(formatAndExpr(lhs, rhs), "0", ok, cmpBitWidthFromOperand(ops[0]), cmpInt)
				if ok {
					if mask, okM := sdk.BoolValueMask(fir.DartVersion); okM {
						if v, okImm := parseImm(rhs); okImm && v == mask {
							if bExpr, isB := isBoolOperand(fir, s, ops[0]); isB {
								s.CmpBoolExpr = bExpr
							}
						}
					}
				}
			}
		}
	// P3-feasible-1: Unary operations — common in Dart AOT compiled code.
	case "mvn", "not":
		// mvn (ARM64) / not (x86_64): bitwise NOT
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			s.setReg(dst, fmt.Sprintf("(~%s)", operandExpr(fir, s, ops[1])))
		}
	case "neg":
		// neg: arithmetic negation (ARM64 and x86_64)
		if len(ops) >= 2 {
			dst := strings.ToLower(ops[0])
			s.setReg(dst, fmt.Sprintf("(-%s)", operandExpr(fir, s, ops[1])))
		}
	default:
		// A mnemonic nothing above models (SBFIZ, SXTW, ... ). It still WRITES its
		// destination, so the old value of that register is gone: leaving it in
		// place made later reads render the value from BEFORE the instruction --
		// e.g. `t1.f23 = local_m8` for the Smi-tagged `version` that SBFIZ had just
		// produced. Drop the value; an unknown register renders as itself.
		for _, d := range ins.DefRegs {
			c := canonReg(d)
			delete(s.Regs, c)
			delete(s.ClassIDRegs, c)
			delete(s.BoolRegs, c)
			delete(s.VMObj, c)
		}
	}
	return "", false
}

// nativeTransitionTargetSentinel marks a register as the destination address
// just written to Thread::vm_tag by TransitionGeneratedToNative. That VM
// transition is direction-neutral evidence: outbound FfiCall code uses it,
// but NativeReturn in a native-to-Dart callback uses it as control returns to
// native code too. Consumers that need FFI direction must combine this marker
// with Function/FfiTrampolineData metadata.
// SDK @3.13.0: runtime/vm/compiler/backend/il_arm64.cc:1532-1559 and
// il_x64.cc:479-510 call TransitionGeneratedToNative from NativeReturnInstr;
// assembler_arm64.cc:1664 and assembler_x64.cc:181 implement that transition.
const nativeTransitionTargetSentinel = "__native_transition_target"

// nativeTransitionCallMarker is the text emitIndirectCall writes for a call
// whose target was proven by Thread::vm_tag bookkeeping. It deliberately does
// not call the operation an outbound FFI call because the transition itself is
// direction-neutral.
const nativeTransitionCallMarker = "native_transition_call("

// thrStubSentinelPrefix marks a register as "was just loaded from a known
// Thread-cached stub entry-point offset" (dart-lang/sdk's
// CACHED_VM_STUBS_ADDRESSES_LIST, e.g. Thread::write_barrier_entry_point_
// or Thread::stack_overflow_shared_without_fpu_regs_entry_point_) -- the
// resolved stub name is appended after the prefix. emit.go's
// emitIndirectCall checks for this instead of falling back to a raw
// "indirectTarget_xN"/dynamicCall name when that same register is used as
// an indirect call target shortly after. See internal/disasm.
// ThreadStubOffsets's doc comment for how the offset table itself was
// derived (dart-lang/sdk's generated runtime_offsets_extracted.h, cross-
// checked against real compiled sample disassembly).
const thrStubSentinelPrefix = "__thr_stub:"

// applyStore handles a store instruction: writes to a tracked local
// (silent, no emitted line) or emits an explicit assignment statement to
// a computed field-access expression (mirroring flutterdec's stur/str
// handling in apply_other_lift).
//
// memBytes is the width of the memory operand when the instruction text does
// not carry it through a register operand (Instr.MemBytes), 0 otherwise.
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
		// Dart AOT's TransitionGeneratedToNative stores the destination
		// address into Thread::vm_tag_. Outbound FFI calls use this state
		// transition, and NativeReturn uses the same transition while a
		// native-to-Dart callback returns to native code. The offset differs
		// by architecture and version, so check the SDK-derived
		// ThreadFieldNames table for "vm_tag" instead of hardcoding it.
		//
		// Previously this fired on ANY store to ANY Thread field, which
		// marked 43528 stores as FFI bookkeeping on the x86_64 sample —
		// most of them write_barrier, stack_overflow checks, etc., not
		// FFI calls at all. That caused the next BLR through the same
		// register to be mislabelled as an FFI call.
		isVMTagStore := false
		if fir.ThreadFieldNames != nil {
			if name, ok := fir.ThreadFieldNames[op.memDisp]; ok && name == "vm_tag" {
				isVMTagStore = true
			}
		}
		if isVMTagStore {
			// Suppress the emitted line (pure bookkeeping, not application
			// logic) but mark the register so the upcoming indirect call is
			// named instead of showing a raw register name.
			s.setReg(strings.ToLower(srcTok), nativeTransitionTargetSentinel)
			return "", false
		}
		// A store to a non-vm_tag Thread field is real application logic
		// (e.g. write_barrier_mask, store_buffer_block). Emit it normally.
	}
	if base == fir.FrameReg && op.hasDisp {
		slotKey := localName(op.memDisp)
		srcIsBool := (isRegisterToken(srcTok) && s.isBoolReg(srcTok)) || isBoolLiteral(valExpr)
		srcVMObj := vmObjNone
		if isRegisterToken(srcTok) {
			srcVMObj = s.vmObjAt(srcTok)
		}
		name, isParam := fir.StackParamAt(base, op.memDisp)
		if !isParam {
			if l, ok := s.Locals[op.memDisp]; ok {
				name = l
			} else {
				name = slotKey
				s.Locals[op.memDisp] = name
			}
			s.setReg(slotKey, valExpr)
		} else {
			// Mutating a stack parameter invalidates cached expressions in
			// registers or frame spill slots that still reference the old value
			// under `name`. The source register (if any) now holds the new
			// parameter value (`name`) rather than an expression mentioning old
			// `name`, and `slotKey` must not cache a self-referential expr.
			srcCanon := ""
			if isRegisterToken(srcTok) {
				srcCanon = canonReg(srcTok)
			}
			for k, v := range s.Regs {
				if k == slotKey || !exprMentionsIdent(v, name) {
					continue
				}
				if k == srcCanon {
					s.Regs[k] = name
				} else {
					delete(s.Regs, k)
					delete(s.BoolRegs, k)
					delete(s.VMObj, k)
				}
			}
			if exprMentionsIdent(valExpr, name) {
				delete(s.Regs, slotKey)
			} else {
				s.setReg(slotKey, valExpr)
			}
		}
		if srcIsBool {
			s.setBoolReg(slotKey)
		} else {
			delete(s.BoolRegs, slotKey)
		}
		if srcVMObj != vmObjNone {
			s.setVMObj(slotKey, srcVMObj)
		} else {
			delete(s.VMObj, slotKey)
		}
		return fmt.Sprintf("%s = %s;", name, valExpr), true
	}
	// A store through SPREG resolves to a stack slot by REGISTER NAME, so it
	// is correct even where the "SP" value seed was dropped at a merge join
	// (which otherwise leaks the raw x15/rsp base into `x15 = ...`).
	if base == fir.StackReg {
		if op.hasDisp {
			if slot, ok := stackSlotExpr(fir, base, op.memDisp); ok {
				if op.memDisp >= 0 && op.memDisp%8 == 0 {
					if s.OutSlots == nil {
						s.OutSlots = make(map[int64]string)
					}
					s.OutSlots[op.memDisp] = valExpr
				}
				return fmt.Sprintf("%s = %s;", slot, valExpr), true
			}
		}
		// `str x, [sp]`: slot 0 (no displacement operand).
		if s.OutSlots == nil {
			s.OutSlots = make(map[int64]string)
		}
		s.OutSlots[0] = valExpr
		return fmt.Sprintf("stack_sp = %s;", valExpr), true
	}
	if idx, indexed := parseMemIndex(memTok); indexed {
		if expr, ok := staticFieldIndexedExpr(fir, s, base, idx, op.memDisp); ok {
			return fmt.Sprintf("%s = %s;", expr, valExpr), true
		}
		if expr, ok := foldIndexedMemExpr(fir, s, memTok); ok {
			if isCompressedArrayStoreDisp(fir, op.memDisp, memBytes) {
				valExpr = compressedPointerStoreVal(fir, s, srcTok, valExpr, usedSmiConst)
			}
			return fmt.Sprintf("%s = %s;", expr, valExpr), true
		}
		return fmt.Sprintf("*%s = %s;", addressExpr(fir, s, memTok), valExpr), true
	}
	baseExpr := s.lookupReg(base)
	lhs := baseExpr
	isCompressedObjSlot := false
	if op.hasDisp {
		if ppOff, ok := parsePPOffset(fir, baseExpr); ok {
			lhs = poolOperandDispExpr(fir, s, ppOff+op.memDisp)
		} else if expr, ok := threadFieldExpr(fir, base, op.memDisp); ok {
			lhs = expr
		} else if expr, ok := stackSlotExpr(fir, base, op.memDisp); ok {
			lhs = expr
		} else if expr, ok := staticFieldExpr(fir, baseExpr, op.memDisp); ok {
			lhs = expr
		} else if s != nil && s.vmObjAt(base) != vmObjNone {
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
			// SDK Class::UnboxedFieldSizeInBytesByCid (object.cc:3814-3825):
			// Dart 64-bit instances never have 32-bit unboxed integer fields
			// (only 8B int64/double and 16B SIMD). Only unmask when base is
			// proven to be a Dart class instance (resolved named field or
			// tracked RegClass) so constant-index Int32List/Uint32List
			// (`[obj+23]`), ExternalTypedData, and FFI Pointer<Uint32> stores
			// preserve their `& 0xffffffff` mask.
			if op.memDisp >= 7 && base != fir.ThreadReg && base != fir.PoolReg && base != fir.StackReg && base != fir.FrameReg && resolvedName != "" {
				isCompressedObjSlot = true
			}
		}
	} else if expr, ok := staticFieldExpr(fir, baseExpr, 0); ok {
		lhs = expr
	} else if slot, ok := stackComputedSlot(baseExpr); ok {
		// A stored-through computed SP-relative address (sub xN, SP, #k;
		// str src, [xN]) is a stack slot -- render it like the direct
		// [SP-k] form stackSlotExpr produces, not a raw pointer deref.
		lhs = slot
	} else if expr, ok := foldIndexedDeref(fir, baseExpr); ok {
		lhs = expr
		if d, okD := indexedDerefDisp(baseExpr); okD && isCompressedArrayStoreDisp(fir, d, memBytes) {
			isCompressedObjSlot = true
		}
	} else if !isSimpleLvalueExpr(baseExpr) {
		// baseExpr is itself a compound expression (e.g. "(x15 - 32)",
		// found testing against a real libapp.so where a computed
		// pointer is stored through directly) -- render it as a pointer
		// dereference rather than an invalid "(x - y) = value;" lvalue.
		lhs = fmt.Sprintf("*(%s)", baseExpr)
	} else {
		// `str x1, [x0]` is exactly `str x1, [x0, #0]`: a store THROUGH the
		// pointer in x0, not a rebinding of whatever variable happens to hold
		// it. Rendering it as `t35 = value;` claimed the wrong operation, and
		// where t35 was a call temp -- declared `final t35 = f();` -- it also
		// produced invalid Dart. The full-corpus sweep found it as
		// `assign-to-final` in `ThemeData.copyWith`, `RenderParagraph.
		// performLayout`, `FfiTrampoline_*` and others, in every sample.
		//
		// The displaced form already went through fieldExpr above, so the same
		// machine operation was being rendered two different ways depending on
		// whether the assembler wrote `#0`. It is one operation; it gets one
		// rendering.
		lhs = fieldExpr(baseExpr, 0, dartFieldResolver(fir, s, base))
	}
	if isCompressedObjSlot {
		valExpr = compressedPointerStoreVal(fir, s, srcTok, valExpr, usedSmiConst)
	}
	return fmt.Sprintf("%s = %s;", lhs, valExpr), true
}

// isCompressedVMObjSlot reports whether a store at tagged displacement disp on
// a proven VM internal object (`Array`, `Context`, `Closure`) writes a 4-byte
// compressed pointer slot (excluding int32 `Context.numVariables`, 64-bit
// `Closure.entryPoint`, `Closure.hash`, and pre-compression 2.13 Array / 2.14
// Context 8-byte slots).
func isCompressedVMObjSlot(fir *FuncIR, kind vmObjKind, disp int64) bool {
	if fir == nil || !fir.CompressedPointers || disp < 7 {
		return false
	}
	byteOff := disp + 1
	switch kind {
	case vmObjArray:
		layout, ok := sdk.IndexedObjectLayout(fir.DartVersion, true)
		return ok && layout.ArrayElemSize == 4 && byteOff >= layout.ArrayLengthOff
	case vmObjContext:
		ctx, ok := sdk.ContextObjectLayout(fir.DartVersion, true)
		return ok && ctx.ElementSize == 4 && byteOff != ctx.NumVarsOff && byteOff >= ctx.ParentOff
	case vmObjSelfClosure, vmObjClosure, vmObjTearOff:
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

// isCompressedArrayStoreDisp reports whether disp is the compressed Array
// payload displacement (`Array_data_offset - 1 == 15` on Dart >= 2.14.0),
// distinct from TypedData payload (`23`, which may store unboxed uint32/int32)
// and sub-word String stores (`memBytes` 1 or 2).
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

// indexedDerefDisp extracts the trailing positive constant displacement from a
// folded ComputeElementAddress / LEA expression (`((base + idx) + disp)` or
// `(base + idx + disp)`).
func indexedDerefDisp(baseExpr string) (int64, bool) {
	terms := splitTopLevelAdd(stripOuterParens(baseExpr))
	if len(terms) != 2 && len(terms) != 3 {
		return 0, false
	}
	return parsePositiveDecInt(terms[len(terms)-1])
}

// compressedPointerStoreVal unwraps the 32-bit register view mask (`wN` / `eXX`)
// on a compressed-pointer store into a Dart heap object slot, while preserving
// any Smi-constant halving or explicit mask already inside the full register.
func compressedPointerStoreVal(fir *FuncIR, s *LiftState, srcTok, valExpr string, usedSmiConst bool) string {
	if usedSmiConst || fir == nil || !fir.CompressedPointers || s == nil {
		return valExpr
	}
	if v, ok := gprView(srcTok); ok && v.width == 32 && v.shift == 0 {
		return s.lookupReg(canonReg(srcTok))
	}
	return valExpr
}

// parseConstOffsetExpr evaluates a non-negative integer offset literal or
// constant shift expression (`(8 << 12)`) produced by ARM64 `add dst, base,
// #imm, lsl #12` (Assembler::PrepareLargeOffset / AddImmediate).
func parseConstOffsetExpr(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if !parenDepthZero(inner) {
			break
		}
		s = inner
	}
	if n, ok := parseImm(s); ok && n >= 0 {
		return n, true
	}
	if lhs, rhs, found := splitTopLevelBinary(s, " << "); found {
		a, okA := parseImm(strings.TrimSpace(lhs))
		b, okB := parseImm(strings.TrimSpace(rhs))
		if okA && okB && a >= 0 && b >= 0 && b < 60 {
			return a << uint(b), true
		}
	}
	return 0, false
}

// parseFieldTableBase recognizes `THR.field_table_values`,
// `THR.shared_field_table_values`, and page-offset arithmetic forms such as
// `(THR.field_table_values + (8 << 12))` produced by ARM64 large-offset loads.
func parseFieldTableBase(baseExpr string) (shared bool, baseOff int64, ok bool) {
	s := strings.TrimSpace(baseExpr)
	for {
		for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
			inner := strings.TrimSpace(s[1 : len(s)-1])
			if !parenDepthZero(inner) {
				break
			}
			s = inner
		}
		switch s {
		case "THR.field_table_values":
			return false, baseOff, true
		case "THR.shared_field_table_values":
			return true, baseOff, true
		}
		lhs, rhs, found := splitTopLevelBinary(s, " + ")
		if !found {
			return false, 0, false
		}
		n, okN := parseConstOffsetExpr(rhs)
		if !okN {
			return false, 0, false
		}
		baseOff += n
		s = strings.TrimSpace(lhs)
	}
}

// staticFieldExpr resolves an access into Thread::field_table_values_ or
// Thread::shared_field_table_values_ to the owning static field's Dart name
// via fir.StaticFieldResolver (F-026).
func staticFieldExpr(fir *FuncIR, baseExpr string, disp int64) (string, bool) {
	if fir == nil || fir.StaticFieldResolver == nil {
		return "", false
	}
	shared, baseOff, ok := parseFieldTableBase(baseExpr)
	if !ok {
		return "", false
	}
	totalOff := baseOff + disp
	if totalOff < 0 || totalOff%sdk.FieldTableSlotBytes != 0 {
		return "", false
	}
	name := fir.StaticFieldResolver(int(totalOff/sdk.FieldTableSlotBytes), shared)
	if name == "" {
		return "", false
	}
	return name, true
}

// staticFieldIndexedExpr resolves an indexed access `[fieldTableReg, idxReg]`
// when idxReg holds a known constant byte offset (ARM64 large static-field IDs).
func staticFieldIndexedExpr(fir *FuncIR, s *LiftState, baseReg string, idx memIndex, disp int64) (string, bool) {
	if fir == nil || fir.StaticFieldResolver == nil || idx.noBase || idx.reg == "" {
		return "", false
	}
	baseExpr := s.lookupReg(baseReg)
	shared, baseOff, ok := parseFieldTableBase(baseExpr)
	if !ok {
		return "", false
	}
	idxVal, okIdx := parseImm(s.lookupReg(idx.reg))
	if !okIdx {
		return "", false
	}
	if idx.shift > 0 {
		idxVal <<= uint(idx.shift)
	}
	totalOff := baseOff + idxVal + disp
	if totalOff < 0 || totalOff%sdk.FieldTableSlotBytes != 0 {
		return "", false
	}
	name := fir.StaticFieldResolver(int(totalOff/sdk.FieldTableSlotBytes), shared)
	if name == "" {
		return "", false
	}
	return name, true
}

// objectFirstSlotDisp is the smallest field displacement of a tagged object
// pointer: the header word occupies offsets 0..7 on every supported version
// (tags, and on 64-bit the identity hash in its upper half), so the first slot
// is at offset 8, addressed as [obj + 8 - kHeapObjectTag].
const objectFirstSlotDisp = 8 - sdk.HeapObjectTag

// smiConstantStore renders a constant stored into an object slot as the Smi it
// is (F-003). The SDK stores a constant Smi with LoadObject(scratch, value) ->
// LoadImmediate(scratch, ToRawSmi(value)) -- the tagged bits, value << 1 -- and
// then the store (sdk.SmiConstantStoreReg; x86_64 also stores it as an
// immediate, sdk.X64DirectSmiStoreBytes). Printing the immediate printed the
// tagged bits: `l[0] = 21` read `.f15 = 42` and `l[1] = -5`, stored through a
// 32-bit view, read `.f19 = 4294967286`.
//
// Only a store into an object field or element qualifies: the scratch also
// carries raw immediates to the Dart stack (PushImmediate) and to Thread fields
// (vm_tag), and the header word is written raw by inline allocation. Field
// guards, which store a raw cid through TMP, are off in precompiled code
// (compiler/jit/compiler.cc PrecompilationModeHandler: FLAG_use_field_guards
// = false). The width must be the slot width, which excludes the byte store of
// a clamped Uint8 element (str TMP, kUnsignedByte).
func smiConstantStore(fir *FuncIR, s *LiftState, op operand, srcTok string, memBytes int) (string, bool) {
	base := strings.ToLower(op.memBase)
	if base == "" || base == fir.FrameReg || base == fir.StackReg || base == fir.ThreadReg || base == fir.PoolReg {
		return "", false
	}
	if !op.hasDisp || op.memDisp < objectFirstSlotDisp {
		return "", false
	}
	slotBits := 64
	if fir.CompressedPointers {
		slotBits = 32
	}
	src := strings.ToLower(strings.TrimSpace(srcTok))
	var raw int64
	if view, isReg := gprView(src); isReg {
		if fir.SmiStoreReg == "" || canonReg(src) != fir.SmiStoreReg || int(view.width) != slotBits || view.shift != 0 {
			return "", false
		}
		v, ok := parseImm(s.Regs[fir.SmiStoreReg])
		if !ok {
			return "", false
		}
		raw = v
	} else {
		// `movq [mem], imm32`: StoreObject's MoveImmediate into an 8-byte slot.
		v, ok := parseImm(src)
		if !ok || fir.ThreadReg != sdk.X86ThreadRegStr || fir.CompressedPointers || memBytes != sdk.X64DirectSmiStoreBytes {
			return "", false
		}
		raw = v
	}
	if slotBits == 32 {
		raw = int64(int32(uint32(raw))) // a compressed Smi is the sign-extended low word
	}
	if raw&sdk.SmiTagMask != 0 {
		return "", false // not a Smi: the tag bit is set
	}
	return strconv.FormatInt(raw>>sdk.SmiTagShift, 10), true
}

// isSimpleLvalueExpr reports whether expr is plain enough (an
// identifier, optionally with .field/[index] access) to appear
// unwrapped on the left of an assignment.
func isSimpleLvalueExpr(expr string) bool {
	for _, r := range expr {
		if r == '(' || r == ' ' || r == '+' || r == '-' || r == '*' || r == '~' || r == '!' {
			return false
		}
	}
	return expr != ""
}

func normalizeMnemonic(m string) string {
	return strings.ToLower(strings.TrimSpace(m))
}

// selfOperand reports whether a bitwise instruction applies an operation
// to one register with itself, returning that register's canonical name.
//
// Both operand shapes occur: ARM64 is three-operand and non-destructive
// (`eor xd, xn, xn`), x86_64 two-operand and destructive
// (`xor rcx, rcx`). Comparison is on the canonical physical register, so
// a width alias -- `xor ecx, ecx`, which is how a 64-bit zero is usually
// written -- still matches.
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

func binOpSymbol(mnemonic string) string {
	switch mnemonic {
	case "mul", "imul":
		return "*"
	case "and":
		return "&"
	case "orr", "or":
		return "|"
	case "eor", "xor":
		return "^"
	}
	return "?"
}

// simplifyBinExpr constant-folds/zero-eliminates add/sub the way
// flutterdec's simplify_bin_expr does for its most common cases.
func simplifyBinExpr(mnemonic, lhs, rhs string) string {
	op := "+"
	if mnemonic == "sub" {
		op = "-"
	}
	if rhs == "0" {
		return lhs
	}
	if lv, ok := parseImm(lhs); ok {
		if rv, ok := parseImm(rhs); ok {
			if op == "+" {
				return strconv.FormatInt(lv+rv, 10)
			}
			return strconv.FormatInt(lv-rv, 10)
		}
	}
	if rv, ok := parseImm(rhs); ok {
		if rv < 0 && op == "+" {
			return fmt.Sprintf("(%s - %d)", lhs, -rv)
		} else if rv < 0 && op == "-" {
			return fmt.Sprintf("(%s + %d)", lhs, -rv)
		}
	}
	return fmt.Sprintf("(%s %s %s)", lhs, op, rhs)
}

// formatAndExpr renders a bitwise AND while dropping a mathematically
// redundant outer `& 0xffffffff` mask when ANDing with a non-negative 32-bit
// constant `0 <= k <= 0xffffffff`: `(x & 0xffffffff) & k == (x & k)`.
// Preserves parentheses around any lower-precedence expression (`|`, `^`, `?:`).
func formatAndExpr(lhs, rhs string) string {
	wrapIfNeeded := func(u string) string {
		if hasLowerThanAndTopLevelOp(u) {
			return "(" + u + ")"
		}
		return u
	}
	if rv, ok := parseImm(rhs); ok && rv >= 0 && rv <= 0xffffffff {
		if u := unwrapUint32Mask(lhs); u != stripOuterParens(strings.TrimSpace(lhs)) {
			lhs = wrapIfNeeded(u)
		}
	}
	if lv, ok := parseImm(lhs); ok && lv >= 0 && lv <= 0xffffffff {
		if u := unwrapUint32Mask(rhs); u != stripOuterParens(strings.TrimSpace(rhs)) {
			rhs = wrapIfNeeded(u)
		}
	}
	return fmt.Sprintf("(%s & %s)", lhs, rhs)
}

// boolFromNullOffset recognises the Dart AOT idiom that materialises `true`
// and `false` as fixed offsets from the null object:
//
//	ADD Xd, NULL_REG, #32   ->  true
//	ADD Xd, NULL_REG, #48   ->  false
//
// The SDK decodes exactly this in runtime/vm/instructions_arm64.cc:
//
//	if (instr->IsAddSubImmOp() && ... (instr->RnField() == NULL_REG)) {
//	  if (imm == kTrueOffsetFromNull)  { *obj = Object::bool_true().ptr(); ... }
//	  else if (imm == kFalseOffsetFromNull) { *obj = Object::bool_false().ptr(); ... }
//
// and runtime/vm/pointer_tagging.h fixes the offsets, unchanged at 2.12.0,
// 3.1.0 and 3.9.2:
//
//	kObjectAlignment     = 2 * word_size          // 16 on 64-bit
//	kTrueOffsetFromNull  = kObjectAlignment * 2   // 32
//	kFalseOffsetFromNull = kObjectAlignment * 3   // 48
//
// Without this the pseudocode reads `null + 32`, which looks like arithmetic
// on null and is not what the instruction means.
func boolFromNullOffset(fir *FuncIR, mnemonic, lhs, imm string) (string, bool) {
	// lhs is the RESOLVED left operand, not the register token, so the
	// idiom is still recognised when null reached the register by a copy.
	if fir.NullReg == "" || mnemonic != "add" || strings.TrimSpace(lhs) != "null" {
		return "", false
	}
	v, ok := parseImm(imm)
	if !ok {
		return "", false
	}
	return sdk.BoolFromNullOffset(fir.DartVersion, v)
}
