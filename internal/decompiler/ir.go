// Package decompiler produces Dart-AOT-aware pseudocode directly from
// disassembled ARM64/x86_64 machine code, without depending on Ghidra.
// Instructions are lifted into a typed SSA expression AST (internal/decompiler/ir)
// with explicit value-provenance metadata (ValType), simplified structurally,
// propagated via CFG dataflow/phi placement, structured into Dart control flow,
// and formatted by a precedence-aware Dart renderer and statement pass pipeline.
package decompiler

import (
	"strings"

	"aotopsy/internal/cluster"
)

// Op classifies one instruction's role in control flow / value flow, this
// is deliberately a small enum mirroring flutterdec-ir's IROp -- most
// instructions are OpOther and get lifted by their raw mnemonic text.
type Op int

const (
	OpOther Op = iota
	OpCall
	OpBranch // conditional; has a Taken and Fallthrough successor
	OpJump   // unconditional direct/indirect jump
	OpReturn
	OpLoadPool
)

// PoolLoad is one destination register of a paired pool load and the pool
// index it receives.
type PoolLoad struct {
	Reg   string
	Index int
}

// Instr is one lifted instruction. Src is the normalized, lowercased
// "mnemonic operand1, operand2, ..." text for BOTH architectures -- ARM64
// and x86_64 instructions are rendered into the same textual shape so a
// single lifter (lift.go) can handle both, matching flutterdec's own
// string-based (not tree-based) approach.
type Instr struct {
	Addr   uint64
	Op     Op
	Src    string
	Target string // resolved target: "0x<hex>" VA, a register name (indirect), or "" if RET
	// DefRegs is the canonical general-purpose register write-set for this
	// instruction. Downstream dataflow consumers use it to invalidate facts on
	// actual writes rather than guessing from mnemonic text. Names use the same
	// lowercase 64-bit spelling as FuncIR.ArgRegs (xN / rax..r15).
	DefRegs []string
	// PoolIndex is set for OpLoadPool when the pool slot index is known.
	// ARM64 uses the canonical SDK LoadWordFromPoolIndex shape extractor
	// (direct and materialized-address forms); x86_64 uses static MOV loads from
	// [r15+disp]. For OpLoadPool, Target holds the destination register name.
	PoolIndex int
	// PoolLoads lists the two pool words an ARM64 LDP loads (the IR has one
	// Target per instruction, so a pair cannot be an OpLoadPool). Set only for
	// an LDP the canonical pool-access extractor resolved, base and index.
	PoolLoads []PoolLoad
	// MemBytes is the width of the memory operand, 0 when the instruction has
	// none or the width is carried by a register operand. Set on x86_64, whose
	// instruction text does not spell it: `mov [rsi+0x17], 0x2a` is the same
	// text for a byte, dword and qword store.
	MemBytes int

	// OpBranch condition classification -- the emitter builds the actual
	// condition expression at walk time (against the live LiftState), so
	// only the raw shape is captured here at lift time:
	//   CondKind "cmp"      -> the flags of the last compare, read through CondCode
	//   CondKind "eqz"/"nez" -> CondReg == 0 / != 0
	//   CondKind "bittest0"/"bittest1" -> bit CondBit of CondReg is 0 / 1
	CondKind string
	// CondCode is the machine condition code normalized across architectures
	// (see cond.go). It is kept raw rather than translated to an operator here
	// because its meaning depends on the comparison that set the flags: `lt`
	// after FCMP is also taken for NaN, `eq` after COMISD likewise.
	CondCode string
	CondReg  string
	CondBit  int

	// IsDispatchCall marks an OpCall as a DispatchTable call, with
	// DispatchSelector holding its selector offset. The two are separate
	// because 0 is a real selector offset, so a zero DispatchSelector cannot
	// stand in for "not one". Set by annotateDispatchCalls; see that file for
	// how the offset is recovered on each architecture, and why the selector's
	// NAME is not.
	IsDispatchCall   bool
	DispatchSelector int

	// Cached pre-parsed instruction fields populated once by preparseFuncIR
	// before fixpoint/phi/emission passes to eliminate repeated string
	// splitting and lowercasing on every visit.
	parsed         bool
	parsedMnemonic string
	parsedOps      []string
	regUsageCached bool
	cachedReads    []string
	cachedWrites   []string
}

// Succ is a control-flow edge out of a Block.
type Succ struct {
	BlockID int
	Cond    string // "" unconditional, "T" taken, "F" fallthrough
}

// Block is one basic block.
type Block struct {
	ID      int
	StartVA uint64
	Instrs  []Instr
	Succs   []Succ
	IsTerm  bool  // ends in RET or a branch out of the function
	Preds   []int // predecessor block IDs (computed by ComputePreds)
}

// DispatchSelectorInfo carries SDK-corroborated metadata for a DispatchTable
// selector offset (inverted from DispatchTableGenerator).
type DispatchSelectorInfo struct {
	Name          string // clean method/getter/setter/operator name (e.g. "hashCode", "length", "[]", "add")
	IsGetter      bool
	IsSetter      bool
	ReturnsBool   bool // true when every corroborated implementation returns non-nullable bool
	ReturnClassID int  // shared unimplemented concrete return ClassID across implementations (0 if heterogeneous)
	// A declared `double` return is deliberately not carried: whether the
	// result comes back unboxed in the FPU return register is TFA metadata the
	// snapshot does not carry (see CalleeInfo.FpuParamMask).
}

// CalleeInfo is what a call site needs to know about the Function it calls to
// tell its arguments apart: Function::MaxNumberOfParametersInRegisters is
// num_fixed_parameters for a function that may use the register calling
// convention and 0 for one that must not (object.cc, >= 3.4.3).
type CalleeInfo struct {
	// FixedParams is num_fixed_parameters: the fixed parameters including
	// the implicit receiver.
	FixedParams int
	// OptionalParams is the number of optional (positional or named)
	// parameters; they always travel on the stack.
	OptionalParams int
	// MustUseStackCC: closures, generics, dispatchers, forwarders, method
	// extractors, FFI trampolines, field initialisers, irregexp.
	MustUseStackCC bool
	// Stub: the Code has no Function owner (a VM or isolate stub, an
	// allocation stub). Its registers are its own ABI, not Dart arguments.
	Stub bool
	// ParamsUnknown: a Function whose parameter counts the snapshot does not
	// carry. The call is a Dart call, but its arguments cannot be bound from
	// FixedParams/OptionalParams.
	ParamsUnknown bool
	// ReturnsPair: the Function returns an unboxed two-field record, the
	// second field in FuncIR.SecondReturnReg (sdk.PairReturnSecondReg), as
	// proved by a call site of it (PairReturnCallTargets).
	ReturnsPair bool
	// ReturnsBool: the callee's exact serialized return type is `bool`, or it
	// is a known SDK bool-returning stub (`InstanceOf`). Used by F-009.
	ReturnsBool bool
	// ReturnClassID is the proven Dart class ID returned by this callee (from
	// exact serialized Function/FunctionType return type or typetrack
	// CalleeExitTypes), or 0 when unknown.
	ReturnClassID int
	// FpuParamMask has bit i set when fixed parameter i (0-indexed, including
	// implicit receiver) is passed unboxed in an FPU register, and
	// FpuParamCount is the number of set bits. Set only when proven: a
	// non-nullable declared `double` names the candidates, and the callee's
	// own code reading exactly that many FPU argument registers on entry is
	// the proof (the SDK's unboxing metadata is not in the snapshot). Used by
	// Dart >= 3.4 callers to interleave FpuArgRegs with CallArgRegs per
	// ComputeCallingConvention (SDK @3.12.2 runtime/vm/compiler/backend/
	// dart_calling_conventions.cc:49).
	FpuParamMask  uint64
	FpuParamCount int
}

// FuncIR is one function's arch-neutral intermediate representation, the
// direct input to the pseudocode emitter (emit.go).
type FuncIR struct {
	Name        string
	DartVersion string
	EntryVA     uint64
	Blocks      []Block
	blockByVA   map[uint64]int
	ArgRegs     []string // arg0..argN register names in calling-convention order
	// CallArgRegs are the registers the Dart register calling convention passes
	// arguments in (DartCallingConvention::kCpuRegistersForArgs, >= 3.4.3), set
	// from the SDK version alone: whether a CALL passes arguments in them is
	// a property of the callee (CalleeAt), not of the function making the call.
	// Empty before 3.4.3.
	CallArgRegs []string
	// CalleeAt describes the Function a direct call at this address enters,
	// from snapshot metadata; nil or ok=false when unknown.
	CalleeAt  func(va uint64) (CalleeInfo, bool) `json:"-"`
	FrameReg  string                             // frame/stack-relative base register name (ARM64: x29; x86_64: rbp)
	ReturnReg string                             // register holding the return value (ARM64: x0; x86_64: rax)
	// SecondReturnReg holds the second field of an unboxed two-field record
	// return (sdk.PairReturnSecondReg: x1 / rdx, >= 2.19.0); empty where no
	// function returns one.
	SecondReturnReg string
	// ReturnsPair: this function returns such a record (set by the caller from
	// the call sites that read SecondReturnReg after calling it).
	ReturnsPair bool
	LinkReg     string // return-address register alias name, if any (ARM64: x30; x86_64: "" -- on the stack)
	PoolReg     string // object-pool base register (ARM64: x27; x86_64: r15)
	ThreadReg   string // Dart Thread*-holding register (ARM64: x26/THR; x86_64: r14)
	// NullReg is the register that permanently caches Object::null(), so
	// every read of it is the literal `null`. ARM64 only (NULL_REG = R22);
	// empty on x86_64, which has no such register and loads null from the
	// object pool instead. See arm64NullReg for the SDK reference and the
	// sample check behind it.
	NullReg string
	// ARM64 heap/GC pinned registers changed at Dart 2.14. HeapBitsReg is R28
	// in 2.14+; older releases use BarrierMaskReg=R28 and Dart 2.13 compressed
	// builds additionally use HeapBaseReg=R23. x86_64 uses Thread fields instead.
	HeapBitsReg    string
	HeapBaseReg    string
	BarrierMaskReg string

	// CompressedPointers: object slots are 4 bytes (DART_COMPRESSED_POINTERS),
	// from the snapshot's features string.
	CompressedPointers bool
	// SmiStoreReg is the assembler scratch a constant Smi is stored into a heap
	// object through (sdk.SmiConstantStoreReg); the immediate it holds there is
	// the tagged value. Empty for an unsupported version.
	SmiStoreReg string

	// CodeReg holds the current Code object pointer at function entry
	// (CODE_REG: x24 on ARM64, r12 on x86_64). The prologue derives PP from it
	// and the register allocator then freely REUSES it as a general register --
	// which on x86_64 made it the single largest raw-register leak (2428
	// occurrences in one 500-function sample) because its entry value was never
	// seeded. Seeding it as the honest name "CODE" resolves every read that
	// precedes a reassignment; a later `mov CODE_REG, x` overwrites it normally.
	CodeReg string
	// ArgsDescReg holds the arguments descriptor at entry (ARGS_DESC_REG: x4 on
	// ARM64 -- which overlaps the x0..x7 arg display and so was already seeded --
	// r10 on x86_64, where it was not and leaked). Seeded as "argsDesc".
	ArgsDescReg string
	// ICDataReg is IC_DATA_REG, which a switchable call loads with its
	// UnlinkedCall (x5 / rbx). See switchable.go.
	ICDataReg string
	// RuntimeEntryReg and RuntimeArgcReg hold the runtime entry and its
	// argument count at a call of the CallToRuntime stub (x5/x4, rbx/r10;
	// sdk.ARM64RuntimeEntryStr). See runtimeEntryCall.
	RuntimeEntryReg string
	RuntimeArgcReg  string

	// FpuArgRegs holds the architecture's possible FPU argument registers
	// (ARM64: v0-v5; x86_64: xmm1-xmm6) in calling-convention allocation order.
	// It is ABI metadata, NOT proof that a particular source parameter occupies
	// one of these slots: exact per-function Representation/unboxing is required
	// for that mapping and is not always serialized in Full AOT.
	FpuArgRegs []string
	// FpuReturnReg holds the FPU return register name (ARM64: v0; x86_64:
	// xmm0). Used to recognize double return values.
	FpuReturnReg string
	// TypeTestABIRegs maps a register name to the operand a type-testing
	// stub receives in it (instance, dstType, ...). Set by each lifter
	// from internal/sdk; consulted only for functions that ARE such stubs,
	// since in any other function these are ordinary registers.
	TypeTestABIRegs map[string]string
	// SubtypeTestCacheReg and SubtypeTestCacheResultReg hold the canonical
	// TypeTestABI registers for SubtypeTestCache calls (x3/x7 ARM64, r9/r8
	// x64 on 2.12+; x3/x1, r9/r8 on 2.10), from sdk.SubtypeTestCacheRegs.
	SubtypeTestCacheReg       string `json:"-"`
	SubtypeTestCacheResultReg string `json:"-"`
	// FieldIsBool reports whether the field at (classID, byteOffset) has
	// declared non-nullable `dart:core.bool` type (F-009). Nullable `bool?`
	// and legacy `bool*` return false because `null` shares bit 4 with `true`.
	FieldIsBool func(classID int, byteOffset int64) bool `json:"-"`
	// ParamIsBool, aligned with ParamTypeNames when non-nil, marks parameters
	// whose serialized TypeInfo is non-nullable `dart:core.bool`.
	ParamIsBool []bool `json:"-"`
	// ParamIsDouble, aligned with ParamTypeNames when non-nil, marks parameters
	// whose serialized TypeInfo is non-nullable `dart:core.double` (eligible
	// for unboxed FPU register passing per dart_calling_conventions.cc).
	ParamIsDouble []bool `json:"-"`

	// PoolIndexOf turns a byte displacement off PoolReg into an object-pool
	// index. The arithmetic differs per architecture -- the ARM64 pool
	// register is untagged and the x86_64 one is tagged, so the same slot
	// sits at a displacement one byte apart -- which is why this is a
	// function supplied by the lifter rather than a constant here. See
	// disasm.ARM64PoolIndex / disasm.X64PoolIndex.
	//
	// Loads through the pool are recognised as OpLoadPool and resolved by
	// the emitter. This field exists for every OTHER instruction that names
	// a pool slot: x86_64 can compare directly against memory, so
	// `cmp eax, [r15+0x3f]` reads a pool entry without ever loading it, and
	// such operands used to render as the literal `pool[?]`. ARM64 has no
	// such shape -- it must load first -- which is why the placeholder was
	// invisible there and showed up only on x64 samples.
	PoolIndexOf func(disp int64) (int, bool)
	// PoolCodeAt returns the resolved callee/stub name when object-pool slot
	// poolIdx holds a Dart Code object (isolate or VM Code, used by
	// Assembler::CallCodeThroughPool / Assembler::BranchLink).
	PoolCodeAt func(poolIdx int) (string, bool) `json:"-"`

	// StackReg is the Dart stack pointer -- SPREG in the SDK's terms:
	// `const Register SPREG = R15;` on ARM64 (constants_arm64.h also spells
	// R15 as "SP in Dart code") and `const Register SPREG = RSP;` on x86_64.
	//
	// A displacement off it addresses a STACK SLOT, not a field, so it must
	// not be rendered with field notation. `x15.m16 = framePointer` claimed
	// a field store on the stack pointer, and `rsp._tag` claimed the stack
	// pointer carries an object header.
	StackReg string

	// ArgRegIndices holds the real declared arity, resolved empirically
	// from cross-function call-site aggregation (see
	// internal/disasm.inferCallArgRegMaskLocal and cmd/aotopsy's
	// buildArgCountHints) -- NOT from Function/FunctionType snapshot
	// metadata, which was tried, found unreliable, and abandoned (see
	// ARCHITECTURE.md). Each element is an index into ArgRegs identifying
	// one real argument register, in calling-convention order; nil/empty
	// means unresolved (no confident cross-call-site agreement), in which
	// case callers fall back to displaying the full ArgRegs set unchanged.
	// The set is NOT assumed to start at index 0 -- a verified real sample
	// had a single real argument in ArgRegs[1] with ArgRegs[0] unused.
	ArgRegIndices []int

	// Incoming stack-parameter layout (F-005), populated by BuildARM64IR /
	// BuildX86IR from internal/sdk.FirstFramedParamByteOffset and
	// sdk.FirstFramelessParamByteOffset:
	//   framed:    [FP + 16], [FP + 24], ...  (both ARM64 and x86_64)
	//   frameless: [SP + 0], [SP + 8], ... (ARM64); [RSP + 8], [RSP + 16], ... (x64)
	FirstFramedParamOff    int64 `json:"-"`
	HasFramedParamOff      bool  `json:"-"`
	FirstFramelessParamOff int64 `json:"-"`
	HasFramelessParamOff   bool  `json:"-"`

	// Snapshot arity & calling-convention metadata for stack-parameter recovery
	// (F-005). KnownFixedParams is num_fixed_parameters (including the implicit
	// receiver/closure slot) when ParamCountKnown && OptionalParams == 0.
	KnownFixedParams          int  `json:"-"`
	HasOptionalParams         bool `json:"-"`
	HasImplicitReceiver       bool `json:"-"`
	ParamTypesDroppedImplicit bool `json:"-"`
	IsStub                    bool `json:"-"`
	IsFfiTrampoline           bool `json:"-"`
	// Closure metadata (F-023): IsClosure marks a non-implicit closure
	// (FunctionKindClosure), IsTearOff marks an implicit-closure tear-off
	// (FunctionKindImplicitClosure), and ClosureContextOffset supplies the
	// proven byte offset of the context/receiver element on Dart 3.13+
	// variable-length Closure layouts (0 = unset / use fixed layout <=3.12).
	IsClosure            bool  `json:"-"`
	IsTearOff            bool  `json:"-"`
	ClosureContextOffset int64 `json:"-"`

	// Resolved stack-parameter slot mapping populated by EmitPseudocode via
	// resolveStackParams (cleared on return so FuncIR remains reusable).
	stackParamBase       string
	stackParamSlots      map[int64]string
	boolStackSlots       map[int64]bool
	receiverStackSlot    int64
	hasReceiverStackSlot bool
	closureParamSlot     int64
	hasClosureParamSlot  bool

	// ThreadStubOffsets maps a THR-relative byte displacement to the
	// resolved Dart runtime stub name it holds a cached entry point for
	// (dart-lang/sdk's CACHED_VM_STUBS_ADDRESSES_LIST in thread.h, e.g.
	// write_barrier_entry_point_ or stack_overflow_shared_..._entry_point_).
	// Set by the caller (decompile_native_cmd.go) from a per-Dart-version,
	// per-arch table (internal/vmtables.ThreadStubOffsets) BEFORE
	// EmitPseudocode runs -- nil/empty means "not verified for this
	// version/arch", in which case THR-relative loads render as a plain
	// field access (THR.fNN) same as before this feature existed.
	ThreadStubOffsets map[int64]string

	// ThreadFieldNames maps a THR-relative byte displacement to the Thread
	// field it names, from the same SDK-derived tables as ThreadStubOffsets
	// (internal/vmtables.THRFields) but covering every field rather than only
	// the cached stub entry points.
	//
	// Three of those fields cache VM OBJECTS rather than addresses --
	// object_null, bool_true and bool_false -- so a load of one yields
	// exactly `null`, `true` or `false`. That is how x86_64 materialises
	// them: constants_x64.h has no NULL_REG, so where ARM64 reads R22, x64
	// reads Thread. Rendering them as values is the x64 counterpart of the
	// ARM64 NULL_REG decode.
	//
	// Nil leaves THR accesses as THR.fNN, which is what they were before
	// this existed. They must never be resolved through the Dart class
	// field-name map: Thread is a VM struct, and doing so invented names
	// like THR.radius. See dartFieldResolver.
	ThreadFieldNames map[int64]string

	// ParamTypeNames holds real per-parameter type names (e.g. "int",
	// "String"), resolved from FunctionType.parameter_types by the
	// caller (see pipeline.TypeParamResolver) BEFORE EmitPseudocode
	// runs, already adjusted to exclude the implicit receiver.
	//
	// EmitPseudocode only trusts this when its length EXACTLY matches
	// the independently-verified arg count (ArgRegIndices, resolved via
	// cross-function call-site aggregation, a completely separate
	// mechanism) -- never displayed on a count mismatch, falling back to
	// "dynamic argN" instead. This is a deliberate safety gate: this
	// exact FunctionType/signature_ data was tried once before for
	// arity display (see ARCHITECTURE.md's "Real declared arity" note)
	// and reverted after finding it unreliable -- missing for many
	// simple functions (a WeakSerializationReference AOT nulls out when
	// not needed) AND wrong at least once for a real function
	// (StringTools.countVowels decoded NumFixed=0 for its one real
	// parameter). Since ParamTypeNames comes from the SAME FunctionType
	// object, it inherits that same risk -- the count-match check
	// cross-validates it against ArgRegIndices' independently-derived
	// count before trusting it at all, rather than assuming it's
	// authoritative just because it parsed without an error.
	ParamTypeNames []string

	// ExceptionHandlers holds try/catch handler metadata for this function,
	// populated by the caller from cluster.ExceptionHandlerInfo BEFORE
	// EmitPseudocode runs. Each entry describes one handler's PC offset
	// (relative to the function's entry VA), outer try index, and flags.
	// When non-empty, EmitPseudocode wraps the function body in a try/catch
	// block and emits catch clauses at handler entry points.
	ExceptionHandlers []ExceptionHandlerEntry `json:"-"`

	// EnclosingFunction names the function this closure was declared inside,
	// resolved from ClosureData.parent_function. Empty for non-closures.
	// OwnerRefID only reaches the owning class, so without this every anonymous
	// closure in a class is indistinguishable.
	EnclosingFunction string `json:"-"`

	// InlineFrames maps a block's start VA to the inlined-function call stack
	// active there, outermost first, resolved to names by the caller from
	// CodeSourceMap + Code.inlined_id_to_function. Empty/absent means the code
	// belongs to this function itself.
	//
	// This is the consumer for the CodeSourceMap capture: it is what tells a
	// reader that a run of instructions is really a callee the compiler inlined,
	// which is otherwise invisible in the pseudocode.
	InlineFrames map[uint64][]string `json:"-"`

	// StackMaps holds decoded CompressedStackMaps entries for this function,
	// giving per-PC register/spill liveness at GC safepoints. Populated by
	// the caller from Code.CompressedStackMapsRef before EmitPseudocode runs.
	// Used by the emitter to kill dead temps at safepoints and improve
	// register reuse tracking. Empty/absent means no CSM data available.
	StackMaps []cluster.StackMapEntry `json:"-"`

	// TryRegions holds recovered try blocks with their PC extents, populated by
	// the caller from PcDescriptors before EmitPseudocode runs.
	TryRegions []TryRegionEntry `json:"-"`

	// PcTryPoints holds exact per-call return-address PcDescriptors that carry
	// a valid try_index (StackFrame::FindExceptionHandler truth). Used by
	// buildBlockTryIndex to assign basic blocks to their exact innermost try
	// without pulling catch handler blocks into their own try region (F-018).
	PcTryPoints []PcTryPoint `json:"-"`

	// ExceptionReg and StackTraceReg are the canonical registers holding the
	// exception and stacktrace objects on entry to a CatchBlockEntryInstr
	// (sdk.ExceptionObjectReg / sdk.StackTraceObjectReg: x0/x1 on ARM64,
	// rax/rdx on x86_64).
	ExceptionReg  string `json:"-"`
	StackTraceReg string `json:"-"`

	// TypeParamNames holds this function's declared GENERIC TYPE PARAMETER
	// names in declaration order -- ["T"] for `runUnaryGuarded<T>` -- resolved
	// by the caller from FunctionType.type_parameters -> TypeParameters.names
	// before EmitPseudocode runs. When non-empty, the emitter appends
	// <T1, T2, ...> to the signature.
	//
	// This replaces an earlier GenericTypeArgs field that read the
	// TypeArguments of the parameter_types ARRAY instead: a different object
	// (it describes the array, not the function), and type *arguments* rather
	// than type *parameters*, so it would have emitted invalid Dart had it
	// ever produced output. It never did -- 0 of 300 functions measured.
	// Entries are already rendered ("T", or "T extends NativeFunction"), so the
	// emitter joins them without knowing how bounds are resolved.
	TypeParamNames []string `json:"-"`

	// NamedParamNames holds recovered parameter names positioned by
	// ARGUMENT INDEX, resolved by the caller from
	// FunctionType.named_parameter_names via
	// pipeline.TypeParamResolver.NamedParamNames.
	//
	// Only named optional parameters have recoverable names in an AOT
	// snapshot -- positional ones are dropped by the compiler -- so the
	// slice is the function's full parameter list with "" in every
	// positional slot and names only in the named tail. It is indexed by
	// argument position, NOT by named-parameter position; see
	// NamedParamNames for the SDK reasoning behind that alignment.
	//
	// When non-empty and the length matches the parameter count, the
	// emitter uses these names in the signature instead of generic "argN".
	NamedParamNames []string `json:"-"`

	// FieldNameResolver resolves a (classID, byteOffset) pair to a field name.
	// When non-nil, fieldExpr uses it to emit base.fieldName instead of
	// base.fNN. Set by the caller from pipeline.BuildClassLayouts before
	// EmitPseudocode runs.
	FieldNameResolver func(classID int, byteOffset int64) string `json:"-"`

	// StaticFieldResolver resolves a (fieldID, shared) pair from
	// Thread::field_table_values_ / shared_field_table_values_ (byte offset / 8)
	// to its Dart static field name (e.g. `bwTable` or `BwRegistry.hits`).
	// Nil disables static-field naming (F-026).
	StaticFieldResolver func(fieldID int, shared bool) string `json:"-"`

	// DispatchSelectorAt resolves a DispatchTable selector offset (plus optional
	// known receiver class ID) to its corroborated selector name and return
	// properties, inverted from DispatchTableGenerator (SDK dispatch_table_generator.cc).
	DispatchSelectorAt func(selector int, receiverClassID int) (DispatchSelectorInfo, bool) `json:"-"`

	// IsAsync is set from the serialized Function modifier when owner metadata is
	// available, with SDK-classified suspendable stubs as a fallback while walking
	// code. async* also sets it; sync* deliberately does not.
	IsAsync bool `json:"-"`
	// SuspendModifierKnown means IsAsync/IsSyncStar/IsAsyncStar came from the
	// serialized Function modifier. When true, code-pattern/stub detection may
	// corroborate the value but must not override it.
	SuspendModifierKnown bool `json:"-"`

	// IsSyncStar is set when the function is detected as a sync* generator.
	// Prefer serialized Function modifier; SDK-classified stubs are a fallback.
	IsSyncStar bool `json:"-"`

	// IsAsyncStar is set when the function is detected as an async* generator.
	// Prefer serialized Function modifier; SDK-classified stubs are a fallback.
	IsAsyncStar bool `json:"-"`

	// Pre218ContinuationIR holds the FuncIR of the compiler-generated `:async_op`
	// (for async/async*) or `:sync_op` (for sync*) closure body on Dart < 2.18.0
	// (F-020). When non-nil and the outer function is the pre-2.18 continuation
	// wrapper, EmitPseudocode emits the outer signature with the continuation
	// body inlined and its helper calls folded to await/return/yield.
	Pre218ContinuationIR *FuncIR `json:"-"`

	// Pre218ContinuationKind marks a pre-2.18 `:async_op` or `:sync_op`
	// continuation closure ("async", "async*", or "sync*") so continuation.dart
	// helper calls fold both when inlined and when decompiled standalone.
	Pre218ContinuationKind string `json:"-"`

	// AlsoNames lists the sorted display names of other functions whose machine
	// code was deduplicated onto this same VA by Dart's precompiler (F-036).
	AlsoNames []string `json:"-"`

	// SwitchDispatches maps a dispatch block's ID (ending in IndirectGotoInstr's
	// indirect branch) to its recovered jump-table metadata: the Smi-tagged index
	// register, where jump-table address computation starts in that block, and
	// the ordered case table. Populated via AddSwitchDispatch, which also wires
	// the dispatch block -> case block CFG edges so dominators, SSA phis, and the
	// reaching-definition fixpoint flow into every case body (F-017).
	SwitchDispatches map[int]*SwitchDispatch `json:"-"`

	// MaxSteps overrides the default emitter block-walk step budget for this
	// function when > 0 (0 uses defaultMaxStepsPerEmitter).
	MaxSteps int `json:"-"`

	// PoolClassAt returns the exact snapshot ClassID of the object stored in
	// object-pool slot poolIdx, or 0 when unknown/non-object.
	PoolClassAt func(poolIdx int) int `json:"-"`

	// IndirectTargetAt returns a typetrack-proven single callee/stub name for
	// an indirect call instruction at pc, or ("", false) when unresolved or
	// polymorphic.
	IndirectTargetAt func(pc uint64) (string, bool) `json:"-"`

	// FieldReceiverClassAt returns a typetrack-proven receiver ClassID for a
	// field access instruction at pc, or 0 when unknown.
	FieldReceiverClassAt func(pc uint64) int `json:"-"`

	// ReceiverClassID is the KnownClass ID of the receiver (arg0/this) for
	// instance methods, resolved from typetrack's FuncOwnerClass. When > 0,
	// FieldNameResolver can use it for per-class field name resolution.
	ReceiverClassID int `json:"-"`

	// ReturnType holds an exact return type name recovered from serialized
	// Function/FunctionType result_type metadata. It is intentionally empty when
	// the complete type cannot be reconstructed; the emitter then uses dynamic
	// rather than inferring a type from the function's spelling or body.
	ReturnType string `json:"-"`

	// ClassNameToID maps a class name to its class ID. It lets the emitter tag a
	// register with a concrete class when a call resolves to that class's
	// allocation stub (`new <Class>`), so subsequent field accesses on the freshly
	// allocated object resolve to real field names. Nil disables the feature.
	ClassNameToID      map[string]int `json:"-"`
	ClassIsImplemented map[int]bool   `json:"-"`

	// FieldTypeResolver returns the class ID of the declared type of the field at
	// (classID, byteOffset), or 0. It types field-load chains: reading field `a`
	// of a known class yields an object of `a`'s type, so a following `.b`
	// resolves. Nil disables chain typing.
	FieldTypeResolver func(classID int, byteOffset int64) int `json:"-"`

	// ClassNameForCID returns the name of the class with this cid, or "". It
	// annotates class-id range/equality tests with the classes they cover.
	// Nil disables the annotation.
	ClassNameForCID func(cid int) string `json:"-"`

	// ClassRangeTypeForCID resolves an exact CID range [lo, hi] to the unique
	// most-specific Dart class/interface whose concrete subtypes match [lo, hi]
	// (e.g. IndexError..RangeError -> "RangeError"), or "" if none/ambiguous.
	ClassRangeTypeForCID func(lo, hi int) string `json:"-"`

	// CallSiteAt resolves an object-pool index to the CallSiteData object
	// (UnlinkedCall / MegamorphicCache) stored there, if that is what it is.
	// It is what identifies a switchable call by the OBJECT it loads rather
	// than by how the pool entry happens to print. Nil disables switchable-call
	// recovery.
	CallSiteAt func(poolIndex int) (CallSite, bool) `json:"-"`

	// RecordFieldNames decodes an untagged Dart 3.0.5+ RecordShape integer
	// (lower 16 bits = numFields, upper bits = index into
	// ObjectStore.record_field_names) into total field count and ordered named
	// field labels (trailing fields after positional fields). Nil disables
	// named-record decoding.
	RecordFieldNames func(shape int64) (numFields int, namedFields []string, ok bool) `json:"-"`
}

// CallSite is the resolved content of a CallSiteData pool object: the selector
// the call names and the shape of its arguments (ArgumentsDescriptor).
type CallSite struct {
	// Selector is target_name as stored: `foo`, `get:foo`, `set:foo`, an
	// operator such as `+` or `[]`, each optionally prefixed `dyn:` (the
	// dynamic-invocation forwarder name, Symbols::DynamicPrefix).
	Selector string
	// Count is the number of passed arguments, receiver included and type
	// arguments excluded; TypeArgsLen > 0 means a type-argument vector is passed
	// as one more leading argument. Positional is the positional count
	// (receiver included).
	Count       int
	TypeArgsLen int
	Positional  int
	// NamedArgs maps an argument's index among the Count passed arguments to the
	// name it is passed under.
	NamedArgs map[int]string
}

// AllocatedClassID returns the class ID a callee name allocates, or 0. A Dart
// AOT allocation stub is named `new <Class>` (isAllocationStubOwner), so a call
// to it yields a fresh instance of <Class>.
func (f *FuncIR) AllocatedClassID(calleeName string) int {
	if f.ClassNameToID == nil {
		return 0
	}
	rest, ok := strings.CutPrefix(calleeName, "new ")
	if !ok {
		return 0
	}
	// The class is the token before any `.` (unnamed vs named constructor) and
	// before any residual args; allocation stubs are just `new <Class>`.
	if i := strings.IndexAny(rest, ". ("); i >= 0 {
		rest = rest[:i]
	}
	return f.ClassNameToID[rest]
}

// SwitchCase is one case in a recovered switch dispatch.
type SwitchCase struct {
	Index   int // case value (0-based)
	BlockID int // target block ID in FuncIR.Blocks
}

// TryRegionEntry is one recovered try block: a PC range plus the handler it
// dispatches to.
//
// The range comes from PcDescriptors' try_index (ExceptionHandlers alone gives
// handler entry points but no extents). Both VAs are absolute, converted from
// the Code-relative offsets the snapshot stores.
//
// CAVEAT for anyone rendering these: region granularity is bounded by
// descriptor density. Descriptors exist only at call sites and runtime calls,
// so two nested source-level trys can collapse into one region -- measured on
// compare_sample's nestedTryCatch, which has 2 handlers but yields 1 region.
// Region count is NOT try-block count.
type TryRegionEntry struct {
	StartVA  uint64
	EndVA    uint64 // exclusive
	TryIndex int
	// Handler is the matching ExceptionHandlerEntry, resolved by TryIndex.
	Handler ExceptionHandlerEntry
	// HandlerVA is the absolute address of the handler's entry point.
	HandlerVA uint64
}

// CatchClause renders the Dart catch binding this handler actually has.
//
// Driven by needs_stacktrace: a source-level `catch (e)` sets it false and
// `catch (e, s)` sets it true. The previous emitter hardcoded `catch (e, st)`
// and so mis-rendered every single-binding catch -- verified against
// ground_truth.dart's tryCatchFinally, which is `catch (e)` and reports
// needs_stacktrace=false.
func (r TryRegionEntry) CatchClause() string {
	if r.Handler.NeedsStacktrace {
		return "catch (e, st)"
	}
	return "catch (e)"
}

// ExceptionHandlerEntry describes one exception handler in a function.
// Populated from cluster.ExceptionHandlerInfo by the pipeline.
type ExceptionHandlerEntry struct {
	PCOffset        int32    `json:"pc_offset"`
	OuterTryIndex   int16    `json:"outer_try_index,omitempty"`
	NeedsStacktrace bool     `json:"needs_stacktrace,omitempty"`
	HasCatchAll     bool     `json:"has_catch_all,omitempty"`
	IsGenerated     bool     `json:"is_generated,omitempty"`
	HandlerVA       uint64   `json:"-"`
	HandledTypes    []string `json:"-"`
}

// PcTryPoint records one PcDescriptor return-address PC inside a try block
// (StackFrame::FindExceptionHandler matches return PCs against PcDescriptors).
type PcTryPoint struct {
	ReturnVA uint64
	TryIndex int
}

// BlockByVA resolves a block by its start address.
func (f *FuncIR) BlockByVA(va uint64) (int, bool) {
	if f.blockByVA != nil {
		// The index is authoritative once newFuncIR built it: a miss is a branch
		// target outside the function (tail call), not a reason to scan every block.
		id, ok := f.blockByVA[va]
		return id, ok && id >= 0 && id < len(f.Blocks)
	}
	// FuncIR is exported and a few callers/tests construct it directly rather
	// than through addBlock, leaving blockByVA nil. Scan instead of silently
	// treating EntryVA/branch targets as block 0/missing.
	for i := range f.Blocks {
		if f.Blocks[i].StartVA == va {
			return i, true
		}
	}
	return 0, false
}

func (f *FuncIR) entryBlockID() (int, bool) {
	if len(f.Blocks) == 0 {
		return 0, false
	}
	if id, ok := f.BlockByVA(f.EntryVA); ok {
		return id, true
	}
	return 0, false
}

func newFuncIR(name string, entryVA uint64) *FuncIR {
	return &FuncIR{Name: name, EntryVA: entryVA, blockByVA: make(map[uint64]int)}
}

func (f *FuncIR) addBlock(b Block) {
	f.blockByVA[b.StartVA] = len(f.Blocks)
	f.Blocks = append(f.Blocks, b)
}

// ComputePreds populates Preds for each block from Succs.
// Must be called after all blocks and successors are finalized.
// IsTypeTestStub reports whether this function is a type-testing stub,
// i.e. one entered with the TypeTestABI registers already populated
// rather than with the ordinary Dart calling convention.
//
// The name is the signal because it is the only one available here: these
// stubs are named by naming.buildTypeNames after the SDK's own
// TypeTestingStubNamer::WriteStubNameForTypeTo, so the prefix is not a
// guess about shape, it is the same label the SDK writes.
func (f *FuncIR) IsTypeTestStub() bool {
	return strings.HasPrefix(f.Name, "TypeTestingStub")
}

func (f *FuncIR) ComputePreds() {
	for i := range f.Blocks {
		f.Blocks[i].Preds = nil
	}
	for i := range f.Blocks {
		for _, s := range f.Blocks[i].Succs {
			if s.BlockID >= 0 && s.BlockID < len(f.Blocks) {
				f.Blocks[s.BlockID].Preds = append(f.Blocks[s.BlockID].Preds, i)
			}
		}
	}
}

// SwitchDispatch describes one recovered IndirectGotoInstr jump-table switch
// rooted at BlockID.
type SwitchDispatch struct {
	BlockID      int
	IndexReg     string       // canonical register holding the Smi-tagged switch index ("" if unknown)
	TableLoadIdx int          // instruction index in BlockID where jump-table address computation starts (-1 if unknown)
	Cases        []SwitchCase // case index -> target BlockID (0..len-1)
}

// AddSwitchDispatch attaches a recovered jump-table switch to its dispatch
// block and wires the dispatch -> case CFG edges (Succs + Preds) so dominators,
// SSA join variables, and the reaching-definition fixpoint flow into every case.
func (f *FuncIR) AddSwitchDispatch(sd *SwitchDispatch) {
	if f == nil || sd == nil || sd.BlockID < 0 || sd.BlockID >= len(f.Blocks) || len(sd.Cases) == 0 {
		return
	}
	if f.SwitchDispatches == nil {
		f.SwitchDispatches = make(map[int]*SwitchDispatch)
	}
	f.SwitchDispatches[sd.BlockID] = sd
	blk := &f.Blocks[sd.BlockID]
	seen := make(map[int]bool, len(blk.Succs)+len(sd.Cases))
	for _, s := range blk.Succs {
		seen[s.BlockID] = true
	}
	for _, sc := range sd.Cases {
		if sc.BlockID < 0 || sc.BlockID >= len(f.Blocks) || seen[sc.BlockID] {
			continue
		}
		seen[sc.BlockID] = true
		blk.Succs = append(blk.Succs, Succ{BlockID: sc.BlockID})
	}
	f.ComputePreds()
}

// SymbolLookup resolves an absolute VA to a symbol name, if known.
type SymbolLookup func(va uint64) (name string, ok bool)

// PoolLookup resolves an object-pool slot index to a display string
// (e.g. a literal value, a selector name, or a class/library hint),
// reusing aotopsy's own already-more-accurate pool resolution
// (internal/analysis.ResolvePoolDisplay) instead of flutterdec's raw
// "pool[N]" placeholder.
type PoolLookup func(idx int) (display string, ok bool)
