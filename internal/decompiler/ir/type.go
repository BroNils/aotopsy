// Package ir defines the typed SSA expression AST, value provenance lattice,
// AST optimization passes, and Dart pretty-printer for the AOTopsy decompiler.
//
// It is a strict leaf package (standard library only) so decompiler lifting,
// SSA analysis, CFG structuring, and optimization passes share one typed
// representation without circular dependencies or string re-parsing.
package ir

// Repr records the proven machine/VM representation of a value.
type Repr uint8

const (
	ReprUnknown Repr = iota
	ReprSmi
	ReprInt64
	ReprUint32
	ReprInt32
	ReprDouble
	ReprFloat32
	ReprSimd
	ReprBool
	ReprNull
	ReprCompressedPtr
	ReprTaggedPtr
	ReprClassID
	ReprRawAddr
)

// VMObjKind tracks proven Dart VM internal heap-object kinds so field loads,
// stores, and calls resolve against SDK-verified layouts instead of raw `.fNN`
// offsets.
type VMObjKind uint8

const (
	VMObjNone VMObjKind = iota
	VMObjSelfClosure
	VMObjClosure
	VMObjTearOff
	VMObjContext
	VMObjArray
	VMObjGrowableList
	VMObjOneByteString
	VMObjTwoByteString
	VMObjTypedData
	VMObjMap
	VMObjSet
	VMObjRecord
	VMObjSuspendState
	VMObjType
	VMObjTypeArguments
	VMObjSubtypeTestCache
	VMObjThread
	VMObjIsolateGroup
	VMObjFieldTable
	VMObjSharedFieldTable
	VMObjCode
)

// ValType carries provenance and type-lattice facts attached to an Expr.
// All fields are comparable so ValType supports direct == comparisons in
// reaching-definition fixpoint convergence checks.
//
// Invariant (§2 anti-fabrication): every non-zero fact must be established by
// deterministic proof (SDK ABI, snapshot metadata, allocation stub, or exact
// instruction semantics). Join conservatively drops any fact on which
// predecessors disagree.
type ValType struct {
	Repr             Repr
	ClassID          int // 0 = unknown; >0 = exact or declared class ID
	VMKind           VMObjKind
	PoolIndex        int
	HasPoolIndex     bool
	NonNull          bool
	IsBool           bool // proven non-nullable dart:core.bool
	IsClassID        bool // proven classId(x) or (classId(x) - lo) range offset
	THRStub          string
	NativeTransition bool
	TTSTypeName      string
	TTSPoolIndex     int
	HasTTSPool       bool
	CodeTarget       string // resolved Code object name loaded from object pool
	IsCodeEntry      bool   // loaded Code::entry_point_offset() ready for indirect call
	IsTTSEntry       bool   // loaded AbstractType::type_test_stub_entry_point_offset()
	IsClosureEntry   bool   // loaded Closure::entry_point_offset() ready for ClosureCallInstr
	RecordShape      int64  // untagged RecordShape when VMKind == VMObjRecord (Dart 3.0.5+)
	HasRecordShape   bool
}

// IsObjectRef reports whether this type proves a Dart heap object / tagged
// reference (not a raw machine integer whose low 32 bits are arithmetic data).
func (t ValType) IsObjectRef() bool {
	if t.ClassID > 0 || t.VMKind != VMObjNone || t.IsBool {
		return true
	}
	switch t.Repr {
	case ReprCompressedPtr, ReprTaggedPtr, ReprBool, ReprNull:
		return true
	}
	return false
}

// Join computes the conservative lattice meet of two ValTypes across a CFG
// merge. It is commutative, associative, idempotent, and finite-height: a fact
// survives if and only if both inputs prove the exact same fact.
func (t ValType) Join(other ValType) ValType {
	var out ValType
	if t.Repr == other.Repr {
		out.Repr = t.Repr
	}
	if t.ClassID > 0 && t.ClassID == other.ClassID {
		out.ClassID = t.ClassID
	}
	if t.VMKind == other.VMKind {
		out.VMKind = t.VMKind
	}
	if t.HasPoolIndex && other.HasPoolIndex && t.PoolIndex == other.PoolIndex {
		out.HasPoolIndex = true
		out.PoolIndex = t.PoolIndex
	}
	out.NonNull = t.NonNull && other.NonNull
	out.IsBool = t.IsBool && other.IsBool
	out.IsClassID = t.IsClassID && other.IsClassID
	if t.THRStub != "" && t.THRStub == other.THRStub {
		out.THRStub = t.THRStub
	}
	out.NativeTransition = t.NativeTransition && other.NativeTransition
	if t.TTSTypeName != "" && t.TTSTypeName == other.TTSTypeName {
		out.TTSTypeName = t.TTSTypeName
	}
	if t.HasTTSPool && other.HasTTSPool && t.TTSPoolIndex == other.TTSPoolIndex {
		out.HasTTSPool = true
		out.TTSPoolIndex = t.TTSPoolIndex
	}
	if t.CodeTarget != "" && t.CodeTarget == other.CodeTarget {
		out.CodeTarget = t.CodeTarget
	}
	out.IsCodeEntry = t.IsCodeEntry && other.IsCodeEntry
	out.IsTTSEntry = t.IsTTSEntry && other.IsTTSEntry
	out.IsClosureEntry = t.IsClosureEntry && other.IsClosureEntry
	if t.HasRecordShape && other.HasRecordShape && t.RecordShape == other.RecordShape {
		out.HasRecordShape = true
		out.RecordShape = t.RecordShape
	}
	return out
}

// Narrow returns the ValType resulting from reading or writing a sub-register
// width (e.g. ARM64 Wn or x86 EAX/AX/AL). Under compressed pointers, a 32-bit
// view preserves compressed object/bool/classId provenance; narrower 8/16-bit
// views drop object provenance because they carry raw byte/halfword data.
func (t ValType) Narrow(width uint) ValType {
	if width >= 64 {
		return t
	}
	if width == 32 {
		out := ValType{
			ClassID:        t.ClassID,
			VMKind:         t.VMKind,
			PoolIndex:      t.PoolIndex,
			HasPoolIndex:   t.HasPoolIndex,
			NonNull:        t.NonNull,
			IsBool:         t.IsBool,
			IsClassID:      t.IsClassID,
			RecordShape:    t.RecordShape,
			HasRecordShape: t.HasRecordShape,
		}
		switch t.Repr {
		case ReprCompressedPtr, ReprTaggedPtr, ReprBool, ReprNull, ReprClassID, ReprSmi, ReprInt32, ReprUint32:
			out.Repr = t.Repr
		default:
			out.Repr = ReprUint32
		}
		return out
	}
	return ValType{Repr: ReprUint32}
}

// ClearVolatileProofs returns a copy of t with volatile ABI markers cleared.
func (t ValType) ClearVolatileProofs() ValType {
	t.THRStub = ""
	t.NativeTransition = false
	t.TTSTypeName = ""
	t.TTSPoolIndex = 0
	t.HasTTSPool = false
	t.CodeTarget = ""
	t.IsCodeEntry = false
	t.IsTTSEntry = false
	t.IsClosureEntry = false
	t.RecordShape = 0
	t.HasRecordShape = false
	return t
}

// HasSemanticProof reports whether t carries any semantic proof worth keeping
// on an otherwise untracked RawRegVar placeholder.
func (t ValType) HasSemanticProof() bool {
	return t.ClassID != 0 || t.VMKind != VMObjNone || t.IsBool || t.IsClassID ||
		t.THRStub != "" || t.NativeTransition || t.TTSTypeName != "" ||
		t.CodeTarget != "" || t.IsCodeEntry || t.IsTTSEntry || t.IsClosureEntry ||
		t.HasRecordShape
}
