package sdk

import "aotopsy/internal/snapshot"

const AbsentRegister = -1

type TypeTestABI struct {
	InstanceReg                  int
	DstTypeReg                   int
	InstantiatorTypeArgumentsReg int
	FunctionTypeArgumentsReg     int
	SubtypeTestCacheReg          int
	ScratchReg                   int
	ResultReg                    int
	SubtypeTestCacheResultReg    int
}

type InstantiationABI struct {
	UninstantiatedTypeArgumentsReg int
	InstantiatorTypeArgumentsReg   int
	FunctionTypeArgumentsReg       int
	ResultTypeArgumentsReg         int
	ResultTypeReg                  int
	ScratchReg                     int
}

type AssertSubtypeABI struct {
	SubTypeReg                   int
	SuperTypeReg                 int
	InstantiatorTypeArgumentsReg int
	FunctionTypeArgumentsReg     int
	DstNameReg                   int
}

type AllocateObjectABI struct {
	ResultReg        int
	TypeArgumentsReg int
	TagsReg          int
}

type AllocateRecordABI struct {
	ResultReg     int
	ShapeReg      int
	NumFieldsReg  int
	FieldNamesReg int
}

type AllocateSmallRecordABI struct {
	ResultReg     int
	ShapeReg      int
	FieldNamesReg int
	Value0Reg     int
	Value1Reg     int
	Value2Reg     int
}

type SuspendStubABI struct {
	ArgumentReg int
	TypeArgsReg int
}

type DispatchTableNullErrorABI struct {
	ClassIDReg int
}

func TypeTestRegs(dartVersion string, isARM64 bool) (TypeTestABI, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return TypeTestABI{}, false
	}
	abi := TypeTestABI{ResultReg: AbsentRegister, SubtypeTestCacheResultReg: AbsentRegister}
	if isARM64 {
		abi.InstanceReg, abi.DstTypeReg = 0, 8
		abi.InstantiatorTypeArgumentsReg, abi.FunctionTypeArgumentsReg = 2, 1
		abi.SubtypeTestCacheReg, abi.ScratchReg = 3, 4
		if dartVersion == "2.10.0" {
			abi.ResultReg = 0
		} else {
			abi.SubtypeTestCacheResultReg = 7
		}
		return abi, true
	}
	abi.InstanceReg, abi.DstTypeReg = 0, 3
	abi.InstantiatorTypeArgumentsReg, abi.FunctionTypeArgumentsReg = 2, 1
	abi.SubtypeTestCacheReg, abi.ScratchReg = 9, 6
	if dartVersion == "2.10.0" {
		abi.ResultReg = 0
	} else {
		abi.SubtypeTestCacheResultReg = 8
	}
	return abi, true
}

func InstantiationRegs(dartVersion string, isARM64 bool) (InstantiationABI, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return InstantiationABI{}, false
	}
	abi := InstantiationABI{ScratchReg: AbsentRegister}
	if isARM64 {
		abi.UninstantiatedTypeArgumentsReg, abi.InstantiatorTypeArgumentsReg = 3, 2
		abi.FunctionTypeArgumentsReg, abi.ResultTypeArgumentsReg, abi.ResultTypeReg = 1, 0, 0
		if snapshot.VersionAtLeast(dartVersion, "2.18.0") {
			abi.ScratchReg = 8
		}
		return abi, true
	}
	abi.UninstantiatedTypeArgumentsReg, abi.InstantiatorTypeArgumentsReg = 3, 2
	abi.FunctionTypeArgumentsReg, abi.ResultTypeArgumentsReg, abi.ResultTypeReg = 1, 0, 0
	if snapshot.VersionAtLeast(dartVersion, "2.18.0") {
		abi.ScratchReg = 9
	}
	return abi, true
}

func AssertSubtypeRegs(dartVersion string, isARM64 bool) (AssertSubtypeABI, bool) {
	if !isSupportedDartVersion(dartVersion) || dartVersion == "2.10.0" {
		return AssertSubtypeABI{}, false
	}
	if isARM64 {
		return AssertSubtypeABI{SubTypeReg: 0, SuperTypeReg: 8, InstantiatorTypeArgumentsReg: 2, FunctionTypeArgumentsReg: 1, DstNameReg: 3}, true
	}
	return AssertSubtypeABI{SubTypeReg: 0, SuperTypeReg: 3, InstantiatorTypeArgumentsReg: 2, FunctionTypeArgumentsReg: 1, DstNameReg: 9}, true
}

func AllocateObjectRegs(dartVersion string, isARM64 bool) (AllocateObjectABI, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return AllocateObjectABI{}, false
	}
	abi := AllocateObjectABI{TagsReg: AbsentRegister}
	if isARM64 {
		abi.ResultReg, abi.TypeArgumentsReg = 0, 1
		if snapshot.VersionAtLeast(dartVersion, "2.17.6") {
			abi.TagsReg = 2
		}
		return abi, true
	}
	abi.ResultReg, abi.TypeArgumentsReg = 0, 2
	if snapshot.VersionAtLeast(dartVersion, "2.17.6") {
		abi.TagsReg = 8
	}
	return abi, true
}

func AllocateRecordRegs(dartVersion string, isARM64 bool) (AllocateRecordABI, bool) {
	if !isSupportedDartVersion(dartVersion) || !snapshot.VersionAtLeast(dartVersion, "2.19.0") {
		return AllocateRecordABI{}, false
	}
	if !snapshot.VersionAtLeast(dartVersion, "3.0.5") {
		if isARM64 {
			return AllocateRecordABI{ResultReg: 0, ShapeReg: AbsentRegister, NumFieldsReg: 2, FieldNamesReg: 1}, true
		}
		return AllocateRecordABI{ResultReg: 0, ShapeReg: AbsentRegister, NumFieldsReg: 10, FieldNamesReg: 3}, true
	}
	if isARM64 {
		return AllocateRecordABI{ResultReg: 0, ShapeReg: 1, NumFieldsReg: AbsentRegister, FieldNamesReg: AbsentRegister}, true
	}
	return AllocateRecordABI{ResultReg: 0, ShapeReg: 3, NumFieldsReg: AbsentRegister, FieldNamesReg: AbsentRegister}, true
}

func AllocateSmallRecordRegs(dartVersion string, isARM64 bool) (AllocateSmallRecordABI, bool) {
	if !isSupportedDartVersion(dartVersion) || !snapshot.VersionAtLeast(dartVersion, "2.19.0") {
		return AllocateSmallRecordABI{}, false
	}
	if !snapshot.VersionAtLeast(dartVersion, "3.0.5") {
		if isARM64 {
			return AllocateSmallRecordABI{ResultReg: 0, ShapeReg: AbsentRegister, FieldNamesReg: 1, Value0Reg: 2, Value1Reg: 3, Value2Reg: 4}, true
		}
		return AllocateSmallRecordABI{ResultReg: 0, ShapeReg: AbsentRegister, FieldNamesReg: 10, Value0Reg: 3, Value1Reg: 2, Value2Reg: 1}, true
	}
	if isARM64 {
		return AllocateSmallRecordABI{ResultReg: 0, ShapeReg: 1, FieldNamesReg: AbsentRegister, Value0Reg: 2, Value1Reg: 3, Value2Reg: 4}, true
	}
	return AllocateSmallRecordABI{ResultReg: 0, ShapeReg: 10, FieldNamesReg: AbsentRegister, Value0Reg: 3, Value1Reg: 2, Value2Reg: 1}, true
}

func SuspendStubRegs(dartVersion string, isARM64 bool) (SuspendStubABI, bool) {
	if !isSupportedDartVersion(dartVersion) || !snapshot.VersionAtLeast(dartVersion, "2.18.0") {
		return SuspendStubABI{}, false
	}
	abi := SuspendStubABI{TypeArgsReg: AbsentRegister}
	if isARM64 {
		abi.ArgumentReg = 0
		if snapshot.VersionAtLeast(dartVersion, "3.0.5") {
			abi.TypeArgsReg = 1
		}
		return abi, true
	}
	abi.ArgumentReg = 0
	if snapshot.VersionAtLeast(dartVersion, "3.0.5") {
		abi.TypeArgsReg = 2
	}
	return abi, true
}

func DispatchTableNullErrorRegs(dartVersion string, isARM64 bool) (DispatchTableNullErrorABI, bool) {
	if !isSupportedDartVersion(dartVersion) || !snapshot.VersionAtLeast(dartVersion, "2.13.0") {
		return DispatchTableNullErrorABI{}, false
	}
	if isARM64 {
		return DispatchTableNullErrorABI{ClassIDReg: 0}, true
	}
	return DispatchTableNullErrorABI{ClassIDReg: 1}, true
}

// DispatchTableClassIDReg returns the class-id index register for an actual
// dispatch-table call when the SDK fixes that register in an ABI. Dart 2.10 and
// 2.12 pass an arbitrary cid_reg into EmitDispatchTableCall, so no single global
// register is correct for those releases. Dart 2.13+ routes the call through
// DispatchTableNullErrorABI::kClassIdReg and therefore has a fixed register.
func DispatchTableClassIDReg(dartVersion string, isARM64 bool) (int, bool) {
	if _, ok := DispatchTableOriginElement(dartVersion, isARM64); !ok {
		return 0, false
	}
	abi, ok := DispatchTableNullErrorRegs(dartVersion, isARM64)
	if !ok {
		return 0, false
	}
	return abi.ClassIDReg, true
}

// IsDispatchTableClassIDReg reports whether reg can be the class-id register
// at a dispatch-table call in this exact SDK. This is deliberately different
// from DispatchTableClassIDReg: Dart 2.10/2.12 pass cid_reg as an arbitrary
// Register parameter, so there is no single ABI register to return, but an
// observed call-site index register is still valid evidence. From 2.13 onward
// the SDK fixes the register through DispatchTableNullErrorABI.
func IsDispatchTableClassIDReg(dartVersion string, isARM64 bool, reg int) bool {
	if !isSupportedDartVersion(dartVersion) {
		return false
	}
	if fixed, ok := DispatchTableClassIDReg(dartVersion, isARM64); ok {
		return reg == fixed
	}
	if dartVersion != "2.10.0" && dartVersion != "2.12.0" {
		return false
	}
	if isARM64 {
		return reg >= 0 && reg <= 30
	}
	return reg >= 0 && reg < 16
}

// IsARM64DispatchTableIndexReg reports whether reg can hold the computed GDT
// slot index at the load from DISPATCH_TABLE_REG. Dart 2.10/2.12 update the
// caller-selected cid_reg in place. From 2.13 onward the compiler computes the
// index in LR (R30) from the fixed class-id register.
func IsARM64DispatchTableIndexReg(dartVersion string, reg int) bool {
	if !isSupportedDartVersion(dartVersion) || reg < 0 || reg > 30 {
		return false
	}
	if dartVersion == "2.10.0" || dartVersion == "2.12.0" {
		return true
	}
	return reg == ARM64LinkReg
}

// IsARM64DispatchTableIndexComputation reports whether dst = src +/- offset is
// the register shape emitted by EmitDispatchTableCall for this exact SDK.
// Legacy releases mutate the arbitrary cid_reg in place; 2.13+ use LR as the
// destination and DispatchTableNullErrorABI::kClassIdReg (R0) as the source.
func IsARM64DispatchTableIndexComputation(dartVersion string, dstReg, srcReg int) bool {
	if !IsARM64DispatchTableIndexReg(dartVersion, dstReg) {
		return false
	}
	if dartVersion == "2.10.0" || dartVersion == "2.12.0" {
		return dstReg == srcReg
	}
	classReg, ok := DispatchTableClassIDReg(dartVersion, ArchARM64)
	return ok && dstReg == ARM64LinkReg && srcReg == classReg
}

func ClassIdRegName(dartVersion string, isARM64 bool) (string, bool) {
	reg, ok := DispatchTableClassIDReg(dartVersion, isARM64)
	if !ok {
		return "", false
	}
	if isARM64 {
		return ARM64RegName(reg), true
	}
	return X86RegName(reg), true
}

func TypeTestRegNames(dartVersion string, isARM64 bool) map[string]string {
	abi, ok := TypeTestRegs(dartVersion, isARM64)
	if !ok {
		return nil
	}
	name := X86RegName
	if isARM64 {
		name = ARM64RegName
	}
	out := make(map[string]string, 5)
	for reg, role := range map[int]string{
		abi.InstanceReg:                  "instance",
		abi.DstTypeReg:                   "dstType",
		abi.InstantiatorTypeArgumentsReg: "instantiatorTypeArgs",
		abi.FunctionTypeArgumentsReg:     "functionTypeArgs",
		abi.SubtypeTestCacheReg:          "subtypeTestCache",
	} {
		if n := name(reg); n != "" {
			out[n] = role
		}
	}
	return out
}

// SubtypeTestCacheRegs returns the canonical names of TypeTestABI's
// SubtypeTestCache input register and its bool/null result register.
// On Dart 2.12+, constants_{arm64,x64}.h defines kSubtypeTestCacheResultReg
// (R7/x7 on ARM64, R8/r8 on x64). On Dart 2.10.0, that constant did not exist
// yet; GenerateCallSubtypeTestStub returned the SubtypeTestCache result in
// R1/x1 on ARM64 and R8/r8 on x64 (flow_graph_compiler_{arm64,x64}.cc), NOT
// TypeTestABI::kResultReg (R0/RAX, which is the preserved instance register).
func SubtypeTestCacheRegs(dartVersion string, isARM64 bool) (cacheReg, resultReg string, ok bool) {
	abi, ok := TypeTestRegs(dartVersion, isARM64)
	if !ok {
		return "", "", false
	}
	name := X86RegName
	if isARM64 {
		name = ARM64RegName
	}
	cacheReg = name(abi.SubtypeTestCacheReg)
	res := abi.SubtypeTestCacheResultReg
	if res == AbsentRegister {
		if dartVersion != "2.10.0" {
			return "", "", false
		}
		if isARM64 {
			res = 1 // R1 (flow_graph_compiler_arm64.cc @2.10.0)
		} else {
			res = 8 // R8 (flow_graph_compiler_x64.cc @2.10.0)
		}
	}
	resultReg = name(res)
	if cacheReg == "" || resultReg == "" {
		return "", "", false
	}
	return cacheReg, resultReg, true
}

// TTSInternalScratchReg returns TTSInternalRegs::kScratchReg (R9 on ARM64, R8
// on x64), the scratch register ARM64's GenerateTTSCall loads the AbstractType
// type_test_stub_entry_point_ into before `blr`.
// SDK @3.9.2 runtime/vm/constants_arm64.h:202, runtime/vm/constants_x64.h:176,
// runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:190-201.
func TTSInternalScratchReg(dartVersion string, isARM64 bool) (int, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return AbsentRegister, false
	}
	if isARM64 {
		return 9, true // R9
	}
	return 8, true // R8
}

// AbstractTypeTTSEntryPointOffset returns the 64-bit byte offset of
// AbstractType::type_test_stub_entry_point_ (always 8 across Dart 2.10..3.13;
// tagged displacement = 7).
// SDK @3.9.2 runtime/vm/compiler/runtime_offsets_extracted.h.
func AbstractTypeTTSEntryPointOffset(dartVersion string) (int64, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return -1, false
	}
	return 8, true
}

// IsCodeEntryPointOffset reports whether untagged byteOff matches one of the
// four 64-bit Code::entry_point_offset(CodeEntryKind) slots ({8, 16, 24, 32},
// i.e. normal/unchecked/monomorphic/monomorphic_unchecked; tagged displacements
// {7, 15, 23, 31}) across Dart 2.10..3.13.
// SDK @3.9.2 runtime/vm/compiler/assembler/assembler_x64.cc:66-76,
// runtime/vm/compiler/assembler/assembler_arm64.cc:756-768.
func IsCodeEntryPointOffset(dartVersion string, byteOff int64) bool {
	if !isSupportedDartVersion(dartVersion) {
		return false
	}
	return byteOff == 8 || byteOff == 16 || byteOff == 24 || byteOff == 32
}

// ClosureCallEntryReg returns the register ClosureCallInstr loads the
// closure's cached entry point into before calling it (R2 on ARM64, RCX on x64).
// SDK @3.9.2 runtime/vm/compiler/backend/il_arm64.cc:649-672,
// runtime/vm/compiler/backend/il_x64.cc:6424-6450.
func ClosureCallEntryReg(dartVersion string, isARM64 bool) (int, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return AbsentRegister, false
	}
	if isARM64 {
		return 2, true // R2
	}
	return 1, true // RCX
}

// SuspendStubResumePCDistance returns SuspendStubABI::kResumePcDistance: the
// byte distance skipped after a SuspendInstr call on x64 (Dart 2.18+) to jump
// past the synthetic `mov rsp, rbp; pop rbp; ret` (5 bytes) epilogue when
// ResumeStub resumes the suspended frame. Returns 0 on ARM64 or Dart < 2.18.
// SDK @2.18.0..3.13.0 runtime/vm/constants_x64.h:388, runtime/vm/compiler/backend/il.cc:8582-8595.
func SuspendStubResumePCDistance(dartVersion string, isARM64 bool) int {
	if isARM64 || !isSupportedDartVersion(dartVersion) || !snapshot.VersionAtLeast(dartVersion, "2.18.0") {
		return 0
	}
	return 5
}
