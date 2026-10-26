package sdk

import "aotopsy/internal/snapshot"

// SmiConstantStoreReg returns the register generated code passes a constant
// Smi through on its way into a heap-object slot, as its lowercase 64-bit name.
//
// StoreField and StoreIndexed with a constant value and no write barrier (a
// Smi never needs one) store the constant with StoreObjectIntoObjectNoBarrier,
// whose Smi case is LoadObject(reg, value) -> LoadImmediate(reg,
// target::ToRawSmi(value)): the register holds the TAGGED bits, value << 1.
// That register is an assembler scratch the register allocator never hands
// out, so an immediate stored through it into an object is a Smi:
//
//   - ARM64 <= 3.4.3: TMP2 (R17). SDK @3.4.3 assembler_arm64.cc:1332-1366
//     StoreIntoObjectNoBarrier / StoreCompressedIntoObjectNoBarrier take
//     `const Object& value` and do `LoadObject(TMP2, value); str(TMP2, dest)`;
//     identical @2.12.0 :1127-1139.
//   - ARM64 >= 3.5.0: TMP (R16). SDK @3.5.0 assembler_arm64.cc:1198-1222 (and
//     @3.9.2 :1217-1241) StoreObjectIntoObjectNoBarrier: `src = TMP;
//     LoadObject(src, value)`.
//   - x86_64, every version: TMP (R11). The compressed store does
//     `LoadObject(TMP, value)` (SDK @2.13.0 assembler_x64.cc:1577-1582,
//     @2.19.0 :1658-1664); from 3.5.0 StoreObject's MoveImmediate of a 4-byte
//     slot is movl(Address, Immediate) = `movl(TMP, imm); movl(dst, TMP)`
//     (@3.9.2 :386-389, :1542-1558, :1602-1621); a Smi that is not an int32
//     goes through `LoadImmediate(TMP, imm)` in MoveImmediate on every version.
//
// The SDK keeps the raw immediates it stores elsewhere out of these registers
// or out of heap slots: the inline-allocation header goes through an allocated
// temp (tags, header offset 0), Context::num_variables through temp0 (arm64),
// and the stub code stores through R1-R3. Two raw uses of TMP do hit memory and
// are not heap-object slots: PushImmediate (the Dart stack) and the Thread's
// vm_tag. Callers therefore apply this only to a store into an object field or
// element (displacement past the header, base not SP/FP/THR/PP).
//
// ok is false for an unsupported version. The drift gate is
// TestSmiConstantStoreRegMatchesSDK.
func SmiConstantStoreReg(dartVersion string, arm64 bool) (string, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return "", false
	}
	if !arm64 {
		return X86RegName(x86TMP), true
	}
	if snapshot.VersionAtLeast(dartVersion, "3.5.0") {
		return ARM64RegName(ARM64TMP), true
	}
	return ARM64RegName(ARM64TMP2), true
}

// X64DirectSmiStoreBytes is the width of the one x86_64 store that writes a
// Smi immediate straight into a heap slot, with no register: StoreObject's
// `MoveImmediate(dst, Immediate(target::ToRawSmi(object)), size)` for an
// int32-sized raw Smi into an 8-byte (uncompressed) slot is `movq(dst, imm)`
// (SDK @2.12.0 assembler_x64.cc:1266-1278, :1329-1336; @3.9.2 :1542-1558,
// :1602-1621). A 4-byte slot goes through TMP (movl, see SmiConstantStoreReg).
// The other `movq [mem], imm32` stores of generated code write the object
// header (tags, offset 0), the Thread's vm_tag, a stack slot, or -- JIT only,
// JitCallSpecializer::LowerContextAllocation -- Context::num_variables.
const X64DirectSmiStoreBytes = 8

// x86TMP is TMP = R11 (SDK constants_x64.h, every supported version).
const x86TMP = 11
