package sdk

import "aotopsy/internal/snapshot"

// ARM32 (TARGET_ARCH_ARM) VM ABI constants verified directly against Dart SDK
// runtime/vm/constants_arm.h, runtime/vm/dispatch_table.h, and
// runtime/vm/compiler/runtime_offsets_extracted.h.
//
// SDK @3.12.2 runtime/vm/constants_arm.h:81-113,310-322:
//
//	R4  = ARGS_DESC_REG
//	R5  = PP (ObjectPool pointer, tagged +kHeapObjectTag)
//	R6  = CODE_REG
//	R7  = DISPATCH_TABLE_REG (NOTFP on Android/Linux; FP on iOS)
//	R10 = THR (Thread pointer)
//	R11 = FP (on Android/Linux; NOTFP on iOS)
//	R12 = IP / TMP
//	R13 = SP
//	R14 = LR
//	R15 = PC
const (
	ARM32ArgsDescReg      = 4  // R4 = ARGS_DESC_REG
	ARM32PoolReg          = 5  // R5 = PP
	ARM32CodeReg          = 6  // R6 = CODE_REG
	ARM32DispatchTableReg = 7  // R7 = NOTFP = DISPATCH_TABLE_REG (Android/Linux)
	ARM32ThreadReg        = 10 // R10 = THR
	ARM32FramePtrReg      = 11 // R11 = FP (Android/Linux)
	ARM32TempReg          = 12 // R12 = IP / TMP
	ARM32StackPtrReg      = 13 // R13 = SP
	ARM32LinkReg          = 14 // R14 = LR
	ARM32PCReg            = 15 // R15 = PC

	// SDK @3.12.2 runtime/vm/dispatch_table.h:26-28,45-47 (TARGET_ARCH_ARM).
	ARM32DispatchOriginElement = 1023
	ARM32DispatchLargestSmall  = 2046

	// SDK @2.18.0..3.14.0 runtime/vm/compiler/runtime_offsets_extracted.h
	// (TARGET_ARCH_ARM): ObjectPool_elements_start_offset = 0x8,
	// ObjectPool_element_size = 0x4.
	ARM32ObjectPoolElementsOffset = 8
	ARM32ObjectPoolElementSize    = 4
)

// 32-bit object layout read by the cluster package, from the PRODUCT
// TARGET_ARCH_ARM AOT block of runtime_offsets_extracted.h (2.10.0..3.14.0;
// drift gate TestARM32LayoutConstantsMatchSDK).
const (
	// AOT_OneByteString_data_offset = AOT_TwoByteString_data_offset.
	ARM32StringDataOffset = 0xc
	// AOT_String_length_offset: 4 up to 2.18 (hash at +8), 8 from 2.19.0
	// (hash at +4).
	ARM32StringLengthOffsetPre219 = 4
	ARM32StringLengthOffset       = 8
	// AOT_PcDescriptors_HeaderSize = AOT_CodeSourceMap_HeaderSize (named
	// *_InstanceSize at 2.10.0): tags + length.
	ARM32PcDescriptorsHeaderSize = 8
	// AOT_CompressedStackMaps_HeaderSize (2.10..2.15), split into
	// ObjectHeaderSize 4 + PayloadHeaderSize 4 from 2.16.0: tags +
	// flags_and_size.
	ARM32CompressedStackMapsHeaderSize = 8
	// AOT_Instance_InstanceSize: the one-word object header.
	ARM32InstanceSize = 4
)

// ARM32PolymorphicEntryOffsetAOT returns Instructions::kPolymorphicEntryOffsetAOT
// for TARGET_ARCH_ARM: 12 up to 2.18.0 and 16 from 2.19.0, when the receiver
// class id load of the monomorphic checked entry grew from one `ldrh` to
// `ldr` + `ubfx` (object.h; TestARM32PolymorphicEntryOffsetMatchesSDK).
// kMonomorphicEntryOffsetAOT is 0 on ARM, so a Code's payload start is its
// monomorphic entry.
func ARM32PolymorphicEntryOffsetAOT(dartVersion string) int {
	if snapshot.VersionAtLeast(dartVersion, "2.19.0") {
		return 16
	}
	return 12
}

// ARM32CodeEntryOffsets is CodeEntryOffsets for TARGET_ARCH_ARM.
func ARM32CodeEntryOffsets(dartVersion string, payloadInfo int64) (entry, unchecked int64) {
	return codeEntryOffsets(int64(ARM32PolymorphicEntryOffsetAOT(dartVersion)), payloadInfo)
}

// ARM32PoolIndexFromOffset converts a byte offset from the tagged ARM32 PP
// register (R5 = ObjectPoolPtr | kHeapObjectTag) into a zero-based ObjectPool
// entry index.
//
// Because R5 carries kHeapObjectTag (+1), element i sits at byte offset
// ARM32ObjectPoolElementsOffset - kHeapObjectTag + i*ARM32ObjectPoolElementSize
// = 7 + 4*i.
func ARM32PoolIndexFromOffset(off int32) (int, bool) {
	const base = ARM32ObjectPoolElementsOffset - 1 // 7
	if off < base || (off-base)%ARM32ObjectPoolElementSize != 0 {
		return 0, false
	}
	return int((off - base) / ARM32ObjectPoolElementSize), true
}
