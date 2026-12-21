package sdk

import "aotopsy/internal/snapshot"

// A Code whose instructions have a monomorphic entry starts with the
// monomorphic checked-entry prefix (Assembler::MonomorphicCheckedEntryAOT: the
// switchable-call miss trampoline, then a class-id check of the receiver). Its
// real entry -- where static calls land and where the function's code begins
// -- is past that prefix:
//
//	Instructions::EntryPoint = PayloadStart + kPolymorphicEntryOffsetAOT
//	                           when HasMonomorphicEntry, else PayloadStart
//	Code::unchecked_entry_point_ = entry_point + unchecked_offset
//
// (object.h, app_snapshot.cc ReadInstructions @3.9.2:9446-9467). The snapshot
// records both in payload_info = (unchecked_offset << 1) | has_monomorphic_entry.

// PolymorphicEntryOffsetAOT returns Instructions::kPolymorphicEntryOffsetAOT:
// 22 on x64 in every supported version; on arm64 20 up to 2.18.0 (the class id
// is one `ldurh`) and 24 from 2.19.0 (`ldr` + `ubfx`). object.h, the
// TARGET_ARCH_X64 / TARGET_ARCH_ARM64 blocks of Instructions; checked against
// every supported tag by TestPolymorphicEntryOffsetMatchesSDK.
func PolymorphicEntryOffsetAOT(dartVersion string, isARM64 bool) int {
	if !isARM64 {
		return 22
	}
	if snapshot.VersionAtLeast(dartVersion, "2.19.0") {
		return 24
	}
	return 20
}

// CodeEntryOffsets returns the entry point and the unchecked entry point of a
// Code relative to its payload start, from its serialized payload_info.
func CodeEntryOffsets(dartVersion string, isARM64 bool, payloadInfo int64) (entry, unchecked int64) {
	return codeEntryOffsets(int64(PolymorphicEntryOffsetAOT(dartVersion, isARM64)), payloadInfo)
}

func codeEntryOffsets(polymorphicEntryOffset, payloadInfo int64) (entry, unchecked int64) {
	if payloadInfo&1 == 1 {
		entry = polymorphicEntryOffset
	}
	return entry, entry + payloadInfo>>1
}
