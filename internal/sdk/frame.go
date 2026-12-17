package sdk

// ── Stack-frame incoming parameter layout ─────────────────────────────
//
// Source (verified across Dart 2.10.0..3.13.0):
//   runtime/vm/stack_frame_arm64.h:
//     kParamEndSlotFromFp       = 1   // [fp+0]=saved fp, [fp+8]=saved lr
//     kLastParamSlotFromEntrySp = 0   // [sp+0]=last param (lr is in register)
//   runtime/vm/stack_frame_x64.h:
//     kParamEndSlotFromFp       = 1   // [rbp+0]=saved rbp, [rbp+8]=ret addr
//     kLastParamSlotFromEntrySp = 1   // [rsp+0]=ret addr, [rsp+8]=last param
//   runtime/vm/stack_frame.cc:
//     bare_instructions_frame_layout.param_end_from_fp = kParamEndSlotFromFp
//     bare_instructions_frame_layout.last_param_from_entry_sp = kLastParamSlotFromEntrySp
//   runtime/vm/compiler/runtime_api.h:
//     kIntSpillFactor    = sizeof(int64_t) / kWordSize  (1 on 64-bit)
//     kDoubleSpillFactor = sizeof(double) / kWordSize   (1 on 64-bit)
//   runtime/vm/compiler/backend/dart_calling_conventions.cc (>= 3.4.0):
//     stack parameters are assigned from param_end_from_fp + 1 upward, last
//     parameter first; every parameter occupies 1 word (8 bytes) on 64-bit,
//     even when compressed pointers are enabled.

const (
	// StackSlotBytes is the byte width of one Dart stack slot on 64-bit
	// ARM64 and x86_64 (kWordSize = 8, including compressed-pointer builds).
	StackSlotBytes int64 = 8

	// ParamEndSlotFromFPConst is kParamEndSlotFromFp: one slot past the last
	// incoming stack parameter in words relative to FP (SDK @2.10.0..3.13.0
	// runtime/vm/stack_frame_arm64.h:48, runtime/vm/stack_frame_x64.h:51).
	ParamEndSlotFromFPConst int64 = 1

	// FirstLocalSlotFromFP is kFirstLocalSlotFromFp: word offset from FP to the
	// first local/spill slot (SDK @2.10.0..3.13.0 runtime/vm/stack_frame_arm64.h:42,
	// runtime/vm/stack_frame_x64.h:45).
	FirstLocalSlotFromFP int64 = -3
)

// ParamEndSlotFromFP returns kParamEndSlotFromFp (one slot past the last
// incoming stack parameter, in words relative to FP) for an exact supported
// Dart version. Fails closed on unsupported versions.
func ParamEndSlotFromFP(dartVersion string, isARM64 bool) (int64, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return 0, false
	}
	return ParamEndSlotFromFPConst, true
}

// LastParamSlotFromEntrySP returns kLastParamSlotFromEntrySp (the word offset
// of the last incoming stack parameter relative to entry SP in a frameless
// function) for an exact supported Dart version. Fails closed on unsupported
// versions.
func LastParamSlotFromEntrySP(dartVersion string, isARM64 bool) (int64, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return 0, false
	}
	if isARM64 {
		return 0, true
	}
	return 1, true
}

// FirstFramedParamByteOffset returns the FP-relative byte offset of the LAST
// incoming stack parameter in a framed Dart function:
// (kParamEndSlotFromFp + 1) * StackSlotBytes = 16 on ARM64 and x86_64.
func FirstFramedParamByteOffset(dartVersion string, isARM64 bool) (int64, bool) {
	end, ok := ParamEndSlotFromFP(dartVersion, isARM64)
	if !ok {
		return 0, false
	}
	return (end + 1) * StackSlotBytes, true
}

// FirstFramelessParamByteOffset returns the entry-SP-relative byte offset of
// the LAST incoming stack parameter in a frameless Dart function:
// 0 on ARM64 (`[x15]`), 8 on x86_64 (`[rsp+8]`, skipping the return address).
func FirstFramelessParamByteOffset(dartVersion string, isARM64 bool) (int64, bool) {
	slot, ok := LastParamSlotFromEntrySP(dartVersion, isARM64)
	if !ok {
		return 0, false
	}
	return slot * StackSlotBytes, true
}
