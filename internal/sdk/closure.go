package sdk

import "aotopsy/internal/snapshot"

// ClosureLayout holds the AOT byte offsets of Dart's UntaggedClosure object
// (runtime/vm/raw_object.h, runtime/vm/compiler/runtime_offsets_extracted.h)
// on 64-bit targets (ARM64 and x86_64 share identical object layouts).
//
// Unused fields in a given Dart version are -1 (and ElementSize is 0).
type ClosureLayout struct {
	InstantiatorTAOff        int64
	FunctionTAOff            int64
	DelayedTAOff             int64
	FunctionOff              int64
	ContextOff               int64 // -1 on 3.13+: context lives at ElementsStart + ContextIndex*ElementSize
	HashOff                  int64
	EntryPointOff            int64 // -1 on <=2.13
	LengthAndFlagsOff        int64 // -1 on <=3.12
	ElementsStart            int64 // -1 on <=3.12
	ElementSize              int64 // 0 on <=3.12
	TearOffContextIsReceiver bool  // >=3.4.3: tear-off context slot holds receiver `this` directly
}

// ContextLayout holds the AOT byte offsets of Dart's UntaggedContext object on
// 64-bit targets. Note that Dart 2.14.0 compressed pointers still used
// uncompressed 8-byte Context fields (parent=16, header=24); Context fields
// became compressed starting in Dart 2.15.0 (parent=12, header=16, elem=4).
type ContextLayout struct {
	NumVarsOff  int64
	ParentOff   int64
	HeaderSize  int64
	ElementSize int64
}

// VariableIndex maps a Context byte offset (untagged, i.e. raw disp + 1) to
// its 0-based captured-variable slot index, or (0, false) if outside the
// variable array or misaligned.
func (c ContextLayout) VariableIndex(byteOff int64) (int, bool) {
	if c.ElementSize <= 0 || byteOff < c.HeaderSize {
		return 0, false
	}
	delta := byteOff - c.HeaderSize
	if delta%c.ElementSize != 0 {
		return 0, false
	}
	return int(delta / c.ElementSize), true
}

// ClosureObjectLayout returns the 64-bit AOT UntaggedClosure field layout for
// dartVersion and compressed pointer mode. Returns (_, false) for unsupported
// versions. Verified across all 23 supported Dart versions (2.10.0..3.13.0) in
// TestClosureContextLayoutMatchSDK.
func ClosureObjectLayout(dartVersion string, compressed bool) (ClosureLayout, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return ClosureLayout{}, false
	}
	tearOffRecv := snapshot.VersionAtLeast(dartVersion, "3.4.3")
	if snapshot.VersionAtLeast(dartVersion, "3.13.0") {
		if compressed {
			return ClosureLayout{
				InstantiatorTAOff:        -1,
				FunctionTAOff:            -1,
				DelayedTAOff:             -1,
				EntryPointOff:            8,
				LengthAndFlagsOff:        20,
				HashOff:                  24,
				FunctionOff:              28,
				ContextOff:               -1,
				ElementsStart:            32,
				ElementSize:              4,
				TearOffContextIsReceiver: tearOffRecv,
			}, true
		}
		return ClosureLayout{
			InstantiatorTAOff:        -1,
			FunctionTAOff:            -1,
			DelayedTAOff:             -1,
			EntryPointOff:            8,
			LengthAndFlagsOff:        16,
			HashOff:                  24,
			FunctionOff:              32,
			ContextOff:               -1,
			ElementsStart:            40,
			ElementSize:              8,
			TearOffContextIsReceiver: tearOffRecv,
		}, true
	}
	hasEntryPoint := snapshot.VersionAtLeast(dartVersion, "2.14.0")
	// Dart 2.13.0 had DART_COMPRESSED_POINTERS in headers but Closure fields
	// did not use COMPRESSED_POINTER_FIELD until 2.14.0.
	if compressed && hasEntryPoint {
		return ClosureLayout{
			InstantiatorTAOff:        8,
			FunctionTAOff:            12,
			DelayedTAOff:             16,
			FunctionOff:              20,
			ContextOff:               24,
			HashOff:                  28,
			EntryPointOff:            32,
			LengthAndFlagsOff:        -1,
			ElementsStart:            -1,
			TearOffContextIsReceiver: tearOffRecv,
		}, true
	}
	ep := int64(-1)
	if hasEntryPoint {
		ep = 56
	}
	return ClosureLayout{
		InstantiatorTAOff:        8,
		FunctionTAOff:            16,
		DelayedTAOff:             24,
		FunctionOff:              32,
		ContextOff:               40,
		HashOff:                  48,
		EntryPointOff:            ep,
		LengthAndFlagsOff:        -1,
		ElementsStart:            -1,
		TearOffContextIsReceiver: tearOffRecv,
	}, true
}

// ContextObjectLayout returns the 64-bit AOT UntaggedContext field layout for
// dartVersion and compressed pointer mode. Returns (_, false) for unsupported
// versions. Verified across all 23 supported Dart versions (2.10.0..3.13.0) in
// TestClosureContextLayoutMatchSDK.
func ContextObjectLayout(dartVersion string, compressed bool) (ContextLayout, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return ContextLayout{}, false
	}
	if compressed && snapshot.VersionAtLeast(dartVersion, "2.15.0") {
		return ContextLayout{
			NumVarsOff:  8,
			ParentOff:   12,
			HeaderSize:  16,
			ElementSize: 4,
		}, true
	}
	return ContextLayout{
		NumVarsOff:  8,
		ParentOff:   16,
		HeaderSize:  24,
		ElementSize: 8,
	}, true
}
