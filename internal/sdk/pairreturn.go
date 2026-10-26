package sdk

import "aotopsy/internal/snapshot"

// PairReturnSecondReg returns the register the second field of an unboxed
// two-field record return travels in, as its lowercase 64-bit name, and
// ok=false where no function returns one.
//
// From 2.19.0 the precompiler may return a record in two registers instead of
// allocating it: Function::has_unboxed_record_return makes the return
// representation kPairOfTagged (SDK @3.9.2 compiler/backend/flow_graph.cc:
// 121-135, ReturnRepresentationOf), which DartReturn takes in
// Location::Pair(kReturnReg, kSecondReturnReg) (il_arm64.cc:482-510). The
// record always has exactly two fields (FlowGraph::InsertRecordBoxing,
// flow_graph.cc:2274-2312, `shape.num_fields() == 2`), the first in the
// ordinary return register. kSecondReturnReg is R1 on ARM64 and RDX on x86_64
// (constants_arm64.h / constants_x64.h, both CallingConventions variants).
//
// The bit that says a function does it (UntaggedFunction::
// unboxed_parameters_info_) exists only !DART_PRECOMPILED_RUNTIME (raw_object.h
// @3.9.2:1427-1437), so it is not in the snapshot: a pair return is proved by
// a caller reading this register after the call, which no other Dart call
// leaves holding a value. The drift gate is TestPairReturnSecondRegMatchesSDK.
func PairReturnSecondReg(dartVersion string, arm64 bool) (string, bool) {
	if !isSupportedDartVersion(dartVersion) || !snapshot.VersionAtLeast(dartVersion, "2.19.0") {
		return "", false
	}
	if arm64 {
		return ARM64RegName(1), true
	}
	return X86RegName(2), true
}
