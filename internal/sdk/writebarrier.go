package sdk

// ── WriteBarrierWrappers multi-entry stub layout ──────────────────────
//
// Source:
//   runtime/vm/constants_arm64.h: constexpr int kStoreBufferWrapperSize = 32;
//   runtime/vm/constants_x64.h:   constexpr int kStoreBufferWrapperSize = 13;
//   runtime/vm/thread.h:          Thread::WriteBarrierWrappersOffsetForRegister
//   runtime/vm/compiler/stub_code_compiler_{arm64,x64}.cc:
//     StubCodeCompiler::GenerateWriteBarrierWrappersStub
//   runtime/vm/compiler/backend/flow_graph_compiler_{arm64,x64}.cc:
//     FlowGraphCompiler::ArchSpecificInitialization
//
// In Full-AOT mode, WriteBarrierWrappers is a single Code object containing one
// fixed-size trampoline per register in kDartAvailableCpuRegs (in ascending
// register-number order). PC-relative write-barrier calls jump directly to
// `WriteBarrierWrappers.EntryPoint() + index * kStoreBufferWrapperSize` rather
// than to the stub's start VA.

const (
	// ARM64StoreBufferWrapperSize is kStoreBufferWrapperSize on ARM64 (8 instructions = 32 bytes).
	ARM64StoreBufferWrapperSize = 32
	// X64StoreBufferWrapperSize is kStoreBufferWrapperSize on x86_64 (13 bytes).
	X64StoreBufferWrapperSize = 13
)

// StoreBufferWrapperSize returns kStoreBufferWrapperSize for an exact supported
// Dart version and architecture. Fails closed on unsupported versions.
func StoreBufferWrapperSize(dartVersion string, isARM64 bool) (uint64, bool) {
	if !isSupportedDartVersion(dartVersion) {
		return 0, false
	}
	if isARM64 {
		return ARM64StoreBufferWrapperSize, true
	}
	return X64StoreBufferWrapperSize, true
}

// WriteBarrierWrapperEntries returns the byte stride and ordered register names
// emitted inside StubCodeCompiler::GenerateWriteBarrierWrappersStub. Entry i
// lives at `WriteBarrierWrappers_VA + uint64(i)*step` and moves `regNames[i]`
// into kWriteBarrierObjectReg before calling WriteBarrier.
func WriteBarrierWrapperEntries(dartVersion string, isARM64 bool) (step uint64, regNames []string, ok bool) {
	step, ok = StoreBufferWrapperSize(dartVersion, isARM64)
	if !ok {
		return 0, nil, false
	}
	regs, ok := DartCallClobberedGPRs(dartVersion, isARM64)
	if !ok || len(regs) == 0 {
		return 0, nil, false
	}
	regNames = make([]string, len(regs))
	for i, r := range regs {
		if isARM64 {
			regNames[i] = ARM64RegName(r)
		} else {
			regNames[i] = X86RegName(r)
		}
		if regNames[i] == "" {
			return 0, nil, false
		}
	}
	return step, regNames, true
}
