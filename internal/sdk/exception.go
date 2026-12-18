package sdk

// ExceptionObjectReg returns the canonical register holding the thrown
// exception object on entry to a CatchBlockEntryInstr (kExceptionObjectReg in
// runtime/vm/constants_arm64.h and constants_x64.h).
//
// Verified across Dart 2.10.0..3.13.0 by TestExceptionRegsMatchSDK:
//   - ARM64: R0 ("x0")
//   - x86_64: RAX ("rax")
func ExceptionObjectReg(arm64 bool) string {
	if arm64 {
		return ARM64RegName(0)
	}
	return X86RegName(0)
}

// StackTraceObjectReg returns the canonical register holding the stack-trace
// object on entry to a CatchBlockEntryInstr (kStackTraceObjectReg in
// runtime/vm/constants_arm64.h and constants_x64.h).
//
// Verified across Dart 2.10.0..3.13.0 by TestExceptionRegsMatchSDK:
//   - ARM64: R1 ("x1")
//   - x86_64: RDX ("rdx")
func StackTraceObjectReg(arm64 bool) string {
	if arm64 {
		return ARM64RegName(1)
	}
	return X86RegName(2)
}
