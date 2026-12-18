package typetrack

import "aotopsy/internal/sdk"

// closureFunctionOffset is the byte offset of UntaggedClosure.function
// from a TAGGED Closure pointer, delegated to sdk.ClosureObjectLayout.
func closureFunctionOffset(ctx *TypeContext) int {
	if ctx != nil && ctx.DartVersion != "" {
		if l, ok := sdk.ClosureObjectLayout(ctx.DartVersion, ctx.CompressedPointers); ok {
			return int(l.FunctionOff) - sdk.HeapObjectTag
		}
		return -1
	}
	// Synthetic unit-test fallback when DartVersion is unset.
	wordSize := 8
	if ctx != nil && ctx.WordSize > 0 {
		wordSize = int(ctx.WordSize)
	}
	return 8 + 3*wordSize - sdk.HeapObjectTag
}

// closureEntryPointOffset is the byte offset of
// ONLY_IN_PRECOMPILED(entry_point_) from a tagged Closure pointer,
// delegated to sdk.ClosureObjectLayout.
func closureEntryPointOffset(ctx *TypeContext) int {
	if ctx != nil && ctx.DartVersion != "" {
		if l, ok := sdk.ClosureObjectLayout(ctx.DartVersion, ctx.CompressedPointers); ok && l.EntryPointOff >= 0 {
			return int(l.EntryPointOff) - sdk.HeapObjectTag
		}
		return -1
	}
	wordSize := 8
	if ctx != nil && ctx.WordSize > 0 {
		wordSize = int(ctx.WordSize)
	}
	return 8 + 6*wordSize - sdk.HeapObjectTag
}

// ResolveClosureField types the destination of a field load whose base
// register holds a Closure, given the load's byte offset from the tagged
// pointer. It reports false when base is not a closure or the offset is
// not one of the two fields worth following.
//
// This was copy-pasted across three ARM64 load handlers (LDUR, LDUR32,
// LDR64-unsigned) and absent from the x86_64 transfer function entirely,
// so tear-off receivers resolved on ARM64 and went Top on x86_64 even
// though the x86 pool resolver already preserved the pool index the
// lookup needs. One implementation, called from both architectures.
func ResolveClosureField(ctx *TypeContext, base TypeLattice, byteOff int) (TypeLattice, bool) {
	if ctx == nil || base.Kind != LatticeKnownStub || byteOff < 0 {
		return Top(), false
	}
	sn := base.StubName
	if sn != "Closure" && sn != "ClosureEntry" {
		return Top(), false
	}
	if fnOff := closureFunctionOffset(ctx); fnOff >= 0 && byteOff == fnOff {
		// The field contains a Function OBJECT. Its owner may be a Class, but
		// that does not make the Function object an instance of the owner class.
		// We do not currently carry an exact Function-object CID here, so fail
		// closed instead of fabricating the receiver/declaring class.
		return Top(), true
	}
	if epOff := closureEntryPointOffset(ctx); epOff >= 0 && byteOff == epOff {
		// entry_point_ is the cached code address, not a Function. It is
		// what a closure call actually branches to, so carry it as a
		// stub name handleBLR can resolve -- rather than mistyping the
		// register as the closure's owner class, which is what matching
		// offset 31 unconditionally used to do.
		return KnownStub("ClosureEntry", base.StubOff), true
	}
	return Top(), false
}
