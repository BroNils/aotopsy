package decompiler

import (
	"encoding/binary"
	"testing"

	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

// Helpers for regression tests that start from real machine code: the words are
// decoded by the project's own disassemblers and lifted by the real builders, so
// a test pins the behaviour end to end rather than an IR shape typed by hand.

// a64 decodes little-endian ARM64 instruction words placed from base.
func a64(t *testing.T, base uint64, words ...uint32) []disasm.Inst {
	t.Helper()
	code := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(code[4*i:], w)
	}
	insts := disasm.Disassemble(code, disasm.Options{BaseAddr: base})
	if len(insts) != len(words) {
		t.Fatalf("decoded %d of %d ARM64 words", len(insts), len(words))
	}
	return insts
}

// binaryFacts are what the analysis layer knows about the binary a function
// comes from: symbol names by address, class names by class id, the Functions
// direct calls enter.
type binaryFacts struct {
	symbols map[uint64]string
	classes map[int]string
	callees map[uint64]CalleeInfo
	// registerCC builds the function itself with the version's register
	// calling convention (its parameters in registers).
	registerCC bool
	// thread names Thread offsets from the version's product tables
	// (compressed pointers), as the analysis layer does.
	thread bool
	// pool is the object pool's display by index.
	pool map[int]string
	// compressed is the snapshot's DART_COMPRESSED_POINTERS (4-byte slots).
	compressed bool
	// returnsPair: call sites prove the function returns an unboxed record.
	returnsPair bool
}

func (b binaryFacts) cc(version string, arm64 bool) sdk.RegisterCallingConvention {
	if !b.registerCC {
		return sdk.RegisterCallingConvention{}
	}
	cc, _ := sdk.DartRegisterCallingConvention(version, arm64)
	return cc
}

func (b binaryFacts) emit(fir *FuncIR) string {
	fir.ReturnsPair = b.returnsPair
	var lookup SymbolLookup
	if b.symbols != nil {
		lookup = func(va uint64) (string, bool) { n, ok := b.symbols[va]; return n, ok }
	}
	if b.classes != nil {
		fir.ClassNameForCID = func(cid int) string { return b.classes[cid] }
	}
	if b.callees != nil {
		fir.CalleeAt = func(va uint64) (CalleeInfo, bool) { ci, ok := b.callees[va]; return ci, ok }
	}
	if b.thread {
		arch := vmtables.ArchitectureX64
		if fir.LinkReg != "" {
			arch = vmtables.ArchitectureARM64
		}
		target := vmtables.TargetProfile{DartVersion: fir.DartVersion, Architecture: arch, CompressedPointers: true, BuildMode: snapshot.BuildProduct}
		fir.ThreadStubOffsets = vmtables.ThreadStubOffsets(target)
		fir.ThreadFieldNames = map[int64]string{}
		for off, name := range vmtables.THRFields(target) {
			fir.ThreadFieldNames[int64(off)] = name
		}
	}
	var pool PoolLookup
	if b.pool != nil {
		pool = func(i int) (string, bool) { v, ok := b.pool[i]; return v, ok }
	}
	return EmitPseudocode(fir, lookup, pool).Source
}

// emitA64 lifts and emits ARM64 words as a function at base.
func emitA64(t *testing.T, version string, base uint64, words ...uint32) string {
	t.Helper()
	return emitA64With(t, version, base, binaryFacts{}, words...)
}

// emitA64Sym is emitA64 with call targets named by symbols.
func emitA64Sym(t *testing.T, version string, base uint64, symbols map[uint64]string, words ...uint32) string {
	t.Helper()
	return emitA64With(t, version, base, binaryFacts{symbols: symbols}, words...)
}

// emitA64With is emitA64 with what the binary says about its symbols/classes.
func emitA64With(t *testing.T, version string, base uint64, facts binaryFacts, words ...uint32) string {
	t.Helper()
	return facts.emit(BuildARM64IR("f", version, facts.compressed, a64(t, base, words...), facts.cc(version, true)))
}

// emitX64 lifts and emits x86_64 bytes as a function at base.
func emitX64(t *testing.T, version string, base uint64, code []byte) string {
	t.Helper()
	return emitX64With(t, version, base, binaryFacts{}, code)
}

// emitX64With is emitX64 with what the binary says about its symbols/classes.
func emitX64With(t *testing.T, version string, base uint64, facts binaryFacts, code []byte) string {
	t.Helper()
	insts, err := DecodeX86Range(code, base)
	if err != nil {
		t.Fatal(err)
	}
	return facts.emit(BuildX86IR("f", version, facts.compressed, insts, facts.cc(version, false)))
}
