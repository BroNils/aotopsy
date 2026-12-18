package naming

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/arch/x86/x86asm"

	arm64dec "aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

// BuildIsolateStubSymbols names the isolate stubs, keyed by the ref of the
// Code that implements each one.
//
// These are the only Codes in an AOT snapshot with no owner at all. The SDK
// sets `code.set_owner(...)` to a Function, a Class (allocation stub) or an
// AbstractType (type-testing stub); an isolate stub gets none, so the owner
// walk and buildTypeNames both come up empty and every one of them
// renders as `sub_<pcOffset>`. Measured on dart-3.9.2-gt-arm64: 85 of 8049
// ranges unnamed, all 85 spelled `_iso_stub_*` by the ELF symbol table, and
// called often enough to be 639 of the 840 `unresolvedCall` tokens in the
// fidelity census.
//
// Up to to_snapshot(kFullAOT) their identity survives in the isolate roots
// section, which writes the ObjectStore's fields in order: zipping the
// committed per-version field table against Result.ObjectStoreRefs recovers
// which stub a Code is. The name given is the SDK's own
// (StubCode::NameOfStub, vmtables.ObjectStoreStubField.Name): `SlowTypeTest`,
// `StackOverflowSharedWithoutFPURegs`, the VM stubs' spelling -- not one
// derived from the field name (`slow_tts_stub` read `SlowTts`, and 22-28 stubs
// per binary disagreed with the symbol table that way). The stubs past
// to_snapshot() are VMStubByCode's.
//
// Returns nil when the version has no verified field table or the roots were
// not read -- an unnamed stub is the honest outcome, a guessed one is not.
func BuildIsolateStubSymbols(result *cluster.Result, dartVersion string) map[int]string {
	fields := vmtables.ObjectStoreStubFields(dartVersion)
	if len(fields) == 0 || len(result.ObjectStoreRefs) == 0 {
		return nil
	}
	// Only a ref that really is a Code may be named: the roots also hold
	// null and non-Code objects, and a mis-indexed table must produce
	// nothing rather than a plausible wrong label.
	isCode := make(map[int]bool, len(result.Codes))
	for i := range result.Codes {
		isCode[result.Codes[i].RefID] = true
	}
	out := make(map[int]string, len(fields))
	for _, f := range fields {
		if f.Index < 0 || f.Index >= len(result.ObjectStoreRefs) {
			continue
		}
		ref := result.ObjectStoreRefs[f.Index]
		if ref <= 0 || !isCode[ref] {
			continue
		}
		// Two Code-typed fields can share one Code (e.g. the with/without
		// FPU-regs pair collapsing on a target with no FPU spill). First
		// name wins, so the output is stable rather than map-order.
		if _, taken := out[ref]; !taken {
			out[ref] = f.Name
		}
	}
	return out
}

// BuildRootStubSymbols names the VM stubs of a snapshot that has no VM
// snapshot to name them from (3.13.0+, F-001), keyed by Code ref.
//
// From 3.13.0 the stubs are roots: Roots::Internal::stub_handles_ holds one
// Code per VM_STUB_CODE_LIST entry, in that order (roots.h), and
// ProgramDeserializationRoots::ReadRoots reads the handle roots straight after
// the raw ones (app_snapshot.cc). The segment starts at
// profile.RootsStubHandleStart of the roots prefix and has one ref per
// vmtables.VMStubNames entry.
//
// All or nothing: every ref of the segment must be a Code, or the prefix is
// not where the profile says and no name is given.
func BuildRootStubSymbols(result *cluster.Result, profile *snapshot.VersionProfile) map[int]string {
	if profile == nil || profile.RootsStubHandleStart <= 0 {
		return nil
	}
	names := vmtables.VMStubNames(profile.DartVersion)
	start, end := profile.RootsStubHandleStart, profile.RootsStubHandleStart+len(names)
	if len(names) == 0 || end > len(result.RootsPrefixRefs) {
		return nil
	}
	isCode := make(map[int]bool, len(result.Codes))
	for i := range result.Codes {
		isCode[result.Codes[i].RefID] = true
	}
	out := make(map[int]string, len(names))
	for i, ref := range result.RootsPrefixRefs[start:end] {
		if !isCode[ref] {
			return nil
		}
		// Stubs that share one Code (identical code, deduplicated): the first
		// name in list order wins, so the output does not depend on map order.
		if _, taken := out[ref]; !taken {
			out[ref] = names[i]
		}
	}
	return out
}

// VMStubByCode names an isolate stub from the VM stub it is a copy of (F-019),
// reporting ok=false unless exactly one name fits.
//
// The ObjectStore fields BuildIsolateStubSymbols zips against stop at
// to_snapshot(kFullAOT) = &slow_tts_stub_ (object_store.h @3.9.2 :610-624):
// the stubs declared after the "Roots for JIT/AOT snapshots are up until
// here" marker -- await_stub ... suspend_sync_star_at_yield_stub (@3.9.2
// :281-294, @3.12.2 :291-304, @2.18.0 :260-264) -- are in the snapshot as
// Codes with no owner but their field is not, and they stayed
// `sub_<pcOffset>`. OBJECT_STORE_STUB_CODE_LIST generates each with the
// StubCodeCompiler routine of the VM stub of that name (`DO(await_stub,
// Await)`, @3.9.2 :385-398), so their instructions are the
// VM stub's, except where the stub loads an object from the pool: the VM and
// the isolate have different pools, so that load's displacement differs
// (InitAsync's ArgumentsDescriptor, GenerateInitSuspendableFunctionStub,
// stub_code_compiler.cc @3.8.1 :2170-2188).
//
// Code therefore matches a VM stub when it has the same length and the same
// bytes, except instructions that are a direct object-pool load in both (the
// same instruction to the same register, at another pool slot). A stub whose
// code matches two different VM stubs is left unnamed. 3.13.0 has no VM
// snapshot -- those stubs are VM stubs there, named from the roots
// (BuildRootStubSymbols) -- so nothing is matched.
func VMStubByCode(code []byte, vm []VMStub, arm64 bool) (string, bool) {
	name := ""
	for _, s := range vm {
		if len(s.Code) == 0 || len(s.Code) != len(code) || !sameCodeButPoolSlots(s.Code, code, arm64) {
			continue
		}
		if name != "" && name != s.Name {
			return "", false
		}
		name = s.Name
	}
	return name, name != ""
}

// sameCodeButPoolSlots reports whether a and b (equal lengths) are the same
// instructions up to the slot of their direct object-pool loads: ARM64
// `ldr Xt, [PP, #imm]` (LDR64 unsigned offset, Rn = PP), x86_64
// `mov r, [PP+disp]`, each with the same destination register in both.
func sameCodeButPoolSlots(a, b []byte, arm64 bool) bool {
	if arm64 {
		if len(a)%4 != 0 {
			return false
		}
		for i := 0; i < len(a); i += 4 {
			wa, wb := binary.LittleEndian.Uint32(a[i:]), binary.LittleEndian.Uint32(b[i:])
			if wa == wb {
				continue
			}
			ba, _, okA := arm64dec.LDR64UnsignedOffset(wa)
			bb, _, okB := arm64dec.LDR64UnsignedOffset(wb)
			if !okA || !okB || ba != sdk.ARM64PP || bb != sdk.ARM64PP || wa&0x1F != wb&0x1F {
				return false
			}
		}
		return true
	}
	ia, ib := decodeX86(a), decodeX86(b)
	if ia == nil || ib == nil || len(ia) != len(ib) {
		return false
	}
	off := 0
	for i := range ia {
		da, db := ia[i], ib[i]
		if da.Len != db.Len {
			return false
		}
		if !bytes.Equal(a[off:off+da.Len], b[off:off+db.Len]) && !x86PoolLoadPair(da, db) {
			return false
		}
		off += da.Len
	}
	return true
}

// decodeX86 decodes code completely, or returns nil.
func decodeX86(code []byte) []x86.Decoded {
	var out []x86.Decoded
	n := 0
	x86.Walk(code, 0, func(d x86.Decoded) bool {
		if d.Bad {
			out = nil
			return false
		}
		out = append(out, d)
		n += d.Len
		return true
	})
	if n != len(code) {
		return nil
	}
	return out
}

// x86PoolLoadPair reports two `mov r, [PP+disp]` loads into the same register.
func x86PoolLoadPair(a, b x86.Decoded) bool {
	if a.Inst.Op != x86asm.MOV || b.Inst.Op != x86asm.MOV || len(a.Inst.Args) < 2 || len(b.Inst.Args) < 2 {
		return false
	}
	ra, okA := a.Inst.Args[0].(x86asm.Reg)
	rb, okB := b.Inst.Args[0].(x86asm.Reg)
	ma, okMA := a.Inst.Args[1].(x86asm.Mem)
	mb, okMB := b.Inst.Args[1].(x86asm.Mem)
	if !okA || !okB || !okMA || !okMB || ra != rb {
		return false
	}
	_, pa := x86.StaticBaseDisp(ma, sdk.X86PP)
	_, pb := x86.StaticBaseDisp(mb, sdk.X86PP)
	return pa && pb
}
