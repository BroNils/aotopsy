package facts

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"
	"aotopsy/internal/vmtables"
)

// Stub is one piece of VM-generated code. Name is the SDK's own spelling: the
// StubCode name of a VM stub, "new C" for the allocation stub of class C, and
// "assert type is T" for a type-testing stub (SDK @3.13.0
// runtime/vm/image_snapshot.cc:1259-1290). Name is "" for a type-testing stub
// whose type is a generic class, a function, a record or a type parameter;
// TypeRef still says which type it is.
type Stub struct {
	Name    string
	Class   int32 // allocation stubs, else -1
	TypeRef int   // type-testing stubs: the snapshot reference of the type, else -1
}

// StubAt is the stub that va lies in.
func (i *Image) StubAt(va uint64) (Stub, bool) {
	f, ok := i.Func(va)
	if !ok {
		return Stub{}, false
	}
	s, ok := i.stubs[f.VA]
	return s, ok
}

// stubVA is the payload of a VM stub, 0 when it has no known address. Below
// 3.13 the VM snapshot and the isolate can both have the stub; generated code
// that goes through the Thread or a reset pool entry uses the VM's, which lies
// in the VM snapshot's image.
func (i *Image) stubVA(name string) uint64 {
	if name == "" {
		return 0
	}
	if va, ok := i.vmStubs[name]; ok {
		return va
	}
	for _, f := range i.funcs {
		if s, ok := i.stubs[f.VA]; ok && s.Name == name {
			return f.VA
		}
	}
	return 0
}

// nameStubs fills img.stubs. vmNames are the names of the VM snapshot's Codes in
// image order, nil from 3.13 on, where the stubs are roots of the one snapshot.
func (l *loader) nameStubs(vmNames []string) {
	img := l.img
	name := func(ref int, name string) {
		va, isCode := l.codeVA[ref]
		if !isCode {
			return // null, or a root that is no stub
		}
		if _, taken := img.stubs[va]; !taken { // stubs with equal code: the first in SDK order
			img.stubs[va] = Stub{Name: name, Class: -1, TypeRef: -1}
		}
	}

	if vm := l.results[0]; vm != l.iso && len(vm.Codes) == len(vmNames) {
		for n, c := range vm.Codes {
			name(c.RefID, vmNames[n])
			img.vmStubs[vmNames[n]] = l.codeVA[c.RefID]
		}
	}
	// Roots::stub_handles_, one Code per entry of VM_STUB_CODE_LIST (SDK @3.13.0
	// runtime/vm/roots.h:209-214, 253). A reference that is no Code means the segment is not
	// where the profile says.
	if start := l.profile.RootsStubHandleStart; start > 0 {
		names := vmtables.VMStubNames(l.profile.DartVersion)
		if end := start + len(names); end <= len(l.iso.RootsPrefixRefs) {
			refs := l.iso.RootsPrefixRefs[start:end]
			if !slices.ContainsFunc(refs, func(ref int) bool { _, ok := l.codeVA[ref]; return !ok }) {
				for n, ref := range refs {
					name(ref, names[n])
				}
			}
		}
	}
	for _, f := range vmtables.ObjectStoreStubFields(l.profile.DartVersion) {
		if f.Index < len(l.iso.ObjectStoreRefs) {
			name(l.iso.ObjectStoreRefs[f.Index], f.Name)
		}
	}

	types := map[int]cluster.TypeInfo{}
	for _, r := range l.results {
		for _, t := range r.Types {
			types[t.RefID] = t
		}
	}
	// Code::owner is the class of an allocation stub, the type of a testing stub
	// and null for a regular stub (SDK @3.13.0 runtime/vm/raw_object.h:2049-2052,
	// runtime/vm/type_testing_stubs.cc:302). A regular stub that no root has named
	// so far is one of the isolate's.
	for _, c := range l.iso.Codes {
		va, ok := l.codeVA[c.RefID]
		if !ok {
			continue
		}
		s := Stub{Class: -1, TypeRef: -1}
		switch l.cids[c.OwnerRef] {
		case 0:
			if c.OwnerRef != cluster.RefNull {
				continue // discarded
			}
			f, _ := img.Func(va)
			if s.Name = img.vmStubByCode(f.Code); s.Name == "" {
				continue
			}
		case l.ct.Class:
			s.Name, s.Class = "new "+l.className(c.OwnerRef), l.classByRef[c.OwnerRef]
		case l.ct.Type, l.ct.FunctionType, l.ct.RecordType, l.ct.TypeParameter:
			s.Name, s.TypeRef = l.typeTestName(types[c.OwnerRef]), c.OwnerRef
			img.typeTests[c.OwnerRef] = va
		default:
			continue
		}
		if _, taken := img.stubs[va]; !taken { // types with equal testing code: the first
			img.stubs[va] = s
		}
	}
}

// vmStubByCode names a stub of the isolate by the VM stub with the same code, ""
// when there is none or when several fit.
//
// The precompiler does not copy the VM's stubs. It runs the generator of each
// again, with the isolate's object pool instead of the VM's (SDK @3.12.2
// runtime/vm/compiler/aot/precompiler.cc:522-531, runtime/vm/stub_code.h:121-129).
// So the instructions are the same, except that an object may lie in another pool
// slot: InitAsync loads an arguments descriptor (SDK @2.18.0
// runtime/vm/compiler/stub_code_compiler.cc:1631-1633). These stubs call through
// the Thread and have no relative calls to relocate. The roots name the isolate's
// stubs only up to slow_tts_stub (SDK @2.18.0 runtime/vm/object_store.h:575-582,
// @3.12.2 runtime/vm/object_store.h:622-629).
func (i *Image) vmStubByCode(code []byte) string {
	same := samePoolLoadsARM64
	if i.Arch == binfmt.ArchX86_64 {
		same = samePoolLoadsX64
	}
	found := ""
	for name, va := range i.vmStubs {
		if f, _ := i.Func(va); len(f.Code) != len(code) || !same(f.Code, code) {
			continue
		}
		if found != "" {
			return ""
		}
		found = name
	}
	return found
}

// samePoolLoadsARM64 reports whether a and b, of equal length, differ at most in
// the slot of LDR Xt, [PP, #slot].
func samePoolLoadsARM64(a, b []byte) bool {
	const slot = 0xfff << 10 // imm12
	for ; len(a) >= 4; a, b = a[4:], b[4:] {
		x, y := binary.LittleEndian.Uint32(a), binary.LittleEndian.Uint32(b)
		base, _, isLoad := arm64.LDR64UnsignedOffset(x)
		if x != y && !(isLoad && base == sdk.ARM64PP && x&^slot == y&^slot) {
			return false
		}
	}
	return bytes.Equal(a, b)
}

// samePoolLoadsX64 is the same for MOV r64, [PP+slot]: REX.W and REX.B, opcode 8B,
// a ModRM byte with base R15 (PP) and a displacement, which is the rest.
func samePoolLoadsX64(a, b []byte) bool {
	same := true
	x86.Walk(a, 0, func(d x86.Decoded) bool {
		x, y := a[d.VA:][:d.Len], b[d.VA:][:d.Len]
		const head = 3
		isLoad := d.Len > head && x[0]&^0b100 == 0x49 && x[1] == 0x8B && x[2]>>6 != 0b11 && x[2]&0b111 == sdk.X86PP&0b111
		same = bytes.Equal(x, y) || isLoad && bytes.Equal(x[:head], y[:head])
		return same
	})
	return same
}

// typeTestName spells the testing stub of a type that is a class without type
// parameters, "" for any other type.
func (l *loader) typeTestName(t cluster.TypeInfo) string {
	class, ok := l.img.classes[t.ClassID]
	if !ok || t.RefID == 0 || t.ArgumentsRef != cluster.RefNull || l.generic[t.ClassID] {
		return ""
	}
	switch t.Nullability {
	case cluster.TypeNullabilityNonNullable:
		return typeTest + class.Name
	case cluster.TypeNullabilityNullable:
		return typeTest + class.Name + "?"
	}
	return ""
}

const (
	typeTest = "assert type is "
	// AnyTypeTest is the name that a stub gets which tests a type that nobody can spell.
	AnyTypeTest = typeTest + "?"
)

// TypeTested is the type that the stub of that name tests: a class, with a "?" behind it if
// null passes, or only "?" for AnyTypeTest. ok is false for any other stub.
func TypeTested(stub string) (name string, ok bool) { return strings.CutPrefix(stub, typeTest) }
