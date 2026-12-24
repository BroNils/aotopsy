package facts

import (
	"slices"

	"aotopsy/internal/cluster"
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

// StubAt is the stub that va lies in. The isolate's own copies of the suspend
// stubs in 2.18 to 3.12 have no name in the snapshot, and so no entry here.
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
	// Code::owner is the class of an allocation stub and the type of a testing
	// stub (SDK @3.13.0 runtime/vm/raw_object.h:2049-2052,
	// runtime/vm/type_testing_stubs.cc:302).
	for _, c := range l.iso.Codes {
		va, ok := l.codeVA[c.RefID]
		if !ok {
			continue
		}
		s := Stub{Class: -1, TypeRef: -1}
		switch l.cids[c.OwnerRef] {
		case 0: // no owner, or one in the VM snapshot's base objects
			continue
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

// typeTestName spells the testing stub of a type that is a class without type
// parameters, "" for any other type.
func (l *loader) typeTestName(t cluster.TypeInfo) string {
	class, ok := l.img.classes[t.ClassID]
	if !ok || t.RefID == 0 || t.ArgumentsRef != cluster.RefNull || l.generic[t.ClassID] {
		return ""
	}
	switch t.Nullability {
	case cluster.TypeNullabilityNonNullable:
		return "assert type is " + class.Name
	case cluster.TypeNullabilityNullable:
		return "assert type is " + class.Name + "?"
	}
	return ""
}
