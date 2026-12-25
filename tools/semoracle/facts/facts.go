// Package facts is what the execution oracle knows about a Dart AOT snapshot:
// functions and their entries, stubs, the object pool, classes, static fields and
// the dispatch table. It reads them through the format layer (elfx, snapshot,
// cluster, vmtables, sdk) and never through the naming and inference of the
// decompiler under test (tools/semoracle/RULES.md R16).
//
// It also fixes the one address map the machine side, the replay and the judge
// share, on top of the heap window of package mem:
//
//	Null()        null, then both bools at the distances the VM fixes
//	null + 64     objects of the pool whose bytes the snapshot gives: strings,
//	              arrays, typed data, doubles, Mints
//	+ 128 MiB     its other objects: a header, and the code addresses that
//	              generated code reads from Code objects and types
//	FreshBase     64 MiB for the objects a run allocates
//	ThrBase()     the Thread, StaticBase() the static field table, PoolBase()
//	              the ObjectPool: full-width addresses above the heap window
//
// The code of the binary keeps its own addresses, which end far below the heap
// window.
//
// PoolBase and ThrBase are untagged. ARM64 code holds the pool pointer untagged,
// x86-64 code holds it tagged, one higher (SDK @3.13.0
// runtime/vm/compiler/assembler/assembler_x64.cc:1420-1425, assembler_arm64.cc:509-517).
//
// Not known: the text of a string with a surrogate pair or a U+FFFD.
// internal/cluster decodes every UTF-16 code unit by itself and keeps U+FFFD for a
// surrogate, not the unit. Such a string has IsStr false, and in memory only its
// class is right; its length and contents are seeded.
package facts

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/elfx"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
	"aotopsy/tools/semoracle/mem"
)

// Func is one piece of code in the instructions image, a Dart function or a stub.
type Func struct {
	VA    uint64 // payload start
	Size  int    // up to the next payload, so x86-64 sizes include padding
	Entry uint64 // offset of the normal entry from VA
	// Offset is the distance of VA from the start of the snapshot's instructions, where
	// the symbol _kDartIsolateSnapshotInstructions is, _kDartVmSnapshotInstructions for a
	// stub of the VM snapshot, and _kDartSnapshotText from 3.13 on (SDK @2.10.0
	// runtime/include/dart_api.h:3710-3713, @3.13.0 :4036). It need not lie on a page.
	Offset uint64
	// Name is Class.member, with the enclosing function in front of a closure and
	// "new " in front of a constructor. It keeps "get:", "set:", "init:" and
	// "dyn:". It is "" for a stub, and when functions of different names share the
	// code.
	Name        string
	Code        []byte
	HasHandlers bool // exception handlers
	// Shared says that several functions have this code, so that a call of it does not say
	// which one is meant, nor what arguments that one takes.
	Shared bool
	// Receiver is the class of the first argument: the one that declares an instance member
	// or a generative constructor, whose subclasses it can be of too, or that of a closure.
	// It is 0 for a function without such an argument, and when nobody knows.
	Receiver int32
}

var nameSuffix = regexp.MustCompile(`_([0-9a-f]{2,8})(?:_[0-9a-f]{32})?$`)

// SplitName takes a printed name apart. The printer puts the Offset of a function behind a
// name that several have, and in the header of a text a hash behind that. ok is false for a
// name without. A name of the program can end like that too, so one that is known as it
// stands is not to be split.
func SplitName(printed string) (name string, offset uint64, ok bool) {
	at := nameSuffix.FindStringSubmatchIndex(printed)
	if at == nil {
		return printed, 0, false
	}
	offset, err := strconv.ParseUint(printed[at[2]:at[3]], 16, 64)
	return printed[:at[0]], offset, err == nil
}

// PoolSlot is one object pool entry as the VM leaves it after loading: an entry
// that the loader sets to zero is an immediate.
type PoolSlot struct {
	Kind     cluster.PoolEntryKind
	Imm      int64 // an immediate; also the value of a Mint and the bits of a double
	Str      string
	IsStr    bool
	Class    int32 // of the object, -1 for a Smi, a raw word or a class that is not known
	Smi      int64
	IsSmi    bool
	Ref      int    // snapshot reference, 0 when the entry has none
	StubVA   uint64 // payload of a Code, stub or function, 0 when not known
	Data     []byte // typed data payload; a switch's jump table is an Int32Array
	ArgsDesc *ArgsDescriptor
}

// ArgsDescriptor describes the arguments of a call. Count, Size and Positional
// include the receiver and leave out the type argument vector. Size is the number of words
// on the stack, less than Count when some arguments are in registers.
type ArgsDescriptor struct {
	TypeArgs, Count, Size, Positional int
	Names                             []string
}

// Class is one class of the class table. Offsets are bytes from the untagged
// object start.
type Class struct {
	ID        int32
	Name      string
	Super     int32          // -1 when it has none
	Abstract  bool           // so that no object has it
	SizeBytes int            // 0 for a class whose instances vary in size
	TypeArgs  int            // offset of the type argument vector, 0 for a class without one
	Fields    map[int]string // only Field objects that survived the precompiler
	Unboxed   map[int]bool   // start of every 8-byte raw slot
}

// Image is an opened snapshot. It does not change after Open or Synthetic.
type Image struct {
	Version    string
	Arch       binfmt.Arch
	Compressed bool
	WordSize   int

	ct        *snapshot.CIDTable
	payload   int64 // see TypedDataPayload
	file      *elfx.File
	funcs     []Func // by address
	stubs     map[uint64]Stub
	pool      []PoolSlot
	classes   map[int32]Class
	hierarchy *cluster.ClassHierarchy
	statics   map[int]string
	symtab    map[uint64]string
	dispatch  []dispatchSlot
	rows      dispatchRows
	idle      map[int32]bool    // classes that the program never allocates
	vmStubs   map[string]uint64 // stubs of the VM snapshot's own image
	typeTests map[int]uint64    // type reference to its testing stub

	words   []uint64 // what the pool holds
	objects map[uint64]PoolSlot
	known   []byte // from mem.HeapBase on
	opaque  []opaqueObject
	poolImg []byte
	thr     map[int]uint64

	derived sync.Map // see Derived; a sync.OnceValue by key
}

// Derived is what another package has worked out of the image, by a key of its own. The
// first call makes it. It is kept as long as the image is.
func (i *Image) Derived(key any, make func() any) any {
	once, _ := i.derived.LoadOrStore(key, sync.OnceValue(make))
	return once.(func() any)()
}

// Open reads the snapshot in the ELF file at path.
func Open(path string) (*Image, error) {
	f, err := elfx.Open(path)
	if err != nil {
		return nil, fmt.Errorf("facts: open %s: %w", path, err)
	}
	img, err := load(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("facts: %s: %w", path, err)
	}
	return img, nil
}

// Synthetic is an image made of the given facts, for tests. An object that
// appears in several pool slots needs the same Ref in each.
func Synthetic(version string, arch binfmt.Arch, compressed bool, funcs []Func, classes []Class, pool []PoolSlot) *Image {
	profile := snapshot.ProfileForVersion(version)
	if profile == nil {
		panic(fmt.Sprintf("facts: no snapshot profile for Dart %q", version))
	}
	p := *profile
	p.CompressedPointers, p.BuildMode = compressed, snapshot.BuildProduct
	img := newImage(&p, arch)
	img.funcs = slices.Clone(funcs)
	slices.SortFunc(img.funcs, func(a, b Func) int { return cmp.Compare(a.VA, b.VA) })
	img.hierarchy = &cluster.ClassHierarchy{Parents: map[int][]int{}}
	for _, c := range classes {
		img.classes[c.ID] = c
		if c.Super >= 0 {
			img.hierarchy.Parents[int(c.ID)] = []int{int(c.Super)}
		}
	}
	img.pool = slices.Clone(pool)
	l := newLayout(img, &p)
	for _, s := range img.pool {
		img.words = append(img.words, l.poolWord(s, len(img.words), func() uint64 { return l.object(s) }))
	}
	if err := l.finish(); err != nil {
		panic(err)
	}
	return img
}

func newImage(p *snapshot.VersionProfile, arch binfmt.Arch) *Image {
	indexed, _ := sdk.IndexedObjectLayout(p.DartVersion, p.CompressedPointers)
	return &Image{
		Version: p.DartVersion, Arch: arch, Compressed: p.CompressedPointers, WordSize: arch.WordSize(),
		ct: p.CIDs, payload: indexed.TypedDataPayloadOff,
		stubs: map[uint64]Stub{}, classes: map[int32]Class{}, statics: map[int]string{},
		objects: map[uint64]PoolSlot{}, vmStubs: map[string]uint64{}, typeTests: map[int]uint64{},
		idle: map[int32]bool{},
	}
}

// Close releases the file.
func (i *Image) Close() error {
	if i.file == nil {
		return nil
	}
	return i.file.Close()
}

// Func is the code that va lies in (R20).
func (i *Image) Func(va uint64) (Func, bool) {
	n, exact := slices.BinarySearchFunc(i.funcs, va, func(f Func, va uint64) int { return cmp.Compare(f.VA, va) })
	if !exact {
		n--
	}
	if n < 0 || va-i.funcs[n].VA >= uint64(i.funcs[n].Size) {
		return Func{}, false
	}
	return i.funcs[n], true
}

// Funcs is all code by address, stubs included.
func (i *Image) Funcs() []Func { return i.funcs }

// Pool is entry idx of the object pool.
func (i *Image) Pool(idx int) (PoolSlot, bool) {
	if idx < 0 || idx >= len(i.pool) {
		return PoolSlot{}, false
	}
	return i.pool[idx], true
}

// PoolOffset is the byte offset of entry idx from the untagged pool pointer.
func (i *Image) PoolOffset(idx int) int {
	return sdk.PoolElementsStartOffset + idx*sdk.PoolElementSize
}

// Class is the class with that id.
func (i *Image) Class(id int32) (Class, bool) {
	c, ok := i.classes[id]
	return c, ok
}

// IsSubclass reports whether id extends or implements of, or is of.
func (i *Image) IsSubclass(id, of int32) bool {
	return i.hierarchy.IsSubclassOrImplementor(int(id), int(of))
}

// Subclasses are the ids of the classes that extend or implement of, and its own, in order.
func (i *Image) Subclasses(of int32) []int32 {
	var out []int32
	for id := range i.classes {
		if i.IsSubclass(id, of) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// StaticName names the static field in a slot of the isolate's static field
// table: Class.field, or the bare name of a top-level variable. Fields shared
// between isolates have a table of their own and are not covered.
func (i *Image) StaticName(fieldTableIndex int) (string, bool) {
	name, ok := i.statics[fieldTableIndex]
	return name, ok
}

// StaticNamed is the inverse of StaticName: every slot with that name, in order.
func (i *Image) StaticNamed(name string) []int {
	var out []int
	for slot, n := range i.statics {
		if n == name {
			out = append(out, slot)
		}
	}
	slices.Sort(out)
	return out
}

// ClassesNamed are the ids of the classes with that name, in order. Libraries can
// have classes of one name.
func (i *Image) ClassesNamed(name string) []int32 {
	var out []int32
	for id, c := range i.classes {
		if c.Name == name {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// Symtab maps addresses to the function symbols of the file, nil when stripped.
func (i *Image) Symtab() map[uint64]string { return i.symtab }

// Loading.

// loader holds the parsed snapshot while the facts are taken out of it. The VM
// snapshot's objects are the isolate snapshot's base objects under the same
// reference numbers, so both share one set of maps.
type loader struct {
	img     *Image
	profile *snapshot.VersionProfile
	ct      *snapshot.CIDTable
	results []*cluster.Result // VM (before 3.13), isolate
	iso     *cluster.Result
	table   *cluster.InstructionsTable // of the isolate, nil before 2.16
	base    []string                   // names of the first base objects

	cids        map[int]int
	strings     map[int]cluster.ParsedString
	named       map[int]*cluster.NamedObject
	arrays      map[int]cluster.ArrayInfo
	ints        map[int]int64
	doubles     map[int]float64
	typed       map[int]cluster.TypedDataPayload
	codes       map[int]cluster.CodeEntry
	classByRef  map[int]int32
	generic     map[int32]bool // classes with type parameters
	closureData map[int]cluster.ClosureDataInfo
	descriptors *cluster.ArgsDescriptorDecoder

	codeVA map[int]uint64               // Code reference to payload
	codeAt map[uint64]cluster.CodeEntry // payload to one of its Codes
	slotVA []uint64                     // slot of the isolate's instructions table to payload
	owners map[uint64][]*cluster.NamedObject
}

func load(f *elfx.File) (*Image, error) {
	strict := dartfmt.Options{Mode: dartfmt.ModeStrict}
	if a := f.Arch(); a != binfmt.ArchARM64 && a != binfmt.ArchX86_64 {
		return nil, fmt.Errorf("no facts for %s", a)
	}
	info, err := snapshot.Extract(f, strict)
	if err != nil {
		return nil, err
	}
	if !snapshot.IsExactSupportedProfile(info.Version) {
		return nil, fmt.Errorf("no verified profile for snapshot hash %s", info.SnapshotHash())
	}
	l := &loader{
		img: newImage(info.Version, f.Arch()), profile: info.Version, ct: info.Version.CIDs,
		base: snapshot.BaseObjectNames(info.Version.DartVersion),
		cids: map[int]int{}, strings: map[int]cluster.ParsedString{}, named: map[int]*cluster.NamedObject{},
		arrays: map[int]cluster.ArrayInfo{}, ints: map[int]int64{}, doubles: map[int]float64{},
		typed: map[int]cluster.TypedDataPayload{}, codes: map[int]cluster.CodeEntry{},
		classByRef: map[int]int32{}, generic: map[int32]bool{}, closureData: map[int]cluster.ClosureDataInfo{},
		codeVA: map[int]uint64{}, codeAt: map[uint64]cluster.CodeEntry{}, owners: map[uint64][]*cluster.NamedObject{},
	}
	l.img.file = f
	if l.img.symtab, err = f.FuncSymbols(); err != nil {
		return nil, err
	}

	var vmStubs []string
	if !info.UnifiedSnapshot {
		vm, err := l.parse(info.VmData.Data, info.VmHeader, true)
		if err != nil {
			return nil, fmt.Errorf("VM snapshot: %w", err)
		}
		if _, err := l.addCode(info.VmData.Data, info.VmHeader, info.VmInstructions, vm); err != nil {
			return nil, fmt.Errorf("VM code: %w", err)
		}
		vmStubs = vmtables.VMStubNamesInImageOrder(info.Version.DartVersion)
	}
	data := info.IsolateData.Data
	if l.iso, err = l.parse(data, info.IsolateHeader, false); err != nil {
		return nil, fmt.Errorf("isolate snapshot: %w", err)
	}
	if !info.UnifiedSnapshot && l.iso.Header.NumBaseObjects != l.results[0].Header.NumObjects {
		return nil, fmt.Errorf("the isolate has %d base objects, the VM snapshot %d objects",
			l.iso.Header.NumBaseObjects, l.results[0].Header.NumObjects)
	}
	if err := cluster.ReadObjectStoreRefs(data, l.iso, l.profile); err != nil {
		return nil, err
	}
	if l.table, err = l.addCode(data, info.IsolateHeader, info.IsolateInstructions, l.iso); err != nil {
		return nil, fmt.Errorf("isolate code: %w", err)
	}

	slices.SortFunc(l.img.funcs, func(a, b Func) int { return cmp.Compare(a.VA, b.VA) })
	if n := len(l.img.funcs); n > 0 {
		if last := l.img.funcs[n-1]; last.VA+uint64(last.Size) > mem.HeapBase {
			return nil, fmt.Errorf("code reaches %#x, into the oracle's heap window", last.VA+uint64(last.Size))
		}
	}
	l.addClasses()
	if err := l.nameFuncs(); err != nil {
		return nil, err
	}
	l.nameStubs(vmStubs)
	if err := l.addDispatchTable(data); err != nil {
		return nil, err
	}
	return l.img, l.addPool()
}

// parse reads one clustered snapshot and indexes its objects.
func (l *loader) parse(data []byte, header *snapshot.Header, isVM bool) (*cluster.Result, error) {
	if header == nil {
		return nil, fmt.Errorf("no header")
	}
	strict := dartfmt.Options{Mode: dartfmt.ModeStrict}
	start, err := snapshot.FindClusterDataStart(data)
	if err != nil {
		return nil, err
	}
	r, err := cluster.ScanClusters(data, start, l.profile, isVM, strict)
	if err != nil {
		return nil, err
	}
	if err := cluster.ReadFill(data, r, l.profile, isVM, header.TotalSize, strict); err != nil {
		return nil, err
	}
	l.results = append(l.results, r)
	for _, c := range r.Clusters {
		for ref := c.StartRef; ref < c.StopRef; ref++ {
			l.cids[ref] = c.CID
		}
	}
	for _, s := range r.Strings {
		l.strings[s.RefID] = s
	}
	for n := range r.Named {
		l.named[r.Named[n].RefID] = &r.Named[n]
	}
	for _, a := range r.Arrays {
		l.arrays[a.RefID] = a
	}
	maps.Copy(l.ints, r.MintValues)
	maps.Copy(l.doubles, r.DoubleValues)
	maps.Copy(l.typed, r.TypedDataByRef)
	for _, c := range r.Codes {
		l.codes[c.RefID] = c
	}
	for _, c := range r.ClosureData {
		l.closureData[c.RefID] = c
	}
	return r, nil
}

// addCode turns the instructions of one snapshot into Funcs. The table is nil
// before 2.16, where the Codes carry their text offsets.
func (l *loader) addCode(data []byte, header *snapshot.Header, text snapshot.Region, r *cluster.Result) (*cluster.InstructionsTable, error) {
	var table *cluster.InstructionsTable
	var ranges []cluster.CodeRange
	if r.Header.InstructionTableDataOffset == 0 && l.profile.CodeTextOffsetDelta {
		ranges = cluster.ResolveCodeRangesFromTextOffset(r.Codes)
	} else {
		var err error
		if table, err = cluster.ParseInstructionsTable(data, &r.Header, l.profile, header); err != nil {
			return nil, err
		}
		codes, err := cluster.ResolveCodeRanges(r.Codes, table)
		if err != nil {
			return nil, err
		}
		ranges = cluster.MergeRanges(cluster.ResolveStubRanges(table), codes)
	}
	code, off, size, err := snapshot.CodeRegion(text.Data, l.profile)
	if err != nil {
		return nil, err
	}
	if off+size > math.MaxUint32 {
		return nil, fmt.Errorf("instructions image of %d bytes", off+size)
	}
	cluster.SetLastRangeSize(ranges, uint32(off+size))
	image := cluster.CodeImage{Code: code, CodeVA: text.VA + off, CodeOff: off}

	handlers := map[int]bool{}
	for _, h := range r.ExceptionHandlers {
		handlers[h.RefID] = len(h.Handlers) > 0
	}
	for _, rg := range ranges {
		body, va, ok := image.SliceExact(rg)
		if !ok {
			return nil, fmt.Errorf("code at %#x with %d bytes lies outside the image", rg.PCOffset, rg.Size)
		}
		// Codes without a Code object were discarded by the precompiler, which
		// keeps those that have handlers or are called dynamically (SDK @3.13.0
		// runtime/vm/compiler/aot/precompiler.cc:2969-2998): no handlers, and no
		// monomorphic entry to skip.
		f := Func{VA: va, Offset: uint64(rg.PCOffset), Size: len(body), Code: body}
		if rg.RefID >= 0 {
			c := l.codes[rg.RefID]
			l.codeVA[rg.RefID], l.codeAt[va] = va, c
			entry, _ := l.entries(c)
			f.Entry = uint64(entry)
			f.HasHandlers = handlers[c.ExceptionHandlersRef]
		}
		// Codes that share deduplicated instructions follow each other.
		if n := len(l.img.funcs); n > 0 && l.img.funcs[n-1].VA == va {
			same := &l.img.funcs[n-1]
			if rg.RefID >= 0 && same.Entry != f.Entry {
				return nil, fmt.Errorf("two entries, %d and %d, for the code at %#x", same.Entry, f.Entry, va)
			}
			same.HasHandlers, same.Shared = same.HasHandlers || f.HasHandlers, true
			continue
		}
		l.img.funcs = append(l.img.funcs, f)
	}
	if table != nil && r == l.iso {
		for _, e := range table.Entries {
			va, ok := image.VAAt(e.PCOffset)
			if !ok {
				return nil, fmt.Errorf("instructions table entry %#x lies outside the image", e.PCOffset)
			}
			l.slotVA = append(l.slotVA, va)
		}
	}
	return table, nil
}

func (l *loader) entries(c cluster.CodeEntry) (entry, unchecked int64) {
	return sdk.CodeEntryOffsets(l.profile.DartVersion, l.img.Arch == binfmt.ArchARM64, c.PayloadInfo)
}

func (l *loader) addClasses() {
	var vm *cluster.Result
	if len(l.results) == 2 {
		vm = l.results[0]
	}
	l.img.hierarchy = cluster.NewClassHierarchy(l.iso, vm)
	superOf := map[int]int32{}
	for _, r := range l.results {
		for _, t := range r.Types {
			superOf[t.RefID] = t.ClassID
		}
	}
	slot := l.img.slotSize()
	for _, r := range l.results {
		for _, c := range r.Classes {
			l.classByRef[c.RefID] = c.ClassID
			l.generic[c.ClassID] = c.TypeParamsRefID != cluster.RefNull
			l.img.idle[c.ClassID] = !c.IsAllocated(l.profile.DartVersion)
			super := int32(-1)
			if id, ok := superOf[c.SuperTypeRefID]; ok {
				super = id
			}
			typeArgs, _ := c.TypeArgsByteOffset(int32(slot))
			l.img.classes[c.ClassID] = Class{
				ID: c.ClassID, Name: l.className(c.RefID), Super: super, Abstract: c.IsAbstract(),
				SizeBytes: int(c.InstanceSize) * slot, TypeArgs: int(typeArgs),
				Fields: map[int]string{}, Unboxed: unboxedSlots(c.UnboxedFieldBitmap, slot),
			}
		}
	}
	for _, r := range l.results {
		for _, f := range r.Fields {
			name := l.str(f.NameRefID)
			if f.IsStatic() {
				if owner := l.className(f.OwnerRefID); owner != "" {
					name = owner + "." + name
				}
				if f.StaticFieldID >= 0 && !f.IsShared(l.profile.DartVersion) {
					l.img.statics[int(f.StaticFieldID)] = name
				}
				continue
			}
			// The offset is serialized as a Smi of slots (SDK @3.13.0
			// runtime/vm/app_snapshot.cc:2116-2121, runtime/vm/object.h:13602-13608).
			if slots, ok := l.ints[int(f.HostOffset)]; ok {
				if c, ok := l.img.classes[l.ownerClass(f.OwnerRefID)]; ok {
					c.Fields[int(slots)*slot] = name
				}
			}
		}
	}
}

// slotSize is kCompressedWordSize, the unit of instance sizes and field offsets
// (SDK @3.13.0 runtime/vm/globals.h:21-31). In 2.13.0 compressed builds still
// had full-width fields.
func (i *Image) slotSize() int {
	if i.Compressed && snapshot.VersionAtLeast(i.Version, "2.14.0") {
		return 4
	}
	return i.WordSize
}

// unboxedSlots are the byte offsets of the 8-byte raw slots. A bit stands for one
// slot of the given size, so with compressed pointers an unboxed value sets two
// in a row (SDK @3.13.0 runtime/vm/object.cc:3598-3625).
func unboxedSlots(bitmap uint64, slot int) map[int]bool {
	out := map[int]bool{}
	for bit := 0; bit < 64; {
		if bitmap>>bit&1 == 0 {
			bit++
			continue
		}
		out[bit*slot] = true
		bit += 8 / slot
	}
	return out
}

// ownerRef skips the PatchClass that can stand between a member and its class.
func (l *loader) ownerRef(ref int) int {
	if o := l.named[ref]; o != nil && o.CID == l.ct.PatchClass {
		return o.OwnerRefID
	}
	return ref
}

func (l *loader) ownerClass(ref int) int32 {
	if id, ok := l.classByRef[l.ownerRef(ref)]; ok {
		return id
	}
	return -1
}

// className is "" for the class that holds a library's top-level members.
func (l *loader) className(ref int) string {
	o := l.named[l.ownerRef(ref)]
	if o == nil || o.CID != l.ct.Class {
		return ""
	}
	if name := l.str(o.NameRefID); name != "::" {
		return name
	}
	return ""
}

var privateKey = regexp.MustCompile(`@\d+`)

// str is a name without the library keys of private identifiers (SDK @3.13.0
// runtime/vm/object.cc:206-242).
func (l *loader) str(ref int) string {
	return privateKey.ReplaceAllString(l.strings[ref].Value, "")
}

// funcName follows FunctionPrintNameHelper (SDK @3.13.0
// runtime/vm/object.cc:11309-11368) with internal instead of user-visible names:
// accessor prefixes stay, a mixin application goes by its own name and not by the
// mixin's, and the classes behind int, double, String and List by theirs. depth is how many
// closures f encloses.
func (l *loader) funcName(f *cluster.NamedObject, depth int) (string, error) {
	name := l.str(f.NameRefID)
	switch {
	case depth > maxNesting:
		return "", fmt.Errorf("more than %d closures in each other", maxNesting)
	case name == "":
		return "", nil
	case f.FuncKind == cluster.FunctionKindClosure:
		parent := l.named[l.closureData[f.DataRefID].ParentFunctionRef]
		if parent == nil {
			return "", nil
		}
		enclosing, err := l.funcName(parent, depth+1)
		if err != nil || enclosing == "" {
			return "", err
		}
		return enclosing + "." + name, nil
	case f.IsConstructor():
		return "new " + strings.TrimSuffix(name, "."), nil // the unnamed one is "C."
	}
	if class := l.className(f.OwnerRefID); class != "" {
		return class + "." + name, nil
	}
	return name, nil
}

// maxNesting bounds what the objects of a snapshot can hold of their own sort: closures in
// closures, and arrays in arrays. A damaged file can have a cycle, or a chain that no stack
// has room for.
const maxNesting = 1000

// nameFuncs names code from the Functions that point at it and from the owner of
// its Code. Functions with equal code share one payload, and a payload whose
// functions do not agree on a name gets none.
func (l *loader) nameFuncs() error {
	add := func(va uint64, f *cluster.NamedObject) {
		if !slices.Contains(l.owners[va], f) {
			l.owners[va] = append(l.owners[va], f)
		}
	}
	for n := range l.iso.Named {
		f := &l.iso.Named[n]
		if f.CID != l.ct.Function || f.CodeIndex <= 0 {
			continue
		}
		if l.table == nil { // a Code reference until 2.15, then a table slot counted from 1
			if va, ok := l.codeVA[f.CodeIndex]; ok {
				add(va, f)
			}
		} else if f.CodeIndex <= len(l.slotVA) {
			add(l.slotVA[f.CodeIndex-1], f)
		}
	}
	for ref, va := range l.codeVA {
		if f := l.named[l.codes[ref].OwnerRef]; f != nil && f.CID == l.ct.Function {
			add(va, f)
		}
	}
	for n := range l.img.funcs {
		f := &l.img.funcs[n]
		names, receivers := map[string]bool{}, map[int32]bool{}
		for _, owner := range l.owners[f.VA] {
			name, err := l.funcName(owner, 0)
			if err != nil {
				return err
			}
			names[name], receivers[l.receiver(owner)] = true, true
		}
		f.Shared = f.Shared || len(l.owners[f.VA]) > 1
		if len(names) == 1 {
			for f.Name = range names {
			}
		}
		if len(receivers) == 1 {
			for f.Receiver = range receivers {
			}
		}
	}
	return nil
}

// receiver is the class of a function's first argument, see Func.Receiver and
// Function::HasThisParameter (SDK @3.13.0 runtime/vm/object.h:3363-3399; @2.10.0
// Function::IsDynamicFunction, runtime/vm/object.h:2888-2915). A tear-off is a closure too.
func (l *loader) receiver(f *cluster.NamedObject) int32 {
	if !f.HasKindTag {
		return 0
	}
	switch f.FuncKind {
	case cluster.FunctionKindClosure, cluster.FunctionKindImplicitClosure:
		return int32(l.ct.Closure)
	case cluster.FunctionKindRegular, cluster.FunctionKindGetter, cluster.FunctionKindSetter, cluster.FunctionKindConstructor,
		cluster.FunctionKindImplicitGetter, cluster.FunctionKindImplicitSetter, cluster.FunctionKindDynamicInvocationForwarder:
		if class := l.ownerClass(f.OwnerRefID); !f.IsStatic && class > 0 {
			return class
		}
	}
	return 0
}

func (l *loader) addDispatchTable(data []byte) error {
	entries, err := cluster.ParseDispatchTable(data, l.iso, l.profile, l.table, dartfmt.Options{Mode: dartfmt.ModeStrict})
	if err != nil {
		return err
	}
	first := 0
	if l.table != nil {
		first = int(l.table.FirstEntryWithCode)
	}
	l.img.dispatch = make([]dispatchSlot, len(entries))
	for n, e := range entries {
		var va uint64
		var ok bool
		switch {
		case e.Kind == cluster.DispatchNull:
			continue
		case l.table == nil:
			va, ok = l.codeVA[e.CodeRef]
		case e.Kind == cluster.DispatchStub:
			va, ok = l.slotVA[e.StubIndex], true
		case first+e.ClusterIndex < len(l.slotVA):
			va, ok = l.slotVA[first+e.ClusterIndex], true
		}
		if !ok {
			return fmt.Errorf("dispatch table entry %d leads to no code", n)
		}
		s := dispatchSlot{va: va}
		for _, f := range l.owners[va] {
			s.members = append(s.members, member{l.ownerClass(f.OwnerRefID), l.strings[f.NameRefID].Value})
		}
		l.img.dispatch[n] = s
	}
	l.img.indexDispatch()
	return nil
}

func (l *loader) addPool() error {
	// Up to 3.12 the VM creates its empty array before it reads a snapshot: an
	// ImmutableArray without type arguments (SDK @2.15.0
	// runtime/vm/object.cc:976-984, @3.9.2 runtime/vm/object.cc:1029-1037).
	if ref := baseRef(l.profile, "<empty_array>"); ref > 0 {
		l.arrays[ref] = cluster.ArrayInfo{RefID: ref, TypeArgsRefID: cluster.RefNull}
		l.cids[ref] = l.ct.ImmutableArray
	}
	merged := cluster.Result{MintValues: l.ints}
	for _, a := range l.arrays {
		merged.Arrays = append(merged.Arrays, a)
	}
	l.descriptors = cluster.NewArgsDescriptorDecoder(&merged, l.profile.DartVersion)

	lay := newLayout(l.img, l.profile)
	lay.entries = func(va uint64) (int64, int64, bool) {
		c := l.codeAt[va]
		entry, unchecked := l.entries(c)
		return entry, unchecked, c.PayloadInfo&1 == 1
	}
	placed := map[int]uint64{}
	var place func(ref, depth int) uint64
	place = func(ref, depth int) uint64 {
		if w, ok := placed[ref]; ok {
			return w
		}
		if depth > maxNesting {
			lay.err = fmt.Errorf("more than %d arrays in each other", maxNesting)
			return 0
		}
		s := l.slot(ref)
		a, isArray := l.arrays[ref]
		if !isArray {
			placed[ref] = lay.object(s)
			return placed[ref]
		}
		at := lay.reserve(lay.arraySize(len(a.ElementRefIDs)))
		placed[ref] = at + 1
		l.img.objects[at+1] = s
		elems := make([]uint64, len(a.ElementRefIDs))
		for n, e := range a.ElementRefIDs {
			elems[n] = place(e, depth+1)
		}
		lay.array(at, s.Class, place(a.TypeArgsRefID, depth+1), elems)
		return placed[ref]
	}
	// Before 2.15 the loader replaces the two stubs of switchable calls by their
	// entries (SDK @2.10.0 runtime/vm/clustered_snapshot.cc:7313-7347, @2.14.0
	// :8331-8367); from then on such an entry says so itself. Neither stub has a
	// monomorphic entry of its own.
	var patched []uint64
	if !snapshot.VersionAtLeast(l.profile.DartVersion, "2.15.0") {
		patched = []uint64{l.img.stubVA("SwitchableCallMiss"), l.img.stubVA("MegamorphicCall")}
	}
	for _, e := range l.iso.Pool {
		s := PoolSlot{Kind: e.Kind, Imm: e.Imm, Class: -1}
		switch {
		case e.Kind == cluster.PoolTagged:
			if s = l.slot(e.RefID); s.StubVA != 0 && slices.Contains(patched, s.StubVA) {
				s = PoolSlot{Kind: cluster.PoolNative, Class: -1, StubVA: s.StubVA}
			}
		case e.SnapshotBehavior == cluster.PoolResetToSwitchableCallMiss:
			s.StubVA = l.img.stubVA("SwitchableCallMiss")
		case e.SnapshotBehavior == cluster.PoolResetToBootstrapNative:
			// The one reset entry that is an object (SDK @3.13.0
			// runtime/vm/app_snapshot.cc:3355-3358).
			s = PoolSlot{Class: int32(l.ct.Code), StubVA: l.img.stubVA("CallBootstrapNative")}
		case e.SnapshotBehavior == cluster.PoolSetToZero:
			s = PoolSlot{Kind: cluster.PoolImmediate, Class: -1}
		}
		l.img.pool = append(l.img.pool, s)
		l.img.words = append(l.img.words, lay.poolWord(s, len(l.img.words), func() uint64 {
			if e.Kind == cluster.PoolTagged {
				return place(e.RefID, 0)
			}
			return lay.object(s)
		}))
	}
	return lay.finish()
}

// slot describes the object behind ref.
func (l *loader) slot(ref int) PoolSlot {
	s := PoolSlot{Kind: cluster.PoolTagged, Ref: ref, Class: -1}
	if cid, ok := l.cids[ref]; ok {
		s.Class = int32(cid)
	}
	if ref >= 1 && ref <= len(l.base) {
		switch l.base[ref-1] {
		case "null":
			s.Class = l.img.classNamed("Null")
		case "true", "false":
			s.Class = l.img.classNamed("bool")
		}
	}
	if str, ok := l.strings[ref]; ok {
		s.Class = int32(l.ct.TwoByteString)
		if str.IsOneByte {
			s.Class = int32(l.ct.OneByteString)
		}
		// cluster decodes every code unit by itself, which loses surrogates.
		if s.IsStr = !strings.ContainsRune(str.Value, '\uFFFD'); s.IsStr {
			s.Str = str.Value
		}
	}
	if v, ok := l.ints[ref]; ok {
		if s.IsSmi = isSmi(v, l.img.Compressed); s.IsSmi {
			s.Smi, s.Class = v, -1
		} else {
			s.Imm, s.Class = v, int32(l.ct.Mint)
		}
	}
	if v, ok := l.doubles[ref]; ok {
		s.Imm = int64(math.Float64bits(v))
	}
	if t, ok := l.typed[ref]; ok && !t.External && !t.Omitted {
		s.Data = t.Data
	}
	if va, ok := l.codeVA[ref]; ok {
		s.StubVA = va
	}
	if d, ok := l.descriptors.Decode(ref); ok {
		s.ArgsDesc = l.argsDescriptor(ref, d)
		if s.ArgsDesc != nil {
			s.Class = int32(l.ct.ImmutableArray)
		}
	}
	return s
}

// argsDescriptor keeps what can only be a descriptor: no type arguments, counts
// that fit each other, and a string for every name. A list literal of the same
// numbers would pass too.
func (l *loader) argsDescriptor(ref int, d cluster.ArgsDescriptor) *ArgsDescriptor {
	if a, ok := l.arrays[ref]; ok {
		if a.TypeArgsRefID != cluster.RefNull || a.ElementRefIDs[len(a.ElementRefIDs)-1] != cluster.RefNull {
			return nil
		}
	}
	if d.TypeArgsLen < 0 || d.Positional < 0 || d.Size < 0 || d.Count != d.Positional+len(d.Named) {
		return nil
	}
	// The size is that of the arguments on the stack, all of them unless there is a register
	// calling convention (SDK @3.13.0 runtime/vm/compiler/backend/flow_graph.cc:92-103,
	// il.h:4703-4707).
	if cc, _ := sdk.DartRegisterCallingConvention(l.img.Version, l.img.Arch == binfmt.ArchARM64); len(cc.GPR) == 0 && d.Size < d.Count {
		return nil
	}
	out := &ArgsDescriptor{TypeArgs: d.TypeArgsLen, Count: d.Count, Size: d.Size, Positional: d.Positional}
	for _, n := range d.Named {
		name, ok := l.strings[n.NameRef]
		if !ok {
			return nil
		}
		out.Names = append(out.Names, name.Value)
	}
	return out
}

// isSmi is Smi::IsValid: 31 bits with compressed pointers, else 63 (SDK @2.13.0
// runtime/vm/globals.h:22-29, @3.13.0 runtime/vm/globals.h:40-42).
func isSmi(v int64, compressed bool) bool {
	bits := 62
	if compressed {
		bits = 30
	}
	return v>>bits == 0 || v>>bits == -1
}

func (i *Image) classNamed(name string) int32 {
	if ids := i.ClassesNamed(name); len(ids) > 0 {
		return ids[0] // the predefined classes come first
	}
	return -1
}
