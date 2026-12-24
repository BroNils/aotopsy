// Package facts is what the execution oracle knows about a Dart AOT snapshot:
// functions and their entries, stubs, the object pool, classes, static fields and
// the dispatch table. It reads them through the format layer (elfx, snapshot,
// cluster, vmtables, sdk) and never through the naming and inference of the
// decompiler under test (docs/rsi/ORACLE.md R16).
//
// It also fixes the one address map the machine side, the replay and the judge
// share, on top of the heap window of package mem:
//
//	Null()        null, then both bools at the distances the VM fixes
//	null + 64     objects of the pool whose bytes the snapshot gives: strings,
//	              arrays, typed data, doubles, Mints
//	+ 128 MiB     its other objects: a header, and the code addresses that
//	              generated code reads from Code objects and types
//	ThrBase()     the Thread, StaticBase() the static field table, PoolBase()
//	              the ObjectPool: full-width addresses above the heap window
//
// The code of the binary keeps its own addresses, which end far below the heap
// window.
//
// PoolBase and ThrBase are untagged. ARM64 code holds the pool pointer untagged,
// x86-64 code holds it tagged, one higher (SDK @3.13.0
// runtime/vm/compiler/assembler/assembler_x64.cc:1420-1425, assembler_arm64.cc:509-517).
package facts

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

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
	// Name is Class.member, with the enclosing function in front of a closure and
	// "new " in front of a constructor. It keeps "get:", "set:", "init:" and
	// "dyn:". It is "" for a stub, and when functions of different names share the
	// code.
	Name        string
	Code        []byte
	HasHandlers bool // exception handlers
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
// include the receiver and leave out the type argument vector.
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
	SizeBytes int            // 0 for a class whose instances vary in size
	Fields    map[int]string // only Field objects that survived the precompiler
	Unboxed   map[int]bool   // start of every 8-byte raw slot
}

// Image is an opened snapshot. It does not change after Open or Synthetic.
type Image struct {
	Version    string
	Arch       binfmt.Arch
	Compressed bool
	WordSize   int

	file      *elfx.File
	funcs     []Func // by address
	stubs     map[uint64]Stub
	pool      []PoolSlot
	classes   map[int32]Class
	hierarchy *cluster.ClassHierarchy
	statics   map[int]string
	symtab    map[uint64]string
	dispatch  []dispatchSlot
	vmStubs   map[string]uint64 // stubs of the VM snapshot's own image
	typeTests map[int]uint64    // type reference to its testing stub

	words   []uint64 // what the pool holds
	objects map[uint64]PoolSlot
	known   []byte // from mem.HeapBase on
	opaque  []opaqueObject
	poolImg []byte
	thr     map[int]uint64
}

// dispatchSlot is one element of the dispatch table: the payload it leads to, 0
// for the null error stub, and the functions that share it.
type dispatchSlot struct {
	va      uint64
	members []member
}

// member is a function by its class and its name in there.
type member struct {
	owner int32
	name  string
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
	return &Image{
		Version: p.DartVersion, Arch: arch, Compressed: p.CompressedPointers, WordSize: arch.WordSize(),
		stubs: map[uint64]Stub{}, classes: map[int32]Class{}, statics: map[int]string{},
		objects: map[uint64]PoolSlot{}, vmStubs: map[string]uint64{}, typeTests: map[int]uint64{},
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

// StaticName names the static field in a slot of the isolate's static field
// table: Class.field, or the bare name of a top-level variable. Fields shared
// between isolates have a table of their own and are not covered.
func (i *Image) StaticName(fieldTableIndex int) (string, bool) {
	name, ok := i.statics[fieldTableIndex]
	return name, ok
}

// Symtab maps addresses to the function symbols of the file, nil when stripped.
func (i *Image) Symtab() map[uint64]string { return i.symtab }

// DispatchTargets lists the payloads a dispatch table call can reach, by address.
// selectorOffset is the SDK's: the table index is class id + selectorOffset, and
// the immediate in the code is lower by sdk.DispatchTableOriginElement (SDK
// @3.13.0 runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:627).
//
// The table packs the rows of all selectors into each other, so a class that does
// not have the selector finds another one's entry. An entry belongs to the row
// only if one of its functions is a member the class inherits, and every other
// class that inherits it finds a member of that name in the row too. No target is
// missing, but there can be others: two selectors that no class has in common may
// get the same offset, and only the receiver's static type tells them apart.
func (i *Image) DispatchTargets(selectorOffset int) []uint64 {
	slot := func(class int32) dispatchSlot {
		if at := int(class) + selectorOffset; at >= 0 && at < len(i.dispatch) {
			return i.dispatch[at]
		}
		return dispatchSlot{}
	}
	inRow := map[member]bool{}
	fits := func(m member) bool {
		known, seen := inRow[m]
		if !seen {
			known = true
			for id := range i.classes {
				s := slot(id)
				if s.va != 0 && len(s.members) > 0 && i.IsSubclass(id, m.owner) &&
					!slices.ContainsFunc(s.members, func(o member) bool { return o.name == m.name }) {
					known = false
					break
				}
			}
			inRow[m] = known
		}
		return known
	}
	var out []uint64
	for id := range i.classes {
		s := slot(id)
		if s.va != 0 && (len(s.members) == 0 || slices.ContainsFunc(s.members, func(m member) bool {
			return i.IsSubclass(id, m.owner) && fits(m)
		})) {
			out = append(out, s.va)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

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
	doubles     map[int]uint64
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
		arrays: map[int]cluster.ArrayInfo{}, ints: map[int]int64{}, doubles: map[int]uint64{},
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
	l.nameFuncs()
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
	for ref, v := range r.MintValues {
		l.ints[ref] = v
	}
	for ref, t := range r.TypedDataByRef {
		l.typed[ref] = t
	}
	for _, c := range r.Codes {
		l.codes[c.RefID] = c
	}
	for _, c := range r.ClosureData {
		l.closureData[c.RefID] = c
	}
	return r, l.readDoubles(data, r, isVM)
}

var fillLine = regexp.MustCompile(`^FILL\[ *(\d+)\] .* start=0x([0-9a-f]+) `)

// readDoubles reads the values of the Double clusters, which cluster.ReadFill
// steps over. DebugFillPositions is what says where they are. Layout: before
// 2.12 a canonical flag, then the value as a 64-bit varint (SDK @2.10.0
// runtime/vm/clustered_snapshot.cc:4096-4102, @3.13.0
// runtime/vm/app_snapshot.cc:5745-5753).
func (l *loader) readDoubles(data []byte, r *cluster.Result, isVM bool) error {
	var trace bytes.Buffer
	if err := cluster.DebugFillPositions(data, r, l.profile, isVM, &trace); err != nil {
		return err
	}
	for line := range strings.Lines(trace.String()) {
		m := fillLine.FindStringSubmatch(line)
		if m == nil {
			return fmt.Errorf("fill positions: unexpected line %q", line)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return err
		}
		c := r.Clusters[n]
		if c.CID != l.ct.Double {
			continue
		}
		start, err := strconv.ParseInt(m[2], 16, 64)
		if err != nil {
			return err
		}
		s, err := dartfmt.NewStreamAt(data, int(start))
		if err != nil {
			return err
		}
		for ref := c.StartRef; ref < c.StopRef; ref++ {
			if l.profile.PreCanonicalSplit {
				if _, err := s.ReadByte(); err != nil {
					return err
				}
			}
			bits, err := s.ReadTagged64()
			if err != nil {
				return err
			}
			l.doubles[ref] = uint64(bits)
		}
	}
	return nil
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
		f := Func{VA: va, Size: len(body), Code: body}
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
			same.HasHandlers = same.HasHandlers || f.HasHandlers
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
			super := int32(-1)
			if id, ok := superOf[c.SuperTypeRefID]; ok {
				super = id
			}
			l.img.classes[c.ClassID] = Class{
				ID: c.ClassID, Name: l.className(c.RefID), Super: super,
				SizeBytes: int(c.InstanceSize) * slot,
				Fields:    map[int]string{}, Unboxed: unboxedSlots(c.UnboxedFieldBitmap, slot),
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
// mixin's, and the classes behind int, double, String and List by theirs.
func (l *loader) funcName(f *cluster.NamedObject) string {
	name := l.str(f.NameRefID)
	switch {
	case name == "":
		return ""
	case f.FuncKind == cluster.FunctionKindClosure:
		parent := l.named[l.closureData[f.DataRefID].ParentFunctionRef]
		if parent == nil {
			return ""
		}
		if enclosing := l.funcName(parent); enclosing != "" {
			return enclosing + "." + name
		}
		return ""
	case f.IsConstructor():
		return "new " + strings.TrimSuffix(name, ".") // the unnamed one is "C."
	}
	if class := l.className(f.OwnerRefID); class != "" {
		return class + "." + name
	}
	return name
}

// nameFuncs names code from the Functions that point at it and from the owner of
// its Code. Functions with equal code share one payload, and a payload whose
// functions do not agree on a name gets none.
func (l *loader) nameFuncs() {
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
		names := map[string]bool{}
		for _, owner := range l.owners[f.VA] {
			names[l.funcName(owner)] = true
		}
		if len(names) == 1 {
			for f.Name = range names {
			}
		}
	}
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
			s.members = append(s.members, member{l.ownerClass(f.OwnerRefID), l.str(f.NameRefID)})
		}
		l.img.dispatch[n] = s
	}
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
	var place func(ref int) uint64
	place = func(ref int) uint64 {
		if w, ok := placed[ref]; ok {
			return w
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
			elems[n] = place(e)
		}
		lay.array(at, s.Class, place(a.TypeArgsRefID), elems)
		return placed[ref]
	}
	for _, e := range l.iso.Pool {
		s := PoolSlot{Kind: e.Kind, Imm: e.Imm, Class: -1}
		switch {
		case e.Kind == cluster.PoolTagged:
			s = l.slot(e.RefID)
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
				return place(e.RefID)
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
	if bits, ok := l.doubles[ref]; ok {
		s.Imm = int64(bits)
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
	if d.TypeArgsLen < 0 || d.Positional < 0 || d.Size < d.Count || d.Count != d.Positional+len(d.Named) {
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
	found := int32(-1)
	for id, c := range i.classes {
		if c.Name == name && (found < 0 || id < found) {
			found = id // the predefined classes come first
		}
	}
	return found
}

// The address map.

const (
	thrBase    uint64 = 0x2_0000_0000
	thrSize           = 1 << 14 // more than any version's Thread
	poolBase   uint64 = 0x2_1000_0000
	staticBase uint64 = 0x2_2000_0000
	// unresolvedBase is where pool words point that the VM fills at run time with
	// an address this package does not know. No code lies there.
	unresolvedBase uint64 = 0x2_3000_0000

	objectAlignment = 16 // SDK @3.13.0 runtime/vm/pointer_tagging.h:33
	opaqueBase      = mem.HeapBase + mem.ImageSize/2
	opaqueEnd       = mem.HeapBase + mem.ImageSize
)

// Null is the tagged address of null.
func (i *Image) Null() uint64 { return mem.Null }

// Bool is the tagged address of a bool: null plus 2 or 3 object alignments (SDK
// @2.10.0 runtime/vm/pointer_tagging.h:40-41, @3.13.0 :44-45).
func (i *Image) Bool(b bool) uint64 {
	if b {
		return mem.Null + 2*objectAlignment
	}
	return mem.Null + 3*objectAlignment
}

// ThrBase is the address of the Thread.
func (i *Image) ThrBase() uint64 { return thrBase }

// PoolBase is the untagged address of the ObjectPool.
func (i *Image) PoolBase() uint64 { return poolBase }

// StaticBase is the address of the static field table, whose slots are 8 bytes
// (sdk.FieldTableSlotBytes).
func (i *Image) StaticBase() uint64 { return staticBase }

// PoolWord is the word a load of pool entry idx yields.
func (i *Image) PoolWord(idx int) uint64 { return i.words[idx] }

// ObjectAt is the object behind a full-width tagged pointer: null, a bool, an
// object of the pool or one that a pool array holds.
func (i *Image) ObjectAt(word uint64) (PoolSlot, bool) {
	s, ok := i.objects[word]
	return s, ok
}

// Populate writes the pool with its objects, null, the bools and the Thread, and
// protects them for every run. In the Thread it fixes null, the bools, the
// sentinel of uninitialised fields, the heap base, the static field table and the
// entries of the stubs whose address is known. Everything else there keeps its
// seeded content: the stack limit, the allocation area and the barrier mask belong
// to the vector, and the Code objects of stubs (*_stub), the runtime entries and
// the dispatch table are not modelled. The static fields are seeded and stay
// unprotected (R7).
func (i *Image) Populate(m *mem.Memory) {
	m.MapImage(mem.HeapBase, i.known)
	m.MapImage(poolBase, i.poolImg)
	for _, o := range i.opaque {
		for _, w := range o.words {
			m.Set(o.addr+w.off, 8, w.value)
		}
	}
	if n := len(i.opaque); n > 0 {
		last := i.opaque[n-1]
		m.ProtectImage(opaqueBase, last.addr+last.size)
	}
	for off, v := range i.thr {
		m.Set(thrBase+uint64(off), 8, v)
	}
	m.ProtectImage(thrBase, thrBase+thrSize)
}

// opaqueObject is an object of which only a few words are known.
type opaqueObject struct {
	addr, size uint64
	words      []opaqueWord
}

type opaqueWord struct{ off, value uint64 }

// layout places objects in the image part of the heap window.
type layout struct {
	img     *Image
	profile *snapshot.VersionProfile
	core    sdk.CoreVMLayout
	cidPos  int
	next    uint64 // of the opaque objects
	byRef   map[int]uint64
	err     error
	// entries are the entry offsets of the Code at a payload and whether it has a
	// monomorphic entry.
	entries func(va uint64) (entry, unchecked int64, monomorphic bool)
}

func newLayout(img *Image, p *snapshot.VersionProfile) *layout {
	core, ok := sdk.CoreVMObjectLayout(img.Version, img.Compressed)
	pos, _, okTag := snapshot.ClassIdTagLayout(img.Version)
	if !ok || !okTag {
		panic(fmt.Sprintf("facts: no object layout for Dart %q", img.Version))
	}
	l := &layout{
		img: img, profile: p, core: core, cidPos: pos, next: opaqueBase, byRef: map[int]uint64{},
		entries: func(va uint64) (int64, int64, bool) {
			f, _ := img.Func(va)
			return int64(f.Entry), int64(f.Entry), f.Entry != 0
		},
	}
	null := l.reserve(4 * objectAlignment) // null, padding, true, false
	boolClass, nullClass := img.classNamed("bool"), img.classNamed("Null")
	l.header(null, nullClass)
	img.objects[img.Null()] = PoolSlot{Kind: cluster.PoolTagged, Class: nullClass, Ref: baseRef(p, "null")}
	for _, b := range []bool{true, false} {
		w := img.Bool(b)
		l.header(w-1, boolClass)
		if b {
			l.put(w-1+8, 1, 1) // value_, SDK @3.13.0 runtime/vm/raw_object.h:3499
		}
		img.objects[w] = PoolSlot{Kind: cluster.PoolTagged, Class: boolClass, Ref: baseRef(p, strconv.FormatBool(b))}
	}
	return l
}

func baseRef(p *snapshot.VersionProfile, name string) int {
	return slices.Index(snapshot.BaseObjectNames(p.DartVersion), name) + 1
}

// reserve returns the untagged address of size fresh bytes of known content.
func (l *layout) reserve(size int) uint64 {
	at := mem.HeapBase + uint64(len(l.img.known))
	size = (size + objectAlignment - 1) &^ (objectAlignment - 1)
	if at+uint64(size) > opaqueBase {
		l.err = fmt.Errorf("the pool's strings and arrays do not fit %d bytes", opaqueBase-mem.HeapBase)
		return mem.HeapBase
	}
	l.img.known = append(l.img.known, make([]byte, size)...)
	return at
}

func (l *layout) put(addr uint64, width int, v uint64) {
	for n := range width {
		l.img.known[addr-mem.HeapBase+uint64(n)] = byte(v >> (8 * n))
	}
}

// tags is an object header: the class id and nothing else. A zero hash means not
// computed yet, and with the generation and marking bits clear no store of the
// object needs a write barrier (SDK @2.10.0 runtime/vm/raw_object.h:110-131,
// @3.13.0 runtime/vm/raw_object.h:189-250).
func (l *layout) tags(class int32) uint64 { return uint64(max(class, 0)) << l.cidPos }

func (l *layout) header(at uint64, class int32) { l.put(at, 8, l.tags(class)) }

// object is the tagged word for s, whose object it places when it is new.
func (l *layout) object(s PoolSlot) uint64 {
	if s.IsSmi {
		return uint64(s.Smi) << 1 // kSmiTagShift, SDK @3.13.0 runtime/vm/pointer_tagging.h:93
	}
	if s.Ref > 0 {
		for _, w := range []uint64{l.img.Null(), l.img.Bool(true), l.img.Bool(false)} {
			if l.img.objects[w].Ref == s.Ref {
				return w
			}
		}
		if w, ok := l.byRef[s.Ref]; ok {
			return w
		}
	}
	ct := l.profile.CIDs
	var at uint64
	switch {
	case s.IsStr:
		at = l.string(s)
	case s.Data != nil:
		at = l.typedData(s)
	case s.ArgsDesc != nil:
		at = l.argsDescriptor(s.ArgsDesc)
	case s.Class > 0 && (s.Class == int32(ct.Double) || s.Class == int32(ct.Mint)):
		// Double and Mint hold their value at the same offset.
		at = l.reserve(16)
		l.header(at, s.Class)
		l.put(at+uint64(l.core.DoubleValueOff), 8, uint64(s.Imm))
	default:
		at = l.opaque(s)
	}
	if s.Ref > 0 {
		l.byRef[s.Ref] = at + 1
	}
	l.img.objects[at+1] = s
	return at + 1
}

func (l *layout) string(s PoolSlot) uint64 {
	units := utf16.Encode([]rune(s.Str))
	oneByte := s.Class == int32(l.profile.CIDs.OneByteString)
	width, class := 1, l.profile.CIDs.OneByteString
	if !oneByte && (s.Class == int32(l.profile.CIDs.TwoByteString) || slices.Max(append(units, 0)) > 0xff) {
		width, class = 2, l.profile.CIDs.TwoByteString
	}
	data := l.core.OneByteStringData // the same for both
	at := l.reserve(int(data) + len(units)*width)
	l.header(at, int32(class))
	l.smi(at+uint64(l.core.StringLengthOff), len(units))
	for n, u := range units {
		l.put(at+uint64(data)+uint64(n*width), width, uint64(u))
	}
	return at
}

// smi writes a non-negative Smi field. Its upper half is padding or zero when
// the field is compressed, so the width only matters for what follows it.
func (l *layout) smi(at uint64, v int) { l.put(at, l.img.slotSize(), uint64(v)<<1) }

func (l *layout) arraySize(n int) int {
	return int(l.core.ArrayDataOff) + n*l.img.slotSize()
}

// array fills in an array of len(elems) elements at the reserved address at.
func (l *layout) array(at uint64, class int32, typeArgs uint64, elems []uint64) {
	if l.err != nil {
		return
	}
	slot := l.img.slotSize()
	l.header(at, class)
	l.put(at+uint64(l.core.ArrayTypeArgsOff), slot, typeArgs)
	l.smi(at+uint64(l.core.ArrayLengthOff), len(elems))
	for n, e := range elems {
		l.put(at+uint64(l.core.ArrayDataOff)+uint64(n*slot), slot, e)
	}
}

// argsDescriptor builds the immutable array of a descriptor that is not in the
// snapshot: type argument count, count, size, positional count, name and position
// of every named argument, null (SDK @3.9.2 runtime/vm/dart_entry.cc:577-615).
func (l *layout) argsDescriptor(d *ArgsDescriptor) uint64 {
	smi := func(v int) uint64 { return uint64(v) << 1 }
	elems := []uint64{smi(d.TypeArgs), smi(d.Count), smi(d.Size), smi(d.Positional)}
	for n, name := range d.Names {
		elems = append(elems, l.object(PoolSlot{IsStr: true, Str: name}), smi(d.Positional+n))
	}
	elems = append(elems, l.img.Null())
	at := l.reserve(l.arraySize(len(elems)))
	l.array(at, int32(l.profile.CIDs.ImmutableArray), l.img.Null(), elems)
	return at
}

// typedDataSizes are the element sizes in the order of CLASS_LIST_TYPED_DATA (SDK
// @2.10.0 runtime/vm/class_id.h:107-121, @3.13.0 runtime/vm/class_id.h:138-152).
var typedDataSizes = [...]int{1, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 16, 16}

const typedDataInt32 = 5 // position of Int32Array in that list

func (l *layout) typedData(s PoolSlot) uint64 {
	ct := l.profile.CIDs
	kind := (int(s.Class) - ct.TypedDataInt8ArrayCid) / ct.TypedDataCidStride
	class := s.Class
	if class <= 0 {
		kind = typedDataInt32
		class = int32(ct.TypedDataInt8ArrayCid + kind*ct.TypedDataCidStride)
	}
	if kind < 0 || kind >= len(typedDataSizes) {
		l.err = fmt.Errorf("class id %d is not typed data", class)
		return mem.HeapBase
	}
	// data_, a raw pointer to the payload, is the first field and the payload
	// starts at 24 in every version (SDK @2.10.0
	// runtime/vm/compiler/runtime_offsets_extracted.h:5384, 5606; @3.13.0
	// runtime/vm/raw_object.h:3353, 3408).
	const dataField, payload = 8, 24
	at := l.reserve(payload + len(s.Data))
	l.header(at, class)
	l.put(at+dataField, 8, at+payload)
	l.smi(at+uint64(l.core.TypedDataBaseLengthOff), len(s.Data)/typedDataSizes[kind])
	copy(l.img.known[at+payload-mem.HeapBase:], s.Data)
	return at
}

// opaque places an object of which generated code may only trust the header, and
// the code addresses in a Code or a type.
func (l *layout) opaque(s PoolSlot) uint64 {
	const atLeast = 256 // more than any fixed-size VM object
	size := uint64(max(l.img.classes[s.Class].SizeBytes, atLeast)+objectAlignment-1) &^ (objectAlignment - 1)
	o := opaqueObject{addr: l.next, size: size, words: []opaqueWord{{0, l.tags(s.Class)}}}
	l.next += size
	if l.next > opaqueEnd {
		l.err = fmt.Errorf("the pool's objects do not fit %d bytes", opaqueEnd-opaqueBase)
	}
	if s.StubVA != 0 {
		// entry_point_, monomorphic_entry_point_, unchecked_entry_point_,
		// monomorphic_unchecked_entry_point_ (SDK @3.13.0
		// runtime/vm/raw_object.h:2006-2043; the same offsets in @2.10.0
		// runtime/vm/compiler/runtime_offsets_extracted.h). The monomorphic entry
		// is 8 bytes in when there is one (SDK @2.10.0 runtime/vm/object.h:5475,
		// 5485, @3.13.0 runtime/vm/object.h:5848, 5858).
		entry, unchecked, monomorphic := l.entries(s.StubVA)
		mono := s.StubVA
		if monomorphic {
			mono += 8
		}
		o.words = append(o.words,
			opaqueWord{8, s.StubVA + uint64(entry)}, opaqueWord{16, mono},
			opaqueWord{24, s.StubVA + uint64(unchecked)}, opaqueWord{32, mono + uint64(unchecked-entry)})
	}
	if va, ok := l.img.typeTests[s.Ref]; ok {
		// type_test_stub_entry_point_, SDK @2.10.0 runtime/vm/raw_object.h:2208,
		// @3.13.0 runtime/vm/raw_object.h:2978.
		off, _ := sdk.AbstractTypeTTSEntryPointOffset(l.img.Version)
		o.words = append(o.words, opaqueWord{uint64(off), va})
	}
	l.img.opaque = append(l.img.opaque, o)
	return o.addr
}

// poolWord is what entry idx holds. object places the object of a tagged entry.
func (l *layout) poolWord(s PoolSlot, idx int, object func() uint64) uint64 {
	switch {
	case s.Kind == cluster.PoolTagged:
		return object()
	case s.Kind == cluster.PoolImmediate:
		return uint64(s.Imm)
	case s.StubVA != 0:
		return s.StubVA
	}
	// A native function's lazy link entry, or a stub without a known address.
	return unresolvedBase + uint64(idx)*objectAlignment
}

// finish writes the pool object and the Thread.
func (l *layout) finish() error {
	img := l.img
	img.poolImg = make([]byte, img.PoolOffset(len(img.words)))
	binary.LittleEndian.PutUint64(img.poolImg, l.tags(int32(l.profile.CIDs.ObjectPool)))
	// length_, a plain integer (SDK @3.13.0 runtime/vm/raw_object.h:2167).
	binary.LittleEndian.PutUint64(img.poolImg[8:], uint64(len(img.words)))
	for n, w := range img.words {
		binary.LittleEndian.PutUint64(img.poolImg[img.PoolOffset(n):], w)
	}

	img.thr = map[int]uint64{}
	target, ok := vmtables.TargetProfileFromVersion(l.profile, img.Arch == binfmt.ArchARM64)
	if !ok {
		return fmt.Errorf("no Thread layout for Dart %s", img.Version)
	}
	stubs := vmtables.ThreadStubOffsets(target)
	for off, field := range vmtables.THRFields(target) {
		if off < 0 || off+8 > thrSize {
			return fmt.Errorf("field %s of the Thread lies at %#x", field, off)
		}
		switch field {
		case "object_null":
			img.thr[off] = img.Null()
		case "bool_true":
			img.thr[off] = img.Bool(true)
		case "bool_false":
			img.thr[off] = img.Bool(false)
		case "object_sentinel": // SDK @3.11.0 runtime/vm/thread.h:187, @3.13.0 :189
			img.thr[off] = l.object(PoolSlot{Class: int32(l.profile.CIDs.Sentinel), Ref: baseRef(l.profile, "sentinel")})
		case "heap_base": // of null's window, SDK @3.13.0 runtime/vm/thread.cc:187-189
			img.thr[off] = mem.HeapBase
		case "field_table_values":
			img.thr[off] = staticBase
		default:
			if va := img.stubVA(stubs[int64(off)]); va != 0 {
				img.thr[off] = va
			}
		}
	}
	return l.err
}
