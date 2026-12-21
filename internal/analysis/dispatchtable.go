package analysis

import (
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
	"aotopsy/internal/strutil"
)

// ResolvedDispatchEntry is one DispatchTable slot with its real name
// resolved via this project's existing VA->name symbol table, closing
// the gap ARCHITECTURE.md's "DispatchTable parsing" investigation
// identified: `EmitDispatchTableCall` computes its target purely from
// `class_id + selector_offset`, with no name in the instruction stream
// at all -- this recovers the real target name statically, without
// executing anything.
type ResolvedDispatchEntry struct {
	Index int
	Kind  cluster.DispatchTableEntryKind
	// Name is the resolved function/stub name for DispatchCode/
	// DispatchStub entries (ctx.SymbolNames' own display strings, e.g.
	// "MyClass.myMethod_1a2b3c" or "stub_4d5e"), empty for DispatchNull
	// or if the target ClusterIndex/StubIndex isn't in ctx.Ranges at all
	// (should not happen for a correctly-parsed table; surfaced as
	// empty rather than silently guessing).
	Name string
}

// ResolveDispatchTable parses ctx's DispatchTable (see
// cluster.ParseDispatchTable) and resolves every non-null entry to a
// real name via ctx.Ranges/ctx.SymbolNames -- the same symbol table
// every other command in this project already uses.
//
// Returns an error if ctx.InstrTable is nil (see Context.InstrTable's
// doc comment) or if this Dart version's ObjectStore roots-section
// layout hasn't been verified (see snapshot.VersionProfile.
// ObjectStoreAOTFieldCount's doc comment) -- never a silent guess.
func ResolveDispatchTable(ctx *AnalysisContext) ([]ResolvedDispatchEntry, error) {
	// TARGET 3: For Dart 2.x (no InstructionsTable), pass nil to
	// ParseDispatchTable which will use the first_code_id fallback.
	// For Dart 3.x, InstrTable is required.
	if ctx.InstrTable == nil && ctx.Info.Version.CodeTextOffsetDelta {
		// Dart 2.x: use TextOffset fallback (first_code_id based).
		raw, err := cluster.ParseDispatchTable(ctx.Info.IsolateData.Data, ctx.Result, ctx.Info.Version, nil, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
		if err != nil {
			return nil, err
		}
		return resolveDispatchEntries(ctx, raw), nil
	}
	if ctx.InstrTable == nil {
		return nil, fmt.Errorf("dispatch table: no InstructionsTable available for this snapshot")
	}

	raw, err := cluster.ParseDispatchTable(ctx.Info.IsolateData.Data, ctx.Result, ctx.Info.Version, ctx.InstrTable, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, nil
	}
	return resolveDispatchEntries(ctx, raw), nil
}

// resolveDispatchEntries converts raw DispatchTableEntry slice to resolved
// entries with function names. TARGET 3: also handles 2.x fallback entries
// that have CodeRef/OwnerRef instead of ClusterIndex.
func resolveDispatchEntries(ctx *AnalysisContext, raw []cluster.DispatchTableEntry) []ResolvedDispatchEntry {
	// byClusterIndex covers DispatchCode targets (real Dart functions).
	// byStubIndex covers DispatchStub targets.
	byClusterIndex := make(map[int]string, len(ctx.Ranges))
	byStubIndex := make(map[int]string, len(ctx.Ranges))
	byCodeRef := make(map[int]string, len(ctx.Ranges))
	for _, r := range ctx.Ranges {
		fs, ok := ctx.Slice(r)
		if !ok {
			continue
		}
		name := ctx.SymbolNames[fs.VA]
		if r.RefID < 0 {
			byStubIndex[r.Index] = name
		} else {
			byClusterIndex[r.Index] = name
			byCodeRef[r.RefID] = name
		}
	}

	resolved := make([]ResolvedDispatchEntry, len(raw))
	for i, e := range raw {
		re := ResolvedDispatchEntry{Index: e.Index, Kind: e.Kind}
		switch e.Kind {
		case cluster.DispatchCode:
			if e.CodeRef > 0 {
				// TARGET 3: 2.x fallback — resolve by CodeRef.
				re.Name = byCodeRef[e.CodeRef]
			}
			if re.Name == "" {
				re.Name = byClusterIndex[e.ClusterIndex]
			}
		case cluster.DispatchStub:
			re.Name = byStubIndex[e.StubIndex]
		}
		resolved[i] = re
	}
	return resolved
}

type dispatchSlotEntry struct {
	info    decompiler.DispatchSelectorInfo
	declCID int
}

// DispatchSelectorTable maps DispatchTable selector offsets (and exact
// (offset, receiverCID) pairs for packed multi-selector offsets like
// kOriginElement) to SDK-corroborated Dart selector names and return metadata.
//
// Inverts DispatchTableGenerator::SetupSelectorRows / SelectorRow::FillTable
// (SDK @3.12.2 runtime/vm/compiler/aot/dispatch_table_generator.cc:484-676):
// for every class C declaring a dynamic method F, FillTable writes Code(F) into
// entries[selector_offset + D] for every concrete (!is_abstract) subclass D of C.
type DispatchSelectorTable struct {
	unambiguous map[int]decompiler.DispatchSelectorInfo
	bySlot      map[int]dispatchSlotEntry // exact entries[k] -> selector info + declaring class
	isConcrete  map[int]bool
	parentCID   map[int]int
}

func (t *DispatchSelectorTable) isSubclassOf(sub, anc int) bool {
	cur := sub
	for steps := 0; cur > 0 && steps < 64; steps++ {
		if cur == anc {
			return true
		}
		cur = t.parentCID[cur]
	}
	return false
}

// Lookup returns the corroborated selector metadata for (selectorOffset, receiverClassID).
// When receiverClassID > 0 is a concrete class that is a subclass of the slot's
// declaring class (matching FillTable's `is_subclass && is_concrete_class`,
// SDK @3.12.2 dispatch_table_generator.cc:534), an exact slot lookup at
// entries[selectorOffset + receiverClassID] resolves even packed multi-selector
// offsets (e.g. optimal_offset = kOriginElement).
// Abstract or non-subclass receiver CIDs never trust packed holes; they fall
// back to unambiguous[selectorOffset], which fails closed on packed collisions.
func (t *DispatchSelectorTable) Lookup(selectorOffset, receiverClassID int) (decompiler.DispatchSelectorInfo, bool) {
	if t == nil || selectorOffset < 0 {
		return decompiler.DispatchSelectorInfo{}, false
	}
	if receiverClassID > 0 && t.isConcrete[receiverClassID] {
		if se, ok := t.bySlot[selectorOffset+receiverClassID]; ok && t.isSubclassOf(receiverClassID, se.declCID) {
			return se.info, true
		}
	}
	info, ok := t.unambiguous[selectorOffset]
	return info, ok
}

// BuildDispatchSelectorTable parses ctx's DispatchTable and builds a verified
// inverse selector table from the snapshot's class hierarchy. Returns nil when
// the binary has no parseable DispatchTable.
func BuildDispatchSelectorTable(ctx *AnalysisContext) *DispatchSelectorTable {
	if ctx == nil || ctx.Result == nil || ctx.Pool == nil {
		return nil
	}
	var raw []cluster.DispatchTableEntry
	var err error
	if ctx.InstrTable == nil && ctx.Info.Version.CodeTextOffsetDelta {
		raw, err = cluster.ParseDispatchTable(ctx.Info.IsolateData.Data, ctx.Result, ctx.Info.Version, nil, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
	} else if ctx.InstrTable != nil {
		raw, err = cluster.ParseDispatchTable(ctx.Info.IsolateData.Data, ctx.Result, ctx.Info.Version, ctx.InstrTable, dartfmt.Options{Mode: dartfmt.ModeBestEffort})
	}
	if err != nil || len(raw) == 0 {
		return nil
	}

	result := ctx.Result
	pl := ctx.Pool
	ct := pl.CT

	// 1. Build class hierarchy (parent CID & abstract bit) mirroring
	// DispatchTableGenerator::SetupSelectorRows (SDK @3.12.2 dispatch_table_generator.cc:488-548).
	// Merge VM snapshot Types/Classes before Isolate Types/Classes (matching
	// cluster.NewClassHierarchy) because core classes/types live in the VM snapshot.
	type typeEntry struct {
		cid         int32
		nullability cluster.TypeNullability
	}
	vmTypesLen := 0
	if ctx.VMResult != nil {
		vmTypesLen = len(ctx.VMResult.Types)
	}
	typeByRef := make(map[int]typeEntry, vmTypesLen+len(result.Types))
	if ctx.VMResult != nil {
		for i := range ctx.VMResult.Types {
			if ctx.VMResult.Types[i].ClassID > 0 {
				typeByRef[ctx.VMResult.Types[i].RefID] = typeEntry{
					cid:         ctx.VMResult.Types[i].ClassID,
					nullability: ctx.VMResult.Types[i].Nullability,
				}
			}
		}
	}
	for i := range result.Types {
		if result.Types[i].ClassID > 0 {
			typeByRef[result.Types[i].RefID] = typeEntry{
				cid:         result.Types[i].ClassID,
				nullability: result.Types[i].Nullability,
			}
		}
	}

	parentCID := make(map[int]int)
	isConcrete := make(map[int]bool)
	vmClassesLen := 0
	if ctx.VMResult != nil {
		vmClassesLen = len(ctx.VMResult.Classes)
	}
	classByRef := make(map[int]*cluster.ClassInfo, vmClassesLen+len(result.Classes))
	addClass := func(ci *cluster.ClassInfo) {
		cid := int(ci.ClassID)
		if cid <= 0 {
			return
		}
		isConcrete[cid] = !ci.IsAbstract()
		if ci.SuperTypeRefID > cluster.RefNull {
			if pcid := int(typeByRef[ci.SuperTypeRefID].cid); pcid > 0 && pcid != cid {
				parentCID[cid] = pcid
			}
		}
	}
	if ctx.VMResult != nil {
		for i := range ctx.VMResult.Classes {
			classByRef[ctx.VMResult.Classes[i].RefID] = &ctx.VMResult.Classes[i]
			addClass(&ctx.VMResult.Classes[i])
		}
	}
	for i := range result.Classes {
		classByRef[result.Classes[i].RefID] = &result.Classes[i]
		addClass(&result.Classes[i])
	}
	if len(isConcrete) == 0 {
		return nil
	}

	// 2. Map DispatchTable target (ClusterIndex / CodeRef) -> owning Function's
	// clean selector info + declaring class CID.
	effectiveClassRef := func(owner *cluster.NamedObject) int {
		ref := owner.OwnerRefID
		if o, ok := pl.RefToNamed[ref]; ok && ct != nil && ct.PatchClass != 0 && o.CID == ct.PatchClass {
			ref = o.OwnerRefID
		}
		return ref
	}
	var paramTypeByCodeIndex map[int]*cluster.NamedObject
	var funcTypeByRef map[int]*cluster.FuncTypeInfo
	var boolCID, doubleCID, vmDoubleCID int
	var classImpl map[int]bool
	if ctx.Enrichment != nil {
		paramTypeByCodeIndex = ctx.Enrichment.ParamTypeByCodeIndex
		funcTypeByRef = ctx.Enrichment.ParamFuncTypeByRef
		boolCID = ctx.Enrichment.BoolClassID
		doubleCID = ctx.Enrichment.DoubleClassID
		classImpl = ctx.Enrichment.ClassIsImplemented
	}
	if ct != nil {
		vmDoubleCID = int(ct.Double)
	}

	metaByClusterIdx := make(map[int]dispatchTargetMeta, len(ctx.Ranges))
	metaByCodeRef := make(map[int]dispatchTargetMeta, len(ctx.Ranges))
	for _, r := range ctx.Ranges {
		if r.RefID < 0 {
			continue
		}
		ce := cluster.CodeEntry{RefID: r.RefID, OwnerRef: r.OwnerRef, ClusterIndex: r.Index}
		owner, ok := naming.ResolveCodeOwner(ce, pl.RefToNamed, paramTypeByCodeIndex, ct)
		if !ok || owner == nil || owner.NameRefID < 0 {
			continue
		}
		if owner.IsConstructor() || (owner.HasKindTag && owner.IsStatic) {
			continue
		}
		rawName, okN := pl.StringForRef(owner.NameRefID)
		if !okN || rawName == "" || strings.Contains(rawName, "<anonymous closure>") {
			continue
		}
		classRef := effectiveClassRef(owner)
		ci := classByRef[classRef]
		if ci == nil || ci.ClassID <= 0 {
			continue
		}
		clean := strutil.ScrubDartPrivateKeys(rawName)
		// Strip dynamic invocation forwarder prefix (SDK @3.12.2 object.h:3455-3470).
		clean = strings.TrimPrefix(clean, "dyn:")
		isGetter := strings.HasPrefix(clean, "get:")
		isSetter := strings.HasPrefix(clean, "set:")
		if isGetter {
			clean = strings.TrimPrefix(clean, "get:")
		} else if isSetter {
			clean = strings.TrimPrefix(clean, "set:")
		}
		if clean == "" {
			continue
		}
		// Return type properties: require proven non-nullable bool/double so
		// `bool?` is never misclassified as non-nullable bool (null has bit 4 == 0).
		retBool := clean == "=="
		retDouble := false
		retCID := 0
		resRef := owner.ResultTypeRefID
		if owner.SignatureRefID > 0 && funcTypeByRef != nil {
			if ft, okFT := funcTypeByRef[owner.SignatureRefID]; okFT {
				resRef = ft.ResultTypeRefID
			}
		}
		if resRef > cluster.RefNull {
			if te, okT := typeByRef[resRef]; okT && te.cid > 0 {
				rcid := int(te.cid)
				if te.nullability == cluster.TypeNullabilityNonNullable {
					if boolCID > 0 && rcid == boolCID {
						retBool = true
					}
					if (doubleCID > 0 && rcid == doubleCID) || (vmDoubleCID > 0 && rcid == vmDoubleCID) {
						retDouble = true
					}
				}
				if !classImpl[rcid] {
					retCID = rcid
				}
			}
		}
		tm := dispatchTargetMeta{
			selName:       clean,
			isGetter:      isGetter,
			isSetter:      isSetter,
			declCID:       int(ci.ClassID),
			returnsBool:   retBool,
			returnsDouble: retDouble,
			returnCID:     retCID,
		}
		metaByClusterIdx[r.Index] = tm
		metaByCodeRef[r.RefID] = tm
	}
	return invertDispatchTable(raw, metaByClusterIdx, metaByCodeRef, parentCID, isConcrete)
}

// dispatchTargetMeta is what the inversion knows about one DispatchTable
// target Code: its Function's clean selector and declaring class, and the
// return facts a call site may use.
type dispatchTargetMeta struct {
	selName       string
	isGetter      bool
	isSetter      bool
	declCID       int
	returnsBool   bool
	returnsDouble bool
	returnCID     int
}

// invertDispatchTable inverts SelectorRow::FillTable over the parsed entries:
// raw is the table, the two meta maps name each target Code (by ClusterIndex
// and by CodeRef), and parentCID/isConcrete are the class hierarchy.
//
// Step 4 tests, per run of a target's occurrences, one candidate offset per
// concrete subclass of the declaring class and validates each against every
// subclass slot, so it costs O(runs x subclasses x subclasses) per target --
// bounded by the `tested` set, but not linear in the table for selectors
// declared high in the hierarchy (Object members).
func invertDispatchTable(raw []cluster.DispatchTableEntry, metaByClusterIdx, metaByCodeRef map[int]dispatchTargetMeta, parentCID map[int]int, isConcrete map[int]bool) *DispatchSelectorTable {
	// Concrete subclasses for every CID (including self when concrete).
	// Iterate over known concrete CIDs directly (bounded by class count, never
	// sized or looped by maxCID to prevent OOM on crafted snapshots).
	concreteCIDs := make([]int, 0, len(isConcrete))
	for cid, concrete := range isConcrete {
		if concrete {
			concreteCIDs = append(concreteCIDs, cid)
		}
	}
	sort.Ints(concreteCIDs)
	concreteSubclasses := make(map[int][]int, len(concreteCIDs))
	for _, sub := range concreteCIDs {
		cur := sub
		for steps := 0; cur > 0 && steps < 64; steps++ {
			concreteSubclasses[cur] = append(concreteSubclasses[cur], sub)
			cur = parentCID[cur]
		}
	}

	// 3. Index DispatchTable by slot index (dense slice for O(1) invariant checks)
	// and group slot occurrences per distinct Code target.
	maxSlot := 0
	for _, e := range raw {
		if e.Index > maxSlot {
			maxSlot = e.Index
		}
	}
	type slotInfo struct {
		present  bool
		targetID int // stable ID for the Code (CodeRef if >0 else ^ClusterIndex)
		meta     dispatchTargetMeta
	}
	slots := make([]slotInfo, maxSlot+1)
	bySlot := make(map[int]dispatchSlotEntry, len(raw))
	targetSlots := make(map[int][]int)
	targetMetaByID := make(map[int]dispatchTargetMeta)

	for _, e := range raw {
		if e.Index < 0 || e.Index > maxSlot {
			continue
		}
		if e.Kind == cluster.DispatchStub {
			slots[e.Index].present = true
			continue
		}
		if e.Kind != cluster.DispatchCode {
			continue
		}
		var tm dispatchTargetMeta
		var ok bool
		targetID := ^e.ClusterIndex
		if e.CodeRef > 0 {
			tm, ok = metaByCodeRef[e.CodeRef]
			if ok {
				targetID = e.CodeRef
			}
		}
		if !ok {
			tm, ok = metaByClusterIdx[e.ClusterIndex]
		}
		slots[e.Index].present = true
		if !ok || tm.selName == "" {
			continue
		}
		slots[e.Index].targetID = targetID
		slots[e.Index].meta = tm
		bySlot[e.Index] = dispatchSlotEntry{
			info: decompiler.DispatchSelectorInfo{
				Name:          tm.selName,
				IsGetter:      tm.isGetter,
				IsSetter:      tm.isSetter,
				ReturnsBool:   tm.returnsBool,
				ReturnsDouble: tm.returnsDouble,
				ReturnClassID: tm.returnCID,
			},
			declCID: tm.declCID,
		}
		targetSlots[targetID] = append(targetSlots[targetID], e.Index)
		targetMetaByID[targetID] = tm
	}

	isSubclassOf := func(sub, anc int) bool {
		cur := sub
		for steps := 0; cur > 0 && steps < 64; steps++ {
			if cur == anc {
				return true
			}
			cur = parentCID[cur]
		}
		return false
	}

	// 4. Invert SelectorRow::FillTable (SDK @3.12.2 dispatch_table_generator.cc:240-264):
	// FillTable runs top-down by class depth, so for each Code(F) declared on class C,
	// entries[off + D] holds Code(F) or a deeper subclass override (declCID is a
	// subclass of C, NEVER a strict ancestor) for EVERY concrete subclass D of C.
	type selKey struct {
		name     string
		isGetter bool
		isSetter bool
	}
	type selAgg struct {
		classes      map[int]struct{}
		directMatch  bool
		allBool      bool
		allDouble    bool
		sharedRetCID int
	}
	votes := make(map[int]map[selKey]*selAgg)
	recordVote := func(off int, sk selKey, tm dispatchTargetMeta, subCIDs []int, direct bool) {
		m := votes[off]
		if m == nil {
			m = make(map[selKey]*selAgg, 2)
			votes[off] = m
		}
		agg := m[sk]
		if agg == nil {
			agg = &selAgg{
				classes:      make(map[int]struct{}, len(subCIDs)),
				allBool:      tm.returnsBool,
				allDouble:    tm.returnsDouble,
				sharedRetCID: tm.returnCID,
			}
			m[sk] = agg
		} else {
			agg.allBool = agg.allBool && tm.returnsBool
			agg.allDouble = agg.allDouble && tm.returnsDouble
			if agg.sharedRetCID != tm.returnCID {
				agg.sharedRetCID = 0
			}
		}
		for _, c := range subCIDs {
			agg.classes[c] = struct{}{}
		}
		if direct {
			agg.directMatch = true
		}
	}

	for tid, occs := range targetSlots {
		tm := targetMetaByID[tid]
		subs := concreteSubclasses[tm.declCID]
		if len(subs) == 0 || len(occs) == 0 {
			continue
		}
		sk := selKey{name: tm.selName, isGetter: tm.isGetter, isSetter: tm.isSetter}
		if len(subs) == 1 {
			subCID := subs[0]
			for _, k := range occs {
				off := k - subCID
				if off >= 0 {
					recordVote(off, sk, tm, subs, subCID == tm.declCID)
				}
			}
			continue
		}
		// Non-leaf declaring class: check candidate offsets from run starts
		// and verify the top-down FillTable invariant across every concrete subclass.
		minSub, maxSub := subs[0], subs[len(subs)-1]
		isSub := make(map[int]bool, len(subs))
		for _, d := range subs {
			isSub[d] = true
		}
		tested := make(map[int]bool, 8)
		for oi, k := range occs {
			if oi > 0 && k == occs[oi-1]+1 {
				continue
			}
			for _, subCID := range subs {
				off := k - subCID
				if off < 0 || off+minSub < 0 || off+maxSub > maxSlot || tested[off] {
					continue
				}
				tested[off] = true
				valid := true
				matchedAnyDirect := false
				var namedMatched []int
				for _, d := range subs {
					si := slots[off+d]
					if !si.present {
						valid = false
						break
					}
					if si.meta.selName == "" {
						continue // stub or unnamed entry (does not corroborate by itself)
					}
					if si.meta.selName != tm.selName || si.meta.isGetter != tm.isGetter || si.meta.isSetter != tm.isSetter {
						valid = false
						break
					}
					if !isSubclassOf(si.meta.declCID, tm.declCID) {
						valid = false
						break
					}
					namedMatched = append(namedMatched, d)
					if d == tm.declCID && si.targetID == tid {
						matchedAnyDirect = true
					}
				}
				// FillTable writes Code(F) only in F's own row, at offset + a
				// concrete subclass of F's class. A candidate that puts any
				// occurrence of this Code on another class is a shifted offset,
				// however neutral the unnamed slots it covers look.
				for _, k2 := range occs {
					if !isSub[k2-off] {
						valid = false
						break
					}
				}
				if valid && (len(namedMatched) >= 2 || matchedAnyDirect) {
					recordVote(off, sk, tm, namedMatched, matchedAnyDirect)
				}
			}
		}
	}

	// 5. Keep ONLY unambiguous corroborated offsets:
	// Per SDK @3.12.2 dispatch_table_generator.cc:631-664, RowFitter packs
	// size-1 (single-leaf) selectors into holes alongside multi-class selectors
	// at the same offset (especially optimal_offset = kOriginElement).
	// Therefore ANY selKey with len(classes) >= 2 OR directMatch == true is a
	// real occupying selector at `off`. If > 1 distinct occupying selectors
	// share `off`, fail closed (drop from unambiguous; known concrete receivers
	// still resolve via exact bySlot[off + receiverCID]).
	unambiguous := make(map[int]decompiler.DispatchSelectorInfo, len(votes))
	for off, m := range votes {
		var winner selKey
		var winnerAgg *selAgg
		occupants := 0
		for sk, agg := range m {
			if len(agg.classes) >= 2 || agg.directMatch {
				occupants++
				winner = sk
				winnerAgg = agg
			}
		}
		if occupants != 1 || winnerAgg == nil {
			continue
		}
		// For a lone size-1 directMatch, also ensure no uncorroborated rival voted at off.
		if len(winnerAgg.classes) < 2 && len(m) != 1 {
			continue
		}
		unambiguous[off] = decompiler.DispatchSelectorInfo{
			Name:          winner.name,
			IsGetter:      winner.isGetter,
			IsSetter:      winner.isSetter,
			ReturnsBool:   winnerAgg.allBool,
			ReturnsDouble: winnerAgg.allDouble,
			ReturnClassID: winnerAgg.sharedRetCID,
		}
	}

	return &DispatchSelectorTable{
		unambiguous: unambiguous,
		bySlot:      bySlot,
		isConcrete:  isConcrete,
		parentCID:   parentCID,
	}
}
