package analysis

import (
	"reflect"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/typetrack"
)

func TestEnrichSignatureUsesSerializedResultTypeNotFunctionName(t *testing.T) {
	ct := &snapshot.CIDTable{Function: 6}
	owners := map[int]*cluster.NamedObject{
		100: {CID: ct.Function, RefID: 100, ResultTypeRefID: 300},
		101: {CID: ct.Function, RefID: 101, ResultTypeRefID: 300, SignatureRefID: 201},
	}
	pl := &naming.PoolLookups{
		CT:         ct,
		RefToNamed: owners,
		SourceTypeNames: map[int]string{
			300: "String",
			301: "int",
		},
	}
	resolver := naming.NewTypeParamResolver(&cluster.Result{}, pl)
	ctx := &AnalysisContext{
		Pool: pl,
		Enrichment: &DecompileEnrichment{
			TypeParams: resolver,
			ParamFuncTypeByRef: map[int]*cluster.FuncTypeInfo{
				201: {RefID: 201, ResultTypeRefID: 301},
			},
		},
	}

	legacy := &decompiler.FuncIR{Name: "clear"}
	ctx.enrichSignatureAndAsync(legacy, cluster.CodeRange{RefID: 1, OwnerRef: 100, Index: -1})
	if legacy.ReturnType != "String" {
		t.Fatalf("direct Function.result_type = %q, want String", legacy.ReturnType)
	}

	modern := &decompiler.FuncIR{Name: "isReady"}
	ctx.enrichSignatureAndAsync(modern, cluster.CodeRange{RefID: 2, OwnerRef: 101, Index: -1})
	if modern.ReturnType != "int" {
		t.Fatalf("FunctionType.result_type = %q, want int", modern.ReturnType)
	}
}

func TestEnrichSignatureUsesSerializedFunctionModifier(t *testing.T) {
	ct := &snapshot.CIDTable{Function: 6}
	owners := map[int]*cluster.NamedObject{
		100: {CID: ct.Function, RefID: 100, HasKindTag: true, FuncModifier: cluster.FunctionModifierAsync},
		101: {CID: ct.Function, RefID: 101, HasKindTag: true, FuncModifier: cluster.FunctionModifierSyncStar},
		102: {CID: ct.Function, RefID: 102, HasKindTag: true, FuncModifier: cluster.FunctionModifierAsyncStar},
		103: {CID: ct.Function, RefID: 103, HasKindTag: true, FuncModifier: cluster.FunctionModifierNone},
	}
	ctx := &AnalysisContext{
		Pool:       &naming.PoolLookups{CT: ct, RefToNamed: owners},
		Enrichment: &DecompileEnrichment{},
	}

	tests := []struct {
		ref                            int
		wantAsync, wantSync, wantAStar bool
	}{
		{100, true, false, false},
		{101, false, true, false},
		{102, true, false, true},
		{103, false, false, false},
	}
	for _, tt := range tests {
		fir := &decompiler.FuncIR{}
		ctx.enrichSignatureAndAsync(fir, cluster.CodeRange{OwnerRef: tt.ref, Index: -1})
		if fir.IsAsync != tt.wantAsync || fir.IsSyncStar != tt.wantSync || fir.IsAsyncStar != tt.wantAStar {
			t.Errorf("modifier owner %d => async=%v sync*=%v async*=%v, want %v/%v/%v",
				tt.ref, fir.IsAsync, fir.IsSyncStar, fir.IsAsyncStar, tt.wantAsync, tt.wantSync, tt.wantAStar)
		}
	}
}

func TestBuildClassLayoutsExcludesCompressedObjectHeader(t *testing.T) {
	result := &cluster.Result{Classes: []cluster.ClassInfo{{
		RefID:        10,
		NameRefID:    11,
		ClassID:      42,
		InstanceSize: 4,
		NextFieldOff: 4,
		TypeArgsOff:  cluster.NoTypeArguments,
	}}}
	pl := &naming.PoolLookups{RefToStr: map[int]string{11: "Widget"}}

	layouts := BuildClassLayouts(result, pl, true, false)
	if len(layouts) != 1 {
		t.Fatalf("layouts = %d, want 1", len(layouts))
	}
	if len(layouts[0].Fields) != 2 {
		t.Fatalf("compressed fields = %+v, want only offsets 8 and 12", layouts[0].Fields)
	}
	if layouts[0].Fields[0].ByteOffset != 8 || layouts[0].Fields[1].ByteOffset != 12 {
		t.Fatalf("compressed field offsets = %d,%d, want 8,12", layouts[0].Fields[0].ByteOffset, layouts[0].Fields[1].ByteOffset)
	}

	// ARM32 uses 4-byte words with a 1-word header (tags only), so word 1 (+0x4)
	// is the first real instance field and must NOT be dropped.
	arm32Layouts := BuildClassLayouts(result, pl, false, true)
	if len(arm32Layouts) != 1 || len(arm32Layouts[0].Fields) != 3 {
		t.Fatalf("arm32 fields = %+v, want 3 fields at offsets 4, 8, 12", arm32Layouts[0].Fields)
	}
	if arm32Layouts[0].Fields[0].ByteOffset != 4 || arm32Layouts[0].Fields[1].ByteOffset != 8 || arm32Layouts[0].Fields[2].ByteOffset != 12 {
		t.Fatalf("arm32 field offsets = %+v, want 4, 8, 12", arm32Layouts[0].Fields)
	}
}

func TestNamingConsumersUseGuardedVMBaseStrings(t *testing.T) {
	ct := &snapshot.CIDTable{OneByteString: 70}
	pl := &naming.PoolLookups{
		CT:           ct,
		RefToStr:     map[int]string{},
		VmRefToStr:   map[int]string{7: "Widget", 8: "package:app/widget.dart", 99: "WrongHighName"},
		VmRefCID:     map[int]int{7: ct.OneByteString, 8: ct.OneByteString, 99: ct.OneByteString},
		BaseObjLimit: 50,
	}

	result := &cluster.Result{
		Classes: []cluster.ClassInfo{
			{RefID: 10, NameRefID: 7, ClassID: 42, InstanceSize: 4, NextFieldOff: 4, TypeArgsOff: cluster.NoTypeArguments},
			{RefID: 11, NameRefID: 99, ClassID: 43, InstanceSize: 4, NextFieldOff: 4, TypeArgsOff: cluster.NoTypeArguments},
		},
		Scripts: []cluster.ScriptInfo{
			{RefID: 20, URLRef: 8},
			{RefID: 21, URLRef: 99},
		},
	}

	layouts := BuildClassLayouts(result, pl, true, false)
	if len(layouts) != 1 || layouts[0].ClassName != "Widget" {
		t.Fatalf("class layouts from VM-base names = %+v, want only Widget", layouts)
	}

	scripts := BuildScripts(result, pl)
	if len(scripts) != 2 || scripts[0].URL != "package:app/widget.dart" || scripts[1].URL != "" {
		t.Fatalf("script URL guarded VM fallback = %+v", scripts)
	}
}

func TestBuildFieldTypeByClassOffsetResolvesHostOffsetReference(t *testing.T) {
	result := &cluster.Result{
		Classes: []cluster.ClassInfo{{RefID: 10, ClassID: 42}},
		Types:   []cluster.TypeInfo{{RefID: 20, ClassID: 99}},
		Fields: []cluster.FieldInfo{{
			RefID:      30,
			OwnerRefID: 10,
			TypeRefID:  20,
			HostOffset: 777,
		}},
		MintValues: map[int]int64{777: 3},
	}
	pl := &naming.PoolLookups{}

	compressed := BuildFieldTypeByClassOffset(result, pl, true, nil)
	if got := compressed[42][12]; got != 99 {
		t.Fatalf("compressed field type at byte offset 12 = %d, want 99", got)
	}
	if _, exists := compressed[42][777]; exists {
		t.Fatal("raw HostOffset reference leaked into byte-offset map")
	}

	uncompressed := BuildFieldTypeByClassOffset(result, pl, false, nil)
	if got := uncompressed[42][24]; got != 99 {
		t.Fatalf("uncompressed field type at byte offset 24 = %d, want 99", got)
	}
}

// D-F-07: a field declared as a class that another class implements does not
// type the loaded value: the object may be the implementing class. The class
// may live in the isolate or in the VM snapshot (a core class the app
// implements); the field-type map counts both, as ClassIsImplemented does.
func TestBuildFieldTypeByClassOffsetSkipsImplementedType(t *testing.T) {
	const implementedBit = 1 // Class::ImplementedBit, cluster.ClassInfo.IsImplemented
	build := func(isolateBits, vmBits uint32) map[int]map[int64]int {
		ctx := &AnalysisContext{
			Result: &cluster.Result{
				Classes: []cluster.ClassInfo{{RefID: 10, ClassID: 42}, {RefID: 11, ClassID: 99, StateBits: isolateBits}},
				Types:   []cluster.TypeInfo{{RefID: 20, ClassID: 99}},
				Fields: []cluster.FieldInfo{{
					RefID: 30, OwnerRefID: 10, TypeRefID: 20, HostOffset: 777,
				}},
				MintValues: map[int]int64{777: 3},
			},
			VMResult: &cluster.Result{Classes: []cluster.ClassInfo{{RefID: 5, ClassID: 98, StateBits: vmBits}}},
			Pool:     &naming.PoolLookups{},
			Info:     &snapshot.Info{Version: &snapshot.VersionProfile{DartVersion: "3.12.2", CompressedPointers: true, CIDs: &snapshot.CIDTable{}}},
		}
		if vmBits != 0 {
			// The field's declared class is the VM one.
			ctx.Result.Classes = ctx.Result.Classes[:1]
			ctx.Result.Types[0].ClassID = 98
		}
		if err := ctx.EnsureDecompileMaps(); err != nil {
			t.Fatal(err)
		}
		return ctx.Enrichment.FieldTypeByClassOffset
	}
	if got := build(0, 0)[42][12]; got != 99 {
		t.Fatalf("unimplemented field type = %d, want 99 (fixture check)", got)
	}
	if got, ok := build(1<<implementedBit, 0)[42][12]; ok {
		t.Fatalf("implemented isolate class %d typed the field", got)
	}
	if got, ok := build(0, 1<<implementedBit)[42][12]; ok {
		t.Fatalf("implemented VM class %d typed the field", got)
	}
}

func TestPatchClassOwnedFieldFeedsLayoutsAndTypeChains(t *testing.T) {
	ct := &snapshot.CIDTable{PatchClass: 6}
	result := &cluster.Result{
		Classes: []cluster.ClassInfo{{
			RefID: 10, NameRefID: 11, ClassID: 42, InstanceSize: 4, NextFieldOff: 4,
			TypeArgsOff: cluster.NoTypeArguments,
		}},
		Types: []cluster.TypeInfo{{RefID: 20, ClassID: 99}},
		Fields: []cluster.FieldInfo{{
			RefID: 30, NameRefID: 31, OwnerRefID: 50, TypeRefID: 20, HostOffset: 777,
		}},
		MintValues: map[int]int64{777: 3},
	}
	pl := &naming.PoolLookups{
		CT:       ct,
		RefToStr: map[int]string{11: "Widget", 31: "child"},
		RefToNamed: map[int]*cluster.NamedObject{
			50: {RefID: 50, CID: ct.PatchClass, OwnerRefID: 10},
		},
	}

	layouts := BuildClassLayouts(result, pl, true, false)
	if len(layouts) != 1 || len(layouts[0].Fields) != 2 {
		t.Fatalf("layouts = %#v, want one 2-slot class", layouts)
	}
	if got := layouts[0].Fields[1]; got.ByteOffset != 12 || got.Name != "child" || got.SlotType != slotInstanceField {
		t.Fatalf("patched field layout = %#v, want child at byte offset 12", got)
	}
	types := BuildFieldTypeByClassOffset(result, pl, true, nil)
	if got := types[42][12]; got != 99 {
		t.Fatalf("patched field type at byte offset 12 = %d, want 99", got)
	}
}

func TestRunTypeInferenceStagePropagatesParseFailure(t *testing.T) {
	opts := &Opts{OutDir: t.TempDir(), Quiet: true}
	profile := &snapshot.VersionProfile{
		DartVersion:              "3.12.2",
		ObjectStoreAOTFieldCount: 1,
		CodeTextOffsetDelta:      true,
		CIDs:                     &snapshot.CIDTable{},
	}
	info := &snapshot.Info{Version: profile, IsolateData: snapshot.Region{Data: nil}}

	_, err := RunTypeInferenceStage(opts, true, &naming.PoolLookups{}, &cluster.Result{}, nil, nil, 0, 0, info, nil, nil, nil, nil)
	if err == nil {
		t.Fatal("type inference parse failure was silently downgraded to success")
	}
}

func TestRunTypeInferenceStageRejectsMissingPrerequisites(t *testing.T) {
	opts := &Opts{OutDir: t.TempDir(), Quiet: true}
	base := snapshot.VersionProfile{
		DartVersion:              "3.12.2",
		ObjectStoreAOTFieldCount: 1,
		CodeTextOffsetDelta:      true,
		CIDs:                     &snapshot.CIDTable{},
	}
	tests := []struct {
		name    string
		profile *snapshot.VersionProfile
		pl      *naming.PoolLookups
	}{
		{"missing pool", &base, nil},
		{"missing cids", &snapshot.VersionProfile{DartVersion: "3.12.2", ObjectStoreAOTFieldCount: 1, CodeTextOffsetDelta: true}, &naming.PoolLookups{}},
		{"unverified object store", &snapshot.VersionProfile{DartVersion: "3.12.2", CodeTextOffsetDelta: true, CIDs: &snapshot.CIDTable{}}, &naming.PoolLookups{}},
		{"missing code locator", &snapshot.VersionProfile{DartVersion: "3.12.2", ObjectStoreAOTFieldCount: 1, CIDs: &snapshot.CIDTable{}}, &naming.PoolLookups{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &snapshot.Info{Version: tt.profile}
			if _, err := RunTypeInferenceStage(opts, true, tt.pl, &cluster.Result{}, nil, nil, 0, 0, info, nil, nil, nil, nil); err == nil {
				t.Fatal("missing type-inference prerequisite was silently accepted")
			}
		})
	}
}

func TestBuildClassNameToIDDropsAmbiguousShortNames(t *testing.T) {
	layouts := []DartClassLayout{
		{ClassName: "State", ClassID: 10},
		{ClassName: "Unique", ClassID: 20},
		{ClassName: "State", ClassID: 30},
	}
	got := BuildClassNameToID(layouts)
	if _, ok := got["State"]; ok {
		t.Fatalf("ambiguous short class name survived lookup: %#v", got)
	}
	if got["Unique"] != 20 {
		t.Fatalf("unique class mapping = %#v, want Unique->20", got)
	}
}

func TestBuildSelectorTargetsUsesSelectorImmediate(t *testing.T) {
	ctx := &typetrack.TypeContext{MethodNameToSelectorImms: map[string][]int{
		"A.foo": {7, 7},
		"B.foo": {7},
		"bar":   {-3},
	}}
	got := buildSelectorTargets(ctx)
	if !reflect.DeepEqual(got[7], []string{"A.foo", "B.foo"}) {
		t.Fatalf("selector 7 targets = %#v", got[7])
	}
	if !reflect.DeepEqual(got[-3], []string{"bar"}) {
		t.Fatalf("selector -3 targets = %#v", got[-3])
	}
}

func TestBuildClosureContextOffsetsDart313(t *testing.T) {
	result := &cluster.Result{
		Classes: []cluster.ClassInfo{
			{RefID: 10, ClassID: 50, TypeParamsRefID: cluster.RefNull}, // non-generic class
			{RefID: 11, ClassID: 51, TypeParamsRefID: 99},              // generic class
		},
		FuncTypes: []cluster.FuncTypeInfo{
			// Plain non-generic closure in non-generic parent: ctxIdx=0 -> 32
			{RefID: 201, TypeParamsRefID: cluster.RefNull, HasTypeParamCounts: true, NumParentTypeArguments: 0},
			// Closure in generic parent (parent_function WSR-dropped, no ClosureData!): ctxIdx=1 -> 36
			{RefID: 202, TypeParamsRefID: cluster.RefNull, HasTypeParamCounts: true, NumParentTypeArguments: 1},
			// Generic closure in generic parent: hasDelayed + hasFuncTA -> ctxIdx=2 -> 40
			{RefID: 203, TypeParamsRefID: 98, HasTypeParamCounts: true, NumParentTypeArguments: 2},
			// Missing packed_type_parameter_counts_: MUST fail closed
			{RefID: 204, TypeParamsRefID: cluster.RefNull, HasTypeParamCounts: false},
		},
	}
	pl := &naming.PoolLookups{
		CT: &snapshot.CIDTable{},
		RefToNamed: map[int]*cluster.NamedObject{
			1001: {RefID: 1001, OwnerRefID: 10, FuncKind: cluster.FunctionKindClosure, SignatureRefID: 201},
			1002: {RefID: 1002, OwnerRefID: 10, FuncKind: cluster.FunctionKindClosure, SignatureRefID: 202},
			1003: {RefID: 1003, OwnerRefID: 10, FuncKind: cluster.FunctionKindClosure, SignatureRefID: 203},
			1004: {RefID: 1004, OwnerRefID: 10, FuncKind: cluster.FunctionKindClosure, SignatureRefID: 204},
			1005: {RefID: 1005, OwnerRefID: 11, FuncKind: cluster.FunctionKindClosure, SignatureRefID: 201},
		},
	}
	funcTypes := make(map[int]*cluster.FuncTypeInfo, len(result.FuncTypes))
	for i := range result.FuncTypes {
		funcTypes[result.FuncTypes[i].RefID] = &result.FuncTypes[i]
	}
	got := BuildClosureContextOffsets(result, pl, funcTypes, "3.13.0", true)
	if got[1001] != 32 {
		t.Errorf("plain closure offset = %d, want 32", got[1001])
	}
	if got[1002] != 36 {
		t.Errorf("generic-parent closure (WSR-dropped parent) offset = %d, want 36", got[1002])
	}
	if got[1003] != 40 {
		t.Errorf("generic closure in generic parent offset = %d, want 40", got[1003])
	}
	if _, ok := got[1004]; ok {
		t.Errorf("closure without HasTypeParamCounts MUST fail closed, got %d", got[1004])
	}
	if _, ok := got[1005]; ok {
		t.Errorf("closure in generic class MUST fail closed, got %d", got[1005])
	}
}
