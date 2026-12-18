package analysis

import (
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
)

func TestBuildPre218Continuations(t *testing.T) {
	ct := &snapshot.CIDTable{Function: 10, Code: 20}
	pl := &naming.PoolLookups{
		CT: ct,
		RefToStr: map[int]string{
			1: "outerAsync",
			2: ":async_op",
			3: "outerSync212",
			4: ":sync_op_gen",
			5: ":sync_op",
			6: "outerSync210",
			7: ":sync_op_gen",
			8: "<anonymous closure>",
			9: "outerAmbiguous",
		},
		RefToNamed: map[int]*cluster.NamedObject{},
	}

	result := &cluster.Result{
		Named: []cluster.NamedObject{
			{RefID: 100, CID: ct.Function, NameRefID: 1, HasKindTag: true, FuncModifier: cluster.FunctionModifierAsync},
			{RefID: 101, CID: ct.Function, NameRefID: 2, DataRefID: 500},
			{RefID: 200, CID: ct.Function, NameRefID: 3, HasKindTag: true, FuncModifier: cluster.FunctionModifierSyncStar},
			{RefID: 201, CID: ct.Function, NameRefID: 4, DataRefID: 501},
			{RefID: 202, CID: ct.Function, NameRefID: 5, DataRefID: 502},
			{RefID: 300, CID: ct.Function, NameRefID: 6, HasKindTag: true, FuncModifier: cluster.FunctionModifierSyncStar},
			{RefID: 301, CID: ct.Function, NameRefID: 7, DataRefID: 503},
			{RefID: 302, CID: ct.Function, NameRefID: 8, DataRefID: 504},
			// Ambiguous outer with two :async_op children must fail closed.
			{RefID: 400, CID: ct.Function, NameRefID: 9, HasKindTag: true, FuncModifier: cluster.FunctionModifierAsync},
			{RefID: 401, CID: ct.Function, NameRefID: 2, DataRefID: 505},
			{RefID: 402, CID: ct.Function, NameRefID: 2, DataRefID: 506},
		},
		ClosureData: []cluster.ClosureDataInfo{
			{RefID: 500, ParentFunctionRef: 100},
			{RefID: 501, ParentFunctionRef: 200},
			{RefID: 502, ParentFunctionRef: 201},
			{RefID: 503, ParentFunctionRef: 300},
			{RefID: 504, ParentFunctionRef: 301},
			{RefID: 505, ParentFunctionRef: 400},
			{RefID: 506, ParentFunctionRef: 400},
		},
	}
	for i := range result.Named {
		pl.RefToNamed[result.Named[i].RefID] = &result.Named[i]
	}

	ranges := []cluster.CodeRange{
		// Zero-sized duplicate must be skipped in favor of real range.
		{RefID: 900, OwnerRef: 101, PCOffset: 0x1000, Size: 0},
		{RefID: 901, OwnerRef: 101, PCOffset: 0x1000, Size: 64},
		{RefID: 902, OwnerRef: 202, PCOffset: 0x2000, Size: 80},
		{RefID: 903, OwnerRef: 302, PCOffset: 0x3000, Size: 96},
	}

	contByFunc, contKindByFunc := buildPre218Continuations(result, pl, ranges, nil)
	if got := contByFunc[100]; got.Kind != "async" || got.Range.RefID != 901 || got.Range.Size != 64 {
		t.Fatalf("async continuation mismatch: %+v", got)
	}
	if got := contByFunc[200]; got.Kind != "sync*" || got.Range.RefID != 902 {
		t.Fatalf("Dart 2.12+ sync* continuation mismatch: %+v", got)
	}
	if got := contByFunc[300]; got.Kind != "sync*" || got.Range.RefID != 903 {
		t.Fatalf("Dart 2.10 sync* <anonymous closure> continuation mismatch: %+v", got)
	}
	if _, exists := contByFunc[400]; exists {
		t.Fatalf("ambiguous parent 400 must fail closed")
	}
	if contKindByFunc[101] != "async" || contKindByFunc[202] != "sync*" || contKindByFunc[302] != "sync*" {
		t.Fatalf("contKindByFunc mismatch: %+v", contKindByFunc)
	}
}
