package analysis

import (
	"encoding/binary"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/naming"
	"aotopsy/internal/snapshot"
)

const (
	a64FaddD0D0D0 = 0x1E602800 // fadd d0, d0, d0: reads v0 on entry
	a64MovX0X3    = 0xAA0303E0 // mov x0, x3
	a64Ret        = 0xD65F03C0
)

// calleeFpuFixture is one 3.12.2 ARM64 callee: its machine code, its
// FunctionType parameter types (type ref ids into the fixture's Types) and
// its Function parameter counts.
type calleeFpuFixture struct {
	words       []uint32
	paramTypes  []int
	hasImplicit bool
	numFixed    int // FunctionType fixed params, implicit receiver excluded
	numOptional int
	// Function.num_fixed_parameters (receiver included) and optional count.
	fixedWithRecv int
	optional      int
}

const (
	fpuFixtureIntType    = 60
	fpuFixtureDoubleType = 61
	fpuFixtureRecvType   = 62
	fpuFixtureDoubleCID  = 77
)

// calleeFpuMask builds an AnalysisContext holding the single callee f and
// returns the FPU parameter mask buildCalleeByVA reports for it.
func calleeFpuMask(t *testing.T, f calleeFpuFixture) uint64 {
	t.Helper()
	code := make([]byte, 4*len(f.words))
	for i, w := range f.words {
		binary.LittleEndian.PutUint32(code[4*i:], w)
	}
	ct := &snapshot.CIDTable{Function: 6}
	result := &cluster.Result{
		Arrays: []cluster.ArrayInfo{{RefID: 50, ElementRefIDs: f.paramTypes}},
		Types: []cluster.TypeInfo{
			{RefID: fpuFixtureIntType, ClassID: 70, Nullability: cluster.TypeNullabilityNonNullable},
			{RefID: fpuFixtureDoubleType, ClassID: fpuFixtureDoubleCID, Nullability: cluster.TypeNullabilityNonNullable},
			{RefID: fpuFixtureRecvType, ClassID: 90, Nullability: cluster.TypeNullabilityNonNullable},
		},
	}
	pl := &naming.PoolLookups{
		CT: ct,
		RefToNamed: map[int]*cluster.NamedObject{
			100: {CID: ct.Function, RefID: 100, SignatureRefID: 200},
		},
		CodeNames: map[int]naming.CodeNameInfo{
			1: {MayUseRegisterCC: true, ParamCountKnown: true, FixedParamsWithReceiver: f.fixedWithRecv, OptionalParams: f.optional},
		},
	}
	ctx := &AnalysisContext{
		Ranges:      []cluster.CodeRange{{RefID: 1, OwnerRef: 100, Index: -1, PCOffset: 0x100, Size: uint32(len(code))}},
		Code:        code,
		CodeVA:      0x10000,
		CodeOff:     0x100,
		IsARM64:     true,
		DartVersion: "3.12.2",
		Pool:        pl,
		Enrichment: &DecompileEnrichment{
			TypeParams:    naming.NewTypeParamResolver(result, pl),
			DoubleClassID: fpuFixtureDoubleCID,
			ParamFuncTypeByRef: map[int]*cluster.FuncTypeInfo{
				200: {RefID: 200, NumFixed: f.numFixed, NumOptional: f.numOptional, HasImplicit: f.hasImplicit, ParamTypesArrayRefID: 50, ResultTypeRefID: cluster.RefNull},
			},
		},
	}
	info, ok := ctx.buildCalleeByVA()[0x10000]
	if !ok {
		t.Fatalf("no CalleeInfo for the fixture callee")
	}
	if info.FixedParams != f.fixedWithRecv {
		t.Fatalf("FixedParams = %d, want %d", info.FixedParams, f.fixedWithRecv)
	}
	return info.FpuParamMask
}

// D-F-01: the SDK passes a parameter in an FPU register only when TFA's
// unboxing metadata says so (dart_calling_conventions.cc:70-99 and
// flow_graph.cc:105-118 @3.12.2), and that metadata is not in the AOT
// snapshot. A declared `double` is boxed for entry points, natives,
// dynamically-extendable classes or a selector partition that sees
// non-doubles, so the declared type alone must not move an argument into the
// FPU lane: the caller would drop the last CPU argument.
func TestCalleeFpuMaskRequiresCalleeEvidence(t *testing.T) {
	static3 := calleeFpuFixture{
		paramTypes:    []int{fpuFixtureIntType, fpuFixtureDoubleType, fpuFixtureIntType}, // f(int a, double b, int c)
		numFixed:      3,
		fixedWithRecv: 3,
	}

	boxed := static3
	boxed.words = []uint32{a64MovX0X3, a64Ret} // never reads v0: b came boxed in x2
	if got := calleeFpuMask(t, boxed); got != 0 {
		t.Errorf("callee that never reads v0 got FpuParamMask %#b; a declared double is no proof of unboxed passing", got)
	}

	unboxed := static3
	unboxed.words = []uint32{a64FaddD0D0D0, a64Ret}
	if got := calleeFpuMask(t, unboxed); got != 1<<1 {
		t.Errorf("callee reading v0 on entry: FpuParamMask = %#b, want %#b", got, 1<<1)
	}
}

// D-F-11: the mask is aligned like the callee side does it, from
// FunctionType.HasImplicit, and only fixed positional parameters can be
// unboxed (flow_graph.cc:100 @3.12.2 boxes every optional parameter), so an
// optional parameter in the type list must not cost the fixed double its bit.
func TestCalleeFpuMaskAlignsByImplicitReceiverWithOptionalParams(t *testing.T) {
	got := calleeFpuMask(t, calleeFpuFixture{
		words:         []uint32{a64FaddD0D0D0, a64Ret},
		paramTypes:    []int{fpuFixtureRecvType, fpuFixtureDoubleType, fpuFixtureIntType}, // this, double x, [int y]
		hasImplicit:   true,
		numFixed:      1,
		numOptional:   1,
		fixedWithRecv: 2,
		optional:      1,
	})
	if got != 1<<1 {
		t.Fatalf("instance method (this, double x, [int y]): FpuParamMask = %#b, want %#b", got, 1<<1)
	}
}
