package analysis

import (
	"encoding/binary"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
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
	// returnsRecvClass declares the receiver's class (90) as the result
	// type; recvImplemented marks that class as implemented elsewhere.
	returnsRecvClass bool
	recvImplemented  bool
	// typetrackReturnsRecv: typetrack's exit types say the callee returns
	// the receiver's class (the fallback when the signature does not).
	typetrackReturnsRecv bool
}

const (
	fpuFixtureIntType    = 60
	fpuFixtureDoubleType = 61
	fpuFixtureRecvType   = 62
	fpuFixtureDoubleCID  = 77
	fpuFixtureRecvCID    = 90
)

// calleeFpuMask returns the FPU parameter mask buildCalleeByVA reports for f.
func calleeFpuMask(t *testing.T, f calleeFpuFixture) uint64 {
	t.Helper()
	return calleeFixtureInfo(t, f).FpuParamMask
}

// calleeFixtureInfo builds an AnalysisContext holding the single callee f and
// returns what buildCalleeByVA reports for it.
func calleeFixtureInfo(t *testing.T, f calleeFpuFixture) decompiler.CalleeInfo {
	t.Helper()
	resultType := cluster.RefNull
	if f.returnsRecvClass {
		resultType = fpuFixtureRecvType
	}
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
			{RefID: fpuFixtureRecvType, ClassID: fpuFixtureRecvCID, Nullability: cluster.TypeNullabilityNonNullable},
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
		Result:      result,
		Pool:        pl,
		Enrichment: &DecompileEnrichment{
			TypeParams:         naming.NewTypeParamResolver(result, pl),
			DoubleClassID:      fpuFixtureDoubleCID,
			ClassIsImplemented: map[int]bool{fpuFixtureRecvCID: f.recvImplemented},
			ParamFuncTypeByRef: map[int]*cluster.FuncTypeInfo{
				200: {RefID: 200, NumFixed: f.numFixed, NumOptional: f.numOptional, HasImplicit: f.hasImplicit, ParamTypesArrayRefID: 50, ResultTypeRefID: resultType},
			},
		},
	}
	if f.typetrackReturnsRecv {
		ctx.SymbolNames = map[uint64]string{0x10000: "f"}
		ctx.typeReturnClassByName = map[string]int{"f": fpuFixtureRecvCID}
	}
	info, ok := ctx.buildCalleeByVA()[0x10000]
	if !ok {
		t.Fatalf("no CalleeInfo for the fixture callee")
	}
	if info.FixedParams != f.fixedWithRecv {
		t.Fatalf("FixedParams = %d, want %d", info.FixedParams, f.fixedWithRecv)
	}
	return info
}

// D-F-07: a callee's declared return class types its result register only
// when no other class implements it as an interface.
func TestCalleeReturnClassSkipsImplementedClass(t *testing.T) {
	f := calleeFpuFixture{
		words:            []uint32{a64MovX0X3, a64Ret},
		paramTypes:       []int{fpuFixtureIntType},
		numFixed:         1,
		fixedWithRecv:    1,
		returnsRecvClass: true,
	}
	if got := calleeFixtureInfo(t, f).ReturnClassID; got != fpuFixtureRecvCID {
		t.Fatalf("unimplemented return class: ReturnClassID = %d, want %d (fixture check)", got, fpuFixtureRecvCID)
	}
	f.recvImplemented = true
	if got := calleeFixtureInfo(t, f).ReturnClassID; got != 0 {
		t.Fatalf("implemented return class must not type the result: ReturnClassID = %d", got)
	}

	// The same guard on typetrack's exit-type fallback.
	f.returnsRecvClass, f.typetrackReturnsRecv, f.recvImplemented = false, true, false
	if got := calleeFixtureInfo(t, f).ReturnClassID; got != fpuFixtureRecvCID {
		t.Fatalf("typetrack return class, unimplemented: ReturnClassID = %d, want %d (fixture check)", got, fpuFixtureRecvCID)
	}
	f.recvImplemented = true
	if got := calleeFixtureInfo(t, f).ReturnClassID; got != 0 {
		t.Fatalf("typetrack return class, implemented: ReturnClassID = %d, want 0", got)
	}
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
