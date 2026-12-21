package naming

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/snapshot"
)

func TestFormatTypedDataAndExtractConstants(t *testing.T) {
	ct := snapshot.ProfileForVersion("3.12.2").CIDs
	stride := ct.TypedDataCidStride // 4 on Dart >= 3.2 (Internal, View, External, UnmodifiableView)
	if stride != 4 {
		t.Fatalf("expected TypedDataCidStride=4 for 3.12.2, got %d", stride)
	}
	uint8CID := ct.TypedDataInt8ArrayCid + stride*1        // Uint8List (Internal)
	extUint8CID := ct.TypedDataInt8ArrayCid + stride*1 + 2 // ExternalTypedDataUint8Array
	int32CID := ct.TypedDataInt8ArrayCid + stride*5        // Int32List
	f64CID := ct.TypedDataInt8ArrayCid + stride*10         // Float64List

	i32Bytes := make([]byte, 8)
	binary.LittleEndian.PutUint32(i32Bytes[0:4], uint32(0xfffffffe)) // -2
	binary.LittleEndian.PutUint32(i32Bytes[4:8], 42)

	f64Bytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(f64Bytes, math.Float64bits(3.5))

	tdU8 := cluster.TypedDataPayload{RefID: 10, CID: uint8CID, ElementSize: 1, Length: 4, Data: []byte{0xde, 0xad, 0xbe, 0xef}}
	tdExtU8 := cluster.TypedDataPayload{RefID: 13, CID: extUint8CID, ElementSize: 1, Length: 2, Data: []byte{0xca, 0xfe}}
	tdI32 := cluster.TypedDataPayload{RefID: 11, CID: int32CID, ElementSize: 4, Length: 2, Data: i32Bytes}
	tdF64 := cluster.TypedDataPayload{RefID: 12, CID: f64CID, ElementSize: 8, Length: 1, Data: f64Bytes}

	if got := FormatTypedData(tdU8, ct, 2); got != "Uint8List[0xde, 0xad, ... (4 total)]" {
		t.Fatalf("FormatTypedData(Uint8List) = %q", got)
	}
	if got := FormatTypedData(tdExtU8, ct, 8); got != "Uint8List[0xca, 0xfe]" {
		t.Fatalf("FormatTypedData(ExternalUint8List) = %q", got)
	}
	if got := FormatTypedData(tdI32, ct, 8); got != "Int32List[-2, 42]" {
		t.Fatalf("FormatTypedData(Int32List) = %q", got)
	}
	if got := FormatTypedData(tdF64, ct, 8); got != "Float64List[3.5]" {
		t.Fatalf("FormatTypedData(Float64List) = %q", got)
	}
	// ByteDataViewCid (upper bound) must not misclassify as a TypedData list group.
	if ct.ByteDataViewCid > 0 {
		tdBD := cluster.TypedDataPayload{RefID: 14, CID: ct.ByteDataViewCid, ElementSize: 1, Length: 1, Data: []byte{0x01}}
		if got := FormatTypedData(tdBD, ct, 8); !strings.HasPrefix(got, "TypedData_") {
			t.Fatalf("ByteDataViewCid should fall back to TypedData_<cid>, got %q", got)
		}
	}
	// Verify older Dart <=2.18 profile (stride 3) decodes Float64List accurately too.
	ctOld := snapshot.ProfileForVersion("2.17.6").CIDs
	if ctOld.TypedDataCidStride != 3 {
		t.Fatalf("expected TypedDataCidStride=3 for 2.17.6, got %d", ctOld.TypedDataCidStride)
	}
	tdF64Old := cluster.TypedDataPayload{RefID: 15, CID: ctOld.TypedDataInt8ArrayCid + 3*10, ElementSize: 8, Length: 1, Data: f64Bytes}
	if got := FormatTypedData(tdF64Old, ctOld, 8); got != "Float64List[3.5]" {
		t.Fatalf("FormatTypedData(2.17.6 Float64List) = %q", got)
	}

	res := &cluster.Result{
		Header: cluster.Header{NumBaseObjects: 5},
		Strings: []cluster.ParsedString{
			{RefID: 20, Value: "Point"},
			{RefID: 21, Value: "origin"},
		},
		Classes: []cluster.ClassInfo{
			{RefID: 30, ClassID: 250, NameRefID: 20},
		},
		MintValues: map[int]int64{40: 7},
		Pool: []cluster.PoolEntry{
			{Index: 0, Kind: cluster.PoolTagged, RefID: 10},
		},
		TypedDataByRef: map[int]cluster.TypedDataPayload{
			10: tdU8,
		},
		Instances: []cluster.InstanceInfo{
			{RefID: 50, CID: 250, NumFieldSlots: 2, Fields: []cluster.InstanceFieldRef{
				{ByteOffset: 8, Ref: 21},
				{ByteOffset: 12, Ref: 40},
			}},
		},
		Arrays: []cluster.ArrayInfo{
			{RefID: 60, ElementRefIDs: []int{21, 40, 50}},
		},
		Clusters: []cluster.ClusterMeta{
			{CID: ct.ImmutableArray, StartRef: 60, StopRef: 61},
		},
	}
	pl := BuildPoolLookups(res, ct, nil, true, -1, "3.12.2")
	fieldNames := map[int]map[int64]string{
		250: {8: "label", 12: "x"},
	}
	gotInst, ok := pl.FormatConstObjectDeep(50, fieldNames, 8, 3)
	if !ok || gotInst != `const Point{label: "origin", x: 7}` {
		t.Fatalf("FormatConstObjectDeep(Point) = (%q, %v)", gotInst, ok)
	}
	gotArr, ok := pl.FormatConstObjectDeep(60, fieldNames, 8, 3)
	if !ok || !strings.Contains(gotArr, `const Point{label: "origin", x: 7}`) {
		t.Fatalf("FormatConstObjectDeep(Array) = (%q, %v)", gotArr, ok)
	}
	consts := ExtractConstants(res, pl, fieldNames, 8)
	if len(consts) != 3 {
		t.Fatalf("ExtractConstants len = %d, want 3: %+v", len(consts), consts)
	}
	// Verify PoolIndex == 0 is preserved in JSON serialization (not omitted).
	for _, c := range consts {
		if c.RefID == 10 {
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if !strings.Contains(string(b), `"pool_index":0`) {
				t.Fatalf("expected pool_index:0 in JSON, got %s", string(b))
			}
		}
	}
}

// D-F-10: a table over the capture cap is still a constant: it is listed with
// its real size and a preview that says its bytes were not read, rather than
// rendering as an empty list or disappearing.
func TestExtractConstantsReportsOmittedTypedData(t *testing.T) {
	ct := snapshot.ProfileForVersion("3.12.2").CIDs
	uint8CID := ct.TypedDataInt8ArrayCid + ct.TypedDataCidStride
	omitted := cluster.TypedDataPayload{RefID: 10, CID: uint8CID, ElementSize: 1, Length: 300000, Omitted: true}
	want := "Uint8List(300000 elements, 300000 bytes; over the capture cap, not decoded)"
	if got := FormatTypedData(omitted, ct, 8); got != want {
		t.Fatalf("FormatTypedData(omitted) = %q, want %q", got, want)
	}
	res := &cluster.Result{TypedDataByRef: map[int]cluster.TypedDataPayload{10: omitted}}
	pl := BuildPoolLookups(res, ct, nil, true, -1, "3.12.2")
	consts := ExtractConstants(res, pl, nil, 8)
	if len(consts) != 1 || consts[0].ByteLen != 300000 || consts[0].Length != 300000 || consts[0].Preview != want {
		t.Fatalf("ExtractConstants(omitted) = %+v", consts)
	}
}
