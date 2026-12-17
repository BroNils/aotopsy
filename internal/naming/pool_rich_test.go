package naming

import (
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/snapshot"
)

func TestResolvePoolDisplayRichConstants(t *testing.T) {
	ct := &snapshot.CIDTable{
		Class:          5,
		Library:        12,
		Function:       14,
		Closure:        50,
		ImmutableArray: 77,
		OneByteString:  80,
		TwoByteString:  81,
		String:         79,
		Type:           40,
	}
	res := &cluster.Result{
		Header: cluster.Header{NumBaseObjects: 5},
		Strings: []cluster.ParsedString{
			{RefID: 10, Value: "_Enum@0150898"},
			{RefID: 11, Value: "Brightness"},
			{RefID: 12, Value: "dark"},
			{RefID: 13, Value: "Duration"},
			{RefID: 14, Value: "EmptyConst"},
			{RefID: 15, Value: "Foo"},
			{RefID: 16, Value: "bar"},
			{RefID: 17, Value: "<anonymous closure>"},
			{RefID: 18, Value: "hello"},
			{RefID: 19, Value: "Pair"},
			{RefID: 20, Value: "Pair.foo"},
			{RefID: 21, Value: "Enhanced"},
			{RefID: 22, Value: "red"},
			{RefID: 23, Value: "extra"},
			{RefID: 24, Value: "dart:core"},
			{RefID: 25, Value: "package:app/main.dart"},
			{RefID: 26, Value: "CompressedEnum"},
			{RefID: 27, Value: "light"},
			{RefID: 28, Value: "FakeEnum"},
			{RefID: 29, Value: "_Base@123&_Mixin@456"},
		},
		Named: []cluster.NamedObject{
			{RefID: 30, CID: ct.Class, NameRefID: 15},                    // class Foo
			{RefID: 31, CID: ct.Function, NameRefID: 16, OwnerRefID: 30}, // Foo.bar
			{RefID: 32, CID: ct.Function, NameRefID: 17},                 // truly unattributed <anonymous closure>
			{RefID: 33, CID: ct.Function, NameRefID: 17, OwnerRefID: 30}, // Foo.<anonymous closure>
			{RefID: 34, CID: ct.Library, NameRefID: 24},                  // dart:core
			{RefID: 35, CID: ct.Library, NameRefID: 25},                  // package:app/main.dart
		},
		Classes: []cluster.ClassInfo{
			{RefID: 40, ClassID: 200, NameRefID: 10, LibraryRefID: 34, StateBits: 1 << 4}, // dart:core._Enum
			{RefID: 41, ClassID: 201, NameRefID: 11, LibraryRefID: 35, SuperTypeRefID: 50},
			{RefID: 42, ClassID: 202, NameRefID: 13, LibraryRefID: 34}, // Duration
			{RefID: 43, ClassID: 203, NameRefID: 14, LibraryRefID: 35}, // EmptyConst
			{RefID: 44, ClassID: 204, NameRefID: 19, LibraryRefID: 35}, // Pair (non-enum!)
			{RefID: 45, ClassID: 205, NameRefID: 21, LibraryRefID: 35, SuperTypeRefID: 50},
			{RefID: 46, ClassID: 206, NameRefID: 26, LibraryRefID: 35, SuperTypeRefID: 50}, // CompressedEnum
			// User-defined `_Enum` outside dart:core MUST NOT shadow dart:core._Enum.
			{RefID: 47, ClassID: 207, NameRefID: 10, LibraryRefID: 35, StateBits: 1 << 4},
			{RefID: 48, ClassID: 208, NameRefID: 28, LibraryRefID: 35, SuperTypeRefID: 51}, // FakeEnum extends user _Enum
			{RefID: 49, ClassID: 209, NameRefID: 29, LibraryRefID: 35},                     // mixin _Base&_Mixin
		},
		Types: []cluster.TypeInfo{
			{RefID: 50, ClassID: 200}, // Type(dart:core._Enum)
			{RefID: 51, ClassID: 207}, // Type(package:app._Enum)
		},
		Closures: []cluster.ClosureInfo{
			{RefID: 60, FunctionRef: 31}, // Closure(Foo.bar)
			{RefID: 61, FunctionRef: 32}, // Closure(<anonymous closure>)
			{RefID: 62, FunctionRef: 33}, // Closure(Foo.<anonymous closure>)
		},
		Instances: []cluster.InstanceInfo{
			{RefID: 70, CID: 201, NumFieldSlots: 2, Fields: []cluster.InstanceFieldRef{{ByteOffset: 12, Ref: 12}}}, // Brightness.dark (uncompressed 2-slot)
			{RefID: 71, CID: 202, NumFieldSlots: 1}, // Duration (non-empty)
			{RefID: 72, CID: 203, NumFieldSlots: 0}, // EmptyConst() (0-field)
			{RefID: 73, CID: 204, NumFieldSlots: 2, Fields: []cluster.InstanceFieldRef{{ByteOffset: 12, Ref: 20}}},                                                      // Pair(1, "Pair.foo") - NOT an enum
			{RefID: 74, CID: 205, NumFieldSlots: 3, Fields: []cluster.InstanceFieldRef{{ByteOffset: 8, Ref: 90}, {ByteOffset: 12, Ref: 22}, {ByteOffset: 16, Ref: 23}}}, // Enhanced.red (boxed index=90)
			{RefID: 75, CID: 206, NumFieldSlots: 3, Fields: []cluster.InstanceFieldRef{{ByteOffset: 16, Ref: 27}}},                                                      // CompressedEnum.light (compressed 3-slot unboxed index)
			{RefID: 76, CID: 208, NumFieldSlots: 2, Fields: []cluster.InstanceFieldRef{{ByteOffset: 12, Ref: 12}}},                                                      // FakeEnum (extends user _Enum, NOT dart:core._Enum)
			{RefID: 77, CID: 209, NumFieldSlots: 0}, // mixin _Base&_Mixin
		},
		Arrays: []cluster.ArrayInfo{
			{RefID: 80, ElementRefIDs: nil},
			{RefID: 81, ElementRefIDs: []int{18, 90, 1, 70}},             // ["hello", 7, null, Brightness.dark]
			{RefID: 82, ElementRefIDs: []int{1, 1, 1, 1, 1, 1, 1, 1, 1}}, // >8 elements
		},
		MintValues: map[int]int64{90: 7},
		Clusters: []cluster.ClusterMeta{
			{CID: ct.OneByteString, StartRef: 10, StopRef: 30},
			{CID: ct.Closure, StartRef: 60, StopRef: 63},
			{CID: 201, StartRef: 70, StopRef: 71},
			{CID: 202, StartRef: 71, StopRef: 72},
			{CID: 203, StartRef: 72, StopRef: 73},
			{CID: 204, StartRef: 73, StopRef: 74},
			{CID: 205, StartRef: 74, StopRef: 75},
			{CID: 206, StartRef: 75, StopRef: 76},
			{CID: 208, StartRef: 76, StopRef: 77},
			{CID: 209, StartRef: 77, StopRef: 78},
			{CID: ct.ImmutableArray, StartRef: 80, StopRef: 83},
		},
	}

	l := BuildPoolLookups(res, ct, nil, true, 0, "3.9.2")
	pool := []cluster.PoolEntry{
		{Index: 0, Kind: cluster.PoolTagged, RefID: 60},
		{Index: 1, Kind: cluster.PoolTagged, RefID: 61},
		{Index: 2, Kind: cluster.PoolTagged, RefID: 70},
		{Index: 3, Kind: cluster.PoolTagged, RefID: 71},
		{Index: 4, Kind: cluster.PoolTagged, RefID: 72},
		{Index: 5, Kind: cluster.PoolTagged, RefID: 73},
		{Index: 6, Kind: cluster.PoolTagged, RefID: 74},
		{Index: 7, Kind: cluster.PoolTagged, RefID: 80},
		{Index: 8, Kind: cluster.PoolTagged, RefID: 81},
		{Index: 9, Kind: cluster.PoolTagged, RefID: 82},
		{Index: 10, Kind: cluster.PoolEmpty, SnapshotBehavior: cluster.PoolResetToBootstrapNative},
		{Index: 11, Kind: cluster.PoolEmpty, SnapshotBehavior: cluster.PoolResetToSwitchableCallMiss},
		{Index: 12, Kind: cluster.PoolEmpty, SnapshotBehavior: cluster.PoolSetToZero},
		{Index: 13, Kind: cluster.PoolTagged, RefID: 62},
		{Index: 14, Kind: cluster.PoolTagged, RefID: 75},
		{Index: 15, Kind: cluster.PoolTagged, RefID: 76},
		{Index: 16, Kind: cluster.PoolTagged, RefID: 77},
		{Index: 17, Kind: cluster.PoolImmediate, Imm: -0x4010000000000000}, // IEEE-754 -1.0 (0xbff0000000000000)
	}

	got := ResolvePoolDisplay(pool, l)
	wants := map[int]string{
		0:  "Closure: Foo.bar",
		1:  "<Closure>",
		2:  "Enum: Brightness.dark",
		3:  "Instance: Duration",
		4:  "Instance: EmptyConst()",
		5:  "Instance: Pair",
		6:  "Enum: Enhanced.red",
		7:  "const []",
		8:  `const ["hello", 7, null, Brightness.dark]`,
		9:  "<ImmutableArray>",
		10: "CallBootstrapNative",
		11: "SwitchableCallMiss",
		12: "0",
		13: "Closure: Foo.<anonymous closure>",
		14: "Enum: CompressedEnum.light",
		15: "Instance: FakeEnum",
		16: "<Instance_209>",
		17: "0xbff0000000000000",
	}
	for idx, want := range wants {
		if got[idx] != want {
			t.Errorf("pool[%d] = %q, want %q", idx, got[idx], want)
		}
	}
}

func TestResolvePoolDisplayPre217Enum(t *testing.T) {
	ct := &snapshot.CIDTable{
		Class:         5,
		OneByteString: 80,
		TwoByteString: 81,
		String:        79,
	}
	res := &cluster.Result{
		Header: cluster.Header{NumBaseObjects: 5},
		Strings: []cluster.ParsedString{
			{RefID: 10, Value: "OldEnum"},
			{RefID: 11, Value: "OldEnum.first"},
			{RefID: 12, Value: "OldEnum.second"},
		},
		Classes: []cluster.ClassInfo{
			{RefID: 40, ClassID: 204, NameRefID: 10},
		},
		Instances: []cluster.InstanceInfo{
			// Pre-2.17 uncompressed 2-slot enum.
			{RefID: 70, CID: 204, NumFieldSlots: 2, Fields: []cluster.InstanceFieldRef{{ByteOffset: 12, Ref: 11}}},
			// Pre-2.17 compressed 3-slot unboxed-index enum (Dart 2.14..2.16).
			{RefID: 71, CID: 204, NumFieldSlots: 3, Fields: []cluster.InstanceFieldRef{{ByteOffset: 16, Ref: 12}}},
		},
		Clusters: []cluster.ClusterMeta{
			{CID: ct.OneByteString, StartRef: 10, StopRef: 13},
			{CID: 204, StartRef: 70, StopRef: 72},
		},
	}

	l := BuildPoolLookups(res, ct, nil, false, 0, "2.15.0")
	pool := []cluster.PoolEntry{
		{Index: 0, Kind: cluster.PoolTagged, RefID: 70},
		{Index: 1, Kind: cluster.PoolTagged, RefID: 71},
	}
	got := ResolvePoolDisplay(pool, l)
	if got[0] != "Enum: OldEnum.first" {
		t.Errorf("pool[0] = %q, want %q", got[0], "Enum: OldEnum.first")
	}
	if got[1] != "Enum: OldEnum.second" {
		t.Errorf("pool[1] = %q, want %q", got[1], "Enum: OldEnum.second")
	}
}
