package cluster

import (
	"bytes"
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// Dart 3.13.0 changed the alloc section of the Class and Closure clusters and
// the fill section of Closure. The SDK gates compare the serializer with the
// version profile and a declared shape; these tests run the handlers, on both
// sides of the change, over streams built from the serializer source.

// readStream parses a snapshot made of the given alloc and fill sections in
// strict mode and requires every byte of both to be consumed.
func readStream(t *testing.T, profile *snapshot.VersionProfile, objects, clusters int64, alloc, fill []byte) *Result {
	t.Helper()
	var data []byte
	for _, v := range []int64{0, objects, clusters, 0, 0} { // no base objects, no instructions table
		data = append(data, encUnsigned(v)...)
	}
	data = append(data, alloc...)
	fillStart := len(data)
	data = append(data, fill...)

	opts := dartfmt.Options{Mode: dartfmt.ModeStrict}
	result, err := ScanClusters(data, 0, profile, false, opts)
	if err != nil {
		t.Fatalf("ScanClusters: %v", err)
	}
	if result.FillStart != fillStart {
		t.Fatalf("alloc section ended at %d, the stream has it at %d", result.FillStart, fillStart)
	}
	if err := ReadFill(data, result, profile, false, int64(len(data)), opts); err != nil {
		t.Fatalf("ReadFill: %v", err)
	}
	if result.FillEnd != len(data) {
		t.Fatalf("fill section ended at %d, the stream has %d bytes", result.FillEnd, len(data))
	}
	return result
}

func clusterTag(profile *snapshot.VersionProfile, cid int) []byte {
	return encTagged64(int64(cid) << profile.ClassIdTagPos)
}

// encRefs encodes one-byte ref ids: r is written as r+128 (ReadRefId).
func encRefs(refs ...byte) []byte {
	out := make([]byte, len(refs))
	for i, r := range refs {
		out[i] = r + 128
	}
	return out
}

// ClassSerializationCluster::WriteAlloc: a predefined count with one CID each,
// then the count of the other classes, up to 3.12 (SDK @3.12.2
// runtime/vm/app_snapshot.cc:1026-1042); one count for all from 3.13.0
// (@3.13.0 :1021).
func TestClassClusterStream(t *testing.T) {
	const appClassID, topLevelClassID = 200, 1 << 20
	for _, tc := range []struct {
		version string
		alloc   func(p *snapshot.VersionProfile) []byte
	}{
		{"3.12.2", func(p *snapshot.VersionProfile) []byte {
			return bytes.Join([][]byte{encUnsigned(1), encTagged64(int64(p.CIDs.Class)), encUnsigned(2)}, nil)
		}},
		{"3.13.0", func(*snapshot.VersionProfile) []byte { return encUnsigned(3) }},
		{"3.14.0", func(*snapshot.VersionProfile) []byte { return encUnsigned(3) }},
	} {
		t.Run(tc.version, func(t *testing.T) {
			profile := snapshot.ProfileForVersion(tc.version)
			alloc := append(clusterTag(profile, profile.CIDs.Class), tc.alloc(profile)...)
			alloc = append(alloc, clusterTag(profile, profile.CIDs.Double)...)
			alloc = append(alloc, encUnsigned(1)...)

			ids := []int64{int64(profile.CIDs.Class), appClassID, topLevelClassID}
			var fill []byte
			for i, id := range ids {
				fill = append(fill, encRefs(byte(10+i), 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)...)
				// class id, instance size, next field offset, type arguments
				// offset, type argument count, native field count, state bits
				for _, v := range []int64{id, 4, 3, -1, 0, 0, 0} {
					fill = append(fill, encTagged64(v)...)
				}
				if id < topLevelClassID {
					fill = append(fill, encUnsigned(1<<3)...) // unboxed fields
				}
			}
			fill = append(fill, encTagged64(0)...) // Double 0.0

			result := readStream(t, profile, 4, 2, alloc, fill)
			if len(result.Classes) != len(ids) {
				t.Fatalf("got %d classes, want %d", len(result.Classes), len(ids))
			}
			for i, c := range result.Classes {
				if int64(c.ClassID) != ids[i] || c.NameRefID != 10+i {
					t.Errorf("class %d: id %d, name ref %d; want %d and %d", i, c.ClassID, c.NameRefID, ids[i], 10+i)
				}
			}
			if got := result.Classes[1].UnboxedFieldBitmap; got != 1<<3 {
				t.Errorf("unboxed field bitmap = %#x, want 0x8", got)
			}
		})
	}
}

// ClosureSerializationCluster: a fixed object of six refs up to 3.12; from
// 3.13.0 a length per object in the alloc section, repeated in the fill section
// before three fixed refs and `length` captured ones (SDK @3.12.2
// runtime/vm/app_snapshot.cc:5271-5285, @3.13.0 :5516-5538).
func TestClosureClusterStream(t *testing.T) {
	const function = 21
	for _, tc := range []struct {
		version     string
		alloc, fill []byte
	}{
		{"3.12.2", encUnsigned(2),
			append(encRefs(1, 1, 1, function, 1, 1), encRefs(1, 1, 1, function+1, 1, 1)...)},
		{"3.13.0", bytes.Join([][]byte{encUnsigned(2), encUnsigned(0), encUnsigned(2)}, nil),
			bytes.Join([][]byte{encUnsigned(0), encRefs(1, 1, function), encUnsigned(2), encRefs(1, 1, function+1, 30, 31)}, nil)},
		{"3.14.0", bytes.Join([][]byte{encUnsigned(2), encUnsigned(0), encUnsigned(2)}, nil),
			bytes.Join([][]byte{encUnsigned(0), encRefs(1, 1, function), encUnsigned(2), encRefs(1, 1, function+1, 30, 31)}, nil)},
	} {
		t.Run(tc.version, func(t *testing.T) {
			profile := snapshot.ProfileForVersion(tc.version)
			alloc := append(clusterTag(profile, profile.CIDs.Closure), tc.alloc...)
			alloc = append(alloc, clusterTag(profile, profile.CIDs.Double)...)
			alloc = append(alloc, encUnsigned(1)...)
			fill := append(append([]byte{}, tc.fill...), encTagged64(0)...)

			result := readStream(t, profile, 3, 2, alloc, fill)
			if len(result.Closures) != 2 || result.Closures[0].FunctionRef != function || result.Closures[1].FunctionRef != function+1 {
				t.Errorf("closures = %+v, want functions %d and %d", result.Closures, function, function+1)
			}
		})
	}
}
