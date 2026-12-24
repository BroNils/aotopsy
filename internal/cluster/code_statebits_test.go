package cluster

import (
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// UntaggedCode::state_bits_ is written per Code object in the alloc section,
// and its DiscardedBit decides whether the fill section carries that object's
// refs. Dart 3.14.0 inserted CanBeDeoptimizedBit below AliveBit, so the word of
// an ordinary live Code object now has bit 3 set, which is where DiscardedBit
// was before (SDK @3.13.0 runtime/vm/object.h:7403-7421, @3.14.0 :7510-7534).
//
// Reading the old position marked every live Code as discarded: the Code
// cluster consumed one ref per object instead of six, and the next clusters
// decoded from the wrong offset until one failed.
func TestLiveCodeIsNotDiscarded(t *testing.T) {
	const optimized = 1 << 0
	for _, tc := range []struct {
		version string
		alive   int64 // AliveBit
	}{
		{"3.13.0", 1 << 2},
		{"3.14.0", 1 << 3},
	} {
		t.Run(tc.version, func(t *testing.T) {
			profile := snapshot.ProfileForVersion(tc.version)
			if profile == nil {
				t.Fatalf("missing profile %s", tc.version)
			}

			// Header: no base objects, two objects, two clusters, no
			// instructions table. One Code cluster with a single live object,
			// then a Double cluster whose value shows where the fill ended up.
			var data []byte
			for _, v := range []int64{0, 2, 2, 0, 0} {
				data = append(data, encUnsigned(v)...)
			}
			data = append(data, encTagged64(int64(profile.CIDs.Code)<<profile.ClassIdTagPos)...)
			data = append(data, encUnsigned(1)...)
			data = append(data, encTagged64(optimized|tc.alive)...)
			data = append(data, encUnsigned(0)...) // deferred count
			data = append(data, encTagged64(int64(profile.CIDs.Double)<<profile.ClassIdTagPos)...)
			data = append(data, encUnsigned(1)...)

			// Fill: two cluster-level refs, payload_info, six refs per Code.
			// A one-byte ref id r is encoded as r+128 (ReadRefId).
			for _, ref := range []byte{1, 1} {
				data = append(data, ref+128)
			}
			data = append(data, encUnsigned(7)...)
			for _, ref := range []byte{11, 12, 13, 14, 15, 16} {
				data = append(data, ref+128)
			}
			data = append(data, encTagged64(0)...) // Double 0.0

			result, err := ScanClusters(data, 0, profile, false, dartfmt.Options{Mode: dartfmt.ModeStrict})
			if err != nil {
				t.Fatalf("ScanClusters: %v", err)
			}
			if err := ReadFill(data, result, profile, false, int64(len(data)), dartfmt.Options{Mode: dartfmt.ModeStrict}); err != nil {
				t.Fatalf("ReadFill: %v", err)
			}
			if result.FillEnd != len(data) {
				t.Errorf("fill ended at %d, the stream has %d bytes", result.FillEnd, len(data))
			}
			if len(result.Codes) != 1 {
				t.Fatalf("got %d Code objects, want 1", len(result.Codes))
			}
			code := result.Codes[0]
			if code.OwnerRef != 11 || code.ExceptionHandlersRef != 12 || code.PcDescriptorsRef != 13 ||
				code.InlinedFuncsRef != 15 || code.CodeSourceMapRef != 16 {
				t.Errorf("live Code lost its refs: %+v", code)
			}
		})
	}
}

// 2.15.0 is the last release that serializes discarded Code objects: such a
// record is the text offset, the payload info and one compressed_stackmaps ref
// (SDK @2.15.0 runtime/vm/app_snapshot.cc:2026-2041, :6686-6706).
func TestDiscardedCodeHasNoRefs(t *testing.T) {
	profile := snapshot.ProfileForVersion("2.15.0")
	var data []byte
	for _, v := range []int64{0, 2, 1, 0, 0} {
		data = append(data, encUnsigned(v)...)
	}
	data = append(data, encTagged64(int64(profile.CIDs.Code)<<1)...)
	data = append(data, encUnsigned(2)...)
	data = append(data, encTagged64(1<<3)...) // DiscardedBit
	data = append(data, encTagged64(1<<2)...) // AliveBit
	data = append(data, encUnsigned(0)...)    // deferred count
	for _, v := range []int64{
		4, 0, 9, // discarded: text offset, payload info, compressed_stackmaps
		8, 0, 11, 12, 13, 14, 15, 16, 17, // live: seven refs
	} {
		data = append(data, encUnsigned(v)...)
	}

	result, err := ScanClusters(data, 0, profile, false, dartfmt.Options{Mode: dartfmt.ModeStrict})
	if err != nil {
		t.Fatalf("ScanClusters: %v", err)
	}
	if err := ReadFill(data, result, profile, false, int64(len(data)), dartfmt.Options{Mode: dartfmt.ModeStrict}); err != nil {
		t.Fatalf("ReadFill: %v", err)
	}
	if result.FillEnd != len(data) || len(result.Codes) != 2 {
		t.Fatalf("fill ended at %d of %d with %d Code objects", result.FillEnd, len(data), len(result.Codes))
	}
	if result.Codes[0].OwnerRef != 0 || result.Codes[1].OwnerRef != 11 {
		t.Errorf("owners = %d, %d, want none and 11", result.Codes[0].OwnerRef, result.Codes[1].OwnerRef)
	}
}
