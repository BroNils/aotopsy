package cluster

import (
	"bytes"
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

func TestReadFillArrayHugeDeclaredLengthDoesNotPreallocateDeclaredSize(t *testing.T) {
	// The fill claims one array contains 1<<30 elements but provides no element
	// refs. The parser must reach EOF without trying to reserve ~8 GiB first.
	data := append(encUnsigned(1<<30), encUnsigned(0)...)
	s := dartfmt.NewStream(data)
	cm := &ClusterMeta{Count: 1, StartRef: 1, Lengths: []int64{0}}
	profile := snapshot.DetectVersion("97ff04a728735e6b6b098bdf983faaba")
	if _, err := readFillArray(s, cm, true, profile); err == nil {
		t.Fatal("readFillArray accepted truncated huge array")
	}
}

func TestInitialCaptureCapBoundsUntrustedCount(t *testing.T) {
	if got := initialCaptureCap(10_000_000, 8); got != 8 {
		t.Fatalf("small remaining stream cap = %d, want 8", got)
	}
	if got := initialCaptureCap(10_000_000, 10_000_000); got != 4096 {
		t.Fatalf("large speculative cap = %d, want 4096", got)
	}
}

func TestReadFillStringsRejectsLengthMismatch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		oldFormat bool
		allocLen  int64
		fillLen   int64
	}{
		{name: "old plain length", oldFormat: true, allocLen: 1, fillLen: 5},
		{name: "encoded length and cid", oldFormat: false, allocLen: 2, fillLen: 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cm := &ClusterMeta{Count: 1, StartRef: 1, Lengths: []int64{tc.allocLen}}
			s := dartfmt.NewStream(encUnsigned(tc.fillLen))
			if _, err := readFillStrings(s, cm, tc.oldFormat, nil); err == nil {
				t.Fatal("string fill accepted a length that differs from alloc")
			}
		})
	}
}

func TestDebugFillPositionsInstanceDoesNotPanic(t *testing.T) {
	profile := snapshot.DetectVersion("97ff04a728735e6b6b098bdf983faaba") // Dart 3.9.2
	headerWords := int32(1)
	if profile.CompressedPointers {
		headerWords = 2
	}
	cm := ClusterMeta{
		CID:                    profile.CIDs.NumPredefinedCids + 1,
		Count:                  1,
		StartRef:               1,
		NextFieldOffsetInWords: headerWords,
		InstanceSizeInWords:    headerWords,
	}
	// >=2.12 Instance fill starts with the per-cluster unboxed bitmap. There
	// are no field slots in this synthetic instance, so that is the whole fill.
	data := append([]byte{0}, encUnsigned(0)...)
	result := &Result{FillStart: 1, Clusters: []ClusterMeta{cm}}
	var out bytes.Buffer
	if err := DebugFillPositions(data, result, profile, false, &out); err != nil {
		t.Fatalf("DebugFillPositions: %v", err)
	}
}

func TestRODataOffsetArithmeticRejectsShiftOverflow(t *testing.T) {
	if _, ok := advanceRODataOffset(0, 1<<59, 4); ok {
		t.Fatal("advanceRODataOffset accepted overflowing delta shift")
	}
	if _, ok := checkedAddNonnegativeInt64(int64(^uint64(0)>>1), 1); ok {
		t.Fatal("checkedAddNonnegativeInt64 accepted overflowing addition")
	}
}

func TestExtractRODataStringsHugeDeltaDoesNotPanic(t *testing.T) {
	profile := snapshot.DetectVersion("5b97292b25f0a715613b7a28e0734f77")
	cm := &ClusterMeta{Count: 1, StartRef: 1, Lengths: []int64{1 << 59}}
	if got, _, err := extractRODataStrings(make([]byte, 128), cm, profile.CIDs, 16, profile, nil); err != nil || len(got) != 0 {
		t.Fatalf("overflowing ROData delta produced %d strings, err=%v", len(got), err)
	}
}

func TestExtractRODataStringsDeltaZeroAmplificationRespectsBudget(t *testing.T) {
	profile := snapshot.ProfileForVersion("2.12.0")
	if profile == nil || profile.CIDs == nil {
		t.Fatal("missing 2.12.0 profile")
	}
	pos, _, ok := snapshot.ClassIdTagLayout(profile.DartVersion)
	if !ok {
		t.Fatal("missing ClassIdTagLayout for 2.12.0")
	}
	// Build a minimal 128-byte ROData image containing one 64-byte OneByteString
	// at offset 16, then reference it 100 times with delta=0 under a tight budget.
	img := make([]byte, 128)
	tags := uint64(profile.CIDs.OneByteString) << pos
	for i := 0; i < 8; i++ {
		img[16+i] = byte(tags >> (8 * i))
	}
	lenSmi := uint64(64 << 1)
	for i := 0; i < 8; i++ {
		img[24+i] = byte(lenSmi >> (8 * i))
	}
	lengths := make([]int64, 100) // all delta=0 pointing to offset 16
	cm := &ClusterMeta{CID: profile.CIDs.OneByteString, Count: 100, StartRef: 1, Lengths: lengths}
	budget := newRODataBudget(len(img), 1024)
	if _, _, err := extractRODataStrings(img, cm, profile.CIDs, 16, profile, budget); err == nil {
		t.Fatal("extractRODataStrings allowed delta=0 amplification past ROData budget")
	}
}

func TestReadFillTypedDataRejectsByteCountOverflowOrTruncation(t *testing.T) {
	profile := snapshot.DetectVersion("5b97292b25f0a715613b7a28e0734f77")
	ct := profile.CIDs
	const length = int64(1 << 60)
	cm := &ClusterMeta{
		CID:      typedDataInt32ArrayCid(ct),
		Count:    1,
		StartRef: 1,
		Lengths:  []int64{length},
	}
	s := dartfmt.NewStream(encUnsigned(length))
	if err := readFillTypedData(s, cm, ct, false, map[int][]byte{}, nil, nil); err == nil {
		t.Fatal("typed data accepted enormous length with no payload")
	}
}

// D-F-10: a TypedData over the per-object capture cap is skipped, but it is
// recorded (CID, length, Omitted) so consumers can say a table exists that
// was not read, instead of the table vanishing from `constants`.
func TestReadFillTypedDataRecordsPayloadOverCaptureCap(t *testing.T) {
	ct := snapshot.ProfileForVersion("3.12.2").CIDs
	uint8CID := ct.TypedDataInt8ArrayCid + ct.TypedDataCidStride // Uint8List
	const big = maxTypedDataCaptureBytes + 1
	data := append(encUnsigned(big), make([]byte, big)...)
	data = append(data, encUnsigned(2)...)
	data = append(data, 0xab, 0xcd)
	cm := &ClusterMeta{CID: uint8CID, Count: 2, StartRef: 7, Lengths: []int64{big, 2}}
	typed := map[int]TypedDataPayload{}
	total := 0
	if err := readFillTypedData(dartfmt.NewStream(data), cm, ct, false, nil, typed, &total); err != nil {
		t.Fatalf("readFillTypedData: %v", err)
	}
	if got := typed[7]; !got.Omitted || got.Data != nil || got.Length != big || got.ElementSize != 1 || got.CID != uint8CID {
		t.Fatalf("over-cap payload record = %+v, want Omitted with length %d and no data", got, big)
	}
	if got := typed[8]; got.Omitted || len(got.Data) != 2 {
		t.Fatalf("small payload = %+v, want captured", got)
	}
	if total != 2 {
		t.Fatalf("captured bytes = %d, want 2 (the omitted payload does not count)", total)
	}
}

func TestInstanceAllocRejectsImpossibleLayout(t *testing.T) {
	data := encUnsigned(1)
	data = append(data, encTagged64(5)...)
	data = append(data, encTagged64(4)...)
	cm := &ClusterMeta{CID: 123}
	if _, err := skipInstanceAllocV(dartfmt.NewStream(data), cm, 100, false); err == nil {
		t.Fatal("instance alloc accepted next_field_offset greater than instance_size")
	}
}

func TestAllocHelpersBoundHugeDeclaredCountWithoutOOM(t *testing.T) {
	const hugeCount = int64(10_000_000)
	const maxSteps = 20_000_000
	tiny := encUnsigned(hugeCount)
	profile := snapshot.ProfileForVersion("3.12.2")
	if profile == nil || profile.CIDs == nil {
		t.Fatal("missing 3.12.2 profile")
	}
	cm := &ClusterMeta{CID: profile.CIDs.String}
	if _, err := skipStringAlloc(dartfmt.NewStream(tiny), cm, false, maxSteps); err == nil {
		t.Fatal("skipStringAlloc accepted huge count on tiny stream")
	}
	if _, _, err := readMintAlloc(dartfmt.NewStream(tiny), false, maxSteps); err == nil {
		t.Fatal("readMintAlloc accepted huge count on tiny stream")
	}
	if _, err := skipTypeArgumentsAlloc(dartfmt.NewStream(tiny), cm, false, false, maxSteps); err == nil {
		t.Fatal("skipTypeArgumentsAlloc accepted huge count on tiny stream")
	}
	if _, err := skipCountedLengthAlloc(dartfmt.NewStream(tiny), cm, maxSteps, "array", true); err == nil {
		t.Fatal("skipCountedLengthAlloc accepted huge count on tiny stream")
	}
	if _, err := skipRODataAlloc(dartfmt.NewStream(tiny), cm, false, false, maxSteps); err == nil {
		t.Fatal("skipRODataAlloc accepted huge count on tiny stream")
	}
	// Predefined class count within NumPredefinedCids but still exceeding remaining stream bytes.
	classData := encUnsigned(int64(profile.CIDs.NumPredefinedCids))
	if _, err := skipClassAlloc(dartfmt.NewStream(classData), cm, profile.CIDs, false, maxSteps); err == nil {
		t.Fatal("skipClassAlloc accepted predefined count exceeding remaining bytes")
	}
}

func TestReadFillRefsNilProfileFailsClosed(t *testing.T) {
	cm := &ClusterMeta{CID: 1, Count: 1, StartRef: 1}
	if _, err := readFillRefs(dartfmt.NewStream([]byte{0x80}), cm, nil, false, nil); err == nil {
		t.Fatal("readFillRefs accepted nil profile")
	}
}

func TestReadFillInstanceRejectsCaptureAboveMaxBytes(t *testing.T) {
	profile := snapshot.ProfileForVersion("3.12.2")
	if profile == nil || profile.CIDs == nil {
		t.Fatal("missing 3.12.2 profile")
	}
	result := &Result{
		FillStart:     1,
		AllocComplete: true,
		Clusters: []ClusterMeta{{
			CID:                    profile.CIDs.NumPredefinedCids + 1,
			Count:                  1000,
			StartRef:               2,
			StopRef:                1002,
			InstanceSizeInWords:    16,
			NextFieldOffsetInWords: 16,
		}},
	}
	err := ReadFill([]byte{0, 0x80}, result, profile, false, 0, dartfmt.Options{MaxBytes: 1024})
	if err == nil {
		t.Fatal("ReadFill accepted FillInstance capture exceeding MaxBytes")
	}
}
