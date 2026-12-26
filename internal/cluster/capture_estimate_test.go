package cluster

import (
	"testing"

	"aotopsy/internal/snapshot"
)

// D-C-08: since TypedData / ExternalTypedData payloads of every kind are
// retained (up to maxTypedDataCaptureBytes each, maxTypedDataTotalBytes in
// all), the max_bytes pre-check must count them, not only Int32Arrays.
func TestEstimateFillCaptureBytesCountsTypedDataCapture(t *testing.T) {
	p := snapshot.ProfileForVersion("3.12.2")
	if p == nil || p.CIDs == nil {
		t.Fatal("missing 3.12.2 profile")
	}
	ct := p.CIDs
	int8CID := ct.TypedDataInt8ArrayCid
	extCID := int8CID + 2 // ExternalInt8Array: internal, view, external, unmodifiable view per kind
	int32CID := typedDataInt32ArrayCid(ct)
	if k := GetFillSpec(int8CID, &ClusterMeta{CID: int8CID}, p).Kind; k != FillTypedData {
		t.Fatalf("CID %d fill kind %v, want FillTypedData", int8CID, k)
	}
	if k := GetFillSpec(extCID, &ClusterMeta{CID: extCID}, p).Kind; k != FillExternalTypedData {
		t.Fatalf("CID %d fill kind %v, want FillExternalTypedData", extCID, k)
	}
	big := make([]int64, 200)
	for i := range big {
		big[i] = maxTypedDataCaptureBytes
	}

	for _, tc := range []struct {
		name string
		cm   ClusterMeta
		want int64
	}{
		// Only the object within the per-object cap is retained.
		{"Int8Array", ClusterMeta{CID: int8CID, Count: 2, Lengths: []int64{100000, 300000}}, 100000},
		// Alloc carries no lengths: every object may be retained up to the cap.
		{"ExternalInt8Array", ClusterMeta{CID: extCID, Count: 3}, 3 * maxTypedDataCaptureBytes},
		// Int32Arrays are kept whole as jump tables, whatever their size.
		{"Int32Array", ClusterMeta{CID: int32CID, Count: 2, Lengths: []int64{1000, 100000}}, 4 * 101000},
		// The aggregate cap bounds what is retained.
		{"aggregate cap", ClusterMeta{CID: int8CID, Count: 200, Lengths: big}, maxTypedDataTotalBytes},
	} {
		got, err := estimateFillCaptureBytes(&Result{Clusters: []ClusterMeta{tc.cm}}, p)
		if err != nil || got != tc.want {
			t.Errorf("%s: estimate = %d, err=%v; want %d", tc.name, got, err, tc.want)
		}
	}
}

// D-C-08: decodeLatin1 turns each byte >= 0x80 into two UTF-8 bytes, so a
// OneByteString of n bytes can retain 2n.
func TestExtractRODataStringsChargesLatin1Expansion(t *testing.T) {
	profile := snapshot.ProfileForVersion("2.12.0")
	if profile == nil || profile.CIDs == nil {
		t.Fatal("missing 2.12.0 profile")
	}
	pos, _, ok := snapshot.ClassIdTagLayout(profile.DartVersion)
	if !ok {
		t.Fatal("missing ClassIdTagLayout for 2.12.0")
	}
	// One 64-byte OneByteString of 0xe9 ('é') at offset 16: 128 bytes once decoded.
	img := make([]byte, 128)
	tags := uint64(profile.CIDs.OneByteString) << pos
	for i := 0; i < 8; i++ {
		img[16+i] = byte(tags >> (8 * i))
	}
	lenSmi := uint64(64 << 1)
	for i := 0; i < 8; i++ {
		img[24+i] = byte(lenSmi >> (8 * i))
	}
	for i := 32; i < 96; i++ {
		img[i] = 0xe9
	}
	cm := &ClusterMeta{CID: profile.CIDs.OneByteString, Count: 1, StartRef: 1, Lengths: []int64{0}}
	if _, _, err := extractRODataStrings(img, cm, profile.CIDs, 16, profile, newRODataBudget(len(img), 48+64)); err == nil {
		t.Fatal("a 128-byte decoded string fit a 112-byte budget")
	}
	got, _, err := extractRODataStrings(img, cm, profile.CIDs, 16, profile, newRODataBudget(len(img), 48+128))
	if err != nil || len(got) != 1 || len(got[0].Value) != 128 {
		t.Fatalf("strings = %+v, err=%v; want one 128-byte value", got, err)
	}
}
