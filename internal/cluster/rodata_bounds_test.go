package cluster

import (
	"encoding/binary"
	"testing"

	"aotopsy/internal/snapshot"
)

// TestExtractRODataStringsCountsUnreadableObjects: an RO-data string whose
// payload or header lies outside the data image used to become an empty
// string, or vanish, without any trace; `aotopsy verify` G6 needs the count.
func TestExtractRODataStringsCountsUnreadableObjects(t *testing.T) {
	profile := snapshot.ProfileForVersion("2.12.0")
	if profile == nil || profile.CIDs == nil {
		t.Fatal("missing 2.12.0 profile")
	}
	pos, _, ok := snapshot.ClassIdTagLayout(profile.DartVersion)
	if !ok {
		t.Fatal("missing ClassIdTagLayout for 2.12.0")
	}
	img := make([]byte, 128)
	// Object 0 at offset 16: a OneByteString claiming 200 bytes in a 128-byte image.
	binary.LittleEndian.PutUint64(img[16:], uint64(profile.CIDs.OneByteString)<<pos)
	binary.LittleEndian.PutUint64(img[24:], 200<<1)
	// Object 1: delta 10 (x16 bytes) puts its header at offset 176, past the image.
	cm := &ClusterMeta{CID: profile.CIDs.OneByteString, Count: 2, StartRef: 1, Lengths: []int64{0, 10}}

	got, unreadable, err := extractRODataStrings(img, cm, profile.CIDs, 16, profile, newRODataBudget(len(img), 0))
	if err != nil {
		t.Fatalf("extractRODataStrings: %v", err)
	}
	if unreadable != 2 {
		t.Errorf("unreadable = %d, want 2 (payload past the image, header past the image)", unreadable)
	}
	if len(got) != 1 || got[0].Value != "" {
		t.Errorf("strings = %+v, want the one empty placeholder for object 0", got)
	}
}
