package cluster

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// The bytes are Write<double> by hand: the 64 bits as a signed varint of 7-bit
// groups, lowest first, the last byte biased by 192. 1.5 is 0x3FF8 followed by 48
// zero bits, so seven empty groups, then 0x7C and 0x3F; -2.0 is -1<<62, so eight
// empty groups, then -64.
var (
	encodedOneAndAHalf = []byte{0, 0, 0, 0, 0, 0, 0, 0x7C, 192 + 0x3F}
	encodedMinusTwo    = []byte{0, 0, 0, 0, 0, 0, 0, 0, 192 - 64}
)

func TestReadFillKeepsDoubles(t *testing.T) {
	for version, prefix := range map[string][]byte{
		"3.12.2": nil,
		"2.10.0": {1}, // each value follows its canonical flag
	} {
		profile := snapshot.ProfileForVersion(version)
		data := slices.Concat([]byte{0}, prefix, encodedOneAndAHalf, prefix, encodedMinusTwo, []byte{0, 0})
		result := &Result{
			FillStart:     1,
			AllocComplete: true,
			Clusters:      []ClusterMeta{{CID: profile.CIDs.Double, Count: 2, StartRef: 7, StopRef: 9}},
			DoubleValues:  map[int]float64{},
		}
		if err := ReadFill(data, result, profile, false, 0, dartfmt.Options{Mode: dartfmt.ModeStrict}); err != nil {
			t.Fatalf("%s: %v", version, err)
		}
		if want := map[int]float64{7: 1.5, 8: -2}; !maps.Equal(result.DoubleValues, want) {
			t.Errorf("%s: DoubleValues = %v, want %v", version, result.DoubleValues, want)
		}
		if want := len(data) - 2; result.FillEnd != want {
			t.Errorf("%s: the fill ends at %d, want %d", version, result.FillEnd, want)
		}
	}
}

// The doubles of a snapshot are read past, and kept only for a caller that asks for them.
func TestReadFillKeepsNoDoublesThatNobodyAsksFor(t *testing.T) {
	profile := snapshot.ProfileForVersion("3.12.2")
	data := slices.Concat([]byte{0}, encodedOneAndAHalf, encodedMinusTwo, []byte{0, 0})
	result := &Result{
		FillStart:     1,
		AllocComplete: true,
		Clusters:      []ClusterMeta{{CID: profile.CIDs.Double, Count: 2, StartRef: 7, StopRef: 9}},
	}
	if err := ReadFill(data, result, profile, false, 0, dartfmt.Options{Mode: dartfmt.ModeStrict}); err != nil {
		t.Fatal(err)
	}
	if result.DoubleValues != nil {
		t.Errorf("DoubleValues = %v", result.DoubleValues)
	}
	if want := len(data) - 2; result.FillEnd != want {
		t.Errorf("the fill ends at %d, want %d", result.FillEnd, want)
	}
}

func TestReadFillCountsDoublesAgainstMaxBytes(t *testing.T) {
	profile := snapshot.ProfileForVersion("3.12.2")
	result := &Result{
		FillStart:     1,
		AllocComplete: true,
		Clusters:      []ClusterMeta{{CID: profile.CIDs.Double, Count: 1000, StartRef: 2, StopRef: 1002}},
	}
	err := ReadFill([]byte{0, 0x80}, result, profile, false, 0, dartfmt.Options{MaxBytes: 1024})
	if err == nil || !strings.Contains(err.Error(), "exceeds max_bytes") {
		t.Errorf("1000 doubles within 1024 bytes: %v, want max_bytes rejection", err)
	}
}
