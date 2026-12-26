package facts

import (
	"math"
	"slices"
	"testing"

	"aotopsy/internal/snapshot"
)

// The pool has the values of its doubles, which the reader of the snapshot keeps only for who
// asks. The reference program boxes 2.5 into a list of objects.
func TestPoolDoubles(t *testing.T) {
	eachBinary(t, binaries, func(t *testing.T, img *Image) {
		double := int32(snapshot.ProfileForVersion(img.Version).CIDs.Double)
		var values []float64
		for idx := range img.pool {
			if s, _ := img.Pool(idx); s.Class == double {
				values = append(values, math.Float64frombits(uint64(s.Imm)))
			}
		}
		if !slices.Contains(values, 2.5) {
			t.Errorf("no 2.5 among the doubles of the pool: %v", values)
		}
	})
}
