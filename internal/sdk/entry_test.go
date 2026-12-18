package sdk

import "testing"

// payload_info = (unchecked_offset << 1) | has_monomorphic_entry, and the
// unchecked entry is relative to the entry point (app_snapshot.cc
// ReadInstructions @3.9.2:9446-9467).
func TestCodeEntryOffsets(t *testing.T) {
	for _, tc := range []struct {
		version          string
		arm64            bool
		payloadInfo      int64
		entry, unchecked int64
	}{
		{"3.9.2", false, 0, 0, 0},
		{"3.9.2", false, 1, 22, 22},
		{"3.9.2", false, 40<<1 | 1, 22, 62},
		{"3.9.2", true, 1, 24, 24},
		{"2.18.0", true, 1, 20, 20},
		{"2.18.0", true, 12 << 1, 0, 12},
	} {
		e, u := CodeEntryOffsets(tc.version, tc.arm64, tc.payloadInfo)
		if e != tc.entry || u != tc.unchecked {
			t.Errorf("CodeEntryOffsets(%s, arm64=%v, %#x) = %d, %d; want %d, %d", tc.version, tc.arm64, tc.payloadInfo, e, u, tc.entry, tc.unchecked)
		}
	}
}
