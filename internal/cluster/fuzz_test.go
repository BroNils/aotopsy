package cluster

import (
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// FuzzDecodeCodeSourceMap asserts the CodeSourceMap bytecode interpreter never
// panics on arbitrary payloads. It runs a little stack machine over untrusted
// bytes, so a malformed program must terminate with an error, not crash or hang.
// Run: go test ./internal/cluster/ -run '^$' -fuzz=FuzzDecodeCodeSourceMap
func FuzzDecodeCodeSourceMap(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, payload []byte) {
		_, _ = DecodeCodeSourceMap(payload)
	})
}

// FuzzDecodePcDescriptors asserts the Pc-descriptors decoder never panics on
// arbitrary payloads (varint-encoded, attacker-controlled lengths).
func FuzzDecodePcDescriptors(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x80})
	f.Add([]byte{0x7f, 0x7f, 0x7f})
	f.Fuzz(func(t *testing.T, payload []byte) {
		_, _ = DecodePcDescriptors(payload)
	})
}

func FuzzDecodeCompressedStackMaps(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{4, 0, 0, 0, 0x80})
	f.Add([]byte{8, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, payload []byte) {
		_, _ = DecodeCompressedStackMaps(payload, nil)
	})
}

// FuzzScanClusters asserts that bounded cluster alloc scanning never panics or
// OOMs on malformed snapshot streams.
func FuzzScanClusters(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x01, 0x00, 0x00})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	prof := snapshot.ProfileForVersion("3.9.2")
	opts := dartfmt.Options{
		Mode:     dartfmt.ModeStrict,
		MaxSteps: 10000,
		MaxBytes: 1 << 20,
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		if prof == nil {
			return
		}
		_, _ = ScanClusters(payload, 0, prof, false, opts)
	})
}
