package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/snapshot"
)

// doctorInfo is what snapshot.Extract returns for a Dart 3.14.0 snapshot whose
// cluster section is the given bytes.
func doctorInfo(clusters []byte) *snapshot.Info {
	header := []byte{0xf5, 0xf5, 0xdc, 0xdc}
	header = append(header, make([]byte, 16)...) // length, kind
	header = append(header, "6b959e9909a17b8e29b0663a6d99e646"...)
	header = append(header, "product arm64 android compressed-pointers\x00"...)
	data := append(header, clusters...)
	binary.LittleEndian.PutUint64(data[4:], uint64(len(data)-4))
	profile := snapshot.ProfileForVersion("3.14.0")
	profile.CompressedPointers = true
	return &snapshot.Info{
		UnifiedSnapshot: true,
		IsolateData:     snapshot.Region{Data: data},
		IsolateHeader:   &snapshot.Header{TotalSize: int64(len(data))},
		Version:         profile,
	}
}

// A recognised hash is not support: every real Dart 3.14.0 build got
// "Support: OK" while no command could read it.
func TestDoctorSupportReadsTheClusters(t *testing.T) {
	// base objects 0, one object, one cluster, no instructions table; a Double
	// cluster (CID 63) of one object; the double 0.0. A final byte v is v+128 in
	// WriteUnsigned and v+192 in Write<T>.
	readable := []byte{128, 129, 129, 128, 128, 0x00, 0x60, 0x0f + 192, 129, 192}

	var out bytes.Buffer
	if err := doctorSupport(&out, doctorInfo(readable), dartfmt.Options{}); err != nil {
		t.Fatalf("readable snapshot: %v", err)
	}
	if got := out.String(); got != "Support:     OK\n" {
		t.Errorf("readable snapshot prints %q", got)
	}

	out.Reset()
	err := doctorSupport(&out, doctorInfo(readable[:len(readable)-1]), dartfmt.Options{})
	if err == nil {
		t.Fatal("a snapshot whose clusters cannot be read passed")
	}
	if got := out.String(); !strings.HasPrefix(got, "Support:     FAIL (") || strings.Contains(got, "OK") {
		t.Errorf("unreadable snapshot prints %q", got)
	}
}
