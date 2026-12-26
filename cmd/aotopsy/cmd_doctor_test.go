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

// A step limit that is too low says nothing about the release.
func TestDoctorSupportNamesAStepLimit(t *testing.T) {
	twoDoubles := []byte{128, 130, 129, 128, 128, 0x00, 0x60, 0x0f + 192, 130, 192, 192}

	var out bytes.Buffer
	err := doctorSupport(&out, doctorInfo(twoDoubles), dartfmt.Options{MaxSteps: 1})
	if err == nil || !strings.Contains(err.Error(), "--max-steps 1 ") {
		t.Errorf("error = %v, want it to name the limit", err)
	}
	if got := out.String(); !strings.HasPrefix(got, "Support:     NOT CHECKED (") || strings.Contains(got, "FAIL") {
		t.Errorf("a step limit prints %q", got)
	}

	// The limit is not blamed for a snapshot that is unreadable without it.
	out.Reset()
	if err := doctorSupport(&out, doctorInfo(twoDoubles[:len(twoDoubles)-1]), dartfmt.Options{MaxSteps: 1}); err == nil {
		t.Error("a snapshot whose clusters cannot be read passed")
	}
	if got := out.String(); !strings.HasPrefix(got, "Support:     FAIL (") || !strings.Contains(got, "end of data") {
		t.Errorf("unreadable snapshot under a step limit prints %q", got)
	}
}

// The lines that identify the build matter most when it cannot be read.
func TestDoctorReportKeepsIdentityOnFailure(t *testing.T) {
	info := doctorInfo([]byte{128, 129, 129, 128, 128, 0x00, 0x60, 0x0f + 192, 129})
	info.IsolateHeader.SnapshotHash = "6b959e9909a17b8e29b0663a6d99e646"
	info.IsolateHeader.Features = "product arm64 android compressed-pointers"
	info.Diags = []dartfmt.Diag{{Kind: dartfmt.DiagInvalid, Msg: "a diagnostic"}}

	var out bytes.Buffer
	if err := doctorReport(&out, info, dartfmt.Options{}); err == nil {
		t.Error("a snapshot whose clusters cannot be read passed")
	}
	for _, want := range []string{
		"Dart:        3.14.0\n", "Support:     FAIL (",
		"Hash:        6b959e9909a17b8e29b0663a6d99e646\n",
		"Features:    product arm64 android compressed-pointers\n",
		"Diagnostics: 1\n", "a diagnostic\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, out.String())
		}
	}
}
