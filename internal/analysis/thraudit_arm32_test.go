package analysis

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"aotopsy/internal/cluster"
	"aotopsy/internal/snapshot"
)

// D-C-05: once ARM32 gained a Thread table, thr-audit no longer stopped at
// "no exact table" for an armeabi-v7a snapshot and fed its A32 code to the
// x86_64 decoder, writing a confident audit of instructions that do not exist.
func TestRunTHRAuditRejectsARM32(t *testing.T) {
	profile := snapshot.ProfileForVersion("3.14.0")
	if profile == nil {
		t.Fatal("missing 3.14.0 profile")
	}
	profile.Is32Bit = true
	profile.BuildMode = snapshot.BuildProduct
	profile.CompressedPointers = false

	code := make([]byte, 12)
	for i, w := range []uint32{
		0xe59ae104, // ldr lr, [r10, #0x104]
		0xe12fff3e, // blx lr
		0xe12fff1e, // bx lr
	} {
		binary.LittleEndian.PutUint32(code[i*4:], w)
	}
	err := RunTHRAudit(THRAuditData{
		Info:   &snapshot.Info{Version: profile},
		Result: &cluster.Result{},
		Ranges: []cluster.CodeRange{{RefID: -1, PCOffset: 0, Size: uint32(len(code))}},
		Code:   code,
		CodeVA: 0x10000,
	}, "libapp.so", filepath.Join(t.TempDir(), "thr_audit.jsonl"), 0)
	if err == nil || !strings.Contains(err.Error(), "ARM32") {
		t.Fatalf("RunTHRAudit(ARM32) = %v, want an ARM32-unsupported error", err)
	}
}
