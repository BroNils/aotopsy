package vmtables

import (
	"testing"

	"aotopsy/internal/snapshot"
)

func TestDart392CachedConstantFieldsPresentOnBothArchitectures(t *testing.T) {
	for _, arch := range []Architecture{ArchitectureARM64, ArchitectureX64} {
		name := "arm64"
		if arch == ArchitectureX64 {
			name = "x64"
		}
		t.Run(name, func(t *testing.T) {
			fields := THRFields(TargetProfile{
				DartVersion: "3.9.2", Architecture: arch,
				CompressedPointers: true, BuildMode: snapshot.BuildProduct,
			})
			for off, want := range map[int]string{
				0x90:  "empty_array",
				0x98:  "empty_type_arguments",
				0xa0:  "dynamic_type",
				0x2b8: "double_nan_address",
			} {
				if got := fields[off]; got != want {
					t.Fatalf("THR[%#x] = %q, want %q", off, got, want)
				}
			}
		})
	}
}

func TestDeferredMarkingStackBlockIsCanonicalSDKDerivedField(t *testing.T) {
	for _, tc := range []struct {
		version string
		arch    Architecture
		off     int
	}{
		{"3.2.5", ArchitectureARM64, 0x718},
		{"3.12.2", ArchitectureX64, 0x678},
	} {
		fields := THRFields(TargetProfile{
			DartVersion: tc.version, Architecture: tc.arch,
			CompressedPointers: true, BuildMode: snapshot.BuildProduct,
		})
		if got := fields[tc.off]; got != "deferred_marking_stack_block" {
			t.Fatalf("%s/%v THR[%#x] = %q, want deferred_marking_stack_block", tc.version, tc.arch, tc.off, got)
		}
	}
}

// F-002. Compressed ARM64 2.14.0..2.17.6 had no table at all: every Thread
// access of a compressed 2.15-2.17 build printed as THR.fNN. Offsets from the
// AOT_Thread_* block of runtime_offsets_extracted.h @2.15.0 (ARM64 +
// DART_COMPRESSED_POINTERS, PRODUCT).
func TestCompressedARM64Pre218HasThreadTable(t *testing.T) {
	for _, v := range []string{"2.14.0", "2.15.0", "2.16.0", "2.17.6"} {
		if len(THRFields(TargetProfile{DartVersion: v, Architecture: ArchitectureARM64, CompressedPointers: true, BuildMode: snapshot.BuildProduct})) == 0 {
			t.Errorf("%s arm64 compressed: no Thread table", v)
		}
	}
	fields := THRFields(TargetProfile{DartVersion: "2.15.0", Architecture: ArchitectureARM64, CompressedPointers: true, BuildMode: snapshot.BuildProduct})
	for off, want := range map[int]string{
		56:   "stack_limit",
		128:  "field_table_values",
		576:  "stack_overflow_shared_without_fpu_regs_entry_point",
		600:  "switchable_call_miss_entry",
		1664: "isolate_group",
	} {
		if got := fields[off]; got != want {
			t.Errorf("2.15.0 arm64 compressed THR[%d] = %q, want %q", off, got, want)
		}
	}
}
