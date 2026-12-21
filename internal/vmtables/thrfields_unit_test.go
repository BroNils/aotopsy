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

// D-C-05: ARM32 had no Thread table, so every `ldr rX, [r10, #off]; blx rX`
// was reported as a raw THR+0x<off>. Spot offsets from the PRODUCT
// TARGET_ARCH_ARM AOT_Thread_* block of runtime_offsets_extracted.h @3.14.0
// (stack_limit, object_null, call_to_runtime_entry_point, AllocateArray and
// vm_tag exported; empty_array and deferred_marking_stack_block derived from
// thread.h).
func TestARM32ThreadTables(t *testing.T) {
	arm32 := func(v string) TargetProfile {
		return TargetProfile{DartVersion: v, Architecture: ArchitectureARM32, BuildMode: snapshot.BuildProduct}
	}
	for _, v := range snapshot.SupportedVersions() {
		if len(THRFields(arm32(v))) == 0 {
			t.Errorf("%s arm32: no Thread table", v)
		}
		if len(ThreadStubOffsets(arm32(v))) == 0 {
			t.Errorf("%s arm32: no Thread stub offsets", v)
		}
	}
	fields := THRFields(arm32("3.14.0"))
	for off, want := range map[int]string{
		0x24:  "stack_limit",
		0x40:  "object_null",
		0x50:  "empty_array",
		0x104: "call_to_runtime_entry_point",
		0x174: "AllocateArray_entry_point",
		0x358: "deferred_marking_stack_block",
		0x35c: "vm_tag",
	} {
		if got := fields[off]; got != want {
			t.Errorf("3.14.0 arm32 THR[%#x] = %q, want %q", off, got, want)
		}
	}
	if got := ThreadStubOffsets(arm32("3.14.0"))[0x104]; got != "CallToRuntime" {
		t.Errorf("3.14.0 arm32 stub at 0x104 = %q, want CallToRuntime", got)
	}
	compressed := arm32("3.14.0")
	compressed.CompressedPointers = true
	if THRFields(compressed) != nil {
		t.Error("arm32 with compressed pointers returned a table; no such target exists")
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
