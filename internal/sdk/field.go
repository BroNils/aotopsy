package sdk

import "aotopsy/internal/snapshot"

// Dart VM Field kind_bits layout and FieldTable slot sizing.
//
// SDK ground truth verified across all 23 supported Dart releases (2.10.0–3.13.0)
// by TestFieldKindBitsAndTableOffsetMatchSDK:
//   - Field::kStaticBit / Field::StaticBit: bit 1 in runtime/vm/object.h
//     (unchanged across 2.10.0–3.13.0).
//   - Field::kSharedBit / Field::SharedBit: absent before 3.5.0, bit 15 from
//     3.5.0 through 3.13.0 in runtime/vm/object.h.
//   - FieldTable::FieldOffsetFor(field_id): field_id * sizeof(ObjectPtr) (or
//     sizeof(InstancePtr) on 2.10–2.13) = field_id * 8 on 64-bit targets,
//     including compressed-pointer builds (FieldTable holds full ObjectPtrs).

const (
	// FieldStaticBit is the bit index of Field::StaticBit in UntaggedField::kind_bits_.
	FieldStaticBit = 1

	// FieldTableSlotBytes is the byte stride of one slot in Thread::field_table_values_
	// and Thread::shared_field_table_values_ on 64-bit targets (sizeof(ObjectPtr)).
	FieldTableSlotBytes = 8
)

// FieldSharedBit returns the bit index of Field::SharedBit in kind_bits_ for
// dartVersion, or (-1, false) for versions before 3.5.0 that do not have
// isolate-group shared static fields.
func FieldSharedBit(dartVersion string) (int, bool) {
	if !isSupportedDartVersion(dartVersion) || !snapshot.VersionAtLeast(dartVersion, "3.5.0") {
		return -1, false
	}
	return 15, true
}
