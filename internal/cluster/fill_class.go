package cluster

import (
	"fmt"

	"aotopsy/internal/dartfmt"
	"aotopsy/internal/sdk"
)

// topLevelCidOffset is ClassTable::kTopLevelCidOffset: 1<<16 up to 2.18 and
// 1<<20 from 2.19. TestWordLayoutsMatchSDK compares it with class_table.h.
func topLevelCidOffset(topLevelCid16 bool) int64 {
	if topLevelCid16 {
		return 1 << 16
	}
	return 1 << 20
}

// readFillClass parses Class fill data with conditional bitmap read.
// Predefined classes (i < mainCount): bitmap always read.
// New classes (i >= mainCount): bitmap only if !IsTopLevelCid(class_id).
func readFillClass(s *dartfmt.Stream, cm *ClusterMeta, spec *FillSpec, fillRefUnsigned, topLevelCid16, classHasTokenPos bool) ([]NamedObject, []ClassInfo, error) {
	count := int(cm.Count)
	if count <= 0 {
		return nil, nil, nil
	}

	topLevelOffset := topLevelCidOffset(topLevelCid16)

	capHint := initialCaptureCap(cm.Count, s.Remaining())
	named := make([]NamedObject, 0, capHint)
	classes := make([]ClassInfo, 0, capHint)
	ref := cm.StartRef

	// super_type's ref index within the ReadFromTo range. Confirmed against
	// Dart SDK source (runtime/vm/raw_object.h UntaggedClass field
	// declaration order + to_snapshot(kFullAOT) under PRODUCT).
	//
	// v3.x (13 refs, no user_name, no signature_function):
	//   name(0), functions(1), functions_hash_table(2), fields(3),
	//   offset_in_words_to_field(4), interfaces(5), script(6),
	//   library(7), type_parameters(8), super_type(9), constants(10),
	//   declaration_type(11), invocation_dispatcher_cache(12)
	//
	// v2.13 (15 refs, has user_name, no signature_function):
	//   name(0), user_name(1), functions(2), functions_hash_table(3),
	//   fields(4), offset_in_words_to_field(5), interfaces(6), script(7),
	//   library(8), type_parameters(9), super_type(10), constants(11),
	//   declaration_type(12), invocation_dispatcher_cache(13),
	//   allocation_stub(14)
	//
	// v2.10 (16 refs, has user_name AND signature_function):
	//   name(0), user_name(1), functions(2), functions_hash_table(3),
	//   fields(4), offset_in_words_to_field(5), interfaces(6), script(7),
	//   library(8), type_parameters(9), super_type(10),
	//   signature_function(11), constants(12), declaration_type(13),
	//   invocation_dispatcher_cache(14), allocation_stub(15)
	//
	// interfaces is the field four slots before super_type in every layout
	// (raw_object.h UntaggedClass: ... offset_in_words_to_field, interfaces,
	// script, library, type_parameters, super_type; read at 2.12.0, 2.14.0,
	// 3.9.2 and 3.13.0, same order in all of them): 5 on 13 refs, 6 on 15/16.
	const interfacesIdxV13 = 5
	const interfacesIdxV2 = 6
	const superTypeIdxV13 = 9
	const libraryIdxV13 = 7
	const typeParamsIdxV13 = 8
	const superTypeIdxV2 = 10 // v2.10 and v2.13
	const libraryIdxV2 = 8    // v2.10 and v2.13
	const typeParamsIdxV2 = 9 // v2.10 and v2.13

	for i := 0; i < count; i++ {
		var nameRef = -1
		superTypeRef := -1
		libraryRef := -1
		typeParamsRef := -1
		interfacesRef := -1

		// ReadFromTo: 13 refs.
		for j := 0; j < spec.NumRefs; j++ {
			r, err := readRef(s, fillRefUnsigned)
			if err != nil {
				return named, classes, fmt.Errorf("obj %d/%d ref %d/%d: %w", i, count, j, spec.NumRefs, err)
			}
			if j == spec.NameIdx {
				nameRef = int(r)
			}
			// Capture super_type and library refs for all supported versions.
			// v3.x (13 refs): super_type at 9, library at 7.
			// v2.10 (16 refs) / v2.13 (15 refs): super_type at 10, library at 8.
			// (P1-8: previously only v3.x was handled, v2.10/v2.13 always got -1)
			if spec.NumRefs == 13 && j == superTypeIdxV13 {
				superTypeRef = int(r)
			} else if (spec.NumRefs == 15 || spec.NumRefs == 16) && j == superTypeIdxV2 {
				superTypeRef = int(r)
			}
			if spec.NumRefs == 13 && j == libraryIdxV13 {
				libraryRef = int(r)
			} else if (spec.NumRefs == 15 || spec.NumRefs == 16) && j == libraryIdxV2 {
				libraryRef = int(r)
			}
			if spec.NumRefs == 13 && j == interfacesIdxV13 {
				interfacesRef = int(r)
			} else if (spec.NumRefs == 15 || spec.NumRefs == 16) && j == interfacesIdxV2 {
				interfacesRef = int(r)
			}
			if spec.NumRefs == 13 && j == typeParamsIdxV13 {
				typeParamsRef = int(r)
			} else if (spec.NumRefs == 15 || spec.NumRefs == 16) && j == typeParamsIdxV2 {
				typeParamsRef = int(r)
			}
		}

		// ReadCid (class_id) — Read<int32_t> = ReadTagged32.
		classID, err := s.ReadTagged32()
		if err != nil {
			return named, classes, fmt.Errorf("obj %d/%d class_id: %w", i, count, err)
		}

		// Read<int32_t>(instance_size) + Read<int32_t>(next_field_offset).
		instanceSize, err := s.ReadTagged32()
		if err != nil {
			return named, classes, fmt.Errorf("obj %d/%d instance_size: %w", i, count, err)
		}
		nextFieldOff, err := s.ReadTagged32()
		if err != nil {
			return named, classes, fmt.Errorf("obj %d/%d next_field_offset: %w", i, count, err)
		}
		// Read<int32_t>(type_args_offset).
		typeArgsOff, err := s.ReadTagged32()
		if err != nil {
			return named, classes, fmt.Errorf("obj %d/%d type_args_offset: %w", i, count, err)
		}
		// Read<int16_t>(num_type_arguments) — Read16 marker 192.
		if _, err := s.ReadTagged16(); err != nil {
			return named, classes, fmt.Errorf("obj %d/%d num_type_args: %w", i, count, err)
		}
		// Read<uint16_t>(num_native_fields) — Read16 marker 192.
		if _, err := s.ReadTagged16(); err != nil {
			return named, classes, fmt.Errorf("obj %d/%d num_native_fields: %w", i, count, err)
		}
		// v2.10/v2.13: ReadTokenPosition(token_pos) + ReadTokenPosition(end_token_pos).
		// These are Read<int32_t> each; not present in v2.14+ AOT.
		if classHasTokenPos {
			if _, err := s.ReadTagged32(); err != nil {
				return named, classes, fmt.Errorf("obj %d/%d token_pos: %w", i, count, err)
			}
			if _, err := s.ReadTagged32(); err != nil {
				return named, classes, fmt.Errorf("obj %d/%d end_token_pos: %w", i, count, err)
			}
		}
		// Read<uint32_t>(state_bits) — Read32 marker 192.
		stateBits, err := s.ReadTagged32()
		if err != nil {
			return named, classes, fmt.Errorf("obj %d/%d state_bits: %w", i, count, err)
		}

		// ReadUnsigned64 (bitmap) — conditional for new classes.
		//
		// The predefined loop reads it and throws it away ("Skip unboxed
		// fields bitmap"); only the second loop calls SetUnboxedFieldsMapAt.
		// Capturing it only for non-predefined classes mirrors that, and it is
		// what makes the kInstanceCid (42) cluster come out with an empty
		// bitmap rather than a predefined class's -- which is correct, since
		// the SDK never stored one for it either.
		isPredefined := int64(i) < cm.MainCount
		isTopLevel := int64(int32(classID)) >= topLevelOffset
		var unboxed uint64
		if isPredefined || !isTopLevel {
			v, err := s.ReadUnsigned64()
			if err != nil {
				return named, classes, fmt.Errorf("obj %d/%d bitmap: %w", i, count, err)
			}
			if !isPredefined {
				unboxed = v
			}
		}

		named = append(named, NamedObject{
			CID:        cm.CID,
			RefID:      ref,
			NameRefID:  nameRef,
			OwnerRefID: -1,
		})
		classes = append(classes, ClassInfo{
			RefID:           ref,
			NameRefID:       nameRef,
			ClassID:         int32(classID),
			InstanceSize:    int32(instanceSize),
			NextFieldOff:    int32(nextFieldOff),
			TypeArgsOff:     int32(typeArgsOff),
			SuperTypeRefID:  superTypeRef,
			LibraryRefID:    libraryRef,
			TypeParamsRefID: typeParamsRef,
			InterfacesRefID: interfacesRef,
			StateBits:       uint32(stateBits),

			UnboxedFieldBitmap: unboxed,
		})
		ref++
	}
	return named, classes, nil
}

// readFillField parses the <=2.17 Field fill with conditional ReadUnsigned for static fields.
// Full AOT: ReadFromTo(4 refs) + Read<uint16_t>(kind_bits) + ReadRef(value_or_offset) +
// [if static: ReadUnsigned(field_id)].
// kStaticBit = 1 in this era's kind_bits.
func readFillField(s *dartfmt.Stream, cm *ClusterMeta, spec *FillSpec, fillRefUnsigned bool) ([]NamedObject, []FieldInfo, error) {
	count := int(cm.Count)
	if count <= 0 {
		return nil, nil, nil
	}

	capHint := initialCaptureCap(cm.Count, s.Remaining())
	named := make([]NamedObject, 0, capHint)
	fields := make([]FieldInfo, 0, capHint)
	ref := cm.StartRef

	for i := 0; i < count; i++ {
		var nameRef, ownerRef, fieldTypeRef int
		nameRef = -1
		ownerRef = -1
		fieldTypeRef = -1

		// ReadFromTo: 4 refs (name, owner, type, initializer_function).
		for j := 0; j < spec.NumRefs; j++ {
			r, err := readRef(s, fillRefUnsigned)
			if err != nil {
				return named, fields, fmt.Errorf("field %d/%d ref %d: %w", i, count, j, err)
			}
			if j == spec.NameIdx {
				nameRef = int(r)
			}
			if j == spec.OwnerIdx {
				ownerRef = int(r)
			}
			// Field type ref is at index 2 (refs: name=0, owner=1, type=2, initializer=3).
			if j == 2 {
				fieldTypeRef = int(r)
			}
		}

		// Read<uint16_t>(kind_bits) — Read16(marker 192).
		kindBits, err := s.ReadTagged16()
		if err != nil {
			return named, fields, fmt.Errorf("field %d/%d kind_bits: %w", i, count, err)
		}

		// ReadRef(value_or_offset).
		valOrOff, err := readRef(s, fillRefUnsigned)
		if err != nil {
			return named, fields, fmt.Errorf("field %d/%d value_or_offset: %w", i, count, err)
		}

		// Conditional: if static field, read field_id (FieldDeserializationCluster::ReadFill <=2.17).
		isStatic := (kindBits>>sdk.FieldStaticBit)&1 != 0
		staticFieldID := int32(-1)
		if isStatic {
			fid, err := s.ReadUnsigned()
			if err != nil {
				return named, fields, fmt.Errorf("field %d/%d field_id: %w", i, count, err)
			}
			staticFieldID = int32(fid)
		}

		offset := int32(valOrOff)
		if isStatic {
			offset = -1
		}
		fields = append(fields, FieldInfo{
			RefID:            ref,
			NameRefID:        nameRef,
			OwnerRefID:       ownerRef,
			KindBits:         int32(kindBits),
			TypeRefID:        fieldTypeRef,
			HostOffset:       offset,
			StaticFieldID:    staticFieldID,
			staticFieldIDRef: -1,
		})

		named = append(named, NamedObject{
			CID:        cm.CID,
			RefID:      ref,
			NameRefID:  nameRef,
			OwnerRefID: ownerRef,
		})
		ref++
	}
	return named, fields, nil
}

// readFillDouble reads Double fill into out, keyed by ref; a nil out only steps
// over the values.
// Read<double>() → Raw<8,double>::Read() → Read64(kEndByteMarker=192) = variable-length.
// v2.10: Read<bool>(is_canonical) before the double.
// SDK @2.10.0 runtime/vm/clustered_snapshot.cc:4096-4104, @3.13.0
// runtime/vm/app_snapshot.cc:5745-5755.
func readFillDouble(s *dartfmt.Stream, cm *ClusterMeta, preCanonicalSplit bool, out map[int]float64) error {
	for i := int64(0); i < cm.Count; i++ {
		if preCanonicalSplit {
			if _, err := s.ReadByte(); err != nil {
				return fmt.Errorf("double %d/%d is_canonical: %w", i, cm.Count, err)
			}
		}
		v, err := s.ReadDouble()
		if err != nil {
			return fmt.Errorf("double %d/%d: %w", i, cm.Count, err)
		}
		if out != nil {
			out[cm.StartRef+int(i)] = v
		}
	}
	return nil
}
