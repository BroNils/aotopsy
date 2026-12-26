package naming

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"aotopsy/internal/cluster"
	"aotopsy/internal/snapshot"
)

// DecodedConstant represents one embedded constant table, const instance, enum,
// or immutable list decoded from the snapshot's clusters.
type DecodedConstant struct {
	RefID     int    `json:"ref_id"`
	PoolIndex int    `json:"pool_index"` // >= 0 when present in ObjectPool, -1 if not
	Kind      string `json:"kind"`       // "typed_data", "immutable_array", "instance", "enum"
	TypeName  string `json:"type_name"`
	Length    int    `json:"length,omitempty"`
	ByteLen   int    `json:"byte_len,omitempty"`
	Preview   string `json:"preview"`
}

// FormatTypedData formats a captured TypedData/ExternalTypedData payload using
// its exact Dart VM CID element type (little-endian), showing up to maxElems
// elements (0 = all elements).
func FormatTypedData(td cluster.TypedDataPayload, ct *snapshot.CIDTable, maxElems int) string {
	typeName := typedDataDartTypeName(td.CID, ct)
	if td.Omitted {
		return fmt.Sprintf("%s(%d elements, %d bytes; over the capture cap, not decoded)", typeName, td.Length, td.Length*td.ElementSize)
	}
	if len(td.Data) == 0 || td.Length <= 0 || td.ElementSize <= 0 {
		return fmt.Sprintf("%s[]", typeName)
	}
	count := td.Length
	if avail := len(td.Data) / td.ElementSize; avail < count {
		count = avail
	}
	limit := count
	if maxElems > 0 && limit > maxElems {
		limit = maxElems
	}
	parts := make([]string, 0, limit+1)
	for i := 0; i < limit; i++ {
		off := i * td.ElementSize
		parts = append(parts, formatTypedDataElem(td.CID, ct, td.Data[off:off+td.ElementSize]))
	}
	if limit < count {
		parts = append(parts, fmt.Sprintf("... (%d total)", count))
	}
	return fmt.Sprintf("%s[%s]", typeName, strings.Join(parts, ", "))
}

// typedDataGroup maps a TypedData/View/External/UnmodifiableView CID to its
// element type index (0..13) using the version's exact SDK stride
// (kNumTypedDataCidRemainders = 3 in <=2.18, 4 in 2.19+;
// SDK @3.12.2 runtime/vm/class_id.h:296-300,347-351).
func typedDataGroup(cid int, ct *snapshot.CIDTable) (int, bool) {
	if ct == nil || ct.TypedDataInt8ArrayCid <= 0 || ct.TypedDataCidStride <= 0 {
		return -1, false
	}
	if cid < ct.TypedDataInt8ArrayCid {
		return -1, false
	}
	if ct.ByteDataViewCid > 0 && cid >= ct.ByteDataViewCid {
		return -1, false
	}
	return (cid - ct.TypedDataInt8ArrayCid) / ct.TypedDataCidStride, true
}

func typedDataDartTypeName(cid int, ct *snapshot.CIDTable) string {
	group, ok := typedDataGroup(cid, ct)
	if !ok {
		return fmt.Sprintf("TypedData_%d", cid)
	}
	switch group {
	case 0:
		return "Int8List"
	case 1:
		return "Uint8List"
	case 2:
		return "Uint8ClampedList"
	case 3:
		return "Int16List"
	case 4:
		return "Uint16List"
	case 5:
		return "Int32List"
	case 6:
		return "Uint32List"
	case 7:
		return "Int64List"
	case 8:
		return "Uint64List"
	case 9:
		return "Float32List"
	case 10:
		return "Float64List"
	case 11:
		return "Float32x4List"
	case 12:
		return "Int32x4List"
	case 13:
		return "Float64x2List"
	default:
		return fmt.Sprintf("TypedData_%d", cid)
	}
}

func formatTypedDataElem(cid int, ct *snapshot.CIDTable, raw []byte) string {
	group, _ := typedDataGroup(cid, ct)
	switch {
	case group == 0 && len(raw) == 1:
		return strconv.FormatInt(int64(int8(raw[0])), 10)
	case (group == 1 || group == 2) && len(raw) == 1:
		return fmt.Sprintf("0x%02x", raw[0])
	case group == 3 && len(raw) == 2:
		return strconv.FormatInt(int64(int16(binary.LittleEndian.Uint16(raw))), 10)
	case group == 4 && len(raw) == 2:
		return fmt.Sprintf("0x%04x", binary.LittleEndian.Uint16(raw))
	case group == 5 && len(raw) == 4:
		return strconv.FormatInt(int64(int32(binary.LittleEndian.Uint32(raw))), 10)
	case group == 6 && len(raw) == 4:
		return fmt.Sprintf("0x%08x", binary.LittleEndian.Uint32(raw))
	case group == 7 && len(raw) == 8:
		return strconv.FormatInt(int64(binary.LittleEndian.Uint64(raw)), 10)
	case group == 8 && len(raw) == 8:
		return fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(raw))
	case group == 9 && len(raw) == 4:
		return strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(raw))), 'g', -1, 32)
	case group == 10 && len(raw) == 8:
		return strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(raw)), 'g', -1, 64)
	default:
		if len(raw) == 4 {
			return fmt.Sprintf("0x%08x", binary.LittleEndian.Uint32(raw))
		}
		if len(raw) == 8 {
			return fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(raw))
		}
		return fmt.Sprintf("0x%x", raw)
	}
}

// FormatConstObjectDeep recursively formats a snapshot object ref (TypedData,
// ImmutableArray, Enum, Const Instance with field names when available, String,
// Mint, Bool, Null) up to maxDepth levels and maxElems per collection.
func (l *PoolLookups) FormatConstObjectDeep(refID int, fieldNamesByClass map[int]map[int64]string, maxElems, maxDepth int) (string, bool) {
	if l == nil || refID < 0 || maxDepth < 0 {
		return "", false
	}
	return l.formatConstDepth(refID, fieldNamesByClass, maxElems, maxDepth, map[int]bool{})
}

func (l *PoolLookups) formatConstDepth(refID int, fieldNamesByClass map[int]map[int64]string, maxElems, depth int, seen map[int]bool) (string, bool) {
	if refID == cluster.RefNull {
		return "null", true
	}
	if name := l.baseObjectName(refID); name == "null" || name == "true" || name == "false" {
		return name, true
	}
	if v, ok := l.MintValues[refID]; ok {
		return strconv.FormatInt(v, 10), true
	}
	if s, ok := l.StringForRef(refID); ok {
		return fmt.Sprintf("%q", s), true
	}
	if td, ok := l.TypedDataByRef[refID]; ok {
		return FormatTypedData(td, l.CT, maxElems), true
	}
	if depth <= 0 || seen[refID] {
		return "", false
	}
	seen[refID] = true
	defer delete(seen, refID)

	if arr, ok := l.ArrayByRef[refID]; ok && arr != nil {
		limit := len(arr.ElementRefIDs)
		if maxElems > 0 && limit > maxElems {
			limit = maxElems
		}
		elems := make([]string, 0, limit+1)
		for i := 0; i < limit; i++ {
			es, okE := l.formatConstDepth(arr.ElementRefIDs[i], fieldNamesByClass, maxElems, depth-1, seen)
			if !okE {
				es = fmt.Sprintf("ref#%d", arr.ElementRefIDs[i])
			}
			elems = append(elems, es)
		}
		if limit < len(arr.ElementRefIDs) {
			elems = append(elems, fmt.Sprintf("... (%d total)", len(arr.ElementRefIDs)))
		}
		return "const [" + strings.Join(elems, ", ") + "]", true
	}

	if inst, ok := l.InstanceByRef[refID]; ok && inst != nil {
		clsName := l.ClassNameByCID[inst.CID]
		if clsName == "" {
			clsName = fmt.Sprintf("Instance_%d", inst.CID)
		}
		if enumVal, okE := l.resolveEnumValue(refID, inst.CID, clsName); okE {
			return enumVal, true
		}
		if len(inst.Fields) == 0 {
			return "const " + clsName + "()", true
		}
		fmap := fieldNamesByClass[inst.CID]
		limit := len(inst.Fields)
		if maxElems > 0 && limit > maxElems {
			limit = maxElems
		}
		parts := make([]string, 0, limit+1)
		for i := 0; i < limit; i++ {
			f := inst.Fields[i]
			valStr, okV := l.formatConstDepth(f.Ref, fieldNamesByClass, maxElems, depth-1, seen)
			if !okV {
				valStr = fmt.Sprintf("ref#%d", f.Ref)
			}
			fname := ""
			if fmap != nil {
				fname = fmap[int64(f.ByteOffset)]
			}
			if fname != "" {
				parts = append(parts, fname+": "+valStr)
			} else {
				parts = append(parts, fmt.Sprintf("off_0x%x: %s", f.ByteOffset, valStr))
			}
		}
		if limit < len(inst.Fields) {
			parts = append(parts, fmt.Sprintf("... (%d fields)", len(inst.Fields)))
		}
		return fmt.Sprintf("const %s{%s}", clsName, strings.Join(parts, ", ")), true
	}

	return "", false
}

// ExtractConstants returns a deterministic sorted list of embedded constant
// tables (TypedData, non-empty ImmutableArrays) and const instances/enums from
// the parsed snapshot.
func ExtractConstants(result *cluster.Result, pl *PoolLookups, fieldNamesByClass map[int]map[int64]string, maxPreviewElems int) []DecodedConstant {
	if result == nil || pl == nil {
		return nil
	}
	poolIdxByRef := make(map[int]int, len(result.Pool))
	for _, pe := range result.Pool {
		if pe.Kind == cluster.PoolTagged && pe.RefID > 0 {
			if _, exists := poolIdxByRef[pe.RefID]; !exists {
				poolIdxByRef[pe.RefID] = pe.Index
			}
		}
	}
	poolIdxFor := func(ref int) int {
		if idx, ok := poolIdxByRef[ref]; ok {
			return idx
		}
		return -1
	}

	var out []DecodedConstant
	for ref, td := range result.TypedDataByRef {
		out = append(out, DecodedConstant{
			RefID:     ref,
			PoolIndex: poolIdxFor(ref),
			Kind:      "typed_data",
			TypeName:  typedDataDartTypeName(td.CID, pl.CT),
			Length:    td.Length,
			ByteLen:   td.Length * td.ElementSize,
			Preview:   FormatTypedData(td, pl.CT, maxPreviewElems),
		})
	}
	for _, arr := range result.Arrays {
		if len(arr.ElementRefIDs) == 0 {
			continue
		}
		if pl.CT != nil && pl.RefCID[arr.RefID] != pl.CT.ImmutableArray {
			continue
		}
		prev, ok := pl.FormatConstObjectDeep(arr.RefID, fieldNamesByClass, maxPreviewElems, 2)
		if !ok {
			continue
		}
		out = append(out, DecodedConstant{
			RefID:     arr.RefID,
			PoolIndex: poolIdxFor(arr.RefID),
			Kind:      "immutable_array",
			TypeName:  "List",
			Length:    len(arr.ElementRefIDs),
			Preview:   prev,
		})
	}
	for _, inst := range result.Instances {
		clsName := pl.ClassNameByCID[inst.CID]
		if clsName == "" {
			continue
		}
		kind := "instance"
		if _, isEnum := pl.resolveEnumValue(inst.RefID, inst.CID, clsName); isEnum {
			kind = "enum"
		}
		prev, ok := pl.FormatConstObjectDeep(inst.RefID, fieldNamesByClass, maxPreviewElems, 2)
		if !ok {
			continue
		}
		out = append(out, DecodedConstant{
			RefID:     inst.RefID,
			PoolIndex: poolIdxFor(inst.RefID),
			Kind:      kind,
			TypeName:  clsName,
			Length:    len(inst.Fields),
			Preview:   prev,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].RefID < out[j].RefID
	})
	return out
}
