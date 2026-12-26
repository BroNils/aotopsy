package cluster

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"aotopsy/internal/sdktest"
	"aotopsy/internal/snapshot"
)

// TestClusterShapesMatchSDK derives the byte-stream shape of EVERY cluster
// Serializer::NewClusterForClass can create, at every supported tag, and
// compares it with the shape aotopsy reads.
//
// The other gates pin individual facts: CID numbers, which clusters exist, and
// the layouts somebody already knew to vary. Dart 3.14.0 passed all of them
// and no real 3.14.0 snapshot could be read, because the fact that changed (a
// bit in the Code cluster's state word) had no gate. This one starts from the
// serializer, so a cluster that changes shape fails here without anyone having
// predicted which.
//
// A shape is the sequence of stream writes of WriteAlloc and WriteFill with the
// Full-AOT PRODUCT branches taken: "ref", "unsigned", "tagged32" and so on,
// "{...}" for a loop and "[a|b]" for a branch decided per object. The number of
// refs of a WriteFromTo comes from the visited range in raw_object.h.
//
//	AOTOPSY_TEST_SDK=1 go test ./internal/cluster/ -run ClusterShapesMatchSDK
func TestClusterShapesMatchSDK(t *testing.T) {
	sdktest.SkipIfNoSDKTools(t)

	for _, tag := range snapshot.SupportedVersions() {
		t.Run(tag, func(t *testing.T) {
			profile := snapshot.ProfileForVersion(tag)
			if profile == nil || profile.CIDs == nil {
				t.Fatalf("no profile for %s", tag)
			}
			// Inline (non-ROData) strings and code metadata exist only with
			// compressed pointers; without them the clusters are ROData.
			profile.CompressedPointers = profile.CompressionFeatures != snapshot.CompressionFeatureFixedUncompressed

			enum, stride, err := sdktest.CIDEnumAtTag(tag)
			if err != nil {
				t.Fatal(err)
			}
			rawHeader, err := sdktest.SDKFileAtTag("runtime/vm/raw_object.h", tag)
			if err != nil {
				t.Fatal(err)
			}
			src := sdkSerializerSource(t, tag)
			sh := &shapeReader{
				t:   t,
				src: aotPreprocess(t, src),
				raw: aotPreprocess(t, rawHeader),
			}

			clusters := sh.clustersByCID(tag, enum, stride)
			if len(clusters) < 40 {
				t.Fatalf("only %d clusters derived from NewClusterForClass", len(clusters))
			}
			for cid, name := range clusters {
				spec := GetFillSpec(cid, &ClusterMeta{CID: cid}, profile)
				if spec.Kind == FillROData {
					continue // no fill; the alloc offsets are image data
				}
				want, ok := parserAllocShape(cid, profile)
				if !ok {
					t.Errorf("CID %d %s: alloc kind %v has no declared shape", cid, name, ClassifyAlloc(cid, profile.CIDs))
				} else if got := sh.methodShape(name, "WriteAlloc"); got != want {
					t.Errorf("CID %d %s alloc:\n  SDK writes   %s\n  parser reads %s", cid, name, got, want)
				}
				if spec.Kind == FillObjectPool || spec.Kind == FillContextScope {
					// Their per-entry layout is not a fixed sequence.
					// TestObjectPoolEntryBoundariesMatchSDK and the ContextScope
					// check of TestFillLayoutsMatchSDK derive it.
					continue
				}
				want, ok = parserFillShape(&spec, profile)
				if !ok {
					t.Errorf("CID %d %s: fill kind %v has no declared shape", cid, name, spec.Kind)
				} else if got := sh.methodShape(name, "WriteFill"); encodedShape(got, profile) != encodedShape(want, profile) {
					t.Errorf("CID %d %s fill:\n  SDK writes   %s\n  parser reads %s", cid, name, got, want)
				}
			}

			checkCodeDiscardedBit(t, sh, tag, profile)
		})
	}
}

// checkCodeDiscardedBit derives VersionProfile.CodeDiscardedBit. The serializer
// writes discarded Code objects only where WriteAlloc walks the objects without
// testing Code::IsDiscarded; there the reader has to find the bit.
func checkCodeDiscardedBit(t *testing.T, sh *shapeReader, tag string, profile *snapshot.VersionProfile) {
	t.Helper()
	object, err := sdktest.SDKFileAtTag("runtime/vm/object.h", tag)
	if err != nil {
		t.Fatal(err)
	}
	body := sh.classBody(sh.src, "CodeSerializationCluster")
	want := 0
	if strings.Contains(body, "IsDiscarded") && !regexp.MustCompile(`if \(!Code::IsDiscarded\(code\)\) \{\s*WriteAlloc\(s, code\);`).MatchString(body) {
		m := regexp.MustCompile(`\bkDiscardedBit = (\d+),`).FindStringSubmatch(object)
		if m == nil {
			t.Fatal("discarded Code objects are serialized but Code::kDiscardedBit was not found")
		}
		_, _ = fmt.Sscan(m[1], &want)
	}
	if profile.CodeDiscardedBit != want {
		t.Errorf("CodeDiscardedBit = %d, SDK has %d", profile.CodeDiscardedBit, want)
	}
}

// encodedShape folds the two names of one encoding: up to 2.17 a ref is itself
// written with WriteUnsigned.
func encodedShape(shape string, p *snapshot.VersionProfile) string {
	if p.FillRefUnsigned {
		return strings.ReplaceAll(shape, "ref", "unsigned")
	}
	return shape
}

// parserAllocShape is what skipAllocV and readMintAlloc read for a CID.
func parserAllocShape(cid int, p *snapshot.VersionProfile) (string, bool) {
	shape, ok := parserAllocBody(cid, p)
	if p.Tags == snapshot.TagStyleCidInt32 {
		// Up to 2.13 the cluster tag is a plain CID written by WriteAlloc.
		shape = strings.TrimSpace("tagged32 " + shape)
	}
	return shape, ok
}

func parserAllocBody(cid int, p *snapshot.VersionProfile) (string, bool) {
	ct := p.CIDs
	// Canonical-set layout (BuildCanonicalSetFromLayout).
	set := ""
	if !p.NoCanonicalSetData && !p.PreCanonicalSplit {
		set = " canonical-set"
	}
	if p.ClosureAllocHasLength && cid == ct.Closure {
		return "unsigned {unsigned}", true
	}
	switch ClassifyAlloc(cid, ct) {
	case AllocSimple:
		return "unsigned", true
	case AllocCanonicalSet:
		if p.PreCanonicalSplit {
			return "unsigned unsigned", true
		}
		return "unsigned" + set, true
	case AllocString:
		if cid != ct.String { // concrete one-/two-byte clusters
			return "unsigned {unsigned}", true
		}
		return "unsigned {unsigned}" + set, true
	case AllocMint:
		if p.PreCanonicalSplit {
			return "unsigned {bool tagged64}", true
		}
		return "unsigned {tagged64}", true
	case AllocClass:
		if p.ClassAllocFixedSize {
			return "unsigned", true
		}
		return "unsigned {tagged32} unsigned", true
	case AllocCode:
		if p.Tags == snapshot.TagStyleCidInt32 {
			return "unsigned unsigned", true
		}
		return "unsigned {tagged32} unsigned {tagged32}", true
	case AllocTypeArguments:
		return "unsigned {unsigned}" + set, true
	case AllocInstance:
		return "unsigned tagged32 tagged32", true
	case AllocEmpty:
		if snapshot.VersionAtLeast(p.DartVersion, "2.13.0") {
			return "", true
		}
		return "unsigned", true
	case AllocArray, AllocWeakArray, AllocObjectPool, AllocROData, AllocExceptionHandlers,
		AllocContext, AllocContextScope, AllocRecord, AllocTypedData, AllocLocalVarDescriptors:
		return "unsigned {unsigned}", true
	}
	return "", false
}

var scalarOpShape = map[ScalarOp]string{
	OpTagged32: "tagged32", OpTagged64: "tagged64", OpUnsigned: "unsigned",
	OpBool: "bool", OpUint8: "uint8", OpInt8: "int8", OpUint16: "uint16", OpInt16: "int16", OpRefId: "ref",
}

func repeatShape(op string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = op
	}
	return out
}

// parserFillShape is what the fill handler of a spec reads.
func parserFillShape(spec *FillSpec, p *snapshot.VersionProfile) (string, bool) {
	perObject := func(ops ...string) (string, bool) { return "{" + strings.Join(ops, " ") + "}", true }
	leadingBool := ""
	if p.PreCanonicalSplit {
		leadingBool = "bool "
	}
	switch spec.Kind {
	case FillRefs:
		var ops []string
		if spec.LeadingBool {
			ops = append(ops, "bool")
		}
		for _, op := range spec.LeadingScalars {
			ops = append(ops, scalarOpShape[op])
		}
		if spec.VarLenRefs {
			ops = append(ops, "unsigned")
		}
		ops = append(ops, repeatShape("ref", spec.NumRefs)...)
		if spec.VarLenRefs {
			ops = append(ops, "{ref}")
		}
		for _, op := range spec.Scalars {
			ops = append(ops, scalarOpShape[op])
		}
		if len(ops) == 0 {
			return "", true
		}
		return perObject(ops...)
	case FillNone:
		return "", true
	case FillDouble:
		return perObject(leadingBool + "tagged64")
	case FillSimd128:
		return perObject("bytes")
	case FillInlineBytes, FillString:
		return perObject("unsigned", "bytes")
	case FillTypedData:
		return perObject("unsigned", leadingBool+"bytes")
	case FillExternalTypedData:
		return perObject("unsigned", "align", "bytes")
	case FillDeltaEncodedTypedData:
		return perObject("unsigned", "{unsigned}")
	case FillWeakArray:
		return perObject("unsigned", "{ref}")
	case FillRecord:
		if p.DartVersion == "2.19.0" { // see skipFillRecord
			return perObject("unsigned", "ref", "{ref}")
		}
		return perObject("unsigned", "{ref}")
	case FillLegacyMap:
		return perObject(leadingBool+"ref", "tagged32", "{[ref ref|]}")
	case FillArray:
		return perObject("unsigned", leadingBool+"ref", "{ref}")
	case FillContext:
		return perObject("unsigned", "ref", "{ref}")
	case FillTypeArguments:
		return perObject("unsigned", leadingBool+"tagged32", "unsigned", "ref", "{ref}")
	case FillExceptionHandlers:
		return perObject("unsigned", "ref", "{tagged32 int16 int8 int8 int8}")
	case FillLocalVarDescriptors:
		return perObject("unsigned", "{ref}", "{tagged32 tagged32 tagged32 tagged32 tagged64}")
	case FillClass:
		ops := append(repeatShape("ref", spec.NumRefs), "tagged32", "tagged32", "tagged32", "tagged32", "int16", "uint16")
		if p.ClassHasTokenPos {
			ops = append(ops, "tagged32", "tagged32")
		}
		ops = append(ops, "tagged32")
		return perObject(append(ops, "[unsigned|]")...)
	case FillField:
		return perObject("ref", "ref", "ref", "ref", "uint16", "[ref unsigned|ref]")
	case FillInstance:
		// 32-bit targets write one tagged32 per unboxed slot
		// (WriteWordWith32BitWrites); the 64-bit form is the one compared.
		slots := "{" + leadingBool + "{[tagged32 tagged32|ref]}}"
		if instanceCarriesUnboxedBitmap(p) {
			slots = "unsigned " + slots
		}
		return slots, true
	case FillCode:
		return codeFillShape(p), true
	}
	return "", false
}

func codeFillShape(p *snapshot.VersionProfile) string {
	n := p.CodeNumRefs
	if n == 0 {
		n = 6
	}
	instr := []string{"unsigned"}
	if p.CodeTextOffsetDelta {
		instr = append(instr, "unsigned")
	}
	var refs []string
	switch {
	case p.CodeStateBitsAfterRef > 0:
		refs = append(repeatShape("ref", p.CodeStateBitsAfterRef), "tagged32")
		refs = append(refs, repeatShape("ref", n-p.CodeStateBitsAfterRef)...)
	case p.CodeStateBitsAtEnd:
		refs = append(repeatShape("ref", n), "tagged32")
	default:
		refs = repeatShape("ref", n)
	}
	out := "{" + strings.Join(append(instr, refs...), " ") + "}"
	if p.CodeFillHasIndexRefs {
		out = "ref ref " + out
	}
	return out
}

// shapeReader extracts shapes from one tag's sources. Both texts have been
// through aotPreprocess.
type shapeReader struct {
	t        *testing.T
	src, raw string
}

var (
	reNewCluster  = regexp.MustCompile(`return new \(Z\)\s*(\w+SerializationCluster)\(`)
	reInlineShape = regexp.MustCompile(`^(?:s->|this->)?(Write\w*|Align)(?:<\s*([\w:]+)\s*>)?\s*\(`)
	reWriteHelper = regexp.MustCompile(`^Write[A-Z]\w*$`)
	rePtrDecl     = regexp.MustCompile(`\b(\w+)Ptr (?:const )?(\w+)(?: =|,|\))`)
)

// clustersByCID maps each CID with a Full-AOT cluster of its own to the C++
// class NewClusterForClass instantiates for it.
func (sh *shapeReader) clustersByCID(tag string, enum map[string]int, stride int) map[int]string {
	sh.t.Helper()
	body := sdkFunctionBody(sh.t, sh.src, "Serializer::NewClusterForClass")
	out := map[int]string{
		enum["Instance"]:               "InstanceSerializationCluster",
		enum["TypedDataInt8Array"]:     "TypedDataSerializationCluster",
		enum["TypedDataInt8Array"] + 1: "TypedDataViewSerializationCluster",
		enum["TypedDataInt8Array"] + 2: "ExternalTypedDataSerializationCluster",
		enum["ByteDataView"]:           "TypedDataViewSerializationCluster",
	}
	if stride < 3 {
		sh.t.Fatalf("%s: typed-data CID stride %d", tag, stride)
	}
	// Consecutive case labels share the arm of the last one.
	var pending []int
	for _, line := range strings.SplitAfter(body[strings.Index(body, "switch (cid)"):], "case k") {
		m := regexp.MustCompile(`^(\w+)Cid:`).FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		cid, ok := serializerCaseCID(enum, name)
		if !ok {
			if strings.Contains(line, "##") || name == "Ffi" {
				continue
			}
			sh.t.Fatalf("%s: case k%sCid has no ClassId", tag, name)
		}
		pending = append(pending, cid)
		if strings.Contains(line, "UNREACHABLE()") {
			pending = nil
			continue
		}
		if c := reNewCluster.FindStringSubmatch(line); c != nil {
			for _, p := range pending {
				if name == "KernelProgramInfo" || name == "Bytecode" {
					continue // not part of the supported Full-AOT route
				}
				out[p] = c[1]
			}
			pending = nil
		}
	}
	return out
}

func sdkClassRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`\nclass (?:alignas\(\d+\) )?` + name + `\b[^;{]*\{`)
}

func (sh *shapeReader) classBody(src, name string) string {
	sh.t.Helper()
	loc := sdkClassRe(name).FindStringIndex(src)
	if loc == nil {
		sh.t.Fatalf("class %s not found", name)
	}
	end := matchBrace(src, loc[1]-1)
	return src[loc[0]:end]
}

// matchBrace returns the offset just past the bracket closing the one at open.
func matchBrace(src string, open int) int {
	closer := map[byte]byte{'{': '}', '(': ')'}[src[open]]
	depth := 0
	for i := open; i < len(src); i++ {
		switch src[i] {
		case '"':
			for i++; i < len(src) && src[i] != '"'; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case src[open]:
			depth++
		case closer:
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(src)
}

// method returns the parameter list and body of a cluster method whose
// parameter list matches params, and whether it exists.
func (sh *shapeReader) method(class, name, params string) (string, string, bool) {
	re := regexp.MustCompile(`void ` + name + `(\(` + params + `\))\s*(?:override\s*)?\{`)
	loc := re.FindStringSubmatchIndex(class)
	if loc == nil {
		return "", "", false
	}
	return class[loc[2]:loc[3]], class[loc[1]-1 : matchBrace(class, loc[1]-1)], true
}

// methodShape is the shape of WriteAlloc or WriteFill of a cluster class.
// Neighbouring loops of one shape count as one: the serializer often walks two
// lists (predefined and other classes, Smis and Mints, main and deferred Code).
func (sh *shapeReader) methodShape(class, method string) string {
	sh.t.Helper()
	body := sh.classBody(sh.src, class)
	params, block, ok := sh.method(body, method, `Serializer\* s`)
	if !ok {
		sh.t.Fatalf("%s::%s not found", class, method)
	}
	var out []string
	for _, op := range sh.ops(body, class, params, block) {
		if n := len(out); n > 0 && out[n-1] == op && strings.HasPrefix(op, "{") {
			continue
		}
		out = append(out, op)
	}
	return strings.Join(out, " ")
}

// ops lists the stream writes of a block, in source order.
func (sh *shapeReader) ops(class, className, params, block string) []string {
	sh.t.Helper()
	types := map[string]string{} // variable -> object type, for WriteFromTo
	for _, m := range rePtrDecl.FindAllStringSubmatch(params+block, -1) {
		types[m[2]] = m[1]
	}
	var walk func(s string) []string
	walk = func(s string) []string {
		var out []string
		for i := 0; i < len(s); {
			if i > 0 && isWordByte(s[i-1]) && isWordByte(s[i]) {
				i++
				continue
			}
			rest := s[i:]
			switch {
			case strings.HasPrefix(rest, `"`):
				j := 1
				for j < len(rest) && rest[j] != '"' {
					j++
				}
				i += j + 1
			case strings.HasPrefix(rest, "for (") || strings.HasPrefix(rest, "while ("):
				open := i + strings.IndexByte(rest, '(')
				bodyStart, bodyEnd := statementAfter(s, matchBrace(s, open))
				if inner := walk(s[bodyStart:bodyEnd]); len(inner) > 0 {
					out = append(out, "{"+strings.Join(inner, " ")+"}")
				}
				i = bodyEnd
			case strings.HasPrefix(rest, "if ("):
				open := i + len("if ")
				condEnd := matchBrace(s, open)
				cond := strings.Join(strings.Fields(s[open+1:condEnd-1]), " ")
				thenStart, thenEnd := statementAfter(s, condEnd)
				elseStart, elseEnd := thenEnd, thenEnd
				if j := skipSpace(s, thenEnd); strings.HasPrefix(s[j:], "else") {
					elseStart, elseEnd = statementAfter(s, j+len("else"))
				}
				i = elseEnd
				switch aotCondition(cond) {
				case condTrue:
					out = append(out, walk(s[thenStart:thenEnd])...)
				case condFalse:
					out = append(out, walk(s[elseStart:elseEnd])...)
				default:
					a := strings.Join(walk(s[thenStart:thenEnd]), " ")
					b := strings.Join(walk(s[elseStart:elseEnd]), " ")
					switch {
					case a == b && a != "":
						out = append(out, a)
					case a != b:
						out = append(out, "["+a+"|"+b+"]")
					}
				}
			default:
				m := reInlineShape.FindStringSubmatch(rest)
				if m == nil {
					i++
					continue
				}
				open := i + len(m[0]) - 1
				end := matchBrace(s, open)
				args := s[open+1 : end-1]
				out = append(out, sh.writeOps(class, className, m[1], m[2], args, types)...)
				i = end
			}
		}
		return out
	}
	return walk(block)
}

func (sh *shapeReader) writeOps(class, className, fn, typeArg, args string, types map[string]string) []string {
	sh.t.Helper()
	switch fn {
	case "Align":
		return []string{"align"}
	case "Write":
		op, ok := map[string]string{
			"bool": "bool", "uint8_t": "uint8", "int8_t": "int8", "uint16_t": "uint16", "int16_t": "int16",
			"int32_t": "tagged32", "uint32_t": "tagged32",
			"int64_t": "tagged64", "uint64_t": "tagged64", "intptr_t": "tagged64", "uword": "tagged64", "double": "tagged64",
		}[typeArg]
		if !ok {
			sh.t.Fatalf("%s: Write<%s> is not understood", className, typeArg)
		}
		return []string{op}
	case "WriteUnsigned", "WriteUnsigned64":
		return []string{"unsigned"}
	case "WriteCid", "WriteTokenPosition":
		return []string{"tagged32"}
	case "WriteBytes":
		return []string{"bytes"}
	case "WriteWordWith32BitWrites":
		return []string{"tagged32", "tagged32"}
	case "WriteRefId", "WriteRef", "WriteElementRef", "WriteOffsetRef", "WritePropertyRef",
		"WriteField", "WriteFieldValue", "WriteCompressedField":
		return []string{"ref"}
	case "WriteCanonicalSetLayout":
		return []string{"canonical-set"}
	case "WriteInstructions":
		// Serializer::WriteInstructions: the bare-instructions branch writes the
		// payload info, with a text offset delta before it up to 2.15.
		body := sdkFunctionBody(sh.t, sh.src, "void Serializer::WriteInstructions")
		return repeatShape("unsigned", strings.Count(body[:strings.Index(body, "Write<uint32_t>(offset)")], "WriteUnsigned("))
	case "WriteFromTo":
		obj := strings.TrimSpace(strings.SplitN(args, ",", 2)[0])
		typ, ok := types[obj]
		if !ok {
			sh.t.Fatalf("%s: type of WriteFromTo(%s) unknown", className, args)
		}
		return sh.visitedRefs(typ)
	}
	if reWriteHelper.MatchString(fn) {
		// A private helper of the cluster: Write<Name>(s, object, ...).
		if params, body, ok := sh.method(class, fn, `Serializer\* s,[^)]*`); ok {
			return sh.ops(class, className, params, body)
		}
	}
	sh.t.Fatalf("%s: %s(%s) is not understood", className, fn, args)
	return nil
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func skipSpace(s string, i int) int {
	for i < len(s) && strings.IndexByte(" \t\n", s[i]) >= 0 {
		i++
	}
	return i
}

// statementAfter returns the extent of the statement or block starting at i.
func statementAfter(s string, i int) (int, int) {
	i = skipSpace(s, i)
	switch {
	case i >= len(s):
		return i, i
	case s[i] == '{':
		return i, matchBrace(s, i)
	case strings.HasPrefix(s[i:], "if ("):
		_, end := statementAfter(s, matchBrace(s, i+len("if ")))
		if j := skipSpace(s, end); strings.HasPrefix(s[j:], "else") {
			_, end = statementAfter(s, j+len("else"))
		}
		return i, end
	}
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '(':
			j = matchBrace(s, j) - 1
		case ';':
			return i, j + 1
		}
	}
	return i, len(s)
}

type condValue int

const (
	condPerObject condValue = iota
	condTrue
	condFalse
)

// aotCondition evaluates the conditions a Full-AOT PRODUCT gen_snapshot run
// fixes. Everything else depends on the object being written.
func aotCondition(cond string) condValue {
	switch {
	case strings.HasPrefix(cond, "FLAG_write_v8_snapshot_profile_to"),
		cond == "FLAG_print_array_optimization_candidates",
		cond == "pointer_offsets_length != 0",
		strings.Contains(cond, "Code::IsDisabled(code)"),
		strings.Contains(cond, "code_comments"),
		// Flutter keeps CodeSourceMaps unless --split-debug-info is given; both
		// branches write the same two refs.
		cond == "FLAG_precompiled_mode && FLAG_dwarf_stack_traces_mode",
		// A discarded Code ends its record early. Which releases write one at
		// all is VersionProfile.CodeDiscardedBit.
		cond == "Code::IsDiscarded(code)",
		strings.HasPrefix(cond, "!(kind == Snapshot::kFullAOT"),
		strings.HasSuffix(cond, "kind != Snapshot::kFullAOT"),
		strings.HasSuffix(cond, "kind() != Snapshot::kFullAOT"),
		strings.HasSuffix(cond, "kind == Snapshot::kFullJIT"),
		strings.HasSuffix(cond, "kind() == Snapshot::kFullJIT"):
		return condFalse
	case cond == "!Code::IsDiscarded(code)",
		strings.HasSuffix(cond, "kind == Snapshot::kFullAOT"),
		strings.HasSuffix(cond, "kind() == Snapshot::kFullAOT"):
		return condTrue
	}
	return condPerObject
}

var (
	reShapeField = regexp.MustCompile(`(?:\w*(?:POINTER|SMI)_FIELD\(\s*[\w:<>]+\s*,\s*(\w+)\s*\))|` + // macro
		`(\w*VARIABLE_POINTER_FIELDS)\([^)]*\)|` + // variable tail
		`\n\s*(?:mutable )?\w*Ptr\s+(\w+?)_;`) // plain member (2.10)
	reShapeBase     = regexp.MustCompile(`^\nclass (?:alignas\(\d+\) )?\w+\s*: public (\w+)`)
	reShapeToAOT    = regexp.MustCompile(`(?s)to_snapshot\(Snapshot::Kind kind[^)]*\) \{(.*?)\n  \}`)
	reShapeAOTCase  = regexp.MustCompile(`(?s)case Snapshot::kFullAOT:(?:\s*case Snapshot::\w+:)*\s*return ([^;]*);`)
	reShapeFieldRef = regexp.MustCompile(`&(\w+?)_?\)?$`)
)

// visitedRefs lists the refs of from() through to_snapshot(kFullAOT) of an
// object type, following the raw_object.h class hierarchy.
func (sh *shapeReader) visitedRefs(typ string) []string {
	sh.t.Helper()
	type field struct {
		name     string
		variable bool
	}
	var fields []field
	from, to := "", ""
	var visit func(class string)
	visit = func(class string) {
		if class == "UntaggedObject" || class == "ObjectLayout" {
			return
		}
		body := sh.classBody(sh.raw, class)
		if base := reShapeBase.FindStringSubmatch(body); base != nil {
			visit(base[1])
		}
		for _, m := range reShapeField.FindAllStringSubmatch(reUnion.ReplaceAllString(body, "ObjectPtr union_slot_;"), -1) {
			switch {
			case m[1] != "":
				fields = append(fields, field{name: m[1]})
			case m[2] != "":
				fields = append(fields, field{name: "", variable: true})
			default:
				fields = append(fields, field{name: m[3]})
			}
		}
		if m := reVisitFrom.FindStringSubmatch(body); m != nil {
			from = visitArg(m[1])
		}
		if m := reVisitTo.FindStringSubmatch(body); m != nil {
			to = visitArg(m[1])
		}
		if m := reShapeToAOT.FindStringSubmatch(body); m != nil {
			if c := reShapeAOTCase.FindStringSubmatch(m[1]); c != nil {
				if f := reShapeFieldRef.FindStringSubmatch(strings.TrimSpace(c[1])); f != nil {
					to = f[1]
				}
			} else if f := regexp.MustCompile(`return [^;]*&(\w+?)_\)?;`).FindStringSubmatch(m[1]); f != nil {
				to = f[1]
			}
		}
	}
	name := "Untagged" + typ
	if !sdkClassRe(name).MatchString(sh.raw) {
		name = typ + "Layout"
	}
	visit(name)

	first, last := -1, -1
	variable := false
	for i, f := range fields {
		if f.name == from && first < 0 {
			first = i
		}
		if f.name == to {
			last = i
		}
		variable = variable || f.variable
	}
	if variable {
		// Everything up to the variable tail, then the tail.
		last = len(fields) - 2
		if first < 0 {
			first = len(fields) - 1
		}
		return append(repeatShape("ref", last-first+1), "{ref}")
	}
	if first < 0 || last < first {
		sh.t.Fatalf("%s: visited range %q..%q not found in %+v", name, from, to, fields)
	}
	return repeatShape("ref", last-first+1)
}

// aotPreprocess strips comments and resolves the conditional compilation of a
// PRODUCT gen_snapshot with compressed pointers.
func aotPreprocess(t *testing.T, src string) string {
	t.Helper()
	src = objectPoolBlockCmtRe.ReplaceAllString(src, "")
	src = objectPoolLineCmtRe.ReplaceAllString(src, "")
	src = regexp.MustCompile(`NOT_IN_PRODUCT\([^()]*(?:\([^()]*\))?\)`).ReplaceAllString(src, "")
	defined := map[string]bool{
		"PRODUCT": true, "DART_PRECOMPILER": true, "DART_COMPRESSED_POINTERS": true,
		"HOST_ARCH_ARM64": true, "TARGET_ARCH_ARM64": true, "ARCH_IS_64_BIT": true,
	}
	term := regexp.MustCompile(`^(!?)\s*defined\((\w+)\)$`)
	eval := func(expr string) bool {
		for _, disjunct := range strings.Split(expr, "||") {
			all := true
			for _, c := range strings.Split(disjunct, "&&") {
				m := term.FindStringSubmatch(strings.Trim(strings.TrimSpace(c), "() ") + ")")
				if m == nil {
					all = false // not a defined() test: not about the snapshot format
					break
				}
				if defined[m[2]] == (m[1] == "!") {
					all = false
					break
				}
			}
			if all {
				return true
			}
		}
		return false
	}
	type frame struct{ active, taken bool }
	stack := []frame{{true, true}}
	var out strings.Builder
	out.WriteByte('\n')
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		d := strings.TrimSpace(line)
		if strings.HasPrefix(d, "#") {
			for strings.HasSuffix(d, "\\") && i+1 < len(lines) {
				i++
				d = strings.TrimSpace(strings.TrimSuffix(d, "\\")) + " " + strings.TrimSpace(lines[i])
			}
		}
		top := &stack[len(stack)-1]
		switch {
		case strings.HasPrefix(d, "#ifdef "), strings.HasPrefix(d, "#ifndef "):
			on := defined[strings.Fields(d)[1]] == strings.HasPrefix(d, "#ifdef ")
			stack = append(stack, frame{top.active && on, on})
		case strings.HasPrefix(d, "#if "):
			on := eval(strings.TrimPrefix(d, "#if "))
			stack = append(stack, frame{top.active && on, on})
		case strings.HasPrefix(d, "#elif "):
			on := !top.taken && eval(strings.TrimPrefix(d, "#elif "))
			top.active = stack[len(stack)-2].active && on
			top.taken = top.taken || on
		case strings.HasPrefix(d, "#else"):
			top.active = stack[len(stack)-2].active && !top.taken
			top.taken = true
		case strings.HasPrefix(d, "#endif"):
			stack = stack[:len(stack)-1]
		case strings.HasPrefix(d, "#"):
			// other directives
		default:
			if top.active {
				out.WriteString(line)
			}
			out.WriteByte('\n')
		}
	}
	if len(stack) != 1 {
		t.Fatal("unbalanced #if in SDK source")
	}
	return out.String()
}
