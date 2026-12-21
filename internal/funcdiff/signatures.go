package funcdiff

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/analysis"
	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/disasm"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/output"
	"aotopsy/internal/sdk"
	"aotopsy/internal/vmtables"
)

// SignatureDBSchemaVersion is the JSON format version for `aotopsy signatures`.
// Version 2 records callees as entry indices instead of names: portable names
// are not unique, so a name could not say which neighbour was called.
const SignatureDBSchemaVersion = 2

// MaxSignatureDBBytes caps signature DB JSON reads against pathological files.
const MaxSignatureDBBytes = 128 << 20 // 128 MiB

// SignatureDB stores relocation-, pool-, and THR-normalized function
// fingerprints extracted from a reference (unobfuscated) Dart AOT binary.
type SignatureDB struct {
	SchemaVersion int              `json:"schema_version"`
	SourcePath    string           `json:"source_path,omitempty"`
	DartVersion   string           `json:"dart_version"`
	Arch          string           `json:"arch"`
	Count         int              `json:"count"`
	Entries       []SignatureEntry `json:"entries"`
}

// SignatureEntry describes one named Dart function's structural & semantic
// fingerprint for obfuscation-resilient matching.
type SignatureEntry struct {
	Name         string `json:"name"`
	LibraryURI   string `json:"library_uri,omitempty"`
	Owner        string `json:"owner,omitempty"`
	Kind         string `json:"kind,omitempty"`
	CodeSize     int64  `json:"code_size"`
	InstrHash    string `json:"instr_hash,omitempty"`
	NormHash     string `json:"norm_hash,omitempty"`
	StringAnchor string `json:"string_anchor,omitempty"`
	StringCount  int    `json:"string_count,omitempty"`
	BlockCount   int    `json:"block_count,omitempty"`
	BranchCount  int    `json:"branch_count,omitempty"`
	CallCount    int    `json:"call_count,omitempty"`
	// Callees are the indices into SignatureDB.Entries of the non-stub
	// functions this one calls directly, ascending.
	Callees []int `json:"callees,omitempty"`
}

// SignatureMatch records one unambiguous recovery of a target function's
// canonical name from a SignatureDB.
type SignatureMatch struct {
	TargetVA    string  `json:"target_va"`
	TargetName  string  `json:"target_name"`
	MatchedName string  `json:"matched_name"`
	LibraryURI  string  `json:"library_uri,omitempty"`
	Owner       string  `json:"owner,omitempty"`
	Kind        string  `json:"kind,omitempty"`
	Stage       string  `json:"stage"`
	Confidence  float64 `json:"confidence"`
}

// SignatureMatchReport summarizes `aotopsy signatures match`.
type SignatureMatchReport struct {
	TargetPath     string           `json:"target_path"`
	Arch           string           `json:"arch"`
	DartVersion    string           `json:"dart_version"`
	DBCount        int              `json:"db_count"`
	TargetCount    int              `json:"target_count"`
	MatchedCount   int              `json:"matched_count"`
	AmbiguousCount int              `json:"ambiguous_count"`
	ByStage        map[string]int   `json:"by_stage"`
	Matches        []SignatureMatch `json:"matches"`
}

// FunctionFeatures holds multi-stage fingerprints extracted from one compiled
// function's machine code.
type FunctionFeatures struct {
	VA           uint64
	CodeSize     int64
	InstrHash    string
	NormHash     string
	StringAnchor string
	StringCount  int
	BlockCount   int
	BranchCount  int
	CallCount    int
	CalleeVAs    []uint64
}

// stripPCOffsetSuffix removes the build-local `_<hex_pcOffset>` suffix
// appended by naming.QualifiedCodeName (`Foo.bar_1a3f0` -> `Foo.bar`) so
// cross-build descriptor names and semantic hashes stay address-independent.
func stripPCOffsetSuffix(name string, pcOffset uint64) string {
	if name == "" {
		return ""
	}
	suffix := fmt.Sprintf("_%x", pcOffset)
	if len(name) > len(suffix) && strings.HasSuffix(name, suffix) {
		return name[:len(name)-len(suffix)]
	}
	return name
}

// portableFuncName returns an address-independent canonical Dart function name
// for range r at payload VA va (without build-local `_<pcOffset>` or `@digits`
// private library keys). Returns "" for unnamed or stub ranges.
func portableFuncName(ctx *analysis.AnalysisContext, r cluster.CodeRange, va uint64) string {
	if ctx == nil || ctx.StubVAs[va] {
		return ""
	}
	if r.RefID >= 0 && ctx.Pool != nil {
		if ci, ok := ctx.Pool.CodeNames[r.RefID]; ok {
			if dn := stableDescriptorName(ci.DisplayName()); dn != "" {
				return dn
			}
		}
	}
	raw := ctx.SymbolNames[va]
	if raw == "" || strings.HasPrefix(raw, "sub_") || strings.HasPrefix(raw, "stub_") {
		return ""
	}
	return stableDescriptorName(stripPCOffsetSuffix(raw, uint64(r.PCOffset)))
}

// orderedNonStubRanges deduplicates ctx.Ranges by payload VA, keeping real
// Dart functions including discarded-code ranges (`r.RefID < 0` in Dart >=2.16
// `--obfuscate --split-debug-info` builds) while excluding VM/isolate stubs
// (`ctx.StubVAs[va]`). When both a `RefID >= 0` and `RefID < 0` range exist at
// the same VA, the `RefID >= 0` range wins.
//
// Slice.Code is nil when the range declares bytes past the end of the image:
// a fingerprint of the present prefix is not the function's (SliceExact rule,
// cluster/codeimage.go), so such a range keeps only its name and VA.
type nonStubRange struct {
	Range cluster.CodeRange
	Slice analysis.FuncSlice
}

func orderedNonStubRanges(ctx *analysis.AnalysisContext) []nonStubRange {
	if ctx == nil {
		return nil
	}
	img := ctx.Image()
	byVA := make(map[uint64]int, len(ctx.Ranges))
	out := make([]nonStubRange, 0, len(ctx.Ranges))
	for _, r := range ctx.Ranges {
		if r.Size == 0 {
			continue
		}
		fs, ok := img.SliceExact(r)
		if !ok {
			if fs, ok = img.Slice(r); !ok || len(fs.Code) == 0 {
				continue
			}
			fs.Code = nil
		}
		if ctx.StubVAs[fs.VA] {
			continue
		}
		if idx, exists := byVA[fs.VA]; exists {
			if out[idx].Range.RefID < 0 && r.RefID >= 0 {
				out[idx] = nonStubRange{Range: r, Slice: fs}
			}
			continue
		}
		byVA[fs.VA] = len(out)
		out = append(out, nonStubRange{Range: r, Slice: fs})
	}
	return out
}

func buildSemanticNormalizerFromCtx(ctx *analysis.AnalysisContext) *SemanticNormalizer {
	if ctx == nil || ctx.Info == nil || ctx.Info.Version == nil {
		return nil
	}
	var thrFields map[int]string
	if ctx.Arch != binfmt.ArchARM32 {
		if target, ok := vmtables.TargetProfileFromVersion(ctx.Info.Version, ctx.IsARM64); ok {
			thrFields = vmtables.THRFields(target)
		}
	}
	// Map payload start VAs + monomorphic/unchecked entry aliases to portable
	// address-independent names. Named stubs keep their portable stub names for
	// NormHash stability, while non-stub Dart functions use portableFuncName.
	syms := make(map[uint64]string, len(ctx.SymbolNames)+len(ctx.EntryAliases))
	for va, name := range ctx.SymbolNames {
		if ctx.StubVAs[va] && name != "" && !strings.HasPrefix(name, "stub_") && !strings.HasPrefix(name, "sub_") {
			syms[va] = stableDescriptorName(name)
		}
	}
	for _, it := range orderedNonStubRanges(ctx) {
		if name := portableFuncName(ctx, it.Range, it.Slice.VA); name != "" {
			syms[it.Slice.VA] = name
		}
	}
	for aliasVA, startVA := range ctx.EntryAliases {
		if name := syms[startVA]; name != "" {
			syms[aliasVA] = name
		}
	}
	return &SemanticNormalizer{
		Arch:        ctx.Arch,
		IsARM64:     ctx.IsARM64,
		CodeVA:      ctx.CodeVA,
		Symbols:     syms,
		PoolDisplay: ctx.PoolDisplay,
		THRFields:   thrFields,
	}
}

// ExtractFunctionFeatures computes raw hash, normalized semantic hash,
// non-trivial pool string anchor hash, direct non-stub callees, and CFG shape
// counts across ARM64, x86_64, and ARM32.
func ExtractFunctionFeatures(norm *SemanticNormalizer, fnCode []byte, fnVA uint64, stubVAs map[uint64]bool) FunctionFeatures {
	var f FunctionFeatures
	f.VA = fnVA
	f.CodeSize = int64(len(fnCode))
	if len(fnCode) == 0 {
		return f
	}
	sum := sha256.Sum256(fnCode)
	f.InstrHash = hex.EncodeToString(sum[:])
	if norm == nil {
		return f
	}
	f.NormHash = norm.ComputeNormHash(fnCode, fnVA)

	fnEnd := fnVA + uint64(len(fnCode))
	strSet := make(map[string]struct{})
	calleeVASet := make(map[uint64]struct{})
	intraTargets := make(map[uint64]struct{})

	addPoolIdx := func(idx int) {
		raw, ok := norm.PoolDisplay[idx]
		if !ok || len(raw) < 6 { // quotes + >= 4 chars
			return
		}
		if raw[0] == '"' && raw[len(raw)-1] == '"' {
			inner := raw[1 : len(raw)-1]
			if len(inner) >= 4 {
				strSet[inner] = struct{}{}
			}
		}
	}
	addCallTarget := func(target uint64) {
		f.CallCount++
		if target < fnVA || target >= fnEnd {
			// Exclude VM/isolate stubs from CalleeVAs so callgraph
			// propagation is strictly symmetric between DB and target.
			if stubVAs != nil && stubVAs[target] {
				return
			}
			calleeVASet[target] = struct{}{}
		}
	}

	switch {
	case norm.Arch == binfmt.ArchARM32:
		disasm.ScanARM32PoolLoads(fnCode, fnVA, func(_ uint64, idx int) bool {
			addPoolIdx(idx)
			return true
		})
		for off := 0; off+4 <= len(fnCode); off += 4 {
			raw := binary.LittleEndian.Uint32(fnCode[off : off+4])
			pc := fnVA + uint64(off)
			cond := (raw >> 28) & 0xf
			// Indirect BLX Rm (cond != 0xF, bits[27:4] == 0x12fff3).
			if cond != 0xf && (raw&0x0ffffff0) == 0x012fff30 {
				f.CallCount++
				continue
			}
			if cond != 0xf && ((raw>>25)&0x7) == 0x5 {
				imm24 := int32(raw&0x00ffffff) << 8 >> 8
				target := uint64(uint32(int32(pc) + 8 + imm24*4))
				if ((raw >> 24) & 1) != 0 {
					addCallTarget(target)
				} else if target >= fnVA && target < fnEnd {
					intraTargets[target] = struct{}{}
					if cond != 0xe {
						f.BranchCount++
					}
				} else if cond == 0xe {
					// Unconditional external B tail call.
					addCallTarget(target)
				}
			}
		}

	case norm.Arch == binfmt.ArchARM64 || norm.IsARM64:
		for off := 0; off+4 <= len(fnCode); off += 4 {
			raw := binary.LittleEndian.Uint32(fnCode[off : off+4])
			pc := fnVA + uint64(off)
			if t, ok := arm64.B(raw, pc); ok && t >= fnVA && t < fnEnd {
				intraTargets[t] = struct{}{}
			} else if t, ok := arm64.CondBranch(raw, pc); ok && t >= fnVA && t < fnEnd {
				intraTargets[t] = struct{}{}
				f.BranchCount++
			} else if t, _, kind, ok := arm64.BCond(raw, pc); ok && kind == arm64.BCondAlways && t >= fnVA && t < fnEnd {
				intraTargets[t] = struct{}{}
			}
		}
		for off := 0; off+4 <= len(fnCode); off += 4 {
			raw := binary.LittleEndian.Uint32(fnCode[off : off+4])
			pc := fnVA + uint64(off)
			if rd, rn, hi, ok := arm64.ADD64Immediate(raw); ok && rn == sdk.ARM64PP && off+8 <= len(fnCode) {
				if _, isJoin := intraTargets[pc+4]; !isJoin {
					nextRaw := binary.LittleEndian.Uint32(fnCode[off+4 : off+8])
					if base, lo, ok := arm64.LDR64UnsignedOffset(nextRaw); ok && base == rd {
						if idx, ok := disasm.ARM64PoolIndex(int(hi) + lo); ok {
							addPoolIdx(idx)
							off += 4
							continue
						}
					}
					if pair, ok := arm64.LoadPair64(nextRaw); ok && pair.Mode == arm64.PairOffset && pair.BaseReg == rd {
						if idx1, ok1 := disasm.ARM64PoolIndex(int(hi) + pair.ByteOffset); ok1 {
							addPoolIdx(idx1)
						}
						if idx2, ok2 := disasm.ARM64PoolIndex(int(hi) + pair.ByteOffset + 8); ok2 {
							addPoolIdx(idx2)
						}
						off += 4
						continue
					}
				}
			}
			if target, ok := arm64.BL(raw, pc); ok {
				addCallTarget(target)
				continue
			}
			if target, ok := arm64.B(raw, pc); ok && (target < fnVA || target >= fnEnd) {
				addCallTarget(target)
				continue
			}
			if _, ok := arm64.BLR(raw); ok {
				f.CallCount++
				continue
			}
			if base, byteOff, ok := arm64.LDR64UnsignedOffset(raw); ok && base == sdk.ARM64PP {
				if idx, ok := disasm.ARM64PoolIndex(byteOff); ok {
					addPoolIdx(idx)
				}
				continue
			}
			if pair, ok := arm64.LoadPair64(raw); ok && pair.Mode == arm64.PairOffset && pair.BaseReg == sdk.ARM64PP {
				if idx1, ok1 := disasm.ARM64PoolIndex(pair.ByteOffset); ok1 {
					addPoolIdx(idx1)
				}
				if idx2, ok2 := disasm.ARM64PoolIndex(pair.ByteOffset + 8); ok2 {
					addPoolIdx(idx2)
				}
			}
		}

	default:
		decoded := x86.Decode(fnCode, fnVA)
		for _, d := range decoded {
			if d.Bad {
				continue
			}
			if x86.IsCondJump(d.Inst.Op) {
				f.BranchCount++
				if t, ok := x86.RelTarget(d.Inst, d.VA, d.Len); ok && t >= fnVA && t < fnEnd {
					intraTargets[t] = struct{}{}
				}
			} else if d.Inst.Op == x86asm.JMP {
				if t, ok := x86.RelTarget(d.Inst, d.VA, d.Len); ok {
					if t >= fnVA && t < fnEnd {
						intraTargets[t] = struct{}{}
					} else {
						addCallTarget(t)
					}
				}
			} else if d.Inst.Op == x86asm.CALL {
				if t, ok := x86.RelTarget(d.Inst, d.VA, d.Len); ok {
					addCallTarget(t)
				} else {
					f.CallCount++
				}
			}
			for _, arg := range d.Inst.Args {
				if arg == nil {
					break
				}
				if mem, ok := arg.(x86asm.Mem); ok && mem.Index == 0 && x86.CanonReg(mem.Base) == sdk.X86PP {
					if idx, ok := disasm.X64PoolIndex(mem.Disp); ok {
						addPoolIdx(idx)
					}
				}
			}
		}
	}

	f.BlockCount = len(intraTargets) + 1
	if len(strSet) > 0 {
		strs := make([]string, 0, len(strSet))
		for s := range strSet {
			strs = append(strs, s)
		}
		sort.Strings(strs)
		sh := sha256.New()
		for _, s := range strs {
			_, _ = sh.Write([]byte(s))
			_, _ = sh.Write([]byte{0})
		}
		f.StringAnchor = hex.EncodeToString(sh.Sum(nil))
		f.StringCount = len(strs)
	}
	if len(calleeVASet) > 0 {
		f.CalleeVAs = make([]uint64, 0, len(calleeVASet))
		for va := range calleeVASet {
			f.CalleeVAs = append(f.CalleeVAs, va)
		}
		sort.Slice(f.CalleeVAs, func(i, j int) bool { return f.CalleeVAs[i] < f.CalleeVAs[j] })
	}
	return f
}

// ExtractSignatures builds a portable SignatureDB from a Dart AOT binary or
// container (ELF64, ELF32/ARM32, Mach-O 64, APK/AAB/IPA/XAPK/Dir).
func ExtractSignatures(libPath string) (*SignatureDB, error) {
	ctx, err := analysis.LoadContext(libPath)
	if err != nil {
		return nil, fmt.Errorf("signatures: %s: %w", libPath, err)
	}
	defer func() { _ = ctx.Close() }()
	db := ExtractSignaturesFromContext(ctx)
	db.SourcePath = libPath
	return db, nil
}

// ExtractSignaturesFromContext builds a SignatureDB from an already-loaded
// AnalysisContext. Safe to call with ctx == nil (returns an empty DB).
func ExtractSignaturesFromContext(ctx *analysis.AnalysisContext) *SignatureDB {
	db := &SignatureDB{
		SchemaVersion: SignatureDBSchemaVersion,
		Entries:       make([]SignatureEntry, 0),
	}
	if ctx == nil || ctx.Result == nil || ctx.Info == nil || ctx.Info.Version == nil {
		return db
	}
	db.DartVersion = ctx.DartVersion
	db.Arch = ctx.Arch.String()

	norm := buildSemanticNormalizerFromCtx(ctx)
	owners := analysis.NewLibraryResolver(ctx.Result, ctx.Pool)
	ct := ctx.Info.Version.CIDs
	type fnMeta struct {
		lib   string
		owner string
		kind  string
	}
	funcMetaByCodeIdx := make(map[int]fnMeta)
	funcMetaByCodeRef := make(map[int]fnMeta)
	if ct != nil {
		for i := range ctx.Result.Named {
			no := &ctx.Result.Named[i]
			if no.CID != ct.Function {
				continue
			}
			ownerName, effClass, _ := functionOwnerIdentity(no, ctx.Pool, ct)
			libURL := ""
			if effClass > 0 {
				libURL = owners.LibraryURLForClassRef(effClass)
			}
			meta := fnMeta{lib: libURL, owner: ownerName, kind: no.FuncKind.String()}
			if ctx.Info.Version.CodeIndexOneBased && ctx.InstrTable != nil && no.CodeIndex > 0 {
				cidx := no.CodeIndex - 1 - int(ctx.InstrTable.FirstEntryWithCode)
				if cidx >= 0 {
					funcMetaByCodeIdx[cidx] = meta
				}
			} else if !ctx.Info.Version.CodeIndexOneBased && no.CodeIndex > cluster.RefNull {
				funcMetaByCodeRef[no.CodeIndex] = meta
			}
		}
	}

	type extracted struct {
		entry     SignatureEntry
		va        uint64
		calleeVAs []uint64
	}
	var all []extracted
	for _, it := range orderedNonStubRanges(ctx) {
		r, fs := it.Range, it.Slice
		name := portableFuncName(ctx, r, fs.VA)
		if name == "" {
			continue
		}
		feat := ExtractFunctionFeatures(norm, fs.Code, fs.VA, ctx.StubVAs)
		entry := SignatureEntry{
			Name:         name,
			CodeSize:     feat.CodeSize,
			InstrHash:    feat.InstrHash,
			NormHash:     feat.NormHash,
			StringAnchor: feat.StringAnchor,
			StringCount:  feat.StringCount,
			BlockCount:   feat.BlockCount,
			BranchCount:  feat.BranchCount,
			CallCount:    feat.CallCount,
		}
		if r.RefID >= 0 {
			if ctx.Info.Version.CodeIndexOneBased {
				if m, ok := funcMetaByCodeIdx[r.Index]; ok {
					entry.LibraryURI, entry.Owner, entry.Kind = m.lib, m.owner, m.kind
				}
			} else if m, ok := funcMetaByCodeRef[r.RefID]; ok {
				entry.LibraryURI, entry.Owner, entry.Kind = m.lib, m.owner, m.kind
			}
		}
		all = append(all, extracted{entry: entry, va: fs.VA, calleeVAs: feat.CalleeVAs})
	}

	sort.Slice(all, func(i, j int) bool {
		a, b := all[i].entry, all[j].entry
		if a.LibraryURI != b.LibraryURI {
			return a.LibraryURI < b.LibraryURI
		}
		if a.Owner != b.Owner {
			return a.Owner < b.Owner
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.CodeSize != b.CodeSize {
			return a.CodeSize < b.CodeSize
		}
		if a.InstrHash != b.InstrHash {
			return a.InstrHash < b.InstrHash
		}
		return all[i].va < all[j].va
	})
	idxByVA := make(map[uint64]int, len(all)+len(ctx.EntryAliases))
	for i, e := range all {
		idxByVA[e.va] = i
	}
	for aliasVA, startVA := range ctx.EntryAliases {
		if i, ok := idxByVA[startVA]; ok {
			idxByVA[aliasVA] = i
		}
	}
	db.Entries = make([]SignatureEntry, len(all))
	for i, e := range all {
		seen := make(map[int]bool, len(e.calleeVAs))
		for _, cva := range e.calleeVAs {
			if ci, ok := idxByVA[cva]; ok && !seen[ci] {
				seen[ci] = true
				e.entry.Callees = append(e.entry.Callees, ci)
			}
		}
		sort.Ints(e.entry.Callees)
		db.Entries[i] = e.entry
	}
	db.Count = len(db.Entries)
	return db
}

// SaveSignatureDB writes db atomically to outPath as compact JSON. It refuses
// a DB larger than MaxSignatureDBBytes, so every DB it writes can be loaded.
func SaveSignatureDB(outPath string, db *SignatureDB) error {
	if db == nil {
		return fmt.Errorf("signatures: nil DB")
	}
	data, err := json.Marshal(db)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if int64(len(data)) > MaxSignatureDBBytes {
		return fmt.Errorf("signatures: DB is %d bytes, exceeds the %d byte limit LoadSignatureDB enforces", len(data), MaxSignatureDBBytes)
	}
	return output.WriteFileAtomic(outPath, data, 0o644)
}

// LoadSignatureDB reads a SignatureDB with the repository's strict JSON reader
// (regular non-symlink file only, bounded, unknown/duplicate/missing keys
// rejected) and checks that its entries are internally consistent.
func LoadSignatureDB(path string) (*SignatureDB, error) {
	db, err := jsonutil.ReadJSONFile[SignatureDB](path, MaxSignatureDBBytes)
	if err != nil {
		return nil, fmt.Errorf("signatures: %w", err)
	}
	if db.SchemaVersion != SignatureDBSchemaVersion {
		return nil, fmt.Errorf("signatures: unsupported schema_version %d (want %d)", db.SchemaVersion, SignatureDBSchemaVersion)
	}
	if db.Count != len(db.Entries) {
		return nil, fmt.Errorf("signatures: %s: count %d does not match %d entries", path, db.Count, len(db.Entries))
	}
	for i, e := range db.Entries {
		if e.Name == "" {
			return nil, fmt.Errorf("signatures: %s: entry %d has no name", path, i)
		}
		for _, c := range e.Callees {
			if c < 0 || c >= len(db.Entries) {
				return nil, fmt.Errorf("signatures: %s: entry %d has callee index %d outside the DB", path, i, c)
			}
		}
	}
	return &db, nil
}

type targetFunc struct {
	VA   uint64
	Name string
	Feat FunctionFeatures
}

// MatchSignatures matches targetPath's functions against db using 4 strict,
// symmetric, unambiguous stages (`exact_bytes`, `semantic_norm`,
// `string_anchors`, `callgraph_propagation`). Collisions are never guessed —
// they are counted in AmbiguousCount and left unmatched.
func MatchSignatures(targetPath string, db *SignatureDB) (*SignatureMatchReport, error) {
	if db == nil {
		return nil, fmt.Errorf("signatures: nil DB")
	}
	ctx, err := analysis.LoadContext(targetPath)
	if err != nil {
		return nil, fmt.Errorf("signatures match: %s: %w", targetPath, err)
	}
	defer func() { _ = ctx.Close() }()
	rep := MatchSignaturesInContext(ctx, db)
	rep.TargetPath = targetPath
	return rep, nil
}

// MatchSignaturesInContext matches functions in an already-loaded target
// AnalysisContext against db (safe to call with nil ctx or nil db).
func MatchSignaturesInContext(ctx *analysis.AnalysisContext, db *SignatureDB) *SignatureMatchReport {
	rep := &SignatureMatchReport{
		ByStage: make(map[string]int),
		Matches: make([]SignatureMatch, 0),
	}
	if ctx == nil || db == nil {
		return rep
	}
	rep.Arch = ctx.Arch.String()
	rep.DartVersion = ctx.DartVersion
	rep.DBCount = len(db.Entries)

	norm := buildSemanticNormalizerFromCtx(ctx)
	items := orderedNonStubRanges(ctx)
	targets := make([]targetFunc, 0, len(items))
	vaToTargetIdx := make(map[uint64]int, len(items)+len(ctx.EntryAliases))

	for _, it := range items {
		r, fs := it.Range, it.Slice
		name := portableFuncName(ctx, r, fs.VA)
		if name == "" {
			name = ctx.SymbolNames[fs.VA]
		}
		if name == "" {
			name = fmt.Sprintf("sub_%x", fs.VA)
		}
		feat := ExtractFunctionFeatures(norm, fs.Code, fs.VA, ctx.StubVAs)
		idx := len(targets)
		targets = append(targets, targetFunc{VA: fs.VA, Name: name, Feat: feat})
		vaToTargetIdx[fs.VA] = idx
	}
	// Map both monomorphic and unchecked entry-point aliases to their payload target index.
	for aliasVA, startVA := range ctx.EntryAliases {
		if idx, ok := vaToTargetIdx[startVA]; ok {
			vaToTargetIdx[aliasVA] = idx
		}
	}
	rep.TargetCount = len(targets)
	sameArch := db.Arch == "" || db.Arch == ctx.Arch.String()

	matchedTarget := make(map[int]int) // targetIdx -> dbIdx
	matchedDB := make(map[int]bool)
	ambiguous := make(map[int]bool)

	recordMatch := func(ti, di int, stage string, conf float64) {
		matchedTarget[ti] = di
		matchedDB[di] = true
		e := db.Entries[di]
		delete(ambiguous, ti)
		rep.Matches = append(rep.Matches, SignatureMatch{
			TargetVA:    fmt.Sprintf("0x%x", targets[ti].VA),
			TargetName:  targets[ti].Name,
			MatchedName: e.Name,
			LibraryURI:  e.LibraryURI,
			Owner:       e.Owner,
			Kind:        e.Kind,
			Stage:       stage,
			Confidence:  conf,
		})
		rep.ByStage[stage]++
	}

	matchUniqueKey := func(stage string, conf float64, targetKey func(int) string, dbKey func(int) string, compatible func(ti, di int) bool) {
		dbByKey := make(map[string][]int)
		for di := range db.Entries {
			if matchedDB[di] {
				continue
			}
			if k := dbKey(di); k != "" {
				dbByKey[k] = append(dbByKey[k], di)
			}
		}
		tgtByKey := make(map[string][]int)
		for ti := range targets {
			if _, ok := matchedTarget[ti]; ok {
				continue
			}
			if k := targetKey(ti); k != "" {
				tgtByKey[k] = append(tgtByKey[k], ti)
			}
		}
		keys := make([]string, 0, len(tgtByKey))
		for k := range tgtByKey {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			tis := tgtByKey[k]
			dis := dbByKey[k]
			if len(dis) == 0 {
				continue
			}
			if len(tis) == 1 && len(dis) == 1 {
				if compatible == nil || compatible(tis[0], dis[0]) {
					recordMatch(tis[0], dis[0], stage, conf)
				}
			} else {
				for _, ti := range tis {
					ambiguous[ti] = true
				}
			}
		}
	}

	// Stage 1: exact machine-code bytes (same ISA only).
	if sameArch {
		matchUniqueKey("exact_bytes", 1.0,
			func(ti int) string { return targets[ti].Feat.InstrHash },
			func(di int) string { return db.Entries[di].InstrHash },
			nil,
		)
	}

	// Stage 2: relocation/pool/THR-normalized instruction hash (same ISA only).
	if sameArch {
		matchUniqueKey("semantic_norm", 0.95,
			func(ti int) string { return targets[ti].Feat.NormHash },
			func(di int) string { return db.Entries[di].NormHash },
			nil,
		)
	}

	// Stage 3: unique non-trivial string anchor multiset + compatible size.
	sizeWithin25Pct := func(ti, di int) bool {
		a, b := targets[ti].Feat.CodeSize, db.Entries[di].CodeSize
		if a <= 0 || b <= 0 {
			return true
		}
		diff := a - b
		if diff < 0 {
			diff = -diff
		}
		tol := max(int64(16), b/4)
		return diff <= tol
	}
	matchUniqueKey("string_anchors", 0.85,
		func(ti int) string {
			if targets[ti].Feat.StringCount == 0 {
				return ""
			}
			return targets[ti].Feat.StringAnchor
		},
		func(di int) string {
			if db.Entries[di].StringCount == 0 {
				return ""
			}
			return db.Entries[di].StringAnchor
		},
		sizeWithin25Pct,
	)

	// Stage 4: symmetric call-graph neighbor propagation (up to 3 bounded rounds).
	// Both target AND DB project their non-stub callee sets onto the EXACT SAME
	// set of already-matched DB entries, by index (requiring >= 2 distinct
	// matched callees), preventing both 0-hit asymmetry and subset
	// false-positives. Names would not do: they are not unique.
	neighbourKey := func(ids []int) string {
		if len(ids) < 2 {
			return ""
		}
		sort.Ints(ids)
		return fmt.Sprint(ids)
	}
	for round := 0; round < 3; round++ {
		before := len(rep.Matches)
		matchUniqueKey("callgraph_propagation", 0.75,
			func(ti int) string {
				var ids []int
				seen := make(map[int]bool)
				for _, cva := range targets[ti].Feat.CalleeVAs {
					if cti, ok := vaToTargetIdx[cva]; ok {
						if cdi, okM := matchedTarget[cti]; okM && !seen[cdi] {
							seen[cdi] = true
							ids = append(ids, cdi)
						}
					}
				}
				return neighbourKey(ids)
			},
			func(di int) string {
				var ids []int
				for _, cdi := range db.Entries[di].Callees {
					if matchedDB[cdi] {
						ids = append(ids, cdi)
					}
				}
				return neighbourKey(ids)
			},
			sizeWithin25Pct,
		)
		if len(rep.Matches) == before {
			break
		}
	}

	sort.Slice(rep.Matches, func(i, j int) bool {
		if rep.Matches[i].TargetVA != rep.Matches[j].TargetVA {
			return rep.Matches[i].TargetVA < rep.Matches[j].TargetVA
		}
		return rep.Matches[i].MatchedName < rep.Matches[j].MatchedName
	})
	rep.MatchedCount = len(rep.Matches)
	rep.AmbiguousCount = len(ambiguous)
	return rep
}
