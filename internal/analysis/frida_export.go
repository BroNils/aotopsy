package analysis

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cli"
	"aotopsy/internal/cluster"
	"aotopsy/internal/decompiler"
	"aotopsy/internal/disasm"
	"aotopsy/internal/elfx"
	"aotopsy/internal/evidence"
	"aotopsy/internal/frida"
	"aotopsy/internal/jsonutil"
	"aotopsy/internal/machox"
	"aotopsy/internal/sdk"
	"aotopsy/internal/snapshot"
	"aotopsy/internal/vmtables"
)

var fridaHexOffsetRE = regexp.MustCompile(`^0x[0-9A-Fa-f]+$`)

// ErrFridaExportARM32Unsupported: the frida-export metadata contract
// (registers, pointer decompression, probe recipes) is defined for arm64 and
// x86_64 only.
var ErrFridaExportARM32Unsupported = errors.New("ARM32 (armeabi-v7a) is not supported; frida-export covers arm64 and x86_64 builds")

// FridaModuleName is the default runtime module name for generated Frida
// scripts: the file name of the binary OpenInput selected inside a container
// (App for an iOS framework, libapp.so for an APK; a nested split APK is
// "x.apk!lib/.../libapp.so"), else fallback for a bare binary.
func FridaModuleName(ctx *AnalysisContext, fallback string) string {
	if ctx == nil || ctx.Container == nil || ctx.Container.InnerPath == "" {
		return fallback
	}
	inner := ctx.Container.InnerPath
	if i := strings.LastIndexAny(inner, `!/\`); i >= 0 {
		inner = inner[i+1:]
	}
	if inner == "" {
		return fallback
	}
	return inner
}

// fridaHookSites places frida-export's installed function hooks with the same
// builder as every other generator. The installed VAs come from
// functions.jsonl of this same binary (provenance-checked), so a VA without
// code here means the artifacts and the binary disagree.
func fridaHookSites(ctx *AnalysisContext, installed []frida.FridaFunction) ([]frida.FridaHookSite, error) {
	img := ctx.Image()
	rangeByVA := make(map[uint64]cluster.CodeRange, len(ctx.Ranges))
	for _, r := range ctx.Ranges {
		va, ok := img.FuncVA(r)
		if !ok || r.Size == 0 {
			continue
		}
		if prev, seen := rangeByVA[va]; seen && (prev.RefID >= 0 || r.RefID < 0) {
			continue
		}
		rangeByVA[va] = r
	}
	sites := make([]frida.FridaHookSite, 0, len(installed))
	for _, f := range installed {
		va, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(f.VA), "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("installed function %s has invalid VA %q", f.Name, f.VA)
		}
		r, ok := rangeByVA[va]
		if !ok {
			return nil, fmt.Errorf("installed function %s at %s has no code range in the analysed binary", f.Name, f.VA)
		}
		hook, ok := ctx.FridaHook(r, f.Name, nil)
		if !ok {
			return nil, fmt.Errorf("installed function %s at %s has no code bytes", f.Name, f.VA)
		}
		sites = append(sites, frida.FridaHookSite{
			VA:      f.VA,
			EntryVA: fmt.Sprintf("0x%x", hook.VA),
			Guard:   hex.EncodeToString(hook.GuardBytes),
		})
	}
	return sites, nil
}

// FridaHook is the one place a generated Frida script's function hook is
// derived, for every producer (inspect --gen-frida, _debug decompile-native
// --func/--all/--from-main). It hooks the function's entry point, past the
// monomorphic checked-entry prefix when the Code has one, because that is
// where static calls land (sdk/entry.go); a hook at the payload start only
// sees switchable calls. GuardBytes are the first bytes at that entry (one
// ARM64 instruction, or 8 bytes on x86_64) so the script refuses to patch a
// different build. ok is false when r has no bytes in the image.
func (c *AnalysisContext) FridaHook(r cluster.CodeRange, name string, fir *decompiler.FuncIR) (frida.FridaHook, bool) {
	fs, ok := c.Slice(r)
	if !ok || len(fs.Code) == 0 {
		return frida.FridaHook{}, false
	}
	entryOff := c.EntryOffsets[fs.VA]
	if entryOff >= uint64(len(fs.Code)) {
		entryOff = 0
	}
	guardLen := 8
	if c.IsARM64 {
		guardLen = 4
	}
	rem := fs.Code[entryOff:]
	hook := frida.FridaHook{
		VA:         fs.VA + entryOff,
		Name:       name,
		GuardBytes: append([]byte(nil), rem[:min(guardLen, len(rem))]...),
	}
	if fir != nil {
		hook.ArgRegs = frida.RealArgRegs(fir)
	}
	return hook, true
}

type fridaDispatchRecord struct {
	Index    int    `json:"index"`
	Kind     string `json:"kind"`
	Target   string `json:"target,omitempty"`
	SlotInfo string `json:"slot_info,omitempty"`
}

// BuildFridaMetadata builds validated Frida metadata from the exact artifacts
// produced by the pipeline. Malformed/missing mandatory artifacts are fatal:
// --from is a trust boundary, not a best-effort report reader.
//
// moduleName optionally overrides the runtime module name (defaulting to
// provenance's SourceName when empty).
func BuildFridaMetadata(ctx *AnalysisContext, dir string, moduleName ...string) (frida.FridaMetadata, error) {
	if ctx == nil || ctx.Info == nil || ctx.Info.Version == nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: missing analysis context/version")
	}
	if ctx.Arch == binfmt.ArchARM32 {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: %w", ErrFridaExportARM32Unsupported)
	}
	provBytes, provDigest, err := readFridaGenerationArtifact(filepath.Join(dir, ProvenanceFileName), ProvenanceFileName, maxMetadataArtifactBytes, true)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: provenance: %w", err)
	}
	prov, err := jsonutil.DecodeStrictObject[Provenance](provBytes)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: provenance: %w", err)
	}
	if len(prov.SHA256) != 64 || prov.Size <= 0 || prov.SourceName == "" || prov.DartVersion == "" {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: incomplete provenance identity")
	}
	resolvedModule := FridaModuleName(ctx, prov.SourceName)
	if len(moduleName) > 0 && strings.TrimSpace(moduleName[0]) != "" {
		resolvedModule = strings.TrimSpace(moduleName[0])
	}
	isARM64 := ctx.IsARM64
	arch := "x64"
	thrReg := sdk.X86ThreadRegStr
	ppReg := sdk.X86PoolRegStr
	dtReg := "rax"
	if isARM64 {
		arch = "arm64"
		thrReg = sdk.ARM64ThreadRegStr
		ppReg = sdk.ARM64PoolRegStr
		dtReg = "x21"
	}
	if prov.Arch != arch || prov.DartVersion != ctx.DartVersion || prov.CompressedPointers != ctx.Info.Version.CompressedPointers {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: provenance does not match analysis context")
	}
	if ctx.Bin != nil {
		sha, err := ctx.Bin.SHA256()
		if err != nil {
			return frida.FridaMetadata{}, fmt.Errorf("frida metadata: hash context binary: %w", err)
		}
		if !strings.EqualFold(sha, prov.SHA256) || ctx.Bin.FileSize() != prov.Size {
			return frida.FridaMetadata{}, fmt.Errorf("frida metadata: provenance SHA/size does not match context binary")
		}
	}

	bitOffset, bitWidth, ok := snapshot.ClassIdTagLayout(ctx.DartVersion)
	if !ok {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: unsupported Dart class-id tag layout %q", ctx.DartVersion)
	}
	heapMode, heapReg, heapTHRField := "none", "", ""
	if ctx.Info.Version.CompressedPointers {
		if isARM64 {
			reg, shift, ok := sdk.ARM64PointerDecompressionSpec(ctx.DartVersion)
			if !ok {
				return frida.FridaMetadata{}, fmt.Errorf("frida metadata: no verified ARM64 compressed-pointer ABI for Dart %s", ctx.DartVersion)
			}
			heapReg = sdk.ARM64RegName(reg)
			if shift == 32 {
				heapMode = "heap_bits"
			} else {
				heapMode = "register"
			}
		} else {
			heapMode, heapTHRField = "thread_field", "heap_base"
		}
	}
	pointerSize := 8
	if ctx.Info.Version.CompressedPointers {
		pointerSize = 4
	}
	var thrFields map[int]string
	if target, ok := vmtables.TargetProfileFromVersion(ctx.Info.Version, isARM64); ok {
		thrFields = vmtables.THRFields(target)
	}
	meta := frida.FridaMetadata{
		SchemaVersion:      frida.MetadataSchemaVersion,
		AnalyzerVersion:    cli.Version,
		AnalyzerCommit:     cli.Commit,
		SourceSHA256:       strings.ToLower(prov.SHA256),
		SourceSize:         prov.Size,
		ModuleName:         resolvedModule,
		DartVersion:        ctx.DartVersion,
		Architecture:       arch,
		CompressedPointers: ctx.Info.Version.CompressedPointers,
		PointerSize:        pointerSize,
		THRFields:          thrFields,
		THRReg:             thrReg,
		PPReg:              ppReg,
		DTReg:              dtReg,
		HeapBaseMode:       heapMode,
		HeapBaseReg:        heapReg,
		HeapBaseTHRField:   heapTHRField,
		HeaderBitOffset:    bitOffset,
		HeaderBitWidth:     bitWidth,
	}
	meta.RuntimeIdentity, err = fridaRuntimeIdentityRegions(ctx.Bin)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: runtime identity: %w", err)
	}

	funcBytes, funcDigest, err := readFridaGenerationArtifact(filepath.Join(dir, "functions.jsonl"), "functions.jsonl", jsonutil.StandardLimits.MaxBytes, true)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: functions: %w", err)
	}
	funcs, err := jsonutil.DecodeJSONL[disasm.FuncRecord](funcBytes, jsonutil.StandardLimits)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: functions: %w", err)
	}
	seenFuncVA := make(map[string]bool, len(funcs))
	for i, f := range funcs {
		if f.Name == "" || !fridaHexOffsetRE.MatchString(f.PC) || f.Size < 0 {
			return frida.FridaMetadata{}, fmt.Errorf("frida metadata: functions line %d has invalid pc/name/size", i+1)
		}
		canonPC := strings.ToLower(f.PC)
		if seenFuncVA[canonPC] {
			continue
		}
		seenFuncVA[canonPC] = true
		meta.Functions = append(meta.Functions, frida.FridaFunction{VA: canonPC, Name: f.Name, Owner: f.Owner, Size: f.Size})
	}

	edgeBytes, edgeDigest, err := readFridaGenerationArtifact(filepath.Join(dir, "call_edges.jsonl"), "call_edges.jsonl", jsonutil.StandardLimits.MaxBytes, true)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: call edges: %w", err)
	}
	edges, err := jsonutil.DecodeJSONL[disasm.CallEdgeRecord](edgeBytes, jsonutil.StandardLimits)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: call edges: %w", err)
	}
	if err := frida.ValidateStaticCallEdges(edges); err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: call edges: %w", err)
	}
	seenProbeVA := make(map[string]bool)
	for i, e := range edges {
		if !fridaHexOffsetRE.MatchString(e.FromPC) {
			if e.Kind == "blr" || e.Kind == "call_indirect" {
				return frida.FridaMetadata{}, fmt.Errorf("frida metadata: call edge line %d has invalid from_pc %q", i+1, e.FromPC)
			}
			continue
		}
		p, ok := frida.RuntimeProbeForEdge(e)
		if !ok {
			continue // unsupported target recipe: fail closed, not wrong probe.
		}
		canonPC := strings.ToLower(p.VA)
		if seenProbeVA[canonPC] {
			continue
		}
		seenProbeVA[canonPC] = true
		p.VA = canonPC
		if p.Via == "dispatch_table" {
			p.ClassIDReg = frida.DispatchClassIDRegister(arch, ctx.DartVersion, p.IndexReg)
		}
		meta.CallProbes = append(meta.CallProbes, p)
	}

	dispatchBytes, dispatchDigest, err := readFridaGenerationArtifact(filepath.Join(dir, "dispatch_table.jsonl"), "dispatch_table.jsonl", jsonutil.StandardLimits.MaxBytes, false)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: dispatch table: %w", err)
	}
	var dispatch []fridaDispatchRecord
	if dispatchDigest.Present {
		dispatch, err = jsonutil.DecodeJSONL[fridaDispatchRecord](dispatchBytes, jsonutil.StandardLimits)
		if err != nil {
			return frida.FridaMetadata{}, fmt.Errorf("frida metadata: dispatch table: %w", err)
		}
	}
	for _, e := range dispatch {
		if e.Kind == "code" && e.Target != "" {
			meta.DispatchTable = append(meta.DispatchTable, frida.FridaDispatchEntry{Index: e.Index, Kind: e.Kind, Target: e.Target})
		}
	}

	refBytes, refDigest, err := readFridaGenerationArtifact(filepath.Join(dir, "string_refs.jsonl"), "string_refs.jsonl", jsonutil.StandardLimits.MaxBytes, false)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: string refs: %w", err)
	}
	var refs []disasm.StringRefRecord
	if refDigest.Present {
		refs, err = jsonutil.DecodeJSONL[disasm.StringRefRecord](refBytes, jsonutil.StandardLimits)
		if err != nil {
			return frida.FridaMetadata{}, fmt.Errorf("frida metadata: string refs: %w", err)
		}
	}
	for _, r := range refs {
		if r.Value != "" {
			meta.StringRefs = append(meta.StringRefs, frida.FridaStringRef{FromFunc: r.Func, Value: r.Value, Kind: r.Kind})
		}
	}

	evidenceBytes, evidenceDigest, err := readFridaGenerationArtifact(filepath.Join(dir, "evidence.jsonl"), "evidence.jsonl", jsonutil.StandardLimits.MaxBytes, false)
	if err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: evidence: %w", err)
	}
	if evidenceDigest.Present {
		records, err := jsonutil.DecodeJSONL[evidence.Evidence](evidenceBytes, jsonutil.StandardLimits)
		if err != nil {
			return frida.FridaMetadata{}, fmt.Errorf("frida metadata: evidence: %w", err)
		}
		if err := evidence.NewCollectorFromRecords(ctx.DartVersion, records).ValidateStatic(); err != nil {
			return frida.FridaMetadata{}, fmt.Errorf("frida metadata: evidence: %w", err)
		}
	}

	meta.Artifacts = []frida.ArtifactDigest{provDigest, funcDigest, edgeDigest, dispatchDigest, refDigest, evidenceDigest}
	if err := frida.FinalizeMetadata(&meta); err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: semantic validation: %w", err)
	}
	// The installed set is fixed by FinalizeMetadata; place its hooks and
	// validate the result as a whole.
	if meta.HookSites, err = fridaHookSites(ctx, meta.InstalledFunctions); err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: %w", err)
	}
	meta.DartLayout = frida.BuildDartLayout(ctx.Info.Version, isARM64)
	if err := frida.ValidateMetadata(meta); err != nil {
		return frida.FridaMetadata{}, fmt.Errorf("frida metadata: semantic validation: %w", err)
	}
	return meta, nil
}

func fridaRuntimeIdentityRegions(source binfmt.Binary) ([]frida.RuntimeRegionDigest, error) {
	if source == nil {
		return nil, fmt.Errorf("missing binary source")
	}
	switch s := unwrapBinary(source).(type) {
	case *elfx.File:
		return fridaRuntimeIdentityELF(s)
	case *machox.File:
		return fridaRuntimeIdentityMachO(s)
	default:
		return nil, fmt.Errorf("unsupported binary format %q for Frida runtime identity", source.Format())
	}
}

func fridaRuntimeIdentityMachO(source *machox.File) ([]frida.RuntimeRegionDigest, error) {
	segments := source.Segments()
	if len(segments) == 0 {
		return nil, fmt.Errorf("Mach-O has no file-backed segments")
	}
	minVaddr := segments[0].Vaddr
	for _, seg := range segments[1:] {
		if seg.Vaddr < minVaddr {
			minVaddr = seg.Vaddr
		}
	}
	var regions []frida.RuntimeRegionDigest
	for _, seg := range source.ImmutableSegments() {
		if seg.Vaddr < minVaddr {
			return nil, fmt.Errorf("immutable Mach-O segment is outside supported range")
		}
		digest, err := source.HashSegment(seg)
		if err != nil {
			return nil, fmt.Errorf("hash immutable Mach-O segment: %w", err)
		}
		kind := "readonly"
		if seg.IsExecutable() {
			kind = "executable"
		}
		regions = append(regions, frida.RuntimeRegionDigest{
			Kind:   kind,
			Offset: fmt.Sprintf("0x%x", seg.Vaddr-minVaddr),
			Size:   int64(seg.Filesz),
			SHA256: digest,
		})
	}
	if len(regions) == 0 {
		return nil, fmt.Errorf("Mach-O has no runtime-verifiable identity region")
	}
	return regions, nil
}

func fridaRuntimeIdentityELF(source *elfx.File) ([]frida.RuntimeRegionDigest, error) {
	segments := source.LoadSegments()
	if len(segments) == 0 {
		return nil, fmt.Errorf("ELF has no load segments")
	}
	minVaddr := segments[0].Vaddr
	for _, seg := range segments[1:] {
		if seg.Vaddr < minVaddr {
			minVaddr = seg.Vaddr
		}
	}

	var regions []frida.RuntimeRegionDigest
	const maxBuildIDNoteBytes = uint64(1 << 20)
	for _, note := range source.Sections() {
		if note.Name != ".note.gnu.build-id" || note.Type != elf.SHT_NOTE || note.Size == 0 || note.Addr < minVaddr {
			continue
		}
		if !sectionIsFileBackedLoad(segments, note.Addr, note.Size) {
			continue
		}
		data, err := source.ReadSection(note.Index, maxBuildIDNoteBytes)
		if err != nil {
			return nil, fmt.Errorf("read GNU build-id note: %w", err)
		}
		regions = append(regions, runtimeRegionDigest("gnu_build_id", note.Addr-minVaddr, data))
		break
	}

	for _, seg := range segments {
		// Writable PT_LOAD bytes may be relocated by the dynamic loader. Every
		// file-backed non-writable segment is immutable after load, so hashing all
		// of them verifies code, read-only snapshot data, ELF metadata and (when
		// present) the GNU build-id without depending on Module.path being a real
		// filesystem path (Android can expose base.apk!/lib/... here).
		if seg.Flags&elf.PF_W != 0 || seg.Filesz == 0 {
			continue
		}
		if seg.Vaddr < minVaddr {
			return nil, fmt.Errorf("immutable load segment is outside supported range")
		}
		digest, err := source.HashProgram(seg.Index)
		if err != nil {
			return nil, fmt.Errorf("hash immutable load segment: %w", err)
		}
		kind := "readonly"
		if seg.Flags&elf.PF_X != 0 {
			kind = "executable"
		}
		regions = append(regions, frida.RuntimeRegionDigest{
			Kind:   kind,
			Offset: fmt.Sprintf("0x%x", seg.Vaddr-minVaddr),
			Size:   int64(seg.Filesz),
			SHA256: digest,
		})
	}
	if len(regions) == 0 {
		return nil, fmt.Errorf("ELF has no runtime-verifiable identity region")
	}
	return regions, nil
}

func sectionIsFileBackedLoad(segments []elfx.SegmentInfo, addr, size uint64) bool {
	end, carry := bits.Add64(addr, size, 0)
	if carry != 0 {
		return false
	}
	for _, seg := range segments {
		segEnd, carry := bits.Add64(seg.Vaddr, seg.Filesz, 0)
		if carry == 0 && addr >= seg.Vaddr && end <= segEnd {
			return true
		}
	}
	return false
}

func runtimeRegionDigest(kind string, offset uint64, data []byte) frida.RuntimeRegionDigest {
	sum := sha256.Sum256(data)
	return frida.RuntimeRegionDigest{
		Kind: kind, Offset: fmt.Sprintf("0x%x", offset), Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
	}
}

func readFridaGenerationArtifact(path, name string, limit int64, required bool) ([]byte, frida.ArtifactDigest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if !required && os.IsNotExist(err) {
			return nil, frida.DigestArtifact(name, nil, false), nil
		}
		return nil, frida.ArtifactDigest{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, frida.ArtifactDigest{}, fmt.Errorf("%s is not a regular non-symlink file", path)
	}
	if info.Size() < 0 || info.Size() > limit {
		return nil, frida.ArtifactDigest{}, fmt.Errorf("%s is %d bytes, exceeds limit %d", path, info.Size(), limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, frida.ArtifactDigest{}, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, frida.ArtifactDigest{}, err
	}
	if !os.SameFile(info, opened) {
		return nil, frida.ArtifactDigest{}, fmt.Errorf("%s changed while being opened", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, frida.ArtifactDigest{}, err
	}
	if int64(len(b)) > limit {
		return nil, frida.ArtifactDigest{}, fmt.Errorf("%s exceeds byte limit %d", path, limit)
	}
	return b, frida.DigestArtifact(name, b, true), nil
}
