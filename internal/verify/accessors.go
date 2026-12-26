package verify

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"aotopsy/internal/analysis"
	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"

	"golang.org/x/arch/x86/x86asm"
)

// accessorCheckResult summarizes G14 (ImplicitGetter) or G15 (ImplicitSetter)
// machine-code field-offset verification against snapshot Field/Class layouts.
// Every candidate (an instance accessor with a resolved field offset) lands in
// exactly one of NoCode, Unmapped, ConstFolded, Undecoded or Checked.
type accessorCheckResult struct {
	Candidates int
	// NoCode: the function has no compiled code (code_index 0 / null).
	NoCode int
	// Unmapped: it names code, but no CodeRange / code bytes were found for it.
	Unmapped int
	// ConstFolded: the body touches no memory except through VM-pinned
	// registers, i.e. it was folded to a constant, a no-op or a throw.
	ConstFolded int
	// Undecoded: the body accesses memory through another register, but the
	// extractors recognised no field access in it.
	Undecoded  int
	Checked    int
	Matched    int
	Mismatched int
	Mismatches []string
}

// counts renders the candidate accounting for a gate Detail.
func (r accessorCheckResult) counts() string {
	return fmt.Sprintf("candidates=%d no_code=%d unmapped=%d const_folded=%d undecoded=%d",
		r.Candidates, r.NoCode, r.Unmapped, r.ConstFolded, r.Undecoded)
}

// verifyImplicitAccessors cross-checks every surviving instance ImplicitGetter
// (when isSetter == false) or ImplicitSetter (when isSetter == true) against
// its actual compiled ARM64 or x86_64 machine instructions.
//
// SDK ground truth:
//   - SDK @3.12.2 runtime/vm/object.cc:8659-8665: Function::accessor_field()
//     stores the target Field ref in UntaggedFunction::data_ (NamedObject.DataRefID).
//   - SDK @3.12.2 runtime/vm/compiler/frontend/kernel_to_il.cc:4313-4382:
//     BuildGraphOfFieldAccessor emits LoadField(field) / StoreFieldGuarded(field)
//     at byte offset `HostOffset * wordSize - kHeapObjectTag`.
//   - SDK @3.12.2 runtime/vm/pointer_tagging.h:90: kHeapObjectTag = 1.
func verifyImplicitAccessors(ctx *analysis.AnalysisContext, layouts []analysis.DartClassLayout, isSetter bool) accessorCheckResult {
	var res accessorCheckResult
	if ctx == nil || ctx.Result == nil || ctx.Info == nil || ctx.Info.Version == nil || ctx.Arch == binfmt.ArchARM32 {
		return res
	}
	profile := ctx.Info.Version
	ct := profile.CIDs
	if ct == nil {
		return res
	}

	var wordSize int64 = 8
	if profile.CompressedPointers || ctx.Arch.Is32Bit() {
		wordSize = 4
	}

	// Map Field RefID -> untagged byte offset (HostOffset * wordSize).
	fieldOffByRef := make(map[int]int64, len(ctx.Result.Fields))
	for _, fi := range ctx.Result.Fields {
		if fi.HostOffset < 0 {
			continue
		}
		if wordOff, ok := ctx.Result.MintValues[int(fi.HostOffset)]; ok && wordOff > 0 {
			fieldOffByRef[fi.RefID] = wordOff * wordSize
		}
	}

	// Fallback map: (ClassRefID, fieldName) -> untagged byte offset from BuildClassLayouts.
	classRefByCID := make(map[int32]int, len(ctx.Result.Classes))
	for _, ci := range ctx.Result.Classes {
		classRefByCID[ci.ClassID] = ci.RefID
	}
	layoutFieldOff := make(map[int]map[string]int64, len(layouts))
	for _, l := range layouts {
		cref, ok := classRefByCID[l.ClassID]
		if !ok {
			continue
		}
		m := make(map[string]int64, len(l.Fields))
		for _, f := range l.Fields {
			if f.SlotType == "instance_field" && f.Name != "" {
				m[f.Name] = int64(f.ByteOffset)
			}
		}
		if len(m) > 0 {
			layoutFieldOff[cref] = m
		}
	}

	// Build CodeRange lookup matching cluster.Function.CodeIndex semantics.
	rangeByCluster := make(map[int]cluster.CodeRange, len(ctx.Ranges))
	rangeByRef := make(map[int]cluster.CodeRange, len(ctx.Ranges))
	for _, r := range ctx.Ranges {
		if r.Size == 0 {
			continue
		}
		if r.RefID >= 0 {
			if r.Index >= 0 {
				rangeByCluster[r.Index] = r
			}
			rangeByRef[r.RefID] = r
		}
	}

	wantKind := cluster.FunctionKindImplicitGetter
	if isSetter {
		wantKind = cluster.FunctionKindImplicitSetter
	}
	owners := analysis.NewLibraryResolver(ctx.Result, ctx.Pool)

	for i := range ctx.Result.Named {
		no := &ctx.Result.Named[i]
		if no.CID != ct.Function || !no.HasKindTag || no.FuncKind != wantKind || no.IsStatic {
			continue
		}

		// Resolve expected untagged field offset: prefer direct Function.data -> Field,
		// falling back to owning class DartClassLayout by accessor name.
		expectedOff := int64(-1)
		if no.DataRefID > 0 {
			if off, ok := fieldOffByRef[no.DataRefID]; ok {
				expectedOff = off
			}
		}
		if expectedOff < 0 && no.OwnerRefID > 0 && no.NameRefID >= 0 {
			if fname, ok := ctx.Pool.StringForRef(no.NameRefID); ok {
				fieldName := stripAccessorPrefix(fname, isSetter)
				if fieldName != "" {
					effClass := owners.EffectiveClassRef(no.OwnerRefID)
					if off, okF := layoutFieldOff[effClass][fieldName]; okF {
						expectedOff = off
					}
				}
			}
		}
		if expectedOff <= 0 {
			continue
		}
		res.Candidates++

		// Locate compiled CodeRange for this function.
		var r cluster.CodeRange
		var hasRange bool
		if profile.CodeIndexOneBased {
			if no.CodeIndex <= 0 {
				res.NoCode++
				continue
			}
			if ctx.InstrTable != nil {
				cidx := no.CodeIndex - 1 - int(ctx.InstrTable.FirstEntryWithCode)
				if cidx >= 0 {
					r, hasRange = rangeByCluster[cidx]
				}
			}
		} else {
			if no.CodeIndex <= cluster.RefNull {
				res.NoCode++
				continue
			}
			r, hasRange = rangeByRef[no.CodeIndex]
		}
		if !hasRange || r.Size == 0 {
			res.Unmapped++
			continue
		}
		fs, ok := ctx.Slice(r)
		if !ok || len(fs.Code) == 0 {
			res.Unmapped++
			continue
		}

		// Skip monomorphic checked-entry prefix when present.
		code := fs.Code
		va := fs.VA
		if off, hasEntry := ctx.EntryOffsets[va]; hasEntry && off > 0 && int(off) < len(code) {
			code = code[off:]
			va += off
		}

		var observed []int64
		var touchesHeap bool
		if ctx.IsARM64 {
			observed = extractARM64FieldOffsets(code, isSetter)
			touchesHeap = len(observed) == 0 && hasNonRuntimeMemoryAccessARM64(code)
		} else {
			observed = extractX64FieldOffsets(code, va, isSetter)
			touchesHeap = len(observed) == 0 && hasNonRuntimeMemoryAccessX64(code, va)
		}
		if len(observed) == 0 {
			// AOT TFA can constant-fold a final field getter to a direct PP/immediate
			// load with no heap dereference at all, or fold a setter to a no-op/throw.
			// A body that does dereference some other register was not folded:
			// the extractors missed its access.
			if touchesHeap {
				res.Undecoded++
			} else {
				res.ConstFolded++
			}
			continue
		}

		res.Checked++
		foundMatch := false
		for _, off := range observed {
			if off == expectedOff {
				foundMatch = true
				break
			}
		}
		if foundMatch {
			res.Matched++
		} else {
			res.Mismatched++
			if len(res.Mismatches) < 20 {
				name := ctx.SymbolNames[fs.VA]
				if name == "" {
					name = fmt.Sprintf("sub_%x", fs.VA)
				}
				res.Mismatches = append(res.Mismatches, fmt.Sprintf(
					"%s @ 0x%x: expected untagged field offset 0x%x, machine code accessed %v",
					name, fs.VA, expectedOff, formatHexOffsets(observed)))
			}
		}
	}

	sort.Strings(res.Mismatches)
	return res
}

func stripAccessorPrefix(name string, isSetter bool) string {
	if isSetter {
		if strings.HasPrefix(name, "set:") {
			return strings.TrimPrefix(name, "set:")
		}
		if strings.HasSuffix(name, "=") && len(name) > 1 {
			return strings.TrimSuffix(name, "=")
		}
		return ""
	}
	if strings.HasPrefix(name, "get:") {
		return strings.TrimPrefix(name, "get:")
	}
	return name
}

func formatHexOffsets(offs []int64) string {
	parts := make([]string, len(offs))
	for i, o := range offs {
		parts[i] = fmt.Sprintf("0x%x", o)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// classifyARM64LoadStoreOp validates the (size, V, opc) bits shared by ARMv8-A
// C4.1.4 unscaled-immediate and register-offset load/store encodings. Rejects
// PRFUM/PRFM (V=0, size=11, opc=10) and unallocated encodings.
func classifyARM64LoadStoreOp(raw uint32) (isStore bool, ok bool) {
	size := (raw >> 30) & 3
	vBit := (raw >> 26) & 1
	opc := (raw >> 22) & 3
	if vBit == 0 {
		// Unallocated: size>=2 && opc==3; PRFUM/PRFM: size==3 && opc==2.
		if (size >= 2 && opc == 3) || (size == 3 && opc == 2) {
			return false, false
		}
		return opc == 0, true
	}
	// FP/SIMD: opc=0/1 valid for all sizes; opc=2/3 only valid for 128-bit Q (size=0).
	if opc >= 2 {
		if size != 0 {
			return false, false
		}
		return opc == 2, true
	}
	return opc == 0, true
}

// decodeARM64UnscaledLoadStore decodes ARM64 unscaled immediate LDUR/STUR
// (GPR 8/16/32/64-bit, signed loads, and SIMD/FP 32/64/128-bit) used by Dart
// AOT FieldAddress (offset - kHeapObjectTag).
//
// Encoding (ARMv8-A C4.1.4 Load/store register (unscaled immediate)):
//
//	bits [29:27] == 0b111, bits [25:24] == 0b00, bit [21] == 0, bits [11:10] == 0b00
//	bits [20:12] = signed imm9, bits [9:5] = Rn (base).
func decodeARM64UnscaledLoadStore(raw uint32) (base int, imm9 int64, isStore bool, ok bool) {
	if (raw & 0x3B200C00) != 0x38000000 {
		return 0, 0, false, false
	}
	isStore, valid := classifyARM64LoadStoreOp(raw)
	if !valid {
		return 0, 0, false, false
	}
	imm := int32((raw >> 12) & 0x1FF)
	if imm&0x100 != 0 {
		imm |= ^int32(0x1FF)
	}
	rn := int((raw >> 5) & 0x1F)
	return rn, int64(imm), isStore, true
}

// decodeARM64RegOffsetLoadStore decodes ARM64 unscaled register-offset
// LDR/STR Xt, [Xn, Xm] emitted by Dart's Assembler::PrepareLargeOffset
// (SDK @3.12.2 runtime/vm/compiler/assembler/assembler_arm64.cc:1027-1053) when
// lower12 = (offset - 1) & 0xfff > 255.
//
// Encoding (ARMv8-A C4.1.4 Load/store register (register offset), UXTX/LSL S=0):
//
//	bits [29:27]=111, [25:24]=00, [21]=1, [15:13]=011 (LSL/UXTX), [12]=0 (S=0), [11:10]=10
//	bits [20:16]=Rm (offset reg), bits [9:5]=Rn (base reg).
func decodeARM64RegOffsetLoadStore(raw uint32) (base, rm int, isStore bool, ok bool) {
	if (raw & 0x3B20FC00) != 0x38206800 {
		return 0, 0, false, false
	}
	isStore, valid := classifyARM64LoadStoreOp(raw)
	if !valid {
		return 0, 0, false, false
	}
	rm = int((raw >> 16) & 0x1F)
	rn := int((raw >> 5) & 0x1F)
	return rn, rm, isStore, true
}

func isARM64RuntimeBaseReg(reg int) bool {
	switch reg {
	case sdk.ARM64PP, sdk.ARM64THR, sdk.ARM64FrameReg, sdk.ARM64SPReg,
		sdk.ARM64CodeReg, sdk.ARM64NullReg, sdk.ARM64DT, sdk.ARM64HeapBits, 31:
		return true
	}
	return false
}

// extractARM64FieldOffsets returns all receiver-relative untagged byte offsets
// (`disp + kHeapObjectTag`) accessed by loads (isSetter==false) or stores
// (isSetter==true) in an ARM64 ImplicitGetter/ImplicitSetter body.
//
// Handles both fast-path LDUR/STUR (offset <= 255) and Assembler::PrepareLargeOffset
// (SDK @3.12.2 runtime/vm/compiler/assembler/assembler_arm64.cc:1027-1053):
//   - ADD Xtmp, Xbase, #hi + LDUR/STUR [Xtmp, #lo]
//   - MOVZ/MOVK/ORR Xtmp2, #disp + LDR/STR [Xbase, Xtmp2]
func extractARM64FieldOffsets(code []byte, isSetter bool) []int64 {
	baseAdd := make(map[int]int64)
	regImm := make(map[int]int64)
	seen := make(map[int64]bool)
	var out []int64

	recordDisp := func(totalDisp int64) {
		// Dart heap pointers are tagged with kHeapObjectTag == 1, so valid
		// field displacements are odd (off - 1) and untagged offset is >= 4.
		if totalDisp >= 3 && (totalDisp&1) == 1 {
			untagged := totalDisp + 1
			if !seen[untagged] {
				seen[untagged] = true
				out = append(out, untagged)
			}
		}
	}

	for off := 0; off+4 <= len(code); off += 4 {
		raw := binary.LittleEndian.Uint32(code[off : off+4])

		if rd, imm, shift, ok := arm64.MOVZ64Shifted(raw); ok {
			regImm[rd] = int64(uint64(uint16(imm)) << uint(shift))
			delete(baseAdd, rd)
			continue
		}
		if rd, imm, shift, ok := arm64.MOVK64(raw); ok {
			if cur, exists := regImm[rd]; exists {
				mask := ^(uint64(0xFFFF) << uint(shift))
				regImm[rd] = int64((uint64(cur) & mask) | (uint64(uint16(imm)) << uint(shift)))
			}
			delete(baseAdd, rd)
			continue
		}
		if rd, imm, ok := arm64.ORR64ImmediateFromZR(raw); ok {
			regImm[rd] = int64(imm)
			delete(baseAdd, rd)
			continue
		}
		if rd, rn, imm, ok := arm64.ADD64Immediate(raw); ok {
			if !isARM64RuntimeBaseReg(rn) && imm > 0 {
				baseAdd[rd] = int64(imm)
			} else {
				delete(baseAdd, rd)
			}
			delete(regImm, rd)
			continue
		}

		if base, disp, isStore, ok := decodeARM64UnscaledLoadStore(raw); ok && isStore == isSetter {
			if !isARM64RuntimeBaseReg(base) {
				totalDisp := disp
				if addHi, hasHi := baseAdd[base]; hasHi {
					totalDisp += addHi
				}
				recordDisp(totalDisp)
			}
		} else if base, rm, isStore, ok := decodeARM64RegOffsetLoadStore(raw); ok && isStore == isSetter {
			if !isARM64RuntimeBaseReg(base) {
				if imm, hasImm := regImm[rm]; hasImm {
					recordDisp(imm)
				}
			}
		}

		// Clear tracked state for any overwritten destination register.
		for _, dst := range arm64.DstRegsOfInst(raw) {
			delete(baseAdd, dst)
			delete(regImm, dst)
		}
	}
	return out
}

// hasNonRuntimeMemoryAccessARM64 reports whether any load/store in code uses a
// base register other than the VM-pinned ones or a register derived from one
// by `add` (two-level PP addressing, `add x16, x27, #hi; ldr x0, [x16, #lo]`).
func hasNonRuntimeMemoryAccessARM64(code []byte) bool {
	derived := make(map[int]bool)
	for off := 0; off+4 <= len(code); off += 4 {
		raw := binary.LittleEndian.Uint32(code[off : off+4])
		if rd, rn, _, ok := arm64.ADD64Immediate(raw); ok && (isARM64RuntimeBaseReg(rn) || derived[rn]) {
			derived[rd] = true
			continue
		}
		// Loads and stores: op0 = x1x0 (ARMv8-A C4.1). LDR (literal) is
		// PC-relative and has no base register.
		isLoadStore := raw&0x0A000000 == 0x08000000
		isLiteral := raw&0x3B000000 == 0x18000000
		if isLoadStore && !isLiteral {
			if rn := int((raw >> 5) & 0x1F); !isARM64RuntimeBaseReg(rn) && !derived[rn] {
				return true
			}
		}
		for _, dst := range arm64.DstRegsOfInst(raw) {
			delete(derived, dst)
		}
	}
	return false
}

// hasNonRuntimeMemoryAccessX64 reports whether any instruction in code has a
// memory operand whose base is not a VM-pinned register (or RIP).
func hasNonRuntimeMemoryAccessX64(code []byte, baseVA uint64) bool {
	for _, d := range x86.Decode(code, baseVA) {
		if d.Bad || d.Inst.Op == x86asm.LEA {
			continue
		}
		for _, a := range d.Inst.Args {
			if mem, ok := a.(x86asm.Mem); ok && mem.Base != 0 && !isX64RuntimeBaseReg(mem.Base) {
				return true
			}
		}
	}
	return false
}

func isX64RuntimeBaseReg(base x86asm.Reg) bool {
	if base == x86asm.RIP {
		return true
	}
	switch x86.CanonReg(base) {
	case sdk.X86PP, sdk.X86THR, sdk.X86FrameReg, sdk.X86SPReg, sdk.X86CodeReg:
		return true
	}
	return false
}

// extractX64FieldOffsets returns all receiver-relative untagged byte offsets
// (`disp + kHeapObjectTag`) accessed by loads (isSetter==false) or stores
// (isSetter==true) in an x86_64 ImplicitGetter/ImplicitSetter body.
func extractX64FieldOffsets(code []byte, baseVA uint64, isSetter bool) []int64 {
	decoded := x86.Decode(code, baseVA)
	seen := make(map[int64]bool)
	var out []int64

	for _, d := range decoded {
		if d.Bad {
			continue
		}
		switch d.Inst.Op {
		case x86asm.MOV, x86asm.MOVSX, x86asm.MOVSXD, x86asm.MOVZX,
			x86asm.MOVSD, x86asm.MOVSS, x86asm.MOVQ, x86asm.MOVD, x86asm.MOVUPS:
		default:
			continue
		}
		argIdx := 1 // Intel syntax: MOV dst, [src] -> source mem is Arg[1]
		if isSetter {
			argIdx = 0 // MOV [dst], src -> destination mem is Arg[0]
		}
		mem, ok := d.Inst.Args[argIdx].(x86asm.Mem)
		if !ok || mem.Base == 0 || mem.Index != 0 || isX64RuntimeBaseReg(mem.Base) {
			continue
		}
		if mem.Disp >= 3 && (mem.Disp&1) == 1 {
			untagged := mem.Disp + 1
			if !seen[untagged] {
				seen[untagged] = true
				out = append(out, untagged)
			}
		}
	}
	return out
}
