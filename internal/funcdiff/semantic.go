package funcdiff

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"aotopsy/internal/analysis"
	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/dartfmt"
	"aotopsy/internal/disasm"
	"aotopsy/internal/sdk"
	"aotopsy/internal/strutil"
	"aotopsy/internal/vmtables"
)

// SemanticNormalizer produces a relocation-, pool-index-, and Thread-offset-
// invariant instruction hash for a single ISA. Unlike raw InstrHash, it lets
// funcdiff recognize functions whose bytes changed solely because object-pool
// slots were renumbered, direct call targets shifted VA, or Thread offsets
// moved across Dart versions.
//
// Soundness rule: opaque snapshot-local pool placeholders (<ref:...>, <vm:...>)
// and unresolved call targets are NEVER collapsed into a shared token; they
// hash their raw bytes so unrelated objects/targets cannot falsely match.
type SemanticNormalizer struct {
	Arch        binfmt.Arch
	IsARM64     bool
	CodeVA      uint64
	Symbols     map[uint64]string
	PoolDisplay map[int]string
	THRFields   map[int]string
}

func buildSemanticNormalizer(sc *analysis.SnapshotContext) *SemanticNormalizer {
	if sc == nil || sc.Info == nil || sc.Info.Version == nil {
		return nil
	}
	var thrFields map[int]string
	if target, ok := vmtables.TargetProfileFromVersion(sc.Info.Version, sc.IsARM64); ok {
		thrFields = vmtables.THRFields(target)
	}
	syms := make(map[uint64]string, len(sc.Ranges))
	isolateData := sc.Info.IsolateData.Data
	if symSet, err := analysis.BuildSymbolNames(
		sc.Ranges,
		sc.Image().CodeImage,
		sc.IsARM64,
		sc.Pool,
		sc.Result,
		sc.Info,
		sc.Table,
		dartfmt.Options{Mode: dartfmt.ModeStrict},
		isolateData,
	); err == nil {
		for va, name := range symSet.Names {
			if symSet.Stubs[va] && !strings.HasPrefix(name, "stub_") && !strings.HasPrefix(name, "sub_") {
				syms[va] = stableDescriptorName(name)
			}
		}
	}

	// Map payload start VAs plus checked/unchecked entrypoints to address-
	// independent display names so direct calls remain stable across build
	// relocations (SDK @3.9.2 runtime/vm/app_snapshot.cc:9446-9464).
	payloadInfoByCodeRef := make(map[int]int64, len(sc.Result.Codes))
	for _, ce := range sc.Result.Codes {
		payloadInfoByCodeRef[ce.RefID] = ce.PayloadInfo
	}
	img := sc.Image().CodeImage
	dartVersion := sc.Info.Version.DartVersion
	for _, r := range sc.Ranges {
		if r.RefID < 0 {
			continue
		}
		va, ok := img.FuncVA(r)
		if !ok {
			continue
		}
		if _, isStub := syms[va]; isStub {
			continue
		}
		if ci, ok := sc.Pool.CodeNames[r.RefID]; ok {
			if name := stableDescriptorName(ci.DisplayName()); name != "" {
				syms[va] = name
				if pi, hasPI := payloadInfoByCodeRef[r.RefID]; hasPI && sc.Arch != binfmt.ArchARM32 {
					entry, unchecked := sdk.CodeEntryOffsets(dartVersion, sc.IsARM64, pi)
					if entry > 0 && entry < int64(r.Size) {
						syms[va+uint64(entry)] = name
					}
					if unchecked > 0 && unchecked < int64(r.Size) {
						syms[va+uint64(unchecked)] = name
					}
				}
			}
		}
	}

	return &SemanticNormalizer{
		Arch:        sc.Arch,
		IsARM64:     sc.IsARM64,
		CodeVA:      sc.CodeVA,
		Symbols:     syms,
		PoolDisplay: sc.PoolDisplay,
		THRFields:   thrFields,
	}
}

func stablePoolDisplay(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if strings.HasPrefix(raw, "<ref:") ||
		strings.HasPrefix(raw, "<vm:") ||
		strings.HasPrefix(raw, "<obj:") ||
		strings.HasPrefix(raw, "<untagged:") ||
		strings.HasPrefix(raw, "<unknown") {
		return "", false
	}
	return strutil.ScrubDartPrivateKeys(raw), true
}

// ComputeNormHash computes the normalized SHA-256 digest of fnCode starting at
// fnVA, or "" when the normalizer is nil or fnCode is empty.
func (n *SemanticNormalizer) ComputeNormHash(fnCode []byte, fnVA uint64) string {
	if n == nil || len(fnCode) == 0 {
		return ""
	}
	h := sha256.New()
	switch {
	case n.Arch == binfmt.ArchARM32:
		n.hashARM32(h, fnCode, fnVA)
	case n.Arch == binfmt.ArchARM64 || n.IsARM64:
		n.hashARM64(h, fnCode, fnVA)
	default:
		n.hashX86(h, fnCode, fnVA)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (n *SemanticNormalizer) hashARM32(h interface{ Write([]byte) (int, error) }, fnCode []byte, fnVA uint64) {
	poolByPC := make(map[uint64]int)
	disasm.ScanARM32PoolLoads(fnCode, fnVA, func(pc uint64, idx int) bool {
		poolByPC[pc] = idx
		return true
	})
	fnEnd := fnVA + uint64(len(fnCode))
	writeRaw := func(raw uint32) {
		var buf [6]byte
		buf[0] = 'R'
		buf[1] = ':'
		binary.LittleEndian.PutUint32(buf[2:], raw)
		_, _ = h.Write(buf[:])
	}
	// poolToken is the token of a word load from pool slot idx into rt; a split
	// `add rd, pp, #hi; ldr rt, [rd, #lo]` and a direct `ldr rt, [pp, #off]`
	// of the same object share it, so pool renumbering across the ldr offset
	// limit (LoadWordFromPoolIndex, assembler_arm.cc @3.14.0:1603-1628) does
	// not change the hash.
	poolToken := func(raw uint32, idx int) bool {
		disp, ok := stablePoolDisplay(n.PoolDisplay[idx])
		if !ok {
			return false
		}
		_, _ = fmt.Fprintf(h, "PP:R%d:%s\n", (raw>>12)&0xf, disp)
		return true
	}
	insts := disasm.DisassembleARM32(fnCode, disasm.Options{BaseAddr: fnVA})
	for i := 0; i < len(insts); i++ {
		inst := insts[i]
		raw := inst.Raw
		if poolIdx, ok := poolByPC[inst.Addr]; ok {
			if !poolToken(raw, poolIdx) {
				writeRaw(raw)
			}
			continue
		}
		// The high half of a split pool load feeds the reported ldr right after
		// it (ScanARM32PoolLoads tracks exactly this unconditional add from PP).
		if rd, ok := arm32AddFromPP(raw); ok && i+1 < len(insts) {
			next := insts[i+1]
			if poolIdx, okP := poolByPC[next.Addr]; okP && int((next.Raw>>16)&0xf) == rd && poolToken(next.Raw, poolIdx) {
				i++
				continue
			}
		}
		cond := (raw >> 28) & 0xf
		// Normalize direct B/BL targets to symbol name or intra-function relative
		// offset; an unnamed external target keeps its raw word.
		if cond != 0xf && ((raw>>25)&0x7) == 0x5 {
			imm24 := int32(raw&0x00ffffff) << 8 >> 8
			target := uint64(uint32(int32(inst.Addr) + 8 + imm24*4))
			op := fmt.Sprintf("B%d", cond)
			if ((raw >> 24) & 1) != 0 {
				op = fmt.Sprintf("BL%d", cond)
			}
			switch {
			case target >= fnVA && target < fnEnd:
				_, _ = fmt.Fprintf(h, "%s:+%d\n", op, int64(target)-int64(inst.Addr))
			case n.Symbols[target] != "":
				_, _ = fmt.Fprintf(h, "%s:sym:%s\n", op, n.Symbols[target])
			default:
				writeRaw(raw)
			}
			continue
		}
		_, _ = fmt.Fprintf(h, "%s %s\n", inst.Mnemonic, inst.Operands)
	}
}

// arm32AddFromPP reports `add rd, r5, #imm` (condition AL), the high half of
// a split pool load as ScanARM32PoolLoads recognizes it.
func arm32AddFromPP(raw uint32) (rd int, ok bool) {
	if raw>>28 != 0xe || (raw>>25)&0x7 != 0x1 || (raw>>21)&0xf != 4 || int((raw>>16)&0xf) != sdk.ARM32PoolReg {
		return 0, false
	}
	rd = int((raw >> 12) & 0xf)
	return rd, rd != sdk.ARM32PoolReg && rd != sdk.ARM32PCReg
}

func (n *SemanticNormalizer) hashARM64(h interface{ Write([]byte) (int, error) }, fnCode []byte, fnVA uint64) {
	fnEnd := fnVA + uint64(len(fnCode))
	// Pre-scan intra-function branch targets so split ADD+LDR pool loads are
	// never fused across a control-flow join.
	targets := make(map[uint64]bool)
	for off := 0; off+4 <= len(fnCode); off += 4 {
		raw := binary.LittleEndian.Uint32(fnCode[off : off+4])
		pc := fnVA + uint64(off)
		if t, ok := arm64.B(raw, pc); ok && t >= fnVA && t < fnEnd {
			targets[t] = true
		} else if t, ok := arm64.CondBranch(raw, pc); ok && t >= fnVA && t < fnEnd {
			targets[t] = true
		} else if t, _, kind, ok := arm64.BCond(raw, pc); ok && kind == arm64.BCondAlways && t >= fnVA && t < fnEnd {
			targets[t] = true
		}
	}

	writeRaw := func(raw uint32) {
		var buf [6]byte
		buf[0] = 'R'
		buf[1] = ':'
		binary.LittleEndian.PutUint32(buf[2:], raw)
		_, _ = h.Write(buf[:])
	}

	for off := 0; off+4 <= len(fnCode); off += 4 {
		raw := binary.LittleEndian.Uint32(fnCode[off : off+4])
		pc := fnVA + uint64(off)

		// Split 2-instruction pool load: ADD Xtmp, PP, #hi; LDR/LDP/FPLD ..., [Xtmp, #lo].
		// Normalizing the pair to the exact same token as a 1-instruction direct
		// pool load handles pool-index shifts that cross the 4 KiB offset boundary.
		if rd, rn, hi, ok := arm64.ADD64Immediate(raw); ok && rn == sdk.ARM64PP && off+8 <= len(fnCode) && !targets[pc+4] {
			nextRaw := binary.LittleEndian.Uint32(fnCode[off+4 : off+8])
			if base, lo, ok := arm64.LDR64UnsignedOffset(nextRaw); ok && base == rd {
				rt := int(nextRaw & 0x1F)
				if rd == sdk.ARM64TMP || rd == rt {
					if idx, ok := disasm.ARM64PoolIndex(int(hi) + lo); ok {
						if disp, ok := stablePoolDisplay(n.PoolDisplay[idx]); ok {
							_, _ = fmt.Fprintf(h, "PP_LDR64:X%d:%s\n", rt, disp)
							off += 4
							continue
						}
					}
				}
			}
			if pair, ok := arm64.LoadPair64(nextRaw); ok && pair.Mode == arm64.PairOffset && pair.BaseReg == rd {
				if rd == sdk.ARM64TMP || rd == pair.Reg1 || rd == pair.Reg2 {
					idx1, ok1 := disasm.ARM64PoolIndex(int(hi) + pair.ByteOffset)
					idx2, ok2 := disasm.ARM64PoolIndex(int(hi) + pair.ByteOffset + 8)
					if ok1 && ok2 {
						d1, sok1 := stablePoolDisplay(n.PoolDisplay[idx1])
						d2, sok2 := stablePoolDisplay(n.PoolDisplay[idx2])
						if sok1 && sok2 {
							_, _ = fmt.Fprintf(h, "PP_LDP64:X%d,X%d:%s|%s\n", pair.Reg1, pair.Reg2, d1, d2)
							off += 4
							continue
						}
					}
				}
			}
			if base, rt, lo, width, ok := arm64.FPLoadUnsignedOffset(nextRaw); ok && base == rd && rd == sdk.ARM64TMP && (width == 4 || width == 8) {
				if idx, ok := disasm.ARM64PoolIndex(int(hi) + lo); ok {
					if disp, ok := stablePoolDisplay(n.PoolDisplay[idx]); ok {
						_, _ = fmt.Fprintf(h, "PP_FPLD%d:V%d:%s\n", width, rt, disp)
						off += 4
						continue
					}
				}
			}
		}

		// Direct call: BL target.
		if target, ok := arm64.BL(raw, pc); ok {
			if target >= fnVA && target < fnEnd {
				_, _ = fmt.Fprintf(h, "BL:rel:%d\n", target-fnVA)
				continue
			}
			if sym, ok := n.Symbols[target]; ok && sym != "" {
				_, _ = fmt.Fprintf(h, "BL:sym:%s\n", sym)
				continue
			}
			writeRaw(raw)
			continue
		}

		// Direct branch / tail call: B target.
		if target, ok := arm64.B(raw, pc); ok {
			if target >= fnVA && target < fnEnd {
				_, _ = fmt.Fprintf(h, "B:rel:%d\n", target-fnVA)
				continue
			}
			if sym, ok := n.Symbols[target]; ok && sym != "" {
				_, _ = fmt.Fprintf(h, "B:sym:%s\n", sym)
				continue
			}
			writeRaw(raw)
			continue
		}

		// Direct 64-bit unsigned-offset loads from PP or THR.
		if base, byteOff, ok := arm64.LDR64UnsignedOffset(raw); ok {
			rt := int(raw & 0x1F)
			if base == sdk.ARM64PP {
				if idx, ok := disasm.ARM64PoolIndex(byteOff); ok {
					if disp, ok := stablePoolDisplay(n.PoolDisplay[idx]); ok {
						_, _ = fmt.Fprintf(h, "PP_LDR64:X%d:%s\n", rt, disp)
						continue
					}
				}
			} else if base == sdk.ARM64THR {
				if field, ok := n.THRFields[byteOff]; ok && field != "" {
					_, _ = fmt.Fprintf(h, "THR_LDR64:X%d:%s\n", rt, field)
					continue
				}
			}
		}

		if base, byteOff, rt, ok := arm64.LDR32UnsignedOffset(raw); ok && base == sdk.ARM64THR {
			if field, ok := n.THRFields[byteOff]; ok && field != "" {
				_, _ = fmt.Fprintf(h, "THR_LDR32:W%d:%s\n", rt, field)
				continue
			}
		}
		if base, byteOff, src, ok := arm64.STR64UnsignedOffset(raw); ok && base == sdk.ARM64THR {
			if field, ok := n.THRFields[byteOff]; ok && field != "" {
				_, _ = fmt.Fprintf(h, "THR_STR64:X%d:%s\n", src, field)
				continue
			}
		}
		if base, byteOff, src, ok := arm64.STR32UnsignedOffset(raw); ok && base == sdk.ARM64THR {
			if field, ok := n.THRFields[byteOff]; ok && field != "" {
				_, _ = fmt.Fprintf(h, "THR_STR32:W%d:%s\n", src, field)
				continue
			}
		}

		if pair, ok := arm64.LoadPair64(raw); ok && pair.Mode == arm64.PairOffset {
			if pair.BaseReg == sdk.ARM64PP {
				idx1, ok1 := disasm.ARM64PoolIndex(pair.ByteOffset)
				idx2, ok2 := disasm.ARM64PoolIndex(pair.ByteOffset + 8)
				if ok1 && ok2 {
					d1, sok1 := stablePoolDisplay(n.PoolDisplay[idx1])
					d2, sok2 := stablePoolDisplay(n.PoolDisplay[idx2])
					if sok1 && sok2 {
						_, _ = fmt.Fprintf(h, "PP_LDP64:X%d,X%d:%s|%s\n", pair.Reg1, pair.Reg2, d1, d2)
						continue
					}
				}
			} else if pair.BaseReg == sdk.ARM64THR {
				f1, ok1 := n.THRFields[pair.ByteOffset]
				f2, ok2 := n.THRFields[pair.ByteOffset+8]
				if ok1 && ok2 && f1 != "" && f2 != "" {
					_, _ = fmt.Fprintf(h, "THR_LDP64:X%d,X%d:%s|%s\n", pair.Reg1, pair.Reg2, f1, f2)
					continue
				}
			}
		}

		if base, rt, byteOff, width, ok := arm64.FPLoadUnsignedOffset(raw); ok && base == sdk.ARM64PP && (width == 4 || width == 8) {
			if idx, ok := disasm.ARM64PoolIndex(byteOff); ok {
				if disp, ok := stablePoolDisplay(n.PoolDisplay[idx]); ok {
					_, _ = fmt.Fprintf(h, "PP_FPLD%d:V%d:%s\n", width, rt, disp)
					continue
				}
			}
		}

		writeRaw(raw)
	}

	if rem := len(fnCode) % 4; rem != 0 {
		_, _ = h.Write([]byte("TAIL:"))
		_, _ = h.Write(fnCode[len(fnCode)-rem:])
	}
}

func (n *SemanticNormalizer) hashX86(h interface{ Write([]byte) (int, error) }, fnCode []byte, fnVA uint64) {
	fnEnd := fnVA + uint64(len(fnCode))
	decoded := x86.Decode(fnCode, fnVA)
	for _, d := range decoded {
		off := int(d.VA - fnVA)
		if off < 0 || d.Len <= 0 || off+d.Len > len(fnCode) {
			continue
		}
		rawBytes := fnCode[off : off+d.Len]
		if d.Bad {
			_, _ = h.Write([]byte("BAD:"))
			_, _ = h.Write(rawBytes)
			continue
		}

		// Direct relative CALL / JMP.
		if d.Inst.Op == x86asm.CALL || d.Inst.Op == x86asm.JMP {
			if target, ok := x86.RelTarget(d.Inst, d.VA, d.Len); ok {
				if target >= fnVA && target < fnEnd {
					_, _ = fmt.Fprintf(h, "X86_%s:rel:%d\n", d.Inst.Op.String(), target-fnVA)
					continue
				}
				if sym, ok := n.Symbols[target]; ok && sym != "" {
					_, _ = fmt.Fprintf(h, "X86_%s:sym:%s\n", d.Inst.Op.String(), sym)
					continue
				}
			}
		}

		// Direct [PP+disp] or [THR+disp] memory operand (no index register).
		normalizedMem := false
		var parts [4]string
		nArgs := 0
		for _, arg := range d.Inst.Args {
			if arg == nil {
				break
			}
			if mem, ok := arg.(x86asm.Mem); ok && mem.Index == 0 {
				base := x86.CanonReg(mem.Base)
				if base == sdk.X86PP {
					if idx, ok := disasm.X64PoolIndex(mem.Disp); ok {
						if disp, ok := stablePoolDisplay(n.PoolDisplay[idx]); ok {
							parts[nArgs] = fmt.Sprintf("PP[%s]", disp)
							normalizedMem = true
							nArgs++
							continue
						}
					}
				} else if base == sdk.X86THR {
					if field, ok := n.THRFields[int(mem.Disp)]; ok && field != "" {
						parts[nArgs] = fmt.Sprintf("THR[%s]", field)
						normalizedMem = true
						nArgs++
						continue
					}
				}
			}
			parts[nArgs] = arg.String()
			nArgs++
		}
		if normalizedMem {
			_, _ = fmt.Fprintf(h, "X86_%s/%d:%s\n", d.Inst.Op.String(), d.Inst.MemBytes, strings.Join(parts[:nArgs], ","))
			continue
		}

		_, _ = h.Write([]byte("RAW:"))
		_, _ = h.Write(rawBytes)
	}
}

// computeFuncNormHash returns the normalized instruction hash for r when norm
// is non-nil and r's VA is valid.
func computeFuncNormHash(norm *SemanticNormalizer, im cluster.CodeImage, r cluster.CodeRange, fnCode []byte) string {
	if norm == nil || len(fnCode) == 0 {
		return ""
	}
	va, ok := im.FuncVA(r)
	if !ok {
		return ""
	}
	return norm.ComputeNormHash(fnCode, va)
}
