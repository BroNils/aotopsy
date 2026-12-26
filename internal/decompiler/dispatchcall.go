package decompiler

import (
	"regexp"
	"strconv"
	"strings"

	"aotopsy/internal/sdk"
)

// A dispatch-table call is how Dart AOT does polymorphic instance dispatch, and
// it used to render as an unresolved indirect call -- the single largest
// remaining category of those. FlowGraphCompiler::EmitDispatchTableCall:
//
//	x86_64 (flow_graph_compiler_x64.cc)
//	  const Register table_reg = RAX;
//	  const intptr_t offset = (selector_offset - DispatchTable origin)
//	                          * compiler::target::kWordSize;
//	  __ LoadDispatchTable(table_reg);
//	  __ call(compiler::Address(table_reg, cid_reg, TIMES_8, offset));
//
//	ARM64 (flow_graph_compiler_arm64.cc)
//	  const intptr_t offset = selector_offset - DispatchTable origin;
//	  2.10/2.12: AddImmediate(cid_reg, cid_reg, offset); load via cid_reg
//	  2.13+:     AddImmediate(LR, cid_reg, offset); load via LR
//
// So the SELECTOR is in the instruction stream on both targets -- scaled into
// the call's displacement on x86_64, and into the immediate of the `add`/`sub`
// that computes LR on ARM64. What is NOT there is the receiver's class id, so
// the call has no single target: the slot is `selector_offset + cid`.
//
// The selector offset is recovered directly from the instruction stream on both
// targets and paired with `analysis.DispatchSelectorTable` (the SDK-verified
// inverse of `DispatchTableGenerator`) to recover corroborated selector names
// while failing closed on packed multi-selector offsets unless the receiver's
// concrete class is known.
var (
	// `[rax+8*rcx+0x200a8]`, `[rax+8*rcx-0x80]`, `[rax+8*rcx]` -- the x86_64
	// shape. The displacement is signed because the GDT register points at a
	// biased origin element; selectors below that origin use a negative offset.
	// The index register is caller-selected in Dart 2.10/2.12 and fixed by
	// DispatchTableNullErrorABI from 2.13 onward. Capture it so the exact SDK
	// predicate can reject a modern call using a legacy-only register shape.
	// The table register is RAX by construction (`const Register table_reg = RAX`).
	x64DispatchCallRe = regexp.MustCompile(`^\[rax\+8\*([a-z0-9]+)(?:([+-])0x([0-9a-f]+))?\]$`)
	// `add/sub Xindex, Xcid, #imm[, lsl #12]`, the instruction that computes
	// the ARM64 dispatch index (SDK @3.12.2 assembler_arm64.cc:878-882).
	// Xindex is LR from 2.13 onward, or the incoming cid_reg in 2.10/2.12.
	arm64IndexAddRe = regexp.MustCompile(`^(add|sub)\s+(x[0-9]+),\s*(x[0-9]+),\s*#(?:0x([0-9a-f]+)|(\d+))(?:,\s*lsl\s*#(\d+))?$`)
	// `mov Xindex, Xcid` when selector_offset == DispatchTable::kOriginElement
	// (imm == 0; SDK @3.12.2 assembler_arm64.cc:872-875).
	arm64IndexMovRe = regexp.MustCompile(`^mov\s+(x[0-9]+),\s*(x[0-9]+)$`)
	// Large selector offsets do not fit AddImmediate's immediate forms. The SDK
	// calls LoadImmediate(TMP2 (x17), imm) and then `add Xindex, Xcid, x17`
	// (SDK @3.12.2 assembler_arm64.cc:886-891). LoadImmediate (:711-794) emits
	// `orri x17, zr, #imm` for a bitmask immediate, else movz/movn + movk.
	// arm64asm prints MOVZ, MOVN and the bitmask MOV alias as
	// `mov x17, #0x<full 64-bit pattern>`, a MOVZ it cannot alias as
	// `movz x17, #0x0, lsl #16`, and an ORR whose value one MOVZ could also
	// build (0x1ff8) as `orr x17, xzr, #0x1ff8`.
	arm64Tmp2MovRe      = regexp.MustCompile(`^(?:mov|movz)\s+x17,\s*#(?:0x([0-9a-f]+)|(\d+))(?:,\s*lsl\s*#(\d+))?$`)
	arm64Tmp2OrrRe      = regexp.MustCompile(`^orr\s+x17,\s*xzr,\s*#(?:0x([0-9a-f]+)|(\d+))$`)
	arm64Tmp2MovkRe     = regexp.MustCompile(`^movk\s+x17,\s*#(?:0x([0-9a-f]+)|(\d+))(?:,\s*lsl\s*#(\d+))?$`)
	arm64IndexAddTmp2Re = regexp.MustCompile(`^add\s+(x[0-9]+),\s*(x[0-9]+),\s*x17$`)
	// `ldr x30, [x21,xN,lsl #3]` -- the dispatch-table load itself. x21 is
	// DISPATCH_TABLE_REG (constants_arm64.h), indexed by LR and scaled by the
	// word size. The loaded target always lands in LR before `blr x30`.
	arm64DispatchLoadRe = regexp.MustCompile(`^ldr\s+x30,\s*\[x21,\s*(x[0-9]+),\s*lsl\s*#3\]`)
)

// dispatchSelectorUnknown marks a call recognised as a dispatch-table call
// whose selector offset could not be read -- the `add`/`sub` that sets LR was
// not in the same block, or the offset was materialised some other way. The
// call is still worth naming as what it is.
const dispatchSelectorUnknown = -1

// annotateDispatchCalls marks every call that is a dispatch-table call and
// records its selector offset.
//
// It runs over the built blocks rather than inside the two lifters because the
// ARM64 form needs the instruction BEFORE the call, and one pass with the
// stream in hand is simpler than threading a predecessor through both.
func annotateDispatchCalls(fir *FuncIR) {
	isARM64 := fir.LinkReg != ""
	origin, ok := sdk.DispatchTableOriginElement(fir.DartVersion, isARM64)
	if !ok {
		return
	}

	for bi := range fir.Blocks {
		blk := &fir.Blocks[bi]
		hasIndirectCall := false
		for i := range blk.Instrs {
			ins := &blk.Instrs[i]
			if ins.Op == OpCall && !strings.HasPrefix(ins.Target, "0x") {
				hasIndirectCall = true
				break
			}
		}
		if !hasIndirectCall {
			continue
		}
		// lastIndexImm is the offset most recently written into the register used
		// as the dispatch-table index by an add/sub/mov, or none. Reset per block:
		// a value flowing in from a predecessor is not something this pass can claim to know.
		lastIndexImm, haveIndex := 0, false
		lastIndexReg := ""
		tmp2Val, haveTmp2 := int64(0), false
		dispatchLoadSeen := false
		for i := range blk.Instrs {
			ins := &blk.Instrs[i]
			if ins.Op != OpCall {
				if isARM64 {
					src := ins.Src
					if strings.HasPrefix(src, "ldr x30, [x21,") {
						if m := arm64DispatchLoadRe.FindStringSubmatch(src); m != nil {
							idxReg, regOK := arm64RegNumber(m[1])
							dispatchLoadSeen = regOK && sdk.IsARM64DispatchTableIndexReg(fir.DartVersion, idxReg) && (!haveIndex || m[1] == lastIndexReg)
							continue
						}
					} else if strings.HasPrefix(src, "add ") || strings.HasPrefix(src, "sub ") {
						if m := arm64IndexAddRe.FindStringSubmatch(src); m != nil {
							dstReg, dstOK := arm64RegNumber(m[2])
							srcReg, srcOK := arm64RegNumber(m[3])
							v, vOK := parseImmDec(m[4], m[5])
							if !dstOK || !srcOK || !vOK || !sdk.IsARM64DispatchTableIndexComputation(fir.DartVersion, dstReg, srcReg) {
								if m[2] == "x17" {
									haveTmp2 = false
								}
								if m[2] == "x30" {
									dispatchLoadSeen = false
								}
								if m[2] == "x30" || m[2] == lastIndexReg {
									haveIndex, lastIndexReg = false, ""
								}
								continue
							}
							if m[6] != "" {
								if sh, err := strconv.Atoi(m[6]); err == nil && sh > 0 && sh < 32 {
									v <<= sh
								}
							}
							if m[1] == "sub" {
								v = -v
							}
							if m[2] == "x17" {
								haveTmp2 = false
							}
							lastIndexImm, lastIndexReg, haveIndex, dispatchLoadSeen = v, m[2], true, false
							continue
						}
						if strings.HasSuffix(src, ", x17") {
							if m := arm64IndexAddTmp2Re.FindStringSubmatch(src); m != nil {
								dstReg, dstOK := arm64RegNumber(m[1])
								srcReg, srcOK := arm64RegNumber(m[2])
								if !haveTmp2 || !dstOK || !srcOK || !sdk.IsARM64DispatchTableIndexComputation(fir.DartVersion, dstReg, srcReg) {
									if m[1] == "x17" {
										haveTmp2 = false
									}
									if m[1] == "x30" {
										dispatchLoadSeen = false
									}
									if m[1] == "x30" || m[1] == lastIndexReg {
										haveIndex, lastIndexReg = false, ""
									}
									continue
								}
								if m[1] == "x17" {
									haveTmp2 = false
								}
								lastIndexImm, lastIndexReg, haveIndex, dispatchLoadSeen = int(tmp2Val), m[1], true, false
								continue
							}
						}
					} else if strings.HasPrefix(src, "mov x17,") || strings.HasPrefix(src, "movz x17,") || strings.HasPrefix(src, "orr x17,") {
						if v, ok := parseTmp2Load(src); ok {
							tmp2Val, haveTmp2 = v, true
							if lastIndexReg == "x17" {
								haveIndex, lastIndexReg = false, ""
							}
							continue
						}
					} else if strings.HasPrefix(src, "movk x17,") {
						if haveTmp2 {
							if m := arm64Tmp2MovkRe.FindStringSubmatch(src); m != nil {
								imm, immOK := parseImmDec(m[1], m[2])
								v := uint64(imm) & 0xffff
								shift := 0
								if m[3] != "" {
									shift, _ = strconv.Atoi(m[3])
								}
								if immOK && shift >= 0 && shift <= 48 && shift%16 == 0 {
									mask := ^(uint64(0xffff) << shift)
									tmp2Val = int64((uint64(tmp2Val) & mask) | (v << shift))
									continue
								}
							}
						}
					} else if strings.HasPrefix(src, "mov ") {
						if m := arm64IndexMovRe.FindStringSubmatch(src); m != nil {
							dstReg, dstOK := arm64RegNumber(m[1])
							srcReg, srcOK := arm64RegNumber(m[2])
							if dstOK && srcOK && sdk.IsARM64DispatchTableIndexComputation(fir.DartVersion, dstReg, srcReg) {
								if m[1] == "x17" {
									haveTmp2 = false
								}
								lastIndexImm, lastIndexReg, haveIndex, dispatchLoadSeen = 0, m[1], true, false
								continue
							}
						}
					}
					// Invalidate tracked constants/facts only on actual writes. Text
					// mentions of x17/x30 as sources must not destroy provenance.
					if definesReg(ins, "x17") {
						haveTmp2 = false
					}
					if definesReg(ins, "x30") {
						dispatchLoadSeen = false
						if lastIndexReg == "x30" {
							haveIndex = false
							lastIndexReg = ""
						}
					}
					if haveIndex && lastIndexReg != "" && definesReg(ins, lastIndexReg) {
						haveIndex = false
						lastIndexReg = ""
					}
				}
				continue
			}
			if isARM64 {
				if ins.Target == fir.LinkReg && dispatchLoadSeen {
					ins.IsDispatchCall = true
					if haveIndex && lastIndexImm+origin >= 0 {
						ins.DispatchSelector = lastIndexImm + origin
					} else {
						ins.DispatchSelector = dispatchSelectorUnknown
					}
				}
				haveIndex, haveTmp2, dispatchLoadSeen = false, false, false
				continue
			}
			if m := x64DispatchCallRe.FindStringSubmatch(ins.Target); m != nil {
				idxReg, regOK := x86RegNumber(m[1])
				if !regOK || !sdk.IsDispatchTableClassIDReg(fir.DartVersion, sdk.ArchX86, idxReg) {
					continue
				}
				disp := 0
				if m[3] != "" {
					if v, err := strconv.ParseInt(m[3], 16, 64); err == nil {
						disp = int(v)
						if m[2] == "-" {
							disp = -disp
						}
					}
				}
				// The x86_64 displacement is scaled by the word size; the
				// ARM64 one is not (its Address is Scaled by the assembler).
				// A genuine GDT displacement is word-aligned and cannot address
				// before selector zero, even though the regex accepts the full
				// signed addressing syntax.
				if disp%8 != 0 || disp/8+origin < 0 {
					continue
				}
				ins.IsDispatchCall = true
				ins.DispatchSelector = disp/8 + origin
			}
		}
	}
}

func definesReg(ins *Instr, reg string) bool {
	for _, defined := range ins.DefRegs {
		if defined == reg {
			return true
		}
	}
	return false
}

// parseTmp2Load returns the value a LoadImmediate(TMP2, imm) instruction
// (movz/movn/bitmask mov, or orr from xzr) leaves in x17.
func parseTmp2Load(src string) (int64, bool) {
	if m := arm64Tmp2OrrRe.FindStringSubmatch(src); m != nil {
		v, ok := parseImmDec(m[1], m[2])
		return int64(v), ok
	}
	m := arm64Tmp2MovRe.FindStringSubmatch(src)
	if m == nil {
		return 0, false
	}
	v, ok := parseImmDec(m[1], m[2])
	shift := 0
	if m[3] != "" {
		var err error
		if shift, err = strconv.Atoi(m[3]); err != nil || shift > 48 || shift%16 != 0 {
			return 0, false
		}
	}
	return int64(v) << shift, ok
}

// parseImmDec parses an immediate printed in hex or decimal. arm64asm prints a
// 64-bit wide-move or bitmask immediate as its full unsigned pattern
// (`mov x17, #0xfffffffffffff000` for MOVN), so hex is read as uint64 and
// reinterpreted as two's complement.
func parseImmDec(hex, dec string) (int, bool) {
	if hex != "" {
		v, err := strconv.ParseUint(hex, 16, 64)
		return int(int64(v)), err == nil
	}
	v, err := strconv.Atoi(dec)
	return v, err == nil
}

func arm64RegNumber(name string) (int, bool) {
	if !strings.HasPrefix(name, "x") {
		return 0, false
	}
	reg, err := strconv.Atoi(strings.TrimPrefix(name, "x"))
	return reg, err == nil && reg >= 0 && reg <= 30
}

func x86RegNumber(name string) (int, bool) {
	for reg := 0; reg < 16; reg++ {
		if sdk.X86RegName(reg) == name {
			return reg, true
		}
	}
	return 0, false
}
