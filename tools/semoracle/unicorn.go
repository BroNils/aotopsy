//go:build semoracle

package semoracle

/*
#cgo LDFLAGS: -lunicorn
#include <stdlib.h>
#include <unicorn/unicorn.h>
#include <unicorn/arm64.h>
#include <unicorn/x86.h>
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"unsafe"
)

// Arch selects the Unicorn CPU architecture for concrete emulation.
type Arch int

const (
	ArchARM64 Arch = iota
	ArchX64
)

const (
	defaultMaxSteps  = 1000
	retSentinelVA    = 0x000000001FFE0000
	stackPageVA      = 0x0000000020000000
	stackPageSize    = 0x10000 // 64 KiB
	stackInitSP      = stackPageVA + stackPageSize - 0x200
	heapPageVA       = 0x0000000130000000 // above 4 GiB so HEAP_BITS is non-zero (see Emulate)
	heapPageSize     = 0x10000            // 64 KiB
	poolPageVA       = 0x0000000040000000
	poolPageSize     = 0x10000 // 64 KiB
	thrPageVA        = 0x0000000050000000
	thrPageSize      = 0x10000 // 64 KiB
	sentinelPageSize = 0x1000
)

// HeapBaseVA is the aligned base address of the emulated Dart heap page.
const HeapBaseVA uint64 = heapPageVA

// NullSentinelVA is the tagged Dart Object::null() address seeded into ARM64
// NULL_REG (X22). Callers comparing against Dart `null` should pass this as
// EvalConfig.NullVal.
const NullSentinelVA uint64 = heapPageVA + 0x100 + 1

// RunConfig configures one concrete Unicorn execution of a compiled function.
type RunConfig struct {
	Arch        Arch
	Code        []byte
	BaseVA      uint64
	EntryOffset uint64
	// Regs initializes architectural registers (e.g. "x1", "x2", "rdi", "rsi").
	Regs map[string]uint64
	// HeapWrites writes concrete byte slices into the mapped heap region at
	// absolute addresses within [HeapBaseVA, HeapBaseVA+heapPageSize).
	HeapWrites map[uint64][]byte
	// StackArgs places 64-bit arguments on the Dart stack starting at [SP+0]
	// (ARM64) or [RSP+8] (x86_64, above return address).
	StackArgs []uint64
	// MaxSteps bounds executed instruction count (default 1000).
	MaxSteps uint64
}

// RunResult captures the concrete register outputs after function return.
type RunResult struct {
	ReturnVal uint64 // X0 (ARM64) or RAX (x86_64)
	ReturnFPU uint64 // D0 (ARM64) or low 64 bits of XMM0 (x86_64)
	EndPC     uint64
}

func arm64RegID(name string) (C.int, bool) {
	switch name {
	case "x0":
		return C.UC_ARM64_REG_X0, true
	case "x1":
		return C.UC_ARM64_REG_X1, true
	case "x2":
		return C.UC_ARM64_REG_X2, true
	case "x3":
		return C.UC_ARM64_REG_X3, true
	case "x4":
		return C.UC_ARM64_REG_X4, true
	case "x5":
		return C.UC_ARM64_REG_X5, true
	case "x6":
		return C.UC_ARM64_REG_X6, true
	case "x7":
		return C.UC_ARM64_REG_X7, true
	case "x15":
		return C.UC_ARM64_REG_X15, true
	case "x22":
		return C.UC_ARM64_REG_X22, true
	case "x26":
		return C.UC_ARM64_REG_X26, true
	case "x27":
		return C.UC_ARM64_REG_X27, true
	case "x28":
		return C.UC_ARM64_REG_X28, true
	case "x29":
		return C.UC_ARM64_REG_X29, true
	case "x30":
		return C.UC_ARM64_REG_X30, true
	case "sp":
		return C.UC_ARM64_REG_SP, true
	}
	return 0, false
}

func x64RegID(name string) (C.int, bool) {
	switch name {
	case "rax":
		return C.UC_X86_REG_RAX, true
	case "rbx":
		return C.UC_X86_REG_RBX, true
	case "rcx":
		return C.UC_X86_REG_RCX, true
	case "rdx":
		return C.UC_X86_REG_RDX, true
	case "rsi":
		return C.UC_X86_REG_RSI, true
	case "rdi":
		return C.UC_X86_REG_RDI, true
	case "rbp":
		return C.UC_X86_REG_RBP, true
	case "rsp":
		return C.UC_X86_REG_RSP, true
	case "r8":
		return C.UC_X86_REG_R8, true
	case "r9":
		return C.UC_X86_REG_R9, true
	case "r14":
		return C.UC_X86_REG_R14, true
	case "r15":
		return C.UC_X86_REG_R15, true
	}
	return 0, false
}

func ucErr(op string, code C.uc_err) error {
	if code == C.UC_ERR_OK {
		return nil
	}
	return fmt.Errorf("unicorn %s: %s (%d)", op, C.GoString(C.uc_strerror(code)), int(code))
}

func writeRegU64(uc *C.uc_engine, reg C.int, val uint64) error {
	v := C.uint64_t(val)
	return ucErr("reg_write", C.uc_reg_write(uc, reg, unsafe.Pointer(&v)))
}

func readRegU64(uc *C.uc_engine, reg C.int) (uint64, error) {
	var v C.uint64_t
	if err := ucErr("reg_read", C.uc_reg_read(uc, reg, unsafe.Pointer(&v))); err != nil {
		return 0, err
	}
	return uint64(v), nil
}

// readXMM0Low64 reads the 16-byte XMM0 register into a full 128-bit buffer and
// returns its low 64 bits (IEEE-754 double slot).
func readXMM0Low64(uc *C.uc_engine) (uint64, error) {
	var buf [16]byte
	if err := ucErr("reg_read_xmm0", C.uc_reg_read(uc, C.UC_X86_REG_XMM0, unsafe.Pointer(&buf[0]))); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(buf[:8]), nil
}

func writeMem(uc *C.uc_engine, addr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	// Copy to C heap to guarantee pointer validity across cgo boundary.
	cBuf := C.CBytes(data)
	defer C.free(cBuf)
	return ucErr("mem_write", C.uc_mem_write(uc, C.uint64_t(addr), cBuf, C.size_t(len(data))))
}

func rangesOverlap(aStart, aEnd, bStart, bEnd uint64) bool {
	return aStart < bEnd && bStart < aEnd
}

// Emulate executes cfg.Code under Unicorn 2.x from cfg.BaseVA+cfg.EntryOffset
// until the function returns to retSentinelVA (or hits cfg.MaxSteps).
func Emulate(cfg RunConfig) (RunResult, error) {
	if len(cfg.Code) == 0 {
		return RunResult{}, fmt.Errorf("emulate: empty code buffer")
	}
	if cfg.EntryOffset >= uint64(len(cfg.Code)) {
		return RunResult{}, fmt.Errorf("emulate: entry offset 0x%x out of code bounds (len=0x%x)", cfg.EntryOffset, len(cfg.Code))
	}
	codeLen := uint64(len(cfg.Code))
	if cfg.BaseVA > math.MaxUint64-codeLen-0xFFF {
		return RunResult{}, fmt.Errorf("emulate: code range [0x%x, +0x%x) overflows uint64", cfg.BaseVA, codeLen)
	}
	codeBase := cfg.BaseVA &^ 0xFFF
	codeEnd := (cfg.BaseVA + codeLen + 0xFFF) &^ 0xFFF

	maxSteps := cfg.MaxSteps
	if maxSteps == 0 {
		maxSteps = defaultMaxSteps
	}

	regions := []struct {
		name string
		addr uint64
		size uint64
	}{
		{"sentinel", retSentinelVA, sentinelPageSize},
		{"stack", stackPageVA, stackPageSize},
		{"heap", heapPageVA, heapPageSize},
		{"pool", poolPageVA, poolPageSize},
		{"thr", thrPageVA, thrPageSize},
	}
	for _, r := range regions {
		if rangesOverlap(codeBase, codeEnd, r.addr, r.addr+r.size) {
			return RunResult{}, fmt.Errorf("emulate: code region [0x%x..0x%x) overlaps %s region [0x%x..0x%x)",
				codeBase, codeEnd, r.name, r.addr, r.addr+r.size)
		}
	}

	// Validate and sort HeapWrites deterministically before mapping.
	heapAddrs := make([]uint64, 0, len(cfg.HeapWrites))
	for addr, data := range cfg.HeapWrites {
		dlen := uint64(len(data))
		if addr < heapPageVA || dlen > heapPageSize || addr-heapPageVA > heapPageSize-dlen {
			return RunResult{}, fmt.Errorf("emulate: heap write [0x%x, +0x%x) outside mapped heap [0x%x..0x%x)",
				addr, dlen, heapPageVA, heapPageVA+heapPageSize)
		}
		heapAddrs = append(heapAddrs, addr)
	}
	sort.Slice(heapAddrs, func(i, j int) bool { return heapAddrs[i] < heapAddrs[j] })

	var ucArch C.uc_arch
	var ucMode C.uc_mode
	switch cfg.Arch {
	case ArchARM64:
		ucArch = C.UC_ARCH_ARM64
		ucMode = C.UC_MODE_ARM
	case ArchX64:
		ucArch = C.UC_ARCH_X86
		ucMode = C.UC_MODE_64
	default:
		return RunResult{}, fmt.Errorf("emulate: unsupported arch %d", cfg.Arch)
	}

	var uc *C.uc_engine
	if err := ucErr("open", C.uc_open(ucArch, ucMode, &uc)); err != nil {
		return RunResult{}, err
	}
	defer C.uc_close(uc)

	if err := ucErr("map_code", C.uc_mem_map(uc, C.uint64_t(codeBase), C.size_t(codeEnd-codeBase), C.UC_PROT_ALL)); err != nil {
		return RunResult{}, err
	}
	if err := writeMem(uc, cfg.BaseVA, cfg.Code); err != nil {
		return RunResult{}, err
	}

	for _, r := range regions {
		if err := ucErr("map_"+r.name, C.uc_mem_map(uc, C.uint64_t(r.addr), C.size_t(r.size), C.UC_PROT_ALL)); err != nil {
			return RunResult{}, err
		}
	}

	for _, addr := range heapAddrs {
		if err := writeMem(uc, addr, cfg.HeapWrites[addr]); err != nil {
			return RunResult{}, fmt.Errorf("heap write @ 0x%x: %w", addr, err)
		}
	}

	// Seed Dart VM architectural registers so prologue stack-limit checks and
	// ARM64 compressed-pointer heap-base reconstruction behave as in Dart AOT.
	// HEAP_BITS mirrors Assembler::RestorePinnedRegisters (SDK @3.12.2
	// assembler_arm64.cc:1458-1467): write-barrier mask in the upper half
	// (0 here), heap_base >> 32 in the lower half, consumed by LoadCompressed
	// (:1147-1150). x86_64 reads the heap base from THR, whose offset is
	// version-specific; the THR page stays zeroed, so x86_64 decompression adds 0.
	switch cfg.Arch {
	case ArchARM64:
		defaults := map[C.int]uint64{
			C.UC_ARM64_REG_SP:  stackInitSP,
			C.UC_ARM64_REG_X15: stackInitSP, // SPREG (Dart stack pointer)
			C.UC_ARM64_REG_X29: stackInitSP, // FPREG
			C.UC_ARM64_REG_X30: retSentinelVA,
			C.UC_ARM64_REG_X26: thrPageVA,        // THR (zero-initialized -> stack_limit == 0)
			C.UC_ARM64_REG_X27: poolPageVA + 1,   // PP (tagged)
			C.UC_ARM64_REG_X28: heapPageVA >> 32, // HEAP_BITS low32 = heap_base >> 32
			C.UC_ARM64_REG_X22: NullSentinelVA,   // NULL_REG
		}
		for reg, val := range defaults {
			if err := writeRegU64(uc, reg, val); err != nil {
				return RunResult{}, err
			}
		}
		if len(cfg.StackArgs) > 0 {
			buf := make([]byte, 8*len(cfg.StackArgs))
			for i, a := range cfg.StackArgs {
				binary.LittleEndian.PutUint64(buf[i*8:], a)
			}
			if err := writeMem(uc, stackInitSP, buf); err != nil {
				return RunResult{}, err
			}
		}
		for name, val := range cfg.Regs {
			id, ok := arm64RegID(name)
			if !ok {
				return RunResult{}, fmt.Errorf("unknown ARM64 register %q", name)
			}
			if err := writeRegU64(uc, id, val); err != nil {
				return RunResult{}, err
			}
		}
	case ArchX64:
		defaults := map[C.int]uint64{
			C.UC_X86_REG_RSP: stackInitSP,
			C.UC_X86_REG_RBP: stackInitSP,
			C.UC_X86_REG_R14: thrPageVA,      // THR
			C.UC_X86_REG_R15: poolPageVA + 1, // PP (tagged)
		}
		for reg, val := range defaults {
			if err := writeRegU64(uc, reg, val); err != nil {
				return RunResult{}, err
			}
		}
		// Push return sentinel onto [RSP] and optional Dart stack args above it.
		stackBuf := make([]byte, 8*(1+len(cfg.StackArgs)))
		binary.LittleEndian.PutUint64(stackBuf[0:8], retSentinelVA)
		for i, a := range cfg.StackArgs {
			binary.LittleEndian.PutUint64(stackBuf[(i+1)*8:], a)
		}
		if err := writeMem(uc, stackInitSP, stackBuf); err != nil {
			return RunResult{}, err
		}
		for name, val := range cfg.Regs {
			id, ok := x64RegID(name)
			if !ok {
				return RunResult{}, fmt.Errorf("unknown x86_64 register %q", name)
			}
			if err := writeRegU64(uc, id, val); err != nil {
				return RunResult{}, err
			}
		}
	}

	entryVA := cfg.BaseVA + cfg.EntryOffset
	if err := ucErr("emu_start", C.uc_emu_start(uc, C.uint64_t(entryVA), C.uint64_t(retSentinelVA), 0, C.size_t(maxSteps))); err != nil {
		return RunResult{}, err
	}

	var retVal, retFPU, endPC uint64
	var err error
	switch cfg.Arch {
	case ArchARM64:
		retVal, err = readRegU64(uc, C.UC_ARM64_REG_X0)
		if err != nil {
			return RunResult{}, err
		}
		retFPU, err = readRegU64(uc, C.UC_ARM64_REG_D0)
		if err != nil {
			return RunResult{}, err
		}
		endPC, err = readRegU64(uc, C.UC_ARM64_REG_PC)
	case ArchX64:
		retVal, err = readRegU64(uc, C.UC_X86_REG_RAX)
		if err != nil {
			return RunResult{}, err
		}
		retFPU, err = readXMM0Low64(uc)
		if err != nil {
			return RunResult{}, err
		}
		endPC, err = readRegU64(uc, C.UC_X86_REG_RIP)
	}
	if err != nil {
		return RunResult{}, err
	}
	if endPC != retSentinelVA {
		return RunResult{ReturnVal: retVal, ReturnFPU: retFPU, EndPC: endPC}, fmt.Errorf("emulation stopped at 0x%x instead of return sentinel 0x%x (step cap=%d)", endPC, retSentinelVA, maxSteps)
	}
	return RunResult{ReturnVal: retVal, ReturnFPU: retFPU, EndPC: endPC}, nil
}
