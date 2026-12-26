//go:build semoracle

package machine

/*
#cgo LDFLAGS: -lunicorn
#include <stdint.h>
#include <stdbool.h>
#include <unicorn/unicorn.h>
#include <unicorn/arm64.h>
#include <unicorn/x86.h>

extern void oracleCode(uintptr_t run, uint64_t address);
extern void oracleMemory(uintptr_t run, int write, uint64_t address, int size, uint64_t value);
extern int oracleUnmapped(uintptr_t run, int fetch, uint64_t address, int size);

static void onCode(uc_engine *uc, uint64_t address, uint32_t size, void *run) {
	oracleCode((uintptr_t)run, address);
}

static void onMemory(uc_engine *uc, uc_mem_type type, uint64_t address, int size, int64_t value, void *run) {
	oracleMemory((uintptr_t)run, type == UC_MEM_WRITE, address, size, (uint64_t)value);
}

static bool onUnmapped(uc_engine *uc, uc_mem_type type, uint64_t address, int size, int64_t value, void *run) {
	return oracleUnmapped((uintptr_t)run, type == UC_MEM_FETCH_UNMAPPED, address, size);
}

// uc_hook_add takes variable arguments, which cgo cannot pass. The range from 1 to
// 0 is every address.
static uc_err addHooks(uc_engine *uc, uintptr_t run) {
	uc_hook code, memory, unmapped;
	uc_err err = uc_hook_add(uc, &code, UC_HOOK_CODE, (void *)onCode, (void *)run, 1, 0);
	if (err == UC_ERR_OK)
		err = uc_hook_add(uc, &memory, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void *)onMemory, (void *)run, 1, 0);
	if (err == UC_ERR_OK)
		err = uc_hook_add(uc, &unmapped, UC_HOOK_MEM_UNMAPPED, (void *)onUnmapped, (void *)run, 1, 0);
	return err;
}
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"runtime/cgo"
	"unsafe"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/mem"
)

// observer is told what the engine is about to do.
type observer interface {
	// onCode is called in front of every instruction. The instruction is not
	// executed when onCode stops the engine.
	onCode(va uint64)
	// onMemory is called in front of every data access, whether or not the memory
	// is mapped.
	onMemory(write bool, addr uint64, size int, value uint64)
	// onUnmapped may map the memory and return true to go on.
	onUnmapped(fetch bool, addr uint64, size int) bool
}

// C code only ever holds the number of a cgo.Handle, never a Go pointer.

//export oracleCode
func oracleCode(run C.uintptr_t, va C.uint64_t) {
	cgo.Handle(run).Value().(observer).onCode(uint64(va))
}

//export oracleMemory
func oracleMemory(run C.uintptr_t, write C.int, addr C.uint64_t, size C.int, value C.uint64_t) {
	cgo.Handle(run).Value().(observer).onMemory(write != 0, uint64(addr), int(size), uint64(value))
}

//export oracleUnmapped
func oracleUnmapped(run C.uintptr_t, fetch C.int, addr C.uint64_t, size C.int) C.int {
	if cgo.Handle(run).Value().(observer).onUnmapped(fetch != 0, uint64(addr), int(size)) {
		return 1
	}
	return 0
}

// engine is one Unicorn CPU with registers by their number in the instruction set.
type engine struct {
	uc         *C.uc_engine
	run        cgo.Handle
	gprs, fprs []C.int
	cstack     C.int // the C stack pointer of ARM64, which has no number here
	flags      C.int
	unequal    uint64 // the flags without the one for equality, equal
	equal      uint64
	mapped     map[uint64]bool // pages
}

func ucError(op string, code C.uc_err) error {
	if code == C.UC_ERR_OK {
		return nil
	}
	return fmt.Errorf("unicorn %s: %s", op, C.GoString(C.uc_strerror(code)))
}

func newEngine(arch binfmt.Arch, o observer) (*engine, error) {
	e := &engine{mapped: map[uint64]bool{}}
	var cpu C.uc_arch = C.UC_ARCH_ARM64
	var mode C.uc_mode = C.UC_MODE_ARM
	if arch == binfmt.ArchX86_64 {
		cpu, mode = C.UC_ARCH_X86, C.UC_MODE_64
		e.gprs = []C.int{
			C.UC_X86_REG_RAX, C.UC_X86_REG_RCX, C.UC_X86_REG_RDX, C.UC_X86_REG_RBX,
			C.UC_X86_REG_RSP, C.UC_X86_REG_RBP, C.UC_X86_REG_RSI, C.UC_X86_REG_RDI,
			C.UC_X86_REG_R8, C.UC_X86_REG_R9, C.UC_X86_REG_R10, C.UC_X86_REG_R11,
			C.UC_X86_REG_R12, C.UC_X86_REG_R13, C.UC_X86_REG_R14, C.UC_X86_REG_R15,
		}
		for n := range C.int(16) {
			e.fprs = append(e.fprs, C.UC_X86_REG_XMM0+n)
		}
		e.flags, e.unequal, e.equal = C.UC_X86_REG_EFLAGS, 1<<1, 1<<6 // bit 1 is always set, ZF is bit 6
	} else {
		for n := range C.int(29) {
			e.gprs = append(e.gprs, C.UC_ARM64_REG_X0+n)
		}
		e.gprs = append(e.gprs, C.UC_ARM64_REG_X29, C.UC_ARM64_REG_X30)
		for n := range C.int(32) {
			e.fprs = append(e.fprs, C.UC_ARM64_REG_Q0+n)
		}
		e.flags, e.equal, e.cstack = C.UC_ARM64_REG_NZCV, 1<<30, C.UC_ARM64_REG_SP
	}
	if err := ucError("open", C.uc_open(cpu, mode, &e.uc)); err != nil {
		return nil, err
	}
	e.run = cgo.NewHandle(o)
	if err := ucError("hook", C.addHooks(e.uc, C.uintptr_t(e.run))); err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

func (e *engine) close() {
	C.uc_close(e.uc)
	e.run.Delete()
}

// start runs from va until an observer stops it. The end address that Unicorn wants
// is one that no code reaches.
func (e *engine) start(va uint64) error {
	return ucError("run", C.uc_emu_start(e.uc, C.uint64_t(va), C.uint64_t(returnAddress), 0, 0))
}

func (e *engine) stop() { C.uc_emu_stop(e.uc) }

func (e *engine) reg(n int) uint64             { return e.read(e.gprs[n]) }
func (e *engine) setReg(n int, v uint64) error { return e.write(e.gprs[n], v, 0) }

// fpReg is the low half of an FP register, setFPReg writes both.
func (e *engine) fpReg(n int) uint64                     { return e.read(e.fprs[n]) }
func (e *engine) setFPReg(n int, low, high uint64) error { return e.write(e.fprs[n], low, high) }

// setFlags leaves the flags as a comparison does that says equal or not equal.
func (e *engine) setFlags(equal bool) error {
	v := e.unequal
	if equal {
		v |= e.equal
	}
	return e.write(e.flags, v, 0)
}

// read is the low 64 bits of a register. Unicorn fills 16 bytes for an FP register.
// It fails only for a register that does not exist.
func (e *engine) read(id C.int) uint64 {
	var b [16]byte
	C.uc_reg_read(e.uc, id, unsafe.Pointer(&b[0]))
	return binary.LittleEndian.Uint64(b[:])
}

// write takes the upper half of a register from high if it has one.
func (e *engine) write(id C.int, low, high uint64) error {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:], low)
	binary.LittleEndian.PutUint64(b[8:], high)
	return ucError("write register", C.uc_reg_write(e.uc, id, unsafe.Pointer(&b[0])))
}

// mapPage maps the page at base with the given content.
func (e *engine) mapPage(base uint64, content []byte, executable bool) error {
	prot := C.uint32_t(C.UC_PROT_READ | C.UC_PROT_WRITE)
	if executable {
		prot = C.UC_PROT_ALL
	}
	if err := ucError("map", C.uc_mem_map(e.uc, C.uint64_t(base), mem.PageSize, prot)); err != nil {
		return fmt.Errorf("page %#x: %w", base, err)
	}
	e.mapped[base] = true
	return e.poke(base, content)
}

// poke writes b, which lies in one page, if that page is mapped.
func (e *engine) poke(addr uint64, b []byte) error {
	if !e.mapped[addr&^(mem.PageSize-1)] {
		return nil
	}
	return ucError("write memory", C.uc_mem_write(e.uc, C.uint64_t(addr), unsafe.Pointer(&b[0]), C.size_t(len(b))))
}
