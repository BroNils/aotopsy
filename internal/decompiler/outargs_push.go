package decompiler

import "aotopsy/internal/decompiler/ir"

// Push model (<= 2.19.0). Arguments are pushed with PushArgumentInstr and the
// caller drops them after the call (`Drop(argc)`), so the argument COUNT is the
// size of the drop that follows the call:
//
//	arm64  STR X0,[X15,#-8]! ... BLR X30; ADD X15,X15,#8*argc
//	x64    PUSH r ...        ... CALL;    POP RCX x argc   (argc <= 4)
//	                                      ADD RSP, 8*argc  (argc > 4)
//
// x64 Assembler::Drop pops up to four elements into a scratch register instead
// of adjusting RSP (assembler_x64.cc @2.10.0:1186-1195, @2.19.0:1273-1282): RCX
// at the call sites (flow_graph_compiler_x64.cc `__ Drop(..., RCX)`), TMP = R11
// otherwise (constants_x64.h, every supported version).
//
// The pushed values are the stack model's (stackmodel.go); the call takes the
// top argc of them.

// callDrop returns the bytes the caller releases right after the call at index
// i of instrs, given the stack model at the call. stub says the call enters a
// stub: registers are saved and restored around those (SaveLiveRegisters), so
// a pop back into the register that was pushed is a restore there. Around a
// Dart call nothing is saved that way -- every register is clobbered and live
// values go to frame slots -- so `push rcx; call f; pop rcx` passes rcx as the
// argument and drops it.
func callDrop(fir *FuncIR, instrs []Instr, i int, pushed []stackEntry, stub bool) int64 {
	if i+1 >= len(instrs) {
		return 0
	}
	if op := classifyStackOp(fir, instrs[i+1].Src); op.kind == stackDrop {
		return op.bytes
	}
	var drop int64
	for k := i + 1; k < len(instrs); k++ {
		op := classifyStackOp(fir, instrs[k].Src)
		if op.kind != stackPop || op.bytes != 8 || len(op.regs) != 1 {
			break
		}
		dst := canonReg(op.regs[0])
		if dst != "rcx" && dst != "r11" {
			break
		}
		depth := len(pushed) - 1 - int(drop/8)
		if depth < 0 || (stub && pushed[depth].reg == dst) {
			break
		}
		drop += 8
	}
	return drop
}

// takePushedArgs returns the arguments of the push-model call about to be
// emitted, in source order, and removes their push statements: the top
// drop/8 pushed values. They stay on the model's stack until the drop itself
// releases them.
func (e *emitter) takePushedArgs(calleeName string) ([]string, int) {
	drop := e.dropAfterCall
	if e.movesStackArgs() || drop == 0 || drop%8 != 0 || isStubLikeCallee(calleeName) {
		return nil, 0
	}
	n := int(drop / 8)
	pushed := e.state.Pushed
	if n > len(pushed) {
		return nil, 0
	}
	top := pushed[len(pushed)-n:]
	args := make([]string, n)
	for i, p := range top {
		if p.opaque || p.bytes != 8 {
			return nil, 0
		}
		args[i] = ir.Render(p.val)
	}
	recvCID := 0
	if len(top) > 0 && top[0].val != nil {
		recvCID = top[0].val.Type().ClassID
	}
	for i := len(top) - 1; i >= 0; i-- {
		if top[i].line != "" {
			e.dropEmittedLine(top[i].line)
			top[i].line = ""
		}
	}
	return args, recvCID
}

// dropRestoredPushes removes the `push(...)` statements whose values a pop has
// taken back (a register save/restore, stackmodel.go).
func (e *emitter) dropRestoredPushes() {
	for _, line := range e.state.Restored {
		e.dropEmittedLine(line)
	}
	e.state.Restored = nil
}
