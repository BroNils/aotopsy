package decompiler

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"aotopsy/internal/decompiler/ir"
	"aotopsy/internal/decompiler/stmt"
	"aotopsy/internal/sdk"
	"aotopsy/internal/strutil"
)

// Stats mirrors flutterdec's PseudocodeArtifact per-function counters --
// built-in telemetry on how "good" a given function's decompilation is.
type Stats struct {
	TotalCalls            int `json:"total_calls"`
	IndirectCalls         int `json:"indirect_calls"`
	SemanticDirectCalls   int `json:"semantic_direct_calls"`
	SemanticIndirectCalls int `json:"semantic_indirect_calls"`
	PlaceholderIfs        int `json:"placeholder_ifs"`
	UnresolvedCF          int `json:"unresolved_cf"`
	RawRegisterCalls      int `json:"raw_register_calls"`
	NonLastBranch         int `json:"non_last_branch"`
	TryBlocks             int `json:"try_blocks"`
	CatchHandlers         int `json:"catch_handlers"`
	// OrphanBlocks counts blocks emitted only because the entry walk
	// never reached them -- see emitOrphanBlocks.
	OrphanBlocks int `json:"orphan_blocks,omitempty"`
}

// Artifact is one function's emitted pseudocode plus its stats.
type Artifact struct {
	FunctionName  string       `json:"function_name"`
	Source        string       `json:"source"`
	Stats         Stats        `json:"stats"`
	VisitedBlocks map[int]bool `json:"visited_blocks,omitempty"`
	// EmittedEdges is the CFG edge set the emitter actually followed or
	// represented. It is internal verification evidence, not a serialized output
	// contract; VerifyCFG uses it to compare targets instead of merely comparing
	// the number of `if` tokens in the rendered text.
	EmittedEdges []CFGEdge `json:"-"`
	// VerifiedIR overrides the FuncIR checked by VerifyCFG when the emitted body
	// comes from an inlined pre-2.18 continuation closure rather than the outer
	// scaffolding wrapper.
	VerifiedIR *FuncIR `json:"-"`
	// Pre218Linearized marks artifacts whose pre-2.18 continuation return
	// plumbing (`return null;` / `return true;` / `return false;`) was rewritten
	// into `await` / `yield` / `yield*` / `throw`, so raw OpReturn counts no
	// longer equal emitted `return` statement counts.
	Pre218Linearized bool `json:"-"`
	// DuplicatedReturns counts intentional tiny tail-return duplications performed
	// by the CFG structurer to avoid `goto` jumps to shared return epilogues.
	DuplicatedReturns int `json:"-"`
}

type CFGEdge struct {
	From int
	To   int
}

const (
	maxDepth = 64
	// Single-visit emission: the post-dominator structurer emits every join
	// block once after its owning construct closes rather than combinatorially
	// re-inlining subtrees across reaching paths.
	maxVisitCount = 1
	maxHelpers    = 64
	// maxStepsPerEmitter caps total emitBlock invocations for one
	// emitter instance (the main function body, or one helper
	// sub-emitter) -- a hard backstop against runaway walks.
	// Configurable via --max-steps flag (0 = use default).
	defaultMaxStepsPerEmitter = 20000
)

func (e *emitter) maxSteps() int {
	if e != nil && e.fir != nil && e.fir.MaxSteps > 0 {
		return e.fir.MaxSteps
	}
	return defaultMaxStepsPerEmitter
}

type emitter struct {
	fir        *FuncIR
	symbols    SymbolLookup
	pool       PoolLookup
	lines      []string
	state      *LiftState
	active     map[int]bool
	visits     map[int]int
	omitted    []int
	omittedSet map[int]bool
	// omittedStates stores register state snapshots at extraction points,
	// so helper sub-emitters can receive live register aliases as parameters.
	omittedStates map[int]*LiftState
	// blockEntryState is the per-block register state computed by the pre-emission
	// reaching-definition fixpoint (computeEntryStates). seedFromFixpoint fills a
	// block's unknown live-ins from it. Supersedes the already-emitted-predecessor
	// forward join.
	blockEntryState []*LiftState
	// joinPhis maps a block id to the registers that need a join variable there
	// (computeJoinPhis, phi.go). Every edge into the block assigns them; the
	// block reads them.
	joinPhis map[int][]string
	// phiUsed records the join variables this emitter assigned or read, which
	// are the ones it declares at the top of the function it writes.
	phiUsed map[string]bool
	// phiParams are join variables that are parameters of this emitter's
	// function (a `_block_N(...)` helper entered at a join), not locals.
	phiParams map[string]bool
	// idioms maps a branching block to the compiler-generated path the walk
	// does not print (idiompath.go); idiomSkip is the union of their skipped
	// blocks.
	idioms    map[int]idiomPath
	idiomSkip map[int]bool
	// entryParams maps a parameter register to the parameter name it was
	// seeded with: a register still holding it at a call was never given
	// anything by this function (callArgs).
	entryParams map[string]string
	callIdx     int
	steps       int
	budgetHit   bool
	stats       Stats
	loopHeaders map[int]bool
	// lcfg and loopTree drive post-dominator stop-boundary and natural-loop structuring.
	lcfg              *logicalCFG
	loopTree          *LoopTree
	stopStack         []*stopFrame
	loopStack         []*activeLoop
	switchDepth       int
	duplicatedReturns int

	// blockTryRegion maps a block ID to its innermost try index (key into tryInfos).
	blockTryRegion map[int]int
	// tryInfos maps each try index to its handler metadata and OuterTryIndex.
	tryInfos map[int]*tryInfo
	// tryMarked records which blocks already carry a try marker, so the
	// repeated visits of the CFG walk do not repeat it.
	tryMarked map[int]bool
	// inlineMarked does the same for inlined-frame markers, keyed by VA.
	inlineMarked map[uint64]bool
	// curTryRegion is the try index currently open, stored as index+1 so the
	// zero value means "none". Prevents a try re-opening inside itself.
	curTryRegion int

	// tryOpened records try indices already structured with real try/catch, so the
	// many recursion paths into a try do not each emit their own.
	tryOpened map[int]bool
	// handlerBlocks records block IDs that were already emitted inside a
	// catch clause, so they are not repeated at their natural CFG position.
	handlerBlocks map[int]bool
	// tryExitStack tracks target blocks that leave each currently-open try
	// region so they are emitted after the try/catch closes (or forwarded to
	// an enclosing try) rather than swallowed inside a catch clause or orphaned.
	tryExitStack []*tryExitFrame
	// catchStopBlocks maps post-try exit blocks to their owning tryExitFrame
	// while emitting catch clauses, stopping catch arms at the post-try join.
	catchStopBlocks map[int]*tryExitFrame

	// emittedAnywhere records every block already written out by this
	// emitter OR by any helper sub-emitter, and is SHARED with them.
	emittedAnywhere map[int]bool
	// elidedSlowPaths holds the successor blocks of stack-overflow and
	// write-barrier checks that the emitter deliberately drops (runtime/GC
	// bookkeeping with no source meaning). They are unreached by design, so they
	// must not be reported as orphans. Shared with helper sub-emitters.
	elidedSlowPaths map[int]bool
	// emittedEdges is shared with helper sub-emitters, like emittedAnywhere.
	// Key packs source/target block ids into one uint64.
	emittedEdges map[uint64]bool
	currentBlock int
	// blockLineStart is the index in lines where the block being emitted begins;
	// outgoing-argument slot stores are only dropped from there on (outargs.go).
	blockLineStart int
	// dropAfterCall is the byte count released by the stack-pointer adjustment
	// that immediately follows the call being emitted (0 if none); it carries
	// the argument count of a <= 2.19.0 push-model call (outargs.go).
	dropAfterCall int64
	// callReturnsPair says the call being emitted returns an unboxed record
	// in ReturnReg and SecondReturnReg (pairreturn.go).
	callReturnsPair bool
	// callNoReturn says the call being emitted is followed by a trap (BRK /
	// int3): it does not return.
	callNoReturn bool
	// orphanBlocks records predecessorless/unreached blocks emitted after the
	// main structured walk. Their labels are semantic control-flow boundaries for
	// the compactor even when no goto references them; pruning those labels would
	// let dead-code elimination delete the orphan body after an earlier return.
	orphanBlocks map[int]bool

	// spillSeq numbers the `_tN` temporaries setReg materializes for
	// expressions too large to keep inlining. Shared with helper sub-emitters
	// for the same reason emittedAnywhere is: the names land in one source
	// file and must not collide.
	spillSeq *int
}

// drainSpills writes out any temporary declarations the last instruction
// produced. Called before the statement that reads them, so the declaration
// always precedes the use.
func (e *emitter) drainSpills(indent int) {
	for _, line := range e.state.TakeSpills() {
		e.emit(indent, "%s", line)
	}
}

// annotateInlineFrames marks a block whose code came from an inlined callee.
//
// Deduplicated per VA for the same reason as the try markers: the CFG walk
// re-emits blocks, and repeating an identical frame line adds nothing.
func (e *emitter) annotateInlineFrames(va uint64, indent int) {
	if len(e.fir.InlineFrames) == 0 {
		return
	}
	frames, ok := e.fir.InlineFrames[va]
	if !ok || len(frames) == 0 {
		return
	}
	if e.inlineMarked == nil {
		e.inlineMarked = make(map[uint64]bool)
	}
	if e.inlineMarked[va] {
		return
	}
	e.inlineMarked[va] = true
	e.emit(indent, "// [inlined: %s]", strings.Join(frames, " -> "))
}

// EmitPseudocode is the top-level entry point: lifts+walks fir's CFG into
// readable pseudocode text, matching flutterdec's emit_pseudocode /
// FuncEmitter::emit pipeline (signature -> recursive block walk ->
// helper-function materialization -> text-compaction pass -> naming
// pass).
//
// Fase 7 TASK 2: loop structure detection. Before emitting, identifies
// loop headers (blocks that are targets of back-edges) and wraps loop
// bodies in `while (true) { ... break; }` instead of bare `continue;`.
func preparseFuncIR(fir *FuncIR) {
	if fir == nil {
		return
	}
	for bi := range fir.Blocks {
		instrs := fir.Blocks[bi].Instrs
		for ii := range instrs {
			ins := &instrs[ii]
			if !ins.parsed && ins.Src != "" {
				mn, ops := splitOperands(ins.Src)
				ins.parsedMnemonic = normalizeMnemonic(mn)
				ins.parsedOps = ops
				ins.parsed = true
			}
			if !ins.regUsageCached && ins.Op == OpOther {
				reads, writes := inspectInstrRegUsage(*ins, fir.ReturnReg)
				ins.cachedReads = reads[:len(reads):len(reads)]
				ins.cachedWrites = writes[:len(writes):len(writes)]
				ins.regUsageCached = true
			}
		}
	}
}

func paramIsNonNullDouble(fir *FuncIR, idx int, typeName string) bool {
	if typeName != "double" {
		return false
	}
	if fir != nil && fir.ParamIsDouble != nil {
		return idx >= 0 && idx < len(fir.ParamIsDouble) && fir.ParamIsDouble[idx]
	}
	return true
}

func EmitPseudocode(fir *FuncIR, symbols SymbolLookup, pool PoolLookup) Artifact {
	// x64 suspend wiring and tail duplication below each reassign fir to a
	// copy; state that belongs to the caller's FuncIR must not follow them.
	callerFir := fir
	fir = wireX64SuspendResumeEdges(fir, symbols)
	fir.ComputePreds()         // A3: compute predecessors for if/else inlining
	annotateDispatchCalls(fir) // mark DispatchTable calls and recover their selector
	preparseFuncIR(fir)
	e := &emitter{
		fir:        fir,
		symbols:    symbols,
		pool:       pool,
		state:      newLiftState(fir.NullReg),
		active:     make(map[int]bool),
		visits:     make(map[int]int),
		omittedSet: make(map[int]bool),
		phiUsed:    make(map[string]bool),

		emittedAnywhere: make(map[int]bool),
		elidedSlowPaths: make(map[int]bool),
		emittedEdges:    make(map[uint64]bool),
		currentBlock:    -1,
		spillSeq:        new(int),
	}
	// One sequence per function, shared with every clone and helper
	// sub-emitter, so two spilled temporaries can never take the same name.
	e.state.AttachSpillSink(e.spillSeq)
	// The pool is reachable from the lift layer too: instructions that name
	// a pool slot without loading it (x86_64 compare-against-memory) resolve
	// through operandExpr, not emitLoadPool. See poolOperandExpr.
	e.state.Pool = pool

	// Seed the receiver register with the receiver's class so field-load chains
	// starting from `this` are typed (this.a -> a's type -> a.b resolves). The
	// clear-before-write invariant drops it as soon as the register is reused,
	// so it never goes stale.
	if fir.ReceiverClassID > 0 && len(fir.ArgRegs) > 0 {
		e.state.setRegClass(fir.ArgRegs[0], fir.ReceiverClassID)
	}

	// Fase 7 TASK 2: identify loop headers (blocks targeted by back-edges).
	e.loopHeaders = identifyLoopHeaders(fir, dominators(fir))
	if len(fir.InlineFrames) > 0 {
		e.inlineMarked = make(map[uint64]bool, len(fir.InlineFrames))
	}
	// fir.StackMaps is deliberately NOT consumed here. The emitter has no
	// sound use for it: naming the object slots is a no-op because localName
	// is deterministic and lift.go already assigns the same name on demand,
	// and the only non-trivial use anyone attempted -- killing "dead"
	// registers -- misread the bitmap three different ways. The stack maps
	// are emitted as data instead, in stack_maps.jsonl.

	// fir.ArgRegIndices (when resolved) is the real declared arity, found by
	// aggregating cross-function call-site evidence -- NOT a positional
	// arg0..argN-1 run necessarily starting at ArgRegs[0].
	// When cross-site evidence is empty, we deduce arity from intraprocedural
	// liveness (LiveInArgIndices) rather than blindly declaring 8 fake arguments (D2).
	argRegIdx := fir.ArgRegIndices
	if len(argRegIdx) == 0 {
		argRegIdx = LiveInArgIndices(fir)
	}
	var fpuArgIdx []int
	if !fir.IsStub && len(fir.FpuArgRegs) > 0 {
		fpuArgIdx = LiveInFpuArgIndices(fir)
	}
	// SDK @3.12.2 runtime/vm/compiler/backend/dart_calling_conventions.cc:49-132:
	// ComputeCallingConvention allocates kUnboxedDouble (non-nullable double)
	// params from fpu_allocator and kTagged/kUnboxedInt64 params from cpu_allocator
	// in declared parameter order 0..argc-1. Account for ParamTypesDroppedImplicit
	// (when slot 0 is the implicit receiver `this` passed in CPU argRegIdx[0]).
	interleaveFpu := false
	interleaveHasImplicitRecv := false
	if len(fpuArgIdx) > 0 && len(fir.CallArgRegs) > 0 && (len(fir.ArgRegIndices) > 0 || len(argRegIdx) == 0) {
		wantTypes := len(argRegIdx) + len(fpuArgIdx)
		if fir.ParamTypesDroppedImplicit {
			wantTypes--
		}
		if wantTypes > 0 && len(fir.ParamTypeNames) == wantTypes && (!fir.ParamTypesDroppedImplicit || len(argRegIdx) > 0) {
			doubleCount := 0
			for i, tn := range fir.ParamTypeNames {
				if paramIsNonNullDouble(fir, i, tn) {
					doubleCount++
				}
			}
			if doubleCount == len(fpuArgIdx) {
				interleaveFpu = true
				interleaveHasImplicitRecv = fir.ParamTypesDroppedImplicit
			}
		}
	}

	// Real per-parameter type names are only trusted when their count EXACTLY
	// matches arity that was CONFIDENTLY resolved from cross-call-site evidence
	// (fir.ArgRegIndices) -- NOT the intraprocedural-liveness heuristic
	// (LiveInArgIndices) that fills argRegIdx when cross-site evidence is
	// empty. Trusting types on a heuristic arity (audit C1) leaks confident-wrong
	// parameter types; the liveness count is good enough to stop declaring 8 fake
	// args, but not to vouch for per-parameter TYPES. Gate stays on ArgRegIndices.
	trustParamTypes := interleaveFpu || (len(fir.ArgRegIndices) > 0 && len(fir.ParamTypeNames) == len(argRegIdx))

	totalRegParams := len(argRegIdx)
	if interleaveFpu {
		totalRegParams = len(argRegIdx) + len(fpuArgIdx)
	}
	argList := make([]string, totalRegParams)
	// effectiveParamTypes holds exactly the types the signature displays:
	// "" wherever the emitter fell back to dynamic. Downstream passes
	// (type annotation, arg renaming) MUST use this rather than the raw
	// ParamTypeNames, or they would leak types through the trust gate that
	// the signature itself refused to show.
	effectiveParamTypes := make([]string, totalRegParams)
	// Item 11: NamedParamNames — use recovered named parameter names
	// instead of generic "argN" when available and count matches.
	//
	// The slice is aligned to argument position (positional slots are ""),
	// so indexing it by i is correct; the length check is what rejects it
	// when the FunctionType's parameter count disagrees with the arity
	// observed at call sites, which would make the alignment meaningless.
	trustNamedParams := len(fir.NamedParamNames) > 0 && len(fir.NamedParamNames) == totalRegParams
	if interleaveFpu {
		cpuPos, fpuPos := 0, 0
		if e.entryParams == nil {
			e.entryParams = map[string]string{}
		}
		for i := 0; i < totalRegParams; i++ {
			paramName := fmt.Sprintf("arg%d", i)
			if trustNamedParams && fir.NamedParamNames[i] != "" && fir.NamedParamNames[i] != "?" {
				paramName = fir.NamedParamNames[i]
			}
			// Slot 0 is implicit receiver (`this`) when ParamTypesDroppedImplicit is true.
			if interleaveHasImplicitRecv && i == 0 {
				argList[0] = fmt.Sprintf("dynamic %s", paramName)
				ri := argRegIdx[cpuPos]
				cpuPos++
				if ri >= 0 && ri < len(fir.ArgRegs) {
					var vt ir.ValType
					if cid := e.state.regClassAt(fir.ArgRegs[ri]); cid > 0 {
						vt.ClassID = cid
						vt.Repr = ir.ReprTaggedPtr
					}
					e.state.setRegFull(fir.ArgRegs[ri], ir.ParamVar(paramName, vt))
					e.entryParams[canonReg(fir.ArgRegs[ri])] = paramName
				}
				continue
			}
			ptIdx := i
			if interleaveHasImplicitRecv {
				ptIdx = i - 1
			}
			tn := fir.ParamTypeNames[ptIdx]
			typeName := "dynamic"
			if tn != "" && tn != "?" {
				typeName = tn
				effectiveParamTypes[i] = typeName
			}
			argList[i] = fmt.Sprintf("%s %s", typeName, paramName)
			if paramIsNonNullDouble(fir, ptIdx, tn) {
				fi := fpuArgIdx[fpuPos]
				fpuPos++
				if fi >= 0 && fi < len(fir.FpuArgRegs) {
					reg := fir.FpuArgRegs[fi]
					e.state.setRegFull(reg, ir.ParamVar(paramName, ir.ValType{Repr: ir.ReprDouble, NonNull: true}))
					e.entryParams[canonReg(reg)] = paramName
				}
				continue
			}
			ri := argRegIdx[cpuPos]
			cpuPos++
			if ri >= 0 && ri < len(fir.ArgRegs) {
				var vt ir.ValType
				if cid := e.state.regClassAt(fir.ArgRegs[ri]); cid > 0 {
					vt.ClassID = cid
					vt.Repr = ir.ReprTaggedPtr
				} else if effectiveParamTypes[i] != "" && fir.ClassNameToID != nil {
					baseType := effectiveParamTypes[i]
					if lt := strings.IndexByte(baseType, '<'); lt >= 0 {
						baseType = baseType[:lt]
					}
					baseType = strings.TrimSuffix(baseType, "?")
					if cid := fir.ClassNameToID[baseType]; cid > 0 && !fir.ClassIsImplemented[cid] {
						vt.ClassID = cid
						vt.Repr = ir.ReprTaggedPtr
					}
				}
				if paramIsNonNullBool(fir, ptIdx, effectiveParamTypes[i]) {
					vt.IsBool = true
					vt.Repr = ir.ReprBool
					vt.NonNull = true
				}
				e.state.setRegFull(fir.ArgRegs[ri], ir.ParamVar(paramName, vt))
				e.entryParams[canonReg(fir.ArgRegs[ri])] = paramName
			}
		}
	} else {
		for i, ri := range argRegIdx {
			typeName := "dynamic"
			if trustParamTypes && fir.ParamTypeNames[i] != "" && fir.ParamTypeNames[i] != "?" {
				typeName = fir.ParamTypeNames[i]
				effectiveParamTypes[i] = typeName
			}
			// Item 11: Use named parameter name when available.
			paramName := fmt.Sprintf("arg%d", i)
			if trustNamedParams && fir.NamedParamNames[i] != "" && fir.NamedParamNames[i] != "?" {
				paramName = fir.NamedParamNames[i]
			}
			argList[i] = fmt.Sprintf("%s %s", typeName, paramName)
			if ri >= 0 && ri < len(fir.ArgRegs) {
				var vt ir.ValType
				if cid := e.state.regClassAt(fir.ArgRegs[ri]); cid > 0 {
					vt.ClassID = cid
					vt.Repr = ir.ReprTaggedPtr
				} else if effectiveParamTypes[i] != "" && fir.ClassNameToID != nil {
					baseType := effectiveParamTypes[i]
					if lt := strings.IndexByte(baseType, '<'); lt >= 0 {
						baseType = baseType[:lt]
					}
					baseType = strings.TrimSuffix(baseType, "?")
					if cid := fir.ClassNameToID[baseType]; cid > 0 && !fir.ClassIsImplemented[cid] {
						vt.ClassID = cid
						vt.Repr = ir.ReprTaggedPtr
					}
				}
				if paramIsNonNullBool(fir, i, effectiveParamTypes[i]) {
					vt.IsBool = true
					vt.Repr = ir.ReprBool
					vt.NonNull = true
				}
				e.state.setRegFull(fir.ArgRegs[ri], ir.ParamVar(paramName, vt))
				if e.entryParams == nil {
					e.entryParams = map[string]string{}
				}
				e.entryParams[canonReg(fir.ArgRegs[ri])] = paramName
			}
		}
	}
	prevStackBase, prevStackSlots := fir.stackParamBase, fir.stackParamSlots
	prevBoolStackSlots := fir.boolStackSlots
	prevRecvSlot, prevHasRecvSlot := fir.receiverStackSlot, fir.hasReceiverStackSlot
	prevCloSlot, prevHasCloSlot := fir.closureParamSlot, fir.hasClosureParamSlot
	defer func() {
		callerFir.stackParamBase, callerFir.stackParamSlots = prevStackBase, prevStackSlots
		callerFir.boolStackSlots = prevBoolStackSlots
		callerFir.receiverStackSlot, callerFir.hasReceiverStackSlot = prevRecvSlot, prevHasRecvSlot
		callerFir.closureParamSlot, callerFir.hasClosureParamSlot = prevCloSlot, prevHasCloSlot
		// The suspend modifier a stub call proved during the walk is a fact
		// about the function, read back by callers (export_dart's MethodDecl);
		// fir is the copy the walk marked by the time this runs.
		callerFir.IsAsync, callerFir.IsAsyncStar, callerFir.IsSyncStar = fir.IsAsync, fir.IsAsyncStar, fir.IsSyncStar
	}()
	if spBase, spSlots, spParams, recvSlot, hasRecv := resolveStackParams(fir, totalRegParams); len(spParams) > 0 {
		fir.stackParamBase = spBase
		fir.stackParamSlots = spSlots
		fir.boolStackSlots = nil
		fir.receiverStackSlot = recvSlot
		fir.hasReceiverStackSlot = hasRecv
		fir.closureParamSlot = 0
		fir.hasClosureParamSlot = false
		if (fir.IsClosure || fir.IsTearOff) && len(argRegIdx) == 0 &&
			fir.KnownFixedParams > 0 && len(spParams) == fir.KnownFixedParams {
			cloKind := ir.VMObjSelfClosure
			if fir.IsTearOff {
				cloKind = ir.VMObjTearOff
			}
			if spBase == fir.FrameReg {
				e.state.setRegFull(localName(spParams[0].Off), ir.ParamVar(spParams[0].Name, ir.ValType{Repr: ir.ReprTaggedPtr, VMKind: cloKind, NonNull: true}))
			} else {
				fir.closureParamSlot = spParams[0].Off
				fir.hasClosureParamSlot = true
			}
		}
		for _, sp := range spParams {
			tName := "dynamic"
			if sp.TypeName != "" {
				tName = sp.TypeName
			}
			if sp.IsBool {
				if spBase == fir.FrameReg {
					slotKey := localName(sp.Off)
					if cur := e.state.Regs[slotKey]; cur != nil {
						e.state.setBoolReg(slotKey)
					} else {
						e.state.setRegFull(slotKey, ir.ParamVar(sp.Name, ir.ValType{Repr: ir.ReprBool, IsBool: true, NonNull: true}))
					}
				} else {
					if fir.boolStackSlots == nil {
						fir.boolStackSlots = make(map[int64]bool)
					}
					fir.boolStackSlots[sp.Off] = true
				}
			}
			argList = append(argList, fmt.Sprintf("%s %s", tName, sp.Name))
			effectiveParamTypes = append(effectiveParamTypes, sp.TypeName)
		}
	}
	if !interleaveFpu && len(fpuArgIdx) > 0 {
		for _, fi := range fpuArgIdx {
			if fi < 0 || fi >= len(fir.FpuArgRegs) {
				continue
			}
			reg := fir.FpuArgRegs[fi]
			fpuName := fmt.Sprintf("farg%d", fi)
			argList = append(argList, fmt.Sprintf("double %s", fpuName))
			effectiveParamTypes = append(effectiveParamTypes, "double")
			e.state.setRegFull(reg, ir.ParamVar(fpuName, ir.ValType{Repr: ir.ReprDouble, NonNull: true}))
			if e.entryParams == nil {
				e.entryParams = map[string]string{}
			}
			e.entryParams[canonReg(reg)] = fpuName
		}
	}
	e.state.LastReturnIsFpu = false
	seedTypeTestABI(fir, e.state)

	e.idioms = e.idiomPaths()
	e.idiomSkip = idiomSkipSet(e.idioms)
	e.buildBlockTryIndex()
	if e.blockTryRegion != nil {
		e.tryMarked = make(map[int]bool, len(e.blockTryRegion))
	}
	if len(e.tryInfos) > 0 {
		e.tryOpened = make(map[int]bool, len(e.tryInfos))
		e.handlerBlocks = make(map[int]bool)
	}
	var handlerRoots []int
	var handlerEntrySet map[int]bool
	for _, ti := range e.tryInfos {
		if ti != nil && ti.HandlerBlockID >= 0 {
			handlerRoots = append(handlerRoots, ti.HandlerBlockID)
			if handlerEntrySet == nil {
				handlerEntrySet = make(map[int]bool)
			}
			handlerEntrySet[ti.HandlerBlockID] = true
		}
	}
	e.lcfg = buildLogicalCFG(fir, e.idioms, e.isRuntimeSlowPathBlock, e.isNoReturnBlock, handlerRoots)
	e.loopTree = buildLoopTree(e.lcfg, e.blockTryIndex, handlerEntrySet)
	tailDuplicated := e.duplicateShortTailBlocks(handlerRoots, handlerEntrySet)
	if tailDuplicated {
		fir = e.fir
	}
	e.joinPhis = computeJoinPhis(fir, e.isRuntimeSlowPathBlock, e.isNoReturnBlock, e.idiomSkip)
	entryStates, fixpointConverged := runFixpoint(fir, e.symbols, pool, e.state.Regs, e.joinPhis, e.idioms, e.isNoReturnBlock)
	if fixpointConverged {
		e.blockEntryState = entryStates
	}
	// Pre-scan direct suspendable-function stub calls before emitting the
	// signature. The shared SDK classifier distinguishes async, async*, and
	// sync*; the block walk repeats the same classification for indirect THR
	// calls discovered later.
	//
	// Direct calls can therefore select the right modifier up front; indirect
	// calls still use the post-walk signature patch below.
	if e.symbols != nil {
		for bi := range fir.Blocks {
			for _, ins := range fir.Blocks[bi].Instrs {
				if ins.Op != OpCall {
					continue
				}
				if va, ok := parseHexVA(ins.Target); ok {
					if name, ok2 := e.symbols(va); ok2 && name != "" {
						markSuspendableStubRole(fir, sdk.ClassifyStubRole(fir.DartVersion, name))
					}
				}
			}
		}
	}

	// Signature, with the function's declared generic type parameters when
	// recovered: `dynamic foo<T>(...)`. These are type PARAMETERS from
	// FunctionType.type_parameters, not type arguments -- see
	// FuncIR.TypeParamNames.
	sig := strutil.SanitizeDartIdent(fir.Name)
	if len(fir.TypeParamNames) > 0 {
		sig += "<" + strings.Join(fir.TypeParamNames, ", ") + ">"
	}
	// For a closure, name the function it was declared inside. Without this an
	// anonymous closure is indistinguishable from every other one in its class.
	if fir.EnclosingFunction != "" {
		e.lines = append(e.lines, fmt.Sprintf("// closure declared in: %s", fir.EnclosingFunction))
	}
	// Deduplicated code owners (F-036): surface other functions sharing this
	// exact instructions payload right above the signature.
	if len(fir.AlsoNames) > 0 {
		const maxDisplayAlso = 12
		if len(fir.AlsoNames) <= maxDisplayAlso {
			e.lines = append(e.lines, "// also: "+strings.Join(fir.AlsoNames, ", "))
		} else {
			e.lines = append(e.lines, fmt.Sprintf("// also: %s (+%d more)",
				strings.Join(fir.AlsoNames[:maxDisplayAlso], ", "), len(fir.AlsoNames)-maxDisplayAlso))
		}
	}
	// Most specific modifier wins. async* intentionally also sets IsAsync for
	// shared state-machine handling, while sync* remains a distinct non-async
	// generator kind.
	modifier := ""
	if fir.IsAsyncStar {
		modifier = "async*"
	} else if fir.IsSyncStar {
		modifier = "sync*"
	} else if fir.IsAsync {
		modifier = "async"
	}
	sigLineIdx := len(e.lines) // P7: record signature line index for post-walk patching
	// A declared return type is emitted only when enrichment recovered an exact
	// serialized AbstractType. Function names do not constrain return types in
	// Dart (an application is free to declare `int clear()` or `String isReady()`),
	// so unresolved metadata must stay dynamic rather than being guessed from a
	// familiar SDK method spelling.
	returnType := "dynamic"
	if fir.ReturnType != "" && fir.ReturnType != "?" {
		returnType = fir.ReturnType
	}
	baseSignature := fmt.Sprintf("%s %s(%s)", returnType, sig, strings.Join(argList, ", "))
	modifierSuffix := ""
	if modifier != "" {
		modifierSuffix = " " + modifier
	}
	e.lines = append(e.lines, baseSignature+modifierSuffix+" {")
	if !fixpointConverged {
		e.lines = append(e.lines, "  // reaching-definition fixpoint did not converge; SSA enrichment disabled")
		e.stats.UnresolvedCF++
	}
	if fir.ThreadReg != "" {
		e.state.setRegFull(fir.ThreadReg, ir.PinnedVar(sdk.SymTHR, ir.ValType{VMKind: ir.VMObjThread}))
	}
	if fir.PoolReg != "" {
		e.state.setRegFull(fir.PoolReg, ir.PinnedVar(sdk.SymPP, ir.ValType{}))
	}
	if fir.StackReg != "" {
		e.state.setRegFull(fir.StackReg, ir.PinnedVar(sdk.SymSP, ir.ValType{}))
	}
	if fir.HeapBitsReg != "" {
		e.state.setRegFull(fir.HeapBitsReg, ir.PinnedVar(sdk.SymHeapBits, ir.ValType{}))
	}
	if fir.HeapBaseReg != "" {
		e.state.setRegFull(fir.HeapBaseReg, ir.PinnedVar(sdk.SymHeapBase, ir.ValType{}))
	}
	if fir.BarrierMaskReg != "" {
		e.state.setRegFull(fir.BarrierMaskReg, ir.PinnedVar(sdk.SymBarrierMask, ir.ValType{}))
	}

	// Async/async* is a source-level modifier recovered from suspendable runtime
	// calls/metadata. Do not claim a numeric state-index dispatcher here:
	// SuspendState stores a resume PC in supported AOT releases (2.18+), and
	// ordinary application comparisons inside an async function are still just
	// ordinary branches. Await sites are annotated only where the call lowering
	// itself proves them.
	if fir.IsAsync {
		e.lines = append(e.lines, "  // await points are marked with `await` below")
	}

	// Exception handlers are reported as a comment block, NOT as synthesised
	// try/catch syntax.
	//
	// The previous version wrapped the whole body in `try { ... } catch (e, st)
	// { <comments>; rethrow; }`. That output was actively wrong in four ways,
	// all reproduced against real binaries:
	//
	//  1. The handler's own basic blocks stay in the CFG and were emitted
	//     INSIDE the try body, so recovered handler code was presented as
	//     normal fall-through control flow. On dart:async's
	//     _RootZone.runUnaryGuarded the call that the source has in its catch
	//     clause (handleUncaughtError) appeared inside the try.
	//  2. `rethrow;` was invented. No handler in the sample corpus rethrows;
	//     the real bodies return values (e.g. `return -1;`).
	//  3. `catch (e, st)` was hardcoded regardless of needs_stacktrace, so a
	//     source-level `catch (e)` was rendered with a stack-trace binding it
	//     does not have.
	//  4. It fired on is_generated handlers too -- compiler-synthesised async
	//     machinery -- putting a try/catch on functions whose source has none.
	//
	// Recovering real try regions needs the handler PC ranges to re-partition
	// the CFG, which this emitter does not do. Until it does, reporting the
	// recovered facts is honest and the syntax was not.
	if len(fir.ExceptionHandlers) > 0 {
		e.stats.TryBlocks += len(fir.TryRegions)
		e.stats.CatchHandlers = len(fir.ExceptionHandlers)

		if len(fir.TryRegions) > 0 {
			// Real PC extents recovered from PcDescriptors' try_index.
			e.lines = append(e.lines, fmt.Sprintf("  // %d try region(s) recovered from PcDescriptors + ExceptionHandlers:",
				len(fir.TryRegions)))
			for _, r := range fir.TryRegions {
				line := fmt.Sprintf("  //   try #%d: PCs in [0x%x, 0x%x) -> %s at 0x%x",
					r.TryIndex, r.StartVA, r.EndVA, r.CatchClause(), r.HandlerVA)
				if r.Handler.HasCatchAll {
					line += " catch_all"
				}
				if r.Handler.OuterTryIndex >= 0 {
					line += fmt.Sprintf(" outer_try=%d", r.Handler.OuterTryIndex)
				}
				if r.Handler.IsGenerated {
					// async/await lowering, not a `try` the programmer wrote.
					line += " compiler_generated"
				}
				if e.symbols != nil {
					if name, ok := e.symbols(r.HandlerVA); ok && name != "" {
						line += " (" + name + ")"
					}
				}
				e.lines = append(e.lines, line)
			}
			// Two ways these ranges under-report, both from descriptor
			// density; see TryRegionEntry's doc. Stated inline so nobody reads
			// the range as the exact source-level try body.
			e.lines = append(e.lines, "  // NOTE ranges are block-aligned LOWER BOUNDS. PcDescriptors only mark call")
			e.lines = append(e.lines, "  // sites, so a raw range can be one instruction; it is widened to whole basic")
			e.lines = append(e.lines, "  // blocks (sound: a block has one entry). A try may therefore cover less than")
			e.lines = append(e.lines, "  // the source's, and nested trys can merge, so region count != try-block count.")
		} else {
			// Handlers exist but no descriptor carried a try_index for this
			// function, so no extent is known.
			e.lines = append(e.lines, fmt.Sprintf("  // %d exception handler(s), no try extents recoverable:",
				len(fir.ExceptionHandlers)))
			for _, h := range fir.ExceptionHandlers {
				desc := fmt.Sprintf("PC+0x%x outer_try=%d catch_all=%v needs_stacktrace=%v",
					h.PCOffset, h.OuterTryIndex, h.HasCatchAll, h.NeedsStacktrace)
				if h.IsGenerated {
					desc += " compiler_generated=true"
				}
				e.lines = append(e.lines, "  //   handler: "+desc)
			}
		}
		e.lines = append(e.lines, "  // Handler code is emitted inside the catch; it is suppressed at its")
		e.lines = append(e.lines, "  // natural CFG position to avoid duplication.")
	}

	if entryID, ok := fir.BlockByVA(fir.EntryVA); ok {
		// The function entry is an edge into the entry block like any other:
		// when a back-edge makes that block a join, its variables start here.
		e.emitEdgeMoves(entryID, 1)
		e.emitBlock(entryID, 1, 0)
	}
	// Anything the walk above could not reach is still code in the
	// binary, so it is shown rather than dropped.
	e.emitOrphanBlocks(1)

	// P7: Post-walk modifier patch. IsAsync/IsSyncStar/IsAsyncStar can be set
	// during block walking (emitIndirectCall detecting a THR stub such as
	// suspend_state_init_async), after the signature line was emitted.
	//
	// This is ONE patch, not three: the three separate ones each tested
	// `HasPrefix` against their own modifier, so a line already carrying
	// "async* " did not match "async " and got a second prefix -- producing
	// `async async* dynamic foo()`. The precedence matches the pre-walk
	// selection above (most specific first).
	if sigLineIdx >= 0 && sigLineIdx < len(e.lines) {
		modifier := ""
		switch {
		case fir.IsAsyncStar:
			modifier = "async*"
		case fir.IsSyncStar:
			modifier = "sync*"
		case fir.IsAsync:
			modifier = "async"
		}
		if modifier != "" {
			e.lines[sigLineIdx] = baseSignature + " " + modifier + " {"
		}
	}

	e.lines = append(e.lines, "}") // close the main function body

	// Declare the join variables at the top of the body: they are assigned on
	// every incoming edge, which can be anywhere in the structured output.
	if decls := e.phiDeclarations(1); len(decls) > 0 && sigLineIdx >= 0 && sigLineIdx < len(e.lines) {
		e.lines = append(e.lines[:sigLineIdx+1], append(decls, e.lines[sigLineIdx+1:]...)...)
	}

	e.appendHelperFunctions() // appends sibling "_block_N()" top-level functions, if any

	e.lines = stripRedundantFallthroughGotos(e.lines)
	source := strings.Join(e.lines, "\n")
	source = dropUnusedLabels(source, e.orphanBlocks)
	// Structural compaction, dataflow and expression cleanup all run inside
	// compactLines, on the statement/expression trees, to a shared fixed
	// point -- the expression passes used to be four separate regex sweeps
	// over the text here (constant folding, negated comparisons, wrapped
	// member access, outer parens).
	source = compactLines(source, fir.Pre218ContinuationKind, fir.CompressedPointers)
	// Hoist long, repeated string literals to function-local consts.
	source = hoistStringLiterals(source)
	source = localTypeInference(source, effectiveParamTypes, nil)
	source = applyNamingPass(source, fir)

	visited := make(map[int]bool, len(e.visits))
	for id, count := range e.visits {
		if count > 0 {
			visited[id] = true
		}
	}
	// A deliberately elided runtime stub block (stack-overflow / write-barrier
	// slow path) is accounted for, not lost -- including its return edge back
	// to the visited join block. Only single-successor blocks whose join target
	// is itself accounted for are credited so a misclassified multi-successor
	// branch can never be masked from VerifyCFG.
	for id, elided := range e.elidedSlowPaths {
		if !elided || e.visits[id] != 0 || id < 0 || id >= len(fir.Blocks) {
			continue
		}
		succs := fir.Blocks[id].Succs
		if len(succs) > 1 {
			continue
		}
		if len(succs) == 1 {
			target := succs[0].BlockID
			if e.visits[target] == 0 && !e.elidedSlowPaths[target] {
				continue
			}
			e.recordEmittedEdge(id, target)
		}
		visited[id] = true
	}
	// Visited noreturn blocks (trap / SDK error-throw stub) carry a synthetic
	// fallthrough edge to the next contiguous cold block in raw disassembly;
	// emitBlock intentionally stops at the throw rather than falling through.
	for id := range fir.Blocks {
		if e.visits[id] > 0 && e.isNoReturnBlock(id) {
			for _, s := range fir.Blocks[id].Succs {
				if s.Cond == "" {
					e.recordEmittedEdge(id, s.BlockID)
				}
			}
		}
	}
	emittedEdges := make([]CFGEdge, 0, len(e.emittedEdges))
	for key := range e.emittedEdges {
		emittedEdges = append(emittedEdges, CFGEdge{From: int(uint32(key >> 32)), To: int(uint32(key))})
	}
	sort.Slice(emittedEdges, func(i, j int) bool {
		if emittedEdges[i].From != emittedEdges[j].From {
			return emittedEdges[i].From < emittedEdges[j].From
		}
		return emittedEdges[i].To < emittedEdges[j].To
	})

	art := Artifact{
		FunctionName:      fir.Name,
		Source:            source,
		Stats:             e.stats,
		VisitedBlocks:     visited,
		EmittedEdges:      emittedEdges,
		Pre218Linearized:  fir.Pre218ContinuationKind != "",
		DuplicatedReturns: e.duplicatedReturns,
	}
	if tailDuplicated {
		art.VerifiedIR = fir
	}
	if fir.Pre218ContinuationIR != nil {
		art = inlinePre218Continuation(fir, art, symbols, pool)
	}
	return art
}

// gotoRefRe matches a `goto block_N;` reference.
var gotoRefRe = regexp.MustCompile(`goto block_(\d+);`)

// dropUnusedLabels reconciles block labels and gotos so the emitted text is
// internally consistent:
//
//   - a `block_N:;` label that no `goto block_N;` refers to is removed (labels
//     are emitted for every block, then pruned here, which avoids having to
//     predict at emit time which blocks get jumped to);
//   - a `goto block_N;` whose target block was never emitted -- it can be
//     unreachable from the walk, or dropped by the step budget -- becomes a
//     comment, rather than naming a label that does not exist.
func dropUnusedLabels(source string, preserve map[int]bool) string {
	if !strings.Contains(source, "block_") {
		return source
	}
	lines := strings.Split(source, "\n")
	used := map[string]bool{}
	declared := map[string]bool{}
	for _, line := range lines {
		if !strings.Contains(line, "block_") {
			continue
		}
		if strings.Contains(line, "goto ") {
			for _, m := range gotoRefRe.FindAllStringSubmatch(line, -1) {
				used[m[1]] = true
			}
		}
		if strings.Contains(line, ":") {
			if m := stmt.LabelDeclRe.FindStringSubmatch(line); m != nil {
				declared[m[1]] = true
			}
		}
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.Contains(line, "block_") {
			if strings.Contains(line, ":") {
				if m := stmt.LabelDeclRe.FindStringSubmatch(line); m != nil {
					id, _ := strconv.Atoi(m[1])
					if !used[m[1]] && !preserve[id] {
						continue
					}
					out = append(out, line)
					continue
				}
			}
			if strings.Contains(line, "goto ") {
				line = gotoRefRe.ReplaceAllStringFunc(line, func(g string) string {
					m := gotoRefRe.FindStringSubmatch(g)
					if declared[m[1]] {
						return g
					}
					return "/* goto block_" + m[1] + ": block not emitted */"
				})
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func indentStr(n int) string { return strings.Repeat("  ", n) }

// returnValue picks the value a `return` statement should show, or ""
// when there is genuinely nothing to return.
//
// A function returning a double leaves it in V0 (ARM64) / XMM0 (x86_64),
// not in the integer return register. Reading only the integer one
// printed a bare `return;` for every such function and silently dropped
// the value it returned. FpuReturnReg is what says where to look, and it
// was populated by both lifters and read by nothing.
//
// The FP register is consulted only as a fallback, so an integer return
// is never overridden by a value left in V0 by earlier arithmetic. And
// lookupReg echoes the register name back when it has no tracked value,
// so that case is rejected explicitly -- otherwise this would trade a
// missing return for `return v0;`, which is a leak, not a fix.
func (e *emitter) returnValue(intVal string) string {
	if e.fir.ReturnType == "void" {
		return ""
	}
	fpuVal := func() string {
		if e.fir.FpuReturnReg == "" || e.state.FpuRetSpeculative {
			return ""
		}
		fpuKey := canonReg(e.fir.FpuReturnReg)
		full, tracked := e.state.Regs[fpuKey]
		if !tracked || !isTrackedValue(fpuKey, full) || isInternalSentinel(full) {
			return ""
		}
		fp := ir.Render(readRegViewExpr(e.fir.FpuReturnReg, full))
		if usableReturnValue(fp) && fp != e.fir.FpuReturnReg {
			return fp
		}
		return ""
	}
	if e.state.LastReturnIsFpu {
		if fp := fpuVal(); fp != "" {
			return fp
		}
	}
	if usableReturnValue(intVal) {
		return intVal
	}
	return fpuVal()
}

func usableReturnValue(v string) bool {
	return v != "" && v != "/* void */"
}

// emit appends one indented output line -- or several, when the formatted
// text contains newlines.
//
// A lifter is allowed to return more than one statement for a single
// instruction: ARM64 `stp` is two stores, and returns them joined by a
// newline. Prefixing the indent once left every continuation line hard
// against column 0, in the middle of otherwise correctly nested output.
// Indenting per line fixes it here, at the one place indentation is
// applied, rather than requiring every current and future multi-statement
// lifter to remember.
func (e *emitter) emit(indent int, format string, args ...interface{}) {
	text := fmt.Sprintf(format, args...)
	pad := indentStr(indent)
	if !strings.Contains(text, "\n") {
		e.lines = append(e.lines, pad+text)
		return
	}
	for _, l := range strings.Split(text, "\n") {
		e.lines = append(e.lines, pad+l)
	}
}
