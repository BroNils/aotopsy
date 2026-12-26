# Rules of the execution oracle

The oracle under `tools/semoracle` runs the machine code of a Dart AOT function and the text that aotopsy prints for
it, and compares what both do. The code cites these rules as R1 to R22. Each names the output that made it necessary,
so that it can be tested on that function. `bw...` and `Bw...` are functions of reference binaries that are not in the
repository.

The rules are the elaboration of the agent that built the oracle, from a review of its specification and from rulings
made on the way, not decisions of the project's owner. A rule may be changed when evidence shows it wrong: the machine
code, the Dart SDK at the version in question, or a test.

## Verdicts

A vector and a function each get one verdict. A function gets the one of its vectors' verdicts that stands first here,
with these exceptions:

- An `honest` vector whose agreement rests only on claims about which integers are tagged counts as `equal`, or as
  `thin` if its run ended early, where other vectors prove those claims (R1). One whose difference rests on them counts
  as `differs` then.
- Beside an `equal` vector, `thin` vectors do not count against the function.
- A function that would be `equal` is `thin`, reason `coverage`, if the vectors that count have not reached every point
  of its code and its text (R4). If the search has ended because its budget was used up, the reason is `budget`, also
  if every point was reached; and if it has used up its vectors with something left to try, it is `vectors` (R5).
- A vector without a verdict, of a run that no program would have made, counts for nothing. A function without any
  other vector is `unmodelled`, reason `no-input`.

| Verdict | Meaning |
|---|---|
| `differs` | on some vector the text says something else than the machine code does, as far as the oracle can tell |
| `unmodelled` | the oracle has no model for something that the code or the text needs, or no input that runs; the reason says which |
| `unreadable` | there is no text, or the text has syntax that the oracle cannot read |
| `honest` | no difference was found, but the text or the oracle leaves something open |
| `thin` | no difference was found, but not every point of code and text was reached, the search has not tried all that it wanted to, or no run came to the function's end |
| `equal` | no difference on any vector, every point of code and text was reached, and nothing was left to try |

An unsure oracle says so: a situation without a rule is never `equal` and never `differs`. It can still be wrong. A
`differs` can come from a wrong rule, a wrong model of a stub, or a vector that no program can make, and all three have
happened (`bwNEqNullable`, `bwRUshr`). So a new `differs` is a reason to read the disassembly, with `scripts/oracle.sh
explain`, before anyone changes the decompiler.

## What is built

R1 to R11, R15, R16 and R19 to R22, for ARM64 and x86-64. A function that needs R12, R13 or R14 is `unmodelled`, with
reason `handlers`, `suspend` or `inlined-continuation`. R17 and R18 are built for the populations `bw`, `wide` and
`held-out`.

Stubs are in no population: those of the VM, those that test a type, and those that allocate an object of a class. They
are no functions of the program. The generic allocation stub `AllocateObject`, to which the last ones jump from 2.19.0
on, has no model.

## R1. Integer notation

**Rule.** compare by Dart value. Each load site and literal in the text gets one reading (raw word, or
untagged/unboxed) for the whole function and all vectors. Store and call-argument locations are tagged when the machine
writes a compressed slot or a pool/boxed value. If the function agrees only with readings that the machine side does not
fix, the verdict is `honest`, reason `smi-notation`, never `equal`.

Why: The text mixes two integer notations and nothing else says how a text integer compares with a machine word. Raw Smi
bits: `arg0.f11.toSigned(32) >> 1`; `return 2` for source `return 1` (`bwSwitchStr`, 2.10 arm64, `MOV X0,#2`);
`return -2` for source `-1` (`bwAwaitTry`, 3.13). Decoded values: `arg0.f15.f15 = 21` where the code stores `#0x2a`
(`bwSmiConstStore`, 0x2d0880); `t1 + arg1.f15.f27` where the code untags or unboxes the element (`bwMultiCatch`,
0x2cfd6c to 0x2cfd80); `THR.field_table_values.f4528 + arg0`. Both occur in one function (`bwMultiCatch`).

**The result of a call** can also be a Smi if it is an odd word or a pointer, as far as the text computes with it. Code
that knows a result to be a Smi takes the tag off without asking for it, whatever the vector has put there. If only that
reading agrees, the verdict is `honest`, reason `smi-notation`. The bits that the text asks for of the word itself have
one reading only: the tag, the half that a compressed field holds, `toSigned` and `toUnsigned`, and `t >> 4` of a bool,
the bit in which the addresses of true and false differ. With another one there, seven functions of 3.13.0 whose text is
wrong were `honest`, such as `Iterable.any`.

Why: `bwHashPair` was `differs` with the text of its source, `arg0.hashCode ^ (arg1.hashCode * 31)`. The code shifts the
first `hashCode` right by one without a test (0x2cf364 on 3.13.0 arm64), and the vector had 559 or an object there.

## R2. Fresh objects

**Rule.** when a fresh object is returned, passed or stored into an old object, compare the reachable fresh graph by
isomorphism: class, length, every slot written since allocation. Boxes (`_Mint`, `_Double`) compare by value and are not
counted as allocations. A class or length the text does not print is tainted. A string that the code interpolates out of
several parts is compared part by part; if a printed part is open, their number says nothing, and the verdict is
`honest`, reason `object-open`. Add "store dropped into a returned fresh object" to the self-test.

Why: Contents of a fresh object are never compared. `bwMakeTable` (2.10) fills a new array and passes it on;
`BwVec.plus` (3.13) fills a new `BwVec` and returns it. Dropping or changing any of those stores leaves both effect
sequences the same. 24 of 106 `bw` functions on 3.13 arm64 also print an allocation without class or length
(`return AllocateObject();`, the same text for `BwA`, `BwB` and `BwVec`).

## R3. Return location

**Rule.** only X0 written: X0. Only D0 written: D0. Both written: the one that decoded direct callers read first after
the call. A text pair compares X0 and X1. A text `return;` means null. A caller that returns without reading either
register is followed to its own callers. No caller to decide: at most `honest`, reason `return-location`. Put both
functions in the self-test as `differs`.

Why: It is not said which register is the return value, and either guess blesses wrong output that exists today.
`bwDoubleAccumulate` (3.13) prints `return phi_b1_x0`, the loop counter; X0 holds exactly that at RET while the result
is in D0, so an X0 comparison agrees. `BwVec.plus` prints `return local_m8`; D0 holds exactly that at RET while the
result is the object in X0, so a D0 comparison agrees. The snapshot cannot decide: `unboxed_parameters_info_` is not
read from an AOT snapshot (`app_snapshot.cc:1960-1965` @3.12.2, inside `#if !defined(DART_PRECOMPILED_RUNTIME)`) and the
text says `dynamic`.

## R4. Coverage and runtime slow paths

**Rule.** `stack_limit`, `top`/`end` and the barrier mask are part of each vector, and each is run in both states; or
blocks that only call a modelled runtime stub are excluded from the denominator and listed.

A function is `equal` only if vectors whose comparison was complete and agreed have reached every one of these points:

- each block of the code;
- both outcomes of each condition of the code;
- the same outcomes for each way into the condition's block, if there are several. A slow path is no way of its own. A
  way on which the code compares only constants does not count, nor does an outcome behind which the code goes through
  its own null;
- a negative number in each comparison without sign, on the side that is checked: the index, and not the length, which
  is never negative. For a range of class ids that is a class in front of the range, if an object can have one. It
  counts only if the outcome that it leads to counts;
- for an integer that the code compares as a double, a negative number that is at least as large as the other side;
- both answers to each question that the text asks: the operands of its conditions, `?:`, `??`, `?.` and the values of a
  `switch`.

Some of these points are impossible for reasons that nobody can see locally. In `bwRMinMax` on x86-64 the smallest value
so far is NaN exactly if the largest one is. Such a function stays `thin`.

Why the ways and the text: `if (arg0 != null)` for `if (phi_b4_x1 != null)` in `bwNNullAwareCall` was `equal`, since the
second condition had only been false where the first one was. And text that no run came to said nothing: `if (arg0 ==
12345) return 7;` in `bwHelper` was `equal` too.

Why the negative numbers: the code checks an index with one comparison without sign, and throws for a negative one.
`bwCodeAt` with `if (arg0 >= 8) RangeError...` was `equal`, and so was `(arg0 & 0xffffffffffffffff) >= 8`, which is how
the decompiler prints it and which means the same in Dart. `x.toDouble().abs() >= 8.0` for `x.toDouble() >= 8.0` differs
only from -8 on, so a small negative number does not show it.

Why the slow paths: `equal` cannot be reached by functions with a runtime slow path. With a zero THR page the
`stack_limit` branch is never taken: 31 of 106 `bw` functions and 925 of 1500 in the wide listing have that check. With
`THR.top` = `THR.end` = 0 the inline allocation path never runs (`bwRMinMax`, `bwInterp`). The write-barrier branch has
the same problem.

## R5. Building runnable inputs

**Rule.** build inputs from the machine's accesses: when a load through an unmapped input faults, bind that input
location to a fresh object, with fields filled from the seed at the width the code uses, and rerun. Where the code looks
into the arguments descriptor, take the descriptors that its direct callers pass; where no direct caller shows one, at
most two of the pool, those with the fewest arguments that cover the printed parameters, without names and without type
arguments. A vector that still faults is dropped. If the machine runs out of steps, the common prefix is compared. No
vector left: `unmodelled`, reason `no-input`.

**No impossible inputs.** A vector that no program can make is repaired or dropped, also later, when another run has
shown what a place holds:

- An integer is never an address of the oracle, whether in a register, in a field or in a box.
- A place that holds a tagged word has a Smi or an object. A place is tagged if the code goes through it, if the code
  tests its tag together with that of a word that it has made out of an integer itself, or if a build with compressed
  pointers compares the lower half of it as it is.
- A word whose lower half is that of null or a bool, and which the code compares with it by that half, is that object.
- An object ends with its page. A run that gets from one into another is dropped.
- The first argument of a member is of its class.
- No object is of an abstract class.
- No list has a negative length, whatever the code compares it with. That a word is a length shows in a run that goes to
  an element with an index: it is the one Smi in front of the elements. What the same instruction loads from the same
  place is one in every run. An allocation that asks for a negative length ends the run too.
- A growable list has its elements in another object, and an object of the program with a number and a list at the same
  two places looks the same. Unless a class says which it is, a vector with a negative number there is kept, and a
  difference that it shows is only `honest`, reason `length-open`.

**What is tried.** For each comparison that a run or the text has made: operands that are equal and one apart, and for
doubles NaN, in up to six different ways through the function; two different objects, where the code asks whether two
words are the same, or a word and a constant String, and nothing says that they are numbers (R22); and an odd number in
each argument, which shows that it is no Smi. A function gets 48 vectors. One that can still be `equal` then gets up to 24 more for each of its points. If
something is left to try even so, it is `thin`, reason `vectors`. What cannot be modelled on one way through the
function does not end the search, since a difference on another way counts more, unless none of the first four vectors
can be modelled.

Why: `ListBase.get:isNotEmpty` (3.13.0) was `equal` with `length >> 2` for `length >> 1`. Only a list of one element
shows that, and the vectors had run out before one was tried.

Why so much about lengths: when every operand of a comparison counted as a length that had been one in some run,
`(o.limit ?? o.list.length) > 0` was `equal` with `!= 0`, because no negative limit was left.

**Classes.** A class counts as known if the code has compared the class id with it and found it, if a type test for it
has passed, if the object is the first argument of a member of that class, or if the object is a constant or was
allocated in the run. Everything else about a class is an assumption of the vector. What rests on it is open: never
`equal`, and never `differs`. The name of a field in the text is no evidence, as some class has a field of that name
almost everywhere. An assumed box is the one exception: agreement is `honest`, reason `box-assumed`, but a difference
counts, because the text is wrong for that box.

**Elements.** Whether an object is a list, and of what, follows from its class if that is known. Otherwise it follows
from the code: where it goes to an address that it has computed with an index, what it adds besides says where the
elements start, and the instruction how wide they are and whether they have a sign. Without either, `a[i]` is open,
reason `element-layout`.

**Budget.** The work on one function is bounded by steps, not by time, so that a result is the same on every machine. A
step is an instruction. A call counts as 50 more, and one more for each 64 units of 4 bytes that it has changed (R7): it
can change all the memory that the run has touched so far, which is what a call costs behind a long run. When the steps
of all runs together reach twenty times what one run may take, the search ends. A function that hits the budget is never
`equal`: it is `thin`, reason `budget`, however many vectors it has had, or `unmodelled`, reason `no-input`, if it has
had none. A clock of two minutes for each function is only a guard against a hang. When it strikes, the run breaks off
without results.

Why: Sets of boundary values do not produce runnable inputs. `bwCastLen`, `bwDot`, `bwNPointSum`, `bwMultiCatch` and
`bwAwaitLoop` dereference parameters without any type check, so "objects of classes that the function's type checks
name" gives nothing, and 0, 1, -1 or a random word faults on the first `LDUR`. The arguments descriptor (R4/R10) is not
an input either, yet `bwWithOpt`, `bwWithNamed`, `bwNRequired` and `Utf8Codec.decode` branch on it. No verdict covers a
machine fault or a machine that runs out of steps (`bwFib` with n = Smi max).

Why the limits on inputs and classes: `bwNEqNullable` was `differs` in four versions, with an odd number in a tagged
argument, or the address of `false` as an integer. `bwDot` with `arg0._handle` for `arg0.f7` was `equal`, because the
vector had made the argument an object of the first class with such a field. For the same reason right text of
`SemanticsConfiguration.set:value` (2.10.0) was `differs`.

## R6. Width and kind of a load

**Rule.** a text read of address A uses the width and register class (integer or FP) with which the machine accessed A
in the same run. An address the machine never read gives a tainted value. Doubles compare by bits, with all NaNs equal.

Why: The text does not carry load width or scalar kind. `arg0.f7 * arg0.f7` is a double product in `bwRArea`,
`arg0.f7 + 4` an unboxed int64 in `bwNPointSum`, `arg0.f7.toSigned(32) >> 1` a 4-byte compressed Smi in `bwCastLen`, and
`3.14159... * arg0` in 2.10 `bwPiTimes` reads raw double bits from a stack slot. An evaluator that takes the width from
the decompiler's IR is not independent of it.

## R7. Calls change memory

**Rule.** each scripted call also overwrites a seeded half of all slots of memory, whether or not the call could reach
them, keeping Smi/pointer kind, with the same bytes on both sides at the same call position. It does not overwrite
object headers, what belongs to the image, the frame, new objects that have not escaped, or words that the vector has
set. Add "load moved past a call" to the self-test.

Why: Scripted calls change no memory, so a load moved across a call is invisible. The emitter inlines loads into later
expressions (`return arg0.f7 ...` after a call). In `bwAwaitLoop` the code caches the list length before the `await` and
compares it after; output that re-read `arg0.f11` on both sides would agree, and the
`ConcurrentModificationError` block never runs.

## R8. Call arguments

**Rule.** a call effect includes its arguments. Printed argument i is compared with argument location i of the callee's
convention (registers, or stack slots in reverse order), by Dart value through boxes. The expected count is what the code
says where it says it, else the argument locations the callee reads before writing, found by the oracle's own scan. A
printed argument that is wrong is `differs`. A surplus one is `differs` only where something shows it: the code gives a
smaller count, or the argument would lie in a register that has been lost in a call and not set since, or in a stack
word that the code does not pass. A surplus one that nothing rules out, a pushed value that the callee does not take,
and a missing argument leave the verdict `honest`, reason `args`. `push(x)` binds to the next call.

Functions with the same code share one address. What one of their callers passes, or has lost, says nothing about the
others, so callers are no evidence for shared code. The symbol table has one name for all of them, and another printed
name leaves the verdict `honest`, reason `callee-open`.

**Type arguments of a factory.** Before 3.13.0 every factory constructor takes a vector of type arguments first (SDK
@3.12.2 `runtime/vm/compiler/frontend/kernel_binary_flowgraph.cc:3403-3407`, gone in @3.13.0
`runtime/vm/object.cc:9480-9496`). Where the code passes null for it, the text may leave it out:
`new String.fromCharCode(arg0)` has all its arguments. Another vector that is left out leaves the verdict open.

Why the shared code: at 0x2958d8 (3.13.0 arm64, `return null`) 37 of 42 callers pass a second argument and one has lost
that register, which made the right text of `Opacity.updateRenderObject` `differs`.

Why: Arguments are not part of the call effect, and no mapping is given. The text prints calls with arguments missing:
`int.parse()`, `BwVec.plus()`, `_getValueOrData()` (3.13), `push("alpha"); _OneByteString.==()` (2.10),
`dispatchCall(selector: 38, [])`. Others pass boxed values where the text prints the raw one (`arg0.compute(arg1)`: the
code boxes `arg1` and stores it at `[X15]`).

## R9. What argN is

**Rule.** walk the printed signature left to right: `double` takes the next FP argument register (`fargN` takes FP
register N), everything else the next integer argument register, the rest stack slots. Seed parameter i into its
register and into its stack slot, so the convention need not be known. A dropped leading parameter then binds the others
to the wrong locations, and shows as `differs` where that changes what the text claims, with the reason of the component
that differs. The text is wrong there: callers pass two arguments.

Why: The text does not say which location `argN` is. `Utf8Codec.decode(dynamic arg0)`, `debugPrintStack(dynamic arg0)`
and `RestorationManager.sendToEngine(dynamic arg0)` (3.13) use X2 for `arg0`; `bwCastLen(dynamic arg0)` uses X1. The
emitter numbers the live-in registers (`emit.go:468-479`, `paramName := arg%d` over `argRegIdx`). Whether a function
uses register or stack convention does not follow from the version either (`context.go:1247-1253`).

## R10. Syntax that stands for a call

**Rule.** a fixed table maps syntax to callee (`$x` in a string, `a[b]`, `a.name`, `a == b`, `a + b`, `is`, `as`). The
syntax is a call event exactly when the machine event at that position is a call to that callee, otherwise a load or
operation. Allocations are not ordered events; they are compared through rule 2.

Three more pieces of syntax stand for calls that Dart does not write:

- `a == b`, `a != b` and the `case` of a `switch`, where `a` or `b` is a String for certain and the code calls the `==`
  of a String with the two, in either order. The compiler makes the constant the receiver.
- A field or a static that has no value yet and whose initialiser the code runs first (`InitStaticField`,
  `InitLateStaticField`, `InitLateFinalStaticField` and the same three for instances; SDK @3.13.0
  `runtime/vm/compiler/backend/il.cc:4590-4664, 4799-4851`). The read gives what the initialiser returns. If the class
  of the object is not known, the call still belongs to the read, and the value is open.
- `m[k]` and `m.containsKey(k)` of a map whose method the code contains. The code then calls `_getValueOrData(m, k)` and
  compares what that returns (SDK @3.13.0 `sdk/lib/_internal/vm_shared/lib/compact_hash.dart:670-700`). Both stand for
  that call: `honest`, reason `callee-open`. The rest of `Map.[]` is not modelled, so `?? -2` cannot be told from `?? -1`.

A text that prints such a call by its name has it once, and its other syntax is no call.

Why these: the switch and the comparisons of the source of `bwSwitchStr`, `arg0[arg1] ?? -1` of `bwMapLookup` and
`arg0.label` of `bwNReadLateFinal` were `differs`, reason `call-missing`.

Why: Dart functions, not only stubs, are turned into syntax, and allocation can move. `"a=$arg0 b=$arg1"` replaces
`AllocateArray`, the stores and `_StringBase._interpolate` (`stmt_interp.go:11-34`); `arg0[arg1]` in `bwCharAt` is a
call to `_StringBase.[]` with a boxed index, while `arg0.f15[i]` is a load; `arg0.hashCode` in `bwHashPair` is a
dispatch-table call. In `BwNLazy.init:label` the array is allocated before two other calls, the template printed after
them.

## R11. Registers after a call

**Rule.** a Dart call poisons everything except SP, FP, THR, PP and, on ARM64, NULL, HEAP_BITS, the dispatch-table
register, LR, R18 and, on Dart 2.13, R23, its heap base. What a stub poisons is what the compiler of its caller counts
as lost, and part of its cited model: a stub that an instruction with a `kCall` summary calls poisons all that a Dart
call does, whatever its `*ABI` struct or its fast path leaves alone, because its slow path runs C++ code. A shared
slow-path stub poisons only its result and the scratch registers.

Why: The register set is wrong in both directions. Dart-to-Dart calls clobber every allocatable register
(`linearscan.cc:1645-1656` @3.12.2 blocks `kAllCpuRegistersList` and all FPU registers); `kDartVolatileCpuRegs` leaves
out R19 to R25, which generated code does use (`bwCopyBytes`: x20, x25). Shared slow-path stubs preserve all registers
except the result (`GenerateSharedStubGeneric`, `stub_code_compiler_arm64.cc:287-312`): in `bwMultiCatch` X2 and X4 are
live across `BL` at 0x2cfda8. Type-test stubs return in R7 and preserve R0, R1, R2, R8 (`TypeTestABI`,
`constants_arm64.h`).

## R12. Throwing calls and handlers

**Rule.** one scripted outcome of a call is "throws E", E from the classes the handlers test. The machine side continues
at the handler for that PC (second reader for exception handlers and `try_index`) with exception and stack trace in
R0/R1, or exits as `throw E`. The text side enters the matching clause or exits the same way. A throwing stub is such an
outcome on both sides. Add "dropped catch body" to the self-test.

Why: Calls never throw, so catch code is never compared, and throwing inside a `try` has no meaning. All handlers in
`bwMultiCatch` are unreachable when each scripted call returns. In `bwRethrow` the machine stops at the `Throw` stub,
while the text enters `catch (e, st)`, stores `"rethrow"` and calls `ReThrow()`.

## R13. Suspend stubs

**Rule.** list `InitAsync` as omitted. A tail jump is call plus return; to a `ReturnAsync*` stub it is `return` of the
tagged R0. `await x` is one call event with argument x. A stub model names the frame slots it writes. `SP`/`FP`
expressions are tainted. Until this is built, `await`, `yield`, and `return;` in a text with a `yield` are `unmodelled`,
reason `suspend`: before 2.18 the code of a sync* function returns `false` there, for `moveNext`.

Why: Suspend stubs have no agreed form in the text. `InitAsync` is printed only as a comment (`call.go:681`), but
`InitAsyncStar()`, `SuspendSyncStarAtStart()` and `YieldAsyncStar()` as calls. The return of an async function is a tail
jump to `ReturnAsync` outside the function (`bwAwaitTry` 0x2cf724). The init stub writes the SuspendState into the
caller's frame slot, which the text reads as `SP.m8.f23` although it printed `local_m8 = null`.

## R14. Continuations before 2.18

**Rule.** such text is compared with the continuation at the printed address, with `captured_k` and `argN` bound through
a Context built by the oracle from the wrapper's stores; until that exists the verdict is `unmodelled`, reason
`inlined-continuation`.

Why: Before 2.18 the body of an async, async* or sync* function comes from another function. `bwAwaitTry` on 2.10 prints
"pre-2.18 async body inlined from ... :async_op (0x1a286c)"; the code at its own address only allocates a Context, a
completer and a closure. 4 of the 83 `bw` functions on 2.10 arm64, and the same functions on every version below 2.18.

## R15. Unknown values and position

**Rule.** the list is in the package, one row per form; an identifier that is neither a parameter nor assigned before is
tainted. The kind of an effect is always compared, taint covers only its components: an unknown call consumes one call
event, a store through a tainted base ends the comparison.

Why: A short list omits most of what the emitter prints, and taint has no rule for kinds and positions. Seen: raw
registers `x1`, `x5`, `x7`, `x21` (4 of 106 `bw`, 141 of 1500 wide), `SP`, `argsDesc[4]`, `*(expr)`, `dispatchTarget`,
`indirectTarget_x2`, `<SubtypeTestCache>`, `/* eq */ ? true : false` (`bwSame`), truncated names (`__Map & ...` with an
ellipsis), `dispatchCall(selector: N, ...)`, `native_transition_call`. An evaluator that binds `x1` to the first
argument finds `new String.fromCharCode(x1)` with an empty signature (`bwFromCode`, 3.13) `equal`.

## R16. Where facts come from

**Rule.** the second reader covers classes (id, super, instance size, field offsets), Field objects, the dispatch table,
handlers and pool constants. `naming`, `analysis` enrichment, `typetrack` and `decompiler` are not imported. A name
absent from these is tainted. A printed callee agrees if it fits the name that the snapshot gives the function or its
symbol in the symtab, where there is one. That the two contradict each other is not reported by a run; the test
`TestFuncNamesMatchSymtab` looks for it and needs the binaries. Where neither names the target, the result says
`names-unverified`.

**The second reader.** Writing a second snapshot deserializer for 24 versions is not worth its cost. The oracle reads
classes, fields, pool, dispatch table and handlers with the product's parsers (`internal/elfx`, `internal/binfmt`,
`internal/dartfmt`, `internal/snapshot`, `internal/cluster`), whose layouts are gated against the SDK, and shares the
SDK facts and instruction decoders with it (`internal/sdk`, `internal/vmtables`, `internal/arch`). A fault in any of
these can hit both sides alike. It does not import `internal/naming`, `internal/typetrack`, `internal/callgraph`, or any
enrichment in `internal/analysis`; the only product call it makes above that layer is the one that produces the text
(R19).

Why: The text needs facts the format layer alone does not give. Field names to offsets (`arg0.state`, `captured_0`, and
`t2.hashCode = t3`, a store at offset 11 that carries the name of a getter), static names (`BwRegistry.hits`,
`global.bwNLateTop`), class ids and subclasses for `is`, pool constants printed as descriptions, the dispatch table,
exception handlers. Function names are the second gap: inverting the product's symbol map proves only that aotopsy
agrees with itself, and only 4 of the 46 files have a symtab.

## R17. Naming functions of real apps

**Rule.** identify a function of a real app by the sample's pseudonym plus a key, `#` and 16 hexadecimal digits: the
head of the SHA-256 of sample, address and machine code. No results file, baseline, report, list of causes or error has
a name, an address, a size or a detail of one. `scripts/oracle.sh explain <so> '#...'` finds it again on the machine
that has the binary, and what that prints stays there. Functions of our own reference builds are listed by address and
name.

**What nobody has seen.** The functions of `held-out` measure whether a change helps where nobody has looked. Which ones
these are is decided by the hash of their name, in every binary alike: the first byte of the SHA-256 of `held-out ` and
the name, with the number of a `_MixinApplication` cut off, is below 32. So a function is not held out in one version
and worked on in another. The name is that of the outermost function: closures, local functions, async and generator
bodies and `dyn:` forwarders go with the function that they stand in, since their text shows parts of it. A function
without a name in the snapshot is never held out, nor is one whose name, by the same rule, has already been read
(`testdata/never-held-out.txt`). `explain` refuses a held-out function in every binary, also in one that is in no
population, and `self-test` refuses a case for one, except for those of `bw`. If the oracle hangs or panics on one, the
run breaks off with the sample and the function's key, and only the oracle may be repaired with that.

**Crashes.** After a stack overflow or a fault in the C library the Go runtime prints the arguments of all functions,
and no setting keeps it from that. So a run with `wide` or `held-out` gives the runtime no standard error: it says at
its start that a crash will leave no trace, and that `run bw` shows one.

Why: `wide` has functions of a real app of `internal/samplecorpus`. Listing one by name when it leaves `differs` puts
names extracted from a real app into tracked files or commit messages. And 99 % of the function names of 3.8.1 are in
3.9.2 too: drawn by address, `held-out` would share its functions with the `wide` of the next version.

**What this does not hide.** Code that several functions share has no name in the snapshot, so it can be in `wide` and
have a name in another version that is held out there. The obfuscated names of the real app hash like any others, so a
framework function can be held out in our builds and in `wide` of the app. The key of a function has its code in it,
because the hash of an address alone gives the address to anybody who tries out all of them. Whoever has the binary
finds the function by its key, which is what the key is for.

## R18. Ratchet storage

**Rule.** store the verdict and reason of every function of `bw` and `wide`, keyed as in R17. Of `held-out` store and
print only how many functions have each verdict, for each tier. A commit that changes only the oracle may re-record
verdicts; a commit that changes the decompiler may not.

**What the gate fails on.** `check` fails when a binary or the set of functions is not the recorded one, when a function
is no longer `equal`, and when one `differs` that did not, or for another reason than recorded. Every other change is
only a note: a function that goes from `honest` or `thin` to `unmodelled` or `unreadable` does not fail the gate. For
`held-out` it fails only when the binaries or the number of functions are not the recorded ones. A total that has changed
is a note, also for the worse: a failure would ask somebody to look at the function.

**Two tiers.** `check` judges the quick tier, a part of each population, and `check --all` the full one. Both compare
with the same baseline, which is always recorded from the full tier. The quick choice is the head of the full one, so a
quick check knows which functions it has to have a result for; for a real app, whose keys say nothing about the order,
the baseline lists them. A binary of `bw` that is in the quick tier and not in the run fails too, unless `--only` has
chosen others. A check of a part says how many functions it looked at, and never that the gate has passed. The full tier
must run and pass before every merge into `develop`, before every commit that records a baseline, and at the end of a
group of fixes.

**Recording an improvement.** What a change of the decompiler has made better is recorded in a commit of its own that
holds only the baseline, after the commit of the change, and only if nothing has left `equal` and nothing newly differs.
A `differs` that has changed its reason fails the gate too. Such a run may be recorded only if the new reason was read
in the disassembly and is named in the commit message.

Why: With totals alone, a function that leaves `equal` while another enters is invisible. That is so for `held-out`, and
is the price for not looking at it. The rule also forbids improving the oracle: a new vector that turns an `equal` into
`differs` turns the gate red.

## R19. Which text

**Rule.** The text is what `export-dart` and `inspect --decompile` produce: `FuncIRFor` after `BuildCallSiteEvidence`,
without whole-program type inference. The path is recorded in the results file.

Why: aotopsy has more than one output per function. These two commands are the ones README leads with, and the
whole-program path costs 15 to 19 s per sample, which would make the gate too slow to run after every change.

## R20. Call targets and entry offsets

**Rule.** a target inside `[symbol, symbol+size)` counts as that callee; the oracle starts execution at the entry offset
from the Code's payload info.

Why: Calls to functions with a monomorphic or unchecked entry land past the payload start (`context.go:343-391`,
`EntryAliases`).

## R21. Implicit checks

**Rule.** The emitter leaves range, null, late-initialisation and division checks out by design. A machine exit through
one of their shared error stubs while the text shows no throw ends the comparison at that point: everything before it
must agree, and the block counts as slow path.

If the text does print such a check, as a call of the stub or as an operator that divides, it is a statement like any
other, and its block is a point of coverage. A machine that ends in it while the text goes on is then `differs`, reason
`throw-missing` or `thrown`, if the text prints as many checks of that kind as the code has. If it prints another
number, nobody knows which one is meant: `honest`, reason `implicit-check`. The same holds if the text goes on only
because an operation is open that may throw the same error, such as a shift by a count that is negative in one reading.

So an `equal` does not prove that the text has the checks of the code: `"backward".codeUnitAt(arg0 & 7)` is `equal` for
`bwCodeAt`, although it returns 98 for 8, where the code throws.

Why: `bwSmiConstStore` on a list of length 1 exits after the first store; correct text goes on to the second. `bwCodeAt`
with its range check under a wrong condition was `equal`. `bwRUshr` and `bwRotl32` on ARM64 were `differs`, although
`arg0 >>> arg1` throws the same error for a negative count.

## R22. The text is read as Dart

**Rule.** What the text prints means what it means in Dart, and not what the machine code does with the same operands.
The exceptions are the notations of the printer listed below, which mean what they stand for. Where a class decides what
an expression means and nobody knows the class, the expression is open.

- `s[i]` is a String of one character if `s` is a String: a literal, a constant, or an object whose class is known. If
  only the code says so, by going to elements where only a String has them, it is open, reason `string-element`.
  `s.codeUnitAt(i)` is the number of that character, and open if `s` or `i` is. Both are a call where the code calls the
  method, and so is `String.fromCharCode(n)`, with `new` or without. The check of the index belongs to them, whether the
  text prints it or not (R21).
- `a == b` can be a method of the class of `a`. If the code compares two objects without a call, the text goes on as if
  it asked whether they are the same. But the code can contain the `==` of the class, which can find two objects equal,
  and one with NaN in it unequal to itself. So a difference behind that counts only if there is one whichever way all
  such comparisons come out, as far as 16 ways go. Everything else is `honest`, reason `object-equality`, unless both are
  constant strings or one is the VM's sentinel. `identical(a, b)` is not affected. Null, a bool and a Smi are equal to
  themselves, but the contained `==` can say no to them too, since a program comes there with another receiver only. So
  `a == b` with the same null, bool or Smi on both sides is as open, unless the text compares with a literal or knows
  the operands to be numbers or bools: a parameter is declared as one, or the text computes with an operand or orders
  it. This costs right texts their `equal`, and that is no regression: `arg0.f7 == arg1.f7` in `Duration.==` compares two
  integers, but the text does not say that they are any.
- A list of numbers keeps what fits an element: `b[0] = 300; return b[0];` gives 44 for a `Uint8List`, 255 for a
  `Uint8ClampedList`, and a `Float32List` rounds.
- Behind `a?.b`, all that is selected from it is not evaluated if `a` is null, and an assignment to it is not made.
- A variable is gone behind the block that declares it, and hides an outer one of its name only there.
- An argument that is printed with a name, and the type arguments of a call, are open: the text does not say where the
  callee has them.
- An integer is a `_Smi` only if it fits one.

**Notations of the printer.** They have no meaning in Dart, or another one, and are deliberate:

- `x.f7`, `x.m8` and `*(x + 7)` for a word at a distance from an address, `captured_0` for a variable of a Context,
  `argsDesc[4]`, `THR.name`, `classId(x)`, `mulHigh64(a, b)` and `sentinel`.
- An integer can be the machine word, twice the number that it is in Dart (R1). `toSigned(32)` on a word that nothing
  has been done with is the code's own extension of that word.
- `+` and `-` on addresses, and `&`, `|`, `^` and shifts on tagged words. On the address of an object, null or a bool a
  shift or a mask has no meaning in Dart, and what follows from it says where the VM has put the object: agreement is
  `honest`, reason `address-bits`, and a difference is one. Two forms stay what they are: the test of a tag,
  `x >> 0 & 1` or `x & 1`, also of several words put together with `&` or `|`; and `x & 0xffffffff`, the half of an
  address that a compressed field holds. `&`, `|` and `^` of two bools are Dart. A parameter that the text declares as
  `int` or `num` is one, also where a vector has put null there. What is computed from a bool, such as
  `x.toSigned(32)`, `x & 0xffffffff` or `x ~/ 16`, is still its address for the next shift or mask, and then the two
  forms do not count if the bits have moved. What is computed from another object is a number: a vector can have a
  pointer where the code takes the tag off without a test, and the text goes on with the number that is there in a
  program.
- `x.name` is the slot of that name, also where the class has a getter or a setter. So `list.length = 3` stores a length
  and moves nothing.
- `C()` and `new C()` without arguments make an object with empty slots where the code allocates one, and run no
  constructor.
- `s[i] = c` on a String stores a code unit. Dart has no such operator.
- `a == 5`, `a == null` and `a == true` are false for any other object, and not a call of a method.
- `dispatchCall(selector: 38, [a, b])` is a call through the dispatch table, whose method the text does not name.
- The arguments of a factory begin with its type arguments, `null` if it has none, where the code passes them:
  `new String.fromCharCode(null, n)`.
- Parentheses do not end a chain, as the reader of the text does not keep them: `(a?.f7).f11` is `a?.f7.f11`, and null
  if `a` is null, where Dart throws.
- `goto`, and a value that is used without a declaration.

**Not compared.**

- The declared types of the result, of parameters and of variables: `String bwHelper(int arg0)` is `equal` if the body
  is right. A parameter declared as a number only gets no objects from the search.
- The shape of a record that a function returns in two registers. Nothing in the function says what the fields are
  called, so both `(arg0, arg0 << 1)` and `(x: arg0, y: arg0 << 1)` are `honest`, reason `record-shape`, for `bwRNamed`.
  The values are compared in the order in which they lie, those without a name first and then the others by name. A
  caller that puts the two values into a new record would show the shape. The oracle does not look for one: no caller in
  the reference binaries does that. `runBackwardR` calls `bwRPair` and allocates a record, but another one.

Why: the text `return "backward"[arg0];` of `bwCodeAt` was `equal` on all 48 binaries. In Dart it is the String "b" for
0, while the code returns the integer 98. The right text, `"backward".codeUnitAt(arg0)`, was `differs`.
`DialogThemeData.lerp` (3.13.0) prints `arg0 == arg1` where the code compares two pointers (0x23b2bc on arm64), although
the class has an `==` of its own in the same binary. `_IdentityThemeDataCacheKey.==`, whose source has `identical` for
both fields, was `equal` with `==` for them, as long as only arguments were made two different objects. `bwPick` was
`equal` with `if ((arg0 >> 4 & 1) != 0)` for `if (arg0)`, which tests a bit of the addresses of `true` and `false`. The
right `arg0 == arg1` was `differs` where the code contains an `==` that rejects a second operand of another class, for
two nulls and for two equal Smis.
