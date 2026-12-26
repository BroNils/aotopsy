# `tools/semoracle`: the execution oracle

The oracle checks the pseudocode aotopsy prints against the machine code it was printed from, for ARM64 and x86-64. It
runs the machine code of one function in [Unicorn 2.x](https://www.unicorn-engine.org/) on synthetic memory, evaluates
the text of `inspect --decompile` on the same inputs, and compares what both do: the calls and their arguments, the
stores, the new objects, and the result or the error.

The rules it goes by, and which of them are not built, are in [RULES.md](RULES.md).

## What it reports

A `differs` says that for one input the text states something that the machine code does not do. The input is synthetic,
made by the oracle, and the oracle can be wrong, so confirm the difference in the disassembly before changing the
decompiler.

Each function gets one verdict:

| Verdict | Meaning |
|---|---|
| `differs` | for some input a statement of the text is false |
| `unmodelled` | nothing is said about the text: the code or the text needs something the oracle has no model for (exception handlers, async and generator functions, a stub nobody has read in the SDK), or no input runs |
| `unreadable` | there is no text, or the oracle cannot read its syntax |
| `honest` | no difference was found, but something is left open: the text or the oracle does not say what would be needed to decide, such as a value the decompiler has not recovered, an argument that is not printed, or an integer that can be read as tagged or not |
| `thin` | no difference was found, but one of the points that `equal` asks for was never reached, the search ended with inputs left to try, or no run came to the function's end |
| `equal` | no difference on any input tried, nothing was left to try, and the inputs have reached every basic block, both outcomes of every condition on each way into its block, a negative number wherever the code compares without sign, and both answers to every question that the text asks (slow paths that the text leaves out by design do not count; `RULES.md` R4 has the details) |

## What it does not prove

- No `equal` is a proof for all inputs. The search tries a limited number of inputs, and reaching every block does not
  try every value.
- Calls are not entered. What a callee returns and what it changes in memory are chosen by the oracle, the same for both
  sides. Whether the callee does what its name says is not checked.
- Declared types are not compared: neither that of the result nor those of parameters and variables. `String
  bwHelper(int arg0)` is `equal` where `int` would be right, if the body is.
- Nor are the names of the fields of a record that a function returns. The code does not show them there, so such a
  function is `honest`, reason `record-shape`, at best: `(a, b)` and `(x: a, y: b)` are the same to the oracle.
- The implicit checks that the text leaves out: of an index, for null, of a late field, of a divisor (`RULES.md` R21).
  A run of the code that ends in one is compared only up to there, whatever the text does then. So
  `"backward".codeUnitAt(arg0 & 7)` is `equal` for code that reads the String at `arg0`: for 8 the code throws, and the
  text returns 98.
- A text can be `equal` and still not compile. The printer has notations that are no Dart, such as `arg0.f7` for a word
  at an offset, and those are read as what they stand for (`RULES.md` R22).
- Where the binary names no function at a call target, the printed callee cannot be checked (`names-unverified`).
- Classes, fields, the object pool and the dispatch table come from the same snapshot parsers that aotopsy uses
  (`internal/elfx`, `internal/binfmt`, `internal/dartfmt`, `internal/snapshot`, `internal/cluster`), and the oracle
  shares the SDK facts and instruction decoders with it (`internal/sdk`, `internal/vmtables`, `internal/arch`). A fault
  in any of these can hit both sides alike. The oracle takes nothing from `naming`, `typetrack` or the decompiler,
  except the text itself.
- The text of `run --decompile`, which adds whole-program type inference, and ARM32 are not covered.

## Running

The oracle needs cgo and libunicorn, which `aotopsy` must not (`TestCommandDoesNotLinkNetOrCgo`), so everything that
runs machine code is behind the `semoracle` build tag. The tests that need no Unicorn run in the ordinary `go test`.

Ubuntu / Debian:

```bash
sudo apt-get install -y libunicorn-dev
go test -tags semoracle -v ./tools/semoracle/...
```

Tests that need a binary skip when it is absent: the reference binaries in `~/dev/backward_gt/out`, those of Dart 3.14.0
in `~/dev/rsi_samples`, and `samples/` for the leaf getters. The CI job `semoracle` (Ubuntu 24.04, `libunicorn-dev`
2.0.1) runs the tagged tests. It has none of these, so there only code that the tests bring themselves is executed.

## The gate

`scripts/oracle.sh` judges the population `bw`: the functions named `bw...` or `Bw...` of the binaries that
`testdata/bw.sha256` pins. They are not in the repository and are looked for in `~/dev/backward_gt/out` and
`~/dev/rsi_samples`.

```bash
scripts/oracle.sh self-test             # judge texts that are known to be right or wrong
scripts/oracle.sh check                 # judge bw and compare with testdata/baseline/bw.json
scripts/oracle.sh explain <so> <func>   # show how the verdict on one function comes about
scripts/oracle.sh run bw                # judge only, results in .tmp/oracle/bw.jsonl
scripts/oracle.sh record bw             # make the results the baseline
```

Among other things, `check` fails when a binary or the set of functions is not the recorded one, when a function is no
longer `equal`, and when one `differs` that did not or for another reason than recorded. A change of the oracle alone may
record a new baseline; a change of the decompiler may not (R18).

Exit codes: 0 ok. 1 the gate has failed or the run broke off; a pinned binary that is missing or has changed is a failed
gate. 2 a wrong command line, which includes a file for `explain` that does not exist, or a missing tool, list of pins
or baseline.

### What the gate does not see

Another fault with the same reason goes unnoticed: a text that returned one wrong result and now returns another is
`differs result` both times, because the baseline holds no line, address or value of the difference.
