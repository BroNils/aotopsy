//go:build semoracle

package run

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"aotopsy/internal/arch/arm64"
	"aotopsy/internal/arch/x86"
	"aotopsy/internal/binfmt"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
	"aotopsy/tools/semoracle/text"
)

// Explain writes how the verdict on one function of the binary at path came about: the text,
// and for a verdict that one vector has decided its inputs, what code and text do for them,
// side by side, and the code around the first difference. name is a name of the function, its
// address, 0x..., or the key #... that stands for a function of a real app. All of that is for the
// terminal of the machine that has the binary: of a real app nothing of it may leave that.
//
// A function that is held out gives ErrHeldOut, in every binary: whoever works on the
// decompiler must not see one, and the same function is in the binaries of other versions.
func Explain(w io.Writer, path, name string) error {
	// An address or a key says only in the binary which function it is, see find.
	isName := !strings.HasPrefix(name, "0x") && !strings.HasPrefix(name, "#")
	if isName && IsHeldOut(name) && !inBW(name) {
		return ErrHeldOut
	}
	b, err := openBinary(Binary{Sample: strings.TrimSuffix(filepath.Base(path), ".so"), Path: path})
	if err != nil {
		return err
	}
	defer b.close()
	fn, err := b.find(name)
	if err != nil {
		return err
	}
	r := b.judge(fn)
	if err := engineFailure(r); err != nil {
		return err
	}
	fn, _ = b.img.Func(fn.VA)

	var out strings.Builder
	f := r.Finding
	fmt.Fprintf(&out, "sample    %s\nfunction  %s at %#x\nverdict   %s\n", r.Sample, r.Func, r.VA, strings.TrimSpace(string(f.Verdict)+" "+f.Reason))
	if f.Detail != "" {
		fmt.Fprintf(&out, "detail    %s\n", f.Detail)
	}
	if f.Verdict != judge.Differs { // the search ends there, whatever it has reached
		fmt.Fprintf(&out, "vectors   %d, which have reached %d of %d points of code and text\n", r.Vectors, r.Covered, r.Reachable)
	}
	text, err := b.emit(fn.VA)
	if err != nil {
		_, err = io.WriteString(w, out.String())
		return err
	}
	out.WriteString("\ntext\n")
	for n, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		fmt.Fprintf(&out, "%s%4d  %s\n", mark(n+1 == f.Line), n+1, line)
	}

	if s, _ := newSearch(b.img, text, fn, Config{}.withDefaults()); s != nil {
		s.run()
		e := &explained{search: s, out: &out, finding: f}
		switch {
		case f.Vector > 0 && f.Vector <= len(s.seen):
			if err := e.vector(s.seen[f.Vector-1]); err != nil {
				return err
			}
		case f.Verdict == judge.Thin:
			e.unreached()
		}
	}
	_, err = io.WriteString(w, out.String())
	return err
}

// find looks a function up by its address, by the key that stands for that, or by its name in
// the population, the snapshot or the symbol table. One that nothing names can be found by
// its address. It does not give one that is held out.
func (b *binary) find(name string) (facts.Func, error) {
	var found []facts.Func // with the snapshot's names, which say what is held out
	switch {
	case strings.HasPrefix(name, "0x"):
		va, err := strconv.ParseUint(name, 0, 64)
		if err != nil {
			return facts.Func{}, err
		}
		if fn, ok := b.img.Func(va); ok {
			found = append(found, fn)
		}
	case strings.HasPrefix(name, "#"):
		for _, fn := range b.img.Funcs() {
			if hiddenKey(b.Sample, fn) == name {
				found = append(found, fn)
			}
		}
	default:
		for _, fn := range b.img.Funcs() {
			if known, _ := b.nameOf(fn); known == name || fn.Name == name || b.img.Symtab()[fn.VA] == name {
				found = append(found, fn)
			}
		}
	}
	for n := range found {
		known, _ := b.nameOf(found[n])
		if IsHeldOut(found[n].Name) && !inBW(known) {
			return facts.Func{}, ErrHeldOut
		}
		found[n].Name = known
	}
	switch len(found) {
	case 0:
		return facts.Func{}, fmt.Errorf("%s: no function %s", b.Path, name)
	case 1:
		return found[0], nil
	}
	var at []string
	for _, fn := range found {
		at = append(at, fmt.Sprintf("%#x", fn.VA))
	}
	return facts.Func{}, fmt.Errorf("%s: %d functions %s, give one of the addresses %s", b.Path, len(found), name, strings.Join(at, ", "))
}

func mark(yes bool) string {
	if yes {
		return "> "
	}
	return "  "
}

// explained is a search whose finding is written to out.
type explained struct {
	*search
	out     *strings.Builder
	finding judge.Finding
	m       *mem.Memory // of the vector
	objects []uint64    // the new objects of the code, by address
}

// unreached lists the points of coverage that no vector has reached.
func (e *explained) unreached() {
	e.out.WriteString("\nnot reached\n")
	for _, va := range slices.Sorted(maps.Keys(e.blocks)) {
		if !e.blocks[va] {
			fmt.Fprintf(e.out, "  block %#x\n", va)
		}
	}
	points := slices.SortedFunc(maps.Keys(e.points), func(a, b goal) int {
		return cmp.Or(cmp.Compare(a.pc, b.pc), strings.Compare(fmt.Sprint(a.held), fmt.Sprint(b.held)), cmp.Compare(a.via, b.via))
	})
	for _, p := range points {
		if e.points[p] || e.isFixed(p) || p.asked != nil {
			continue
		}
		way := ""
		switch p.via {
		case 0:
		case machine.FromOutside:
			way = ", coming from the start of the function"
		default:
			way = fmt.Sprintf(", coming from the block at %#x", p.via)
		}
		fmt.Fprintf(e.out, "  condition %v at %#x%s  %s\n", p.held, p.pc, way, e.disassemble(p.pc))
	}
	for _, c := range text.Conditions(e.ast) {
		if reached, counts := e.points[goal{asked: c.X, outcome: true, held: c.Held}]; counts && !reached {
			fmt.Fprintf(e.out, "  a condition %v in line %d of the text\n", c.Held, c.Line)
		}
	}
}

// vector runs code and text once more on the vector that has decided the verdict.
func (e *explained) vector(j judged) error {
	v, limit := j.v, e.cfg.MaxSteps
	if j.tr.Exit == machine.Steps {
		limit = j.tr.Steps // the search has stopped it, perhaps early
	}
	e.m = e.memory(v)
	in := e.input(v)
	tr, err := machine.Run(e.img, e.fn, e.m, in, limit)
	if err != nil {
		return err
	}
	e.prove(v, tr, e.m)
	text := replay.Run(e.ast, tr, e.m, e.img, in, 0)
	again := e.doubted(e.compare(tr, text, e.m, in), v, tr)
	// The finding on this vector alone: judge.Combine can make more of it.
	alone := e.findings[e.finding.Vector-1]
	if again.Verdict != alone.Verdict || again.Reason != alone.Reason || again.PC != alone.PC || again.Line != alone.Line {
		return errors.New("the vector gives another finding when it runs again")
	}

	for n := range tr.Events {
		if tr.Events[n].Kind == machine.Alloc {
			e.objects = append(e.objects, tr.Events[n].Addr)
		}
	}
	e.printInputs(v, tr)
	e.printRows(e.rows(tr, text))

	pc, what := e.finding.PC, "first difference"
	if e.finding.Verdict != judge.Differs {
		what = "first place that is open"
	}
	if pc == 0 {
		if pc = e.lastBlock(tr); pc == 0 {
			return nil
		}
		what += ", in the end of the function,"
	}
	fmt.Fprintf(e.out, "\n%s at %#x\n", what, pc)
	e.printCode(pc)
	return nil
}

// A loop can make hundreds of effects. What is far from the difference is left out.
const (
	atEnds   = 10
	atMarks  = 30
	maxWords = 60 // of the inputs
)

func (e *explained) printRows(rows []row) {
	marked, shown := make([]bool, len(rows)), make([]bool, len(rows))
	for n, r := range rows {
		marked[n] = r.pc != 0 && r.pc == e.finding.PC && (r.line == e.finding.Line || r.line == 0 || e.finding.Line == 0) ||
			e.finding.PC == 0 && r.line != 0 && r.line == e.finding.Line && (r.ends || rows[len(rows)-1].line != e.finding.Line)
	}
	first := max(0, slices.Index(marked, true)) // a loop comes to the same place again
	width := 0
	for n, r := range rows {
		if shown[n] = n < atEnds || n >= len(rows)-atEnds || n >= first-atMarks && n <= first+atMarks; shown[n] {
			width = max(width, utf8.RuneCountInString(r.machine))
		}
	}
	fmt.Fprintf(e.out, "\n  %-*s  | %s\n", width, "machine code (M1, M2: its new objects)", "text (T1, T2: its new objects)")
	left := 0
	for n, r := range rows {
		if !shown[n] {
			left++
			continue
		}
		if left > 0 {
			fmt.Fprintf(e.out, "  ... %d more\n", left)
			left = 0
		}
		suffix := ""
		if marked[n] {
			suffix = "  <-"
		}
		pad := max(0, width-utf8.RuneCountInString(r.machine))
		fmt.Fprintln(e.out, strings.TrimRight(mark(marked[n])+r.machine+strings.Repeat(" ", pad)+"  | "+r.text+suffix, " "))
	}
}

func (e *explained) printInputs(v *vector, tr *machine.Trace) {
	fmt.Fprintf(e.out, "\ninputs of vector %d\n", e.finding.Vector)
	shown := map[mem.Loc]bool{}
	for _, p := range e.params {
		var at []string
		for _, place := range e.places[p.at] {
			at = append(at, e.location(place))
			shown[place] = true
		}
		fmt.Fprintf(e.out, "  %s in %s = %s\n", e.ast.Params[p.n].Name, strings.Join(at, " or "), e.word(e.m.Value(p.at), p.fp))
	}
	for n, s := range tr.Sources {
		if n == maxWords {
			fmt.Fprintf(e.out, "  ... %d more\n", len(tr.Sources)-n)
			break
		}
		if shown[s.At] {
			continue
		}
		shown[s.At] = true
		if isHeader(s.At) {
			object := latentObject(s.At.Addr)
			if class, ok := v.classes[object]; ok {
				fmt.Fprintf(e.out, "  %#x is a %s\n", object, e.class(class))
			}
			continue
		}
		fmt.Fprintf(e.out, "  %s = %s\n", e.location(s.At), e.word(e.full(s), s.FP))
	}
	for _, object := range slices.Sorted(maps.Keys(v.classes)) {
		if !shown[mem.Loc{Kind: mem.MemSlot, Addr: object - 1, Width: 4}] && !shown[mem.Loc{Kind: mem.MemSlot, Addr: object - 1, Width: 8}] {
			fmt.Fprintf(e.out, "  %#x is a %s, which the code does not ask for\n", object, e.class(v.classes[object]))
		}
	}
	fmt.Fprintf(e.out, "  the stack limit is hit: %v; there is room to allocate inline: %v\n", v.limitHit, v.inline)
}

// row is an effect of the machine next to one of the text.
type row struct {
	machine, text string
	pc            uint64
	line          int
	ends          bool
}

// rows puts the calls that the judge compares next to each other, and between them stores
// and allocations in the order in which each side makes them.
func (e *explained) rows(tr *machine.Trace, text replay.Outcome) []row {
	var out []row
	var left, right []row // since the last call
	flush := func() {
		for n := range max(len(left), len(right)) {
			var r row
			if n < len(left) {
				r = left[n]
			}
			if n < len(right) {
				r.text, r.line = right[n].text, right[n].line
			}
			out = append(out, r)
		}
		left, right = nil, nil
	}
	event, calls := 0, 0
	// until takes the events in front of machine call n, and of the end if there is none.
	until := func(n int) {
		for ; event < len(tr.Events); event++ {
			ev := &tr.Events[event]
			if ev.Kind == machine.Call {
				if calls == n {
					return
				}
				calls++
			}
			left = append(left, row{machine: e.event(ev, nil), pc: ev.PC})
		}
	}
	for _, t := range text.Effects {
		if t.Kind != machine.Call {
			right = append(right, row{text: e.effect(t), line: t.At})
			continue
		}
		until(t.Call)
		flush()
		r := row{text: e.effect(t), line: t.At, machine: "(no call)"}
		if event < len(tr.Events) {
			ev := &tr.Events[event]
			r.machine, r.pc = e.event(ev, t.Args), ev.PC
			event++
			calls++
		}
		out = append(out, r)
	}
	until(-1)
	flush()
	return append(out, row{machine: e.machineEnd(tr), text: e.textEnd(text), line: text.At, ends: true})
}

// event describes what the code did. Nobody knows how many arguments a call passes, so
// it shows as many registers as the text prints arguments, and the words put on the stack.
func (e *explained) event(ev *machine.Event, printed []replay.Value) string {
	switch ev.Kind {
	case machine.Store:
		return fmt.Sprintf("%#x store %s = %s", ev.PC, e.address(ev.Addr), e.word(ev.Value, ev.FPValue))
	case machine.Alloc:
		length := ""
		if ev.AllocLen >= 0 {
			length = fmt.Sprintf(" of length %d", ev.AllocLen)
		}
		return fmt.Sprintf("%#x new %s%s = %s", ev.PC, e.class(ev.AllocClass), length, e.word(ev.Result, false))
	}
	var args []string
	cc, _ := sdk.DartRegisterCallingConvention(e.img.Version, e.isARM64())
	general, fp := cc.GPR, cc.FirstFPU
	for _, v := range printed {
		if v.Kind == replay.Double && fp < cc.FirstFPU+len(cc.FPUName) {
			args = append(args, fmt.Sprintf("%s=%s", e.location(mem.Loc{Kind: mem.FPReg, N: fp}), e.word(ev.FP[fp], true)))
			fp++
		}
		if len(general) > 0 {
			args = append(args, fmt.Sprintf("%s=%s", e.location(mem.Loc{Kind: mem.Reg, N: general[0]}), e.word(ev.Regs[general[0]], false)))
			general = general[1:]
		}
	}
	for n, w := range ev.Stack {
		if ev.Passed>>n&1 == 1 {
			args = append(args, fmt.Sprintf("[sp+%d]=%s", 8*n, e.word(w, false)))
		}
	}
	return fmt.Sprintf("%#x call %s(%s) = %s", ev.PC, e.callee(ev.Target), strings.Join(args, ", "), e.word(ev.Result, false))
}

func (e *explained) callee(t machine.Target) string {
	switch {
	case t.Stub != "":
		return "stub " + t.Stub
	case t.Closure:
		return "a closure"
	case t.VA != 0:
		return e.functionAt(t.VA)
	case t.Indirect:
		return fmt.Sprintf("selector %d", t.Slot)
	}
	return "an unknown target"
}

func (e *explained) functionAt(va uint64) string {
	fn, _ := e.img.Func(va)
	return cmp.Or(e.img.Symtab()[fn.VA], fn.Name, fmt.Sprintf("%#x", va))
}

func (e *explained) machineEnd(tr *machine.Trace) string {
	switch tr.Exit {
	case machine.Returned:
		second, fp := "X1", "D0"
		first := "X0"
		if !e.isARM64() {
			first, second, fp = "RAX", "RDX", "XMM0"
		}
		where := map[uint8]string{judge.X0: first, judge.D0: fp, judge.Pair: first + " and " + second}[e.loc.Where]
		return fmt.Sprintf("returns %s=%s, %s=%s, %s=%s; the callers read %s", first, e.word(tr.X0, false), second, e.word(tr.X1, false),
			fp, e.word(tr.D0, true), cmp.Or(where, "nobody knows what"))
	case machine.Threw:
		return "throws " + cmp.Or(tr.ExitStub, "in the last call")
	case machine.Steps:
		return "has not ended after the steps allowed"
	}
	return strings.TrimSpace(fmt.Sprintf("%s %s %s", tr.Exit, tr.Reason, tr.ExitStub))
}

func (e *explained) effect(t replay.Effect) string {
	values := func(list []replay.Value) string {
		var out []string
		for _, v := range list {
			out = append(out, e.value(v))
		}
		return strings.Join(out, ", ")
	}
	switch t.Kind {
	case machine.Store:
		to := e.address(t.Base.Bits + uint64(t.Offset))
		if t.Base.Kind == replay.Fresh || t.Base.Kind == replay.Tainted {
			to = fmt.Sprintf("%s.f%d", e.value(t.Base), t.Offset)
		}
		return fmt.Sprintf("line %d store %s = %s", t.At, to, e.value(t.Val))
	case machine.Alloc:
		length := ""
		if t.Val.Kind != 0 {
			length = " of length " + e.value(t.Val)
		}
		return fmt.Sprintf("line %d new %s%s = %s", t.At, cmp.Or(t.Callee, "object"), length, e.value(t.Base))
	}
	return fmt.Sprintf("line %d call %s(%s)", t.At, cmp.Or(t.Callee, "<not said>"), values(t.Args))
}

func (e *explained) textEnd(t replay.Outcome) string {
	at := fmt.Sprintf("line %d ", t.At)
	switch t.Exit {
	case machine.Returned:
		if t.Pair {
			return at + "returns " + e.value(t.Ret) + " and " + e.value(t.Ret2)
		}
		return at + "returns " + e.value(t.Ret)
	case machine.Threw:
		if t.Reason == "" {
			return at + "throws " + e.value(t.Ret)
		}
		return at + "throws " + t.Reason
	case machine.Steps:
		return at + "does not end"
	}
	return at + "cannot be followed: " + strings.TrimSpace(t.Reason+" "+t.Ret.Why)
}

func (e *explained) value(v replay.Value) string {
	out := ""
	switch v.Kind {
	case replay.Int:
		out = strconv.FormatInt(int64(v.Bits), 10)
	case replay.Double:
		out = e.word(v.Bits, true)
	case replay.Bool, replay.Null, replay.Ref:
		out = e.word(v.Bits, false)
	case replay.Str:
		out = strconv.Quote(v.Str)
	case replay.Fresh:
		out = fmt.Sprintf("T%d", v.Bits)
	case replay.Pair:
		out = "two values"
	case replay.Tainted:
		return "<not known: " + v.Why + ">"
	default:
		return "nothing"
	}
	for _, alt := range v.Alts {
		out += fmt.Sprintf(" or %d", int64(alt))
	}
	return out
}

// word describes a machine word. An even one can be a Smi, so both numbers are given.
func (e *explained) word(w uint64, fp bool) string {
	if fp {
		return strconv.FormatFloat(math.Float64frombits(w), 'g', -1, 64)
	}
	full := w
	if e.img.Compressed && w&1 == 1 && w < 1<<32 {
		if _, ok := e.img.ObjectAt(w | mem.HeapBase); ok || isFresh(w|mem.HeapBase) {
			full = w | mem.HeapBase
		}
	}
	switch {
	case isFresh(full):
		if n := slices.Index(e.objects, full); n >= 0 {
			return fmt.Sprintf("M%d", n+1)
		}
		return fmt.Sprintf("%#x (a new box)", full)
	case machine.IsPoison(w):
		return "what a call has left behind"
	case full == e.img.Null():
		return "null"
	case full == e.img.Bool(true):
		return "true"
	case full == e.img.Bool(false):
		return "false"
	}
	if s, ok := e.img.ObjectAt(full); ok {
		if s.IsStr {
			return strconv.Quote(s.Str)
		}
		return fmt.Sprintf("%#x (%s)", full, e.class(s.Class))
	}
	switch {
	case w != 0 && latentObject(w) == w:
		return fmt.Sprintf("%#x (object)", w)
	case w&1 == 0 && w != 0:
		return fmt.Sprintf("%#x (%d, or the Smi %d)", w, int64(w), int64(w)>>1)
	}
	return fmt.Sprintf("%#x (%d)", w, int64(w))
}

// isFresh reports whether a word points to where a run allocates.
func isFresh(w uint64) bool {
	return w&1 == 1 && w >= facts.FreshBase && w < mem.HeapBase+mem.ImageSize
}

func (e *explained) class(id int32) string {
	if c, ok := e.img.Class(id); ok && c.Name != "" {
		return c.Name
	}
	return fmt.Sprintf("class %d", id)
}

// address names a place in memory as the text does, with the offset from the tagged pointer.
func (e *explained) address(addr uint64) string {
	switch object := latentObject(addr); {
	case object != 0:
		return fmt.Sprintf("%#x.f%d", object, int64(addr-object))
	case isFresh(addr | 1):
		for n, object := range slices.Backward(e.objects) {
			if addr >= object-1 {
				return fmt.Sprintf("M%d.f%d", n+1, int64(addr-object))
			}
		}
	case addr >= e.img.PoolBase() && addr < e.img.PoolBase()+1<<28:
		return fmt.Sprintf("pool+%#x", addr-e.img.PoolBase())
	case addr >= e.img.ThrBase() && addr < e.img.PoolBase():
		return fmt.Sprintf("THR+%#x", addr-e.img.ThrBase())
	case addr >= e.img.StaticBase() && addr < machine.StackBase:
		return fmt.Sprintf("static field %#x", addr-e.img.StaticBase())
	}
	return fmt.Sprintf("[%#x]", addr)
}

func (e *explained) location(at mem.Loc) string {
	switch at.Kind {
	case mem.Reg:
		if e.isARM64() {
			return fmt.Sprintf("X%d", at.N)
		}
		return strings.ToUpper(sdk.X86RegName(at.N))
	case mem.FPReg:
		if e.isARM64() {
			return fmt.Sprintf("D%d", at.N)
		}
		return fmt.Sprintf("XMM%d", at.N)
	case mem.StackSlot:
		return fmt.Sprintf("stack slot %d", at.N)
	case mem.CallResult:
		switch {
		case at.N >= machine.FPResult:
			return fmt.Sprintf("floating point result of call %d", at.N-machine.FPResult)
		case at.N >= machine.SecondResult:
			return fmt.Sprintf("second result of call %d", at.N-machine.SecondResult)
		}
		return fmt.Sprintf("result of call %d", at.N)
	}
	return fmt.Sprintf("%s, %d bytes,", e.address(at.Addr), at.Width)
}

func (e *explained) isARM64() bool { return e.img.Arch == binfmt.ArchARM64 }

// lastBlock is the instruction with which the run has left the function: the only one in an
// executed block that nothing comes behind.
func (e *explained) lastBlock(tr *machine.Trace) uint64 {
	for _, va := range slices.Sorted(maps.Keys(tr.Blocks)) {
		for {
			i, ok := e.code.At(va)
			if !ok || len(i.Next) > 1 || len(i.Next) == 1 && i.Next[0] != i.End {
				break
			}
			if len(i.Next) == 0 {
				return va
			}
			if va = i.End; tr.Blocks[va] {
				break
			}
		}
	}
	return 0
}

// printCode writes the instructions around pc, by address.
func (e *explained) printCode(pc uint64) {
	const around = 8
	all := e.code.All()
	slices.Sort(all)
	at, _ := slices.BinarySearch(all, pc)
	for _, va := range all[max(0, at-around):min(len(all), at+around+1)] {
		fmt.Fprintf(e.out, "%s%#x  %s\n", mark(va == pc), va, e.disassemble(va))
	}
}

func (e *explained) disassemble(va uint64) string {
	i, ok := e.code.At(va)
	if !ok {
		return ""
	}
	out := ""
	if e.isARM64() {
		inst, err := arm64.DecodeInst([]byte{byte(i.Raw), byte(i.Raw >> 8), byte(i.Raw >> 16), byte(i.Raw >> 24)})
		if out = inst.String(); err != nil {
			out = fmt.Sprintf(".word %#x", i.Raw)
		}
	} else {
		out = x86.InstText(i.X)
	}
	switch {
	case i.Stub != "":
		out += "  ; " + i.Stub
	case i.Call && i.Target != 0:
		out += "  ; " + e.functionAt(i.Target)
	case i.Target != 0:
		out += fmt.Sprintf("  ; %#x", i.Target)
	}
	return out
}
