//go:build semoracle

package run

import (
	"errors"
	"maps"
	"slices"

	"aotopsy/internal/binfmt"
	"aotopsy/internal/cluster"
	"aotopsy/internal/sdk"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/mem"
	"aotopsy/tools/semoracle/replay"
	"aotopsy/tools/semoracle/text"
)

const (
	bases      = 4  // vectors in which nothing is chosen, for each descriptor
	enough     = 16 // vectors, if the text is equal by then
	maxRepairs = 8  // of pointers, and as many of everything else
	runsFor    = 6  // runs of the machine for each vector that may be judged
	hardTries  = 6  // for an outcome
	softTries  = 3  // for operands in a certain order, in each way
	waysTried  = 6
	longRun    = 300 // events
	longRuns   = 2   // that are judged
	shortRun   = 10  // part of the steps that a run gets when no more long ones are judged
	budget     = 20  // steps of all runs together, in runs of the longest sort
)

func (c Config) withDefaults() Config {
	if c.Vectors == 0 {
		c.Vectors = 48
	}
	if c.MaxSteps == 0 {
		c.MaxSteps = 20000
	}
	if c.Seed == 0 {
		c.Seed = 1
	}
	return c
}

// Function judges the text src of the function fn: it makes vectors, runs the machine code
// and the text on each, compares them and combines the findings. The result depends on its
// arguments only.
func Function(img *facts.Image, src string, fn facts.Func, cfg Config) Result {
	r := Result{Func: fn.Name, VA: fn.VA}
	s, finding := newSearch(img, src, fn, cfg.withDefaults())
	if s == nil {
		r.Finding = finding
		return r
	}
	s.run()

	r.Vectors, r.Covered, r.Reachable = len(s.findings), s.reached(), s.reachable()
	r.Finding = judge.Combine(s.findings, r.Covered, r.Reachable)
	switch v := r.Finding.Verdict; {
	case s.err != nil:
		r.Finding = judge.Finding{Verdict: judge.Unmodelled, Reason: engineReason, Detail: s.err.Error()}
	case s.isSpent() && (v == judge.Thin || v == judge.Equal):
		r.Finding = judge.Finding{Verdict: judge.Thin, Reason: "budget", NamesUnverified: r.Finding.NamesUnverified}
	case v == judge.Equal && !s.hasTriedAll():
		r.Finding = judge.Finding{Verdict: judge.Thin, Reason: "vectors", NamesUnverified: r.Finding.NamesUnverified}
	}
	r.NamesUnverified = r.Finding.NamesUnverified
	return r
}

// search is the work on one function.
type search struct {
	*inputs
	fn  facts.Func
	ast *text.Func
	cfg Config
	loc judge.ReturnLoc

	// blocks and points are what counts as coverage, true when a vector whose findings
	// cover its run has reached them.
	blocks map[uint64]bool
	points map[goal]bool
	free   map[goal]bool // conditions with a way, see isFixed

	// done is what any run has done, had what one has done whose text went to its end, and
	// covered what one has done that covers.
	done, had, covered map[goal]bool
	tries              map[goal]int
	hard, soft         []proposal        // for points of coverage, and for the other goals
	ways               map[goal][]uint64 // in which an order has been proposed
	queued             map[goal]int      // proposals that have been put into soft
	numberGoals        int               // for how many numbers, see numbers.go
	endless            map[goal]bool     // numbers, without a way, that a run does not come to its end with
	gone               map[uint64]int    // vectors by way
	seen               []judged          // to vary
	findings           []judge.Finding
	runs, steps, long  int
	lastNew            int  // number of the last vector that has reached a new point
	hopeless           bool // the verdict can no longer be equal
	err                error
}

// judged is a vector as it was in the end, with its run.
type judged struct {
	v       *vector
	tr      *machine.Trace
	answers []replay.Answer
	f       judge.Finding
	// whole says that the replay did not have to give up, so that everything in the run has
	// been compared, or left open.
	whole bool
}

// newSearch reads the text and the code. Without a search the finding says why there is none.
func newSearch(img *facts.Image, src string, fn facts.Func, cfg Config) (*search, judge.Finding) {
	ast, err := text.Parse(src)
	if err != nil {
		return nil, judge.Finding{Verdict: judge.Unreadable, Reason: "syntax", Detail: err.Error()}
	}
	unmodelled := func(err error) (*search, judge.Finding) {
		reason := "code"
		if errors.Is(err, machine.ErrIndirectJump) {
			reason = "indirect-jump"
		}
		return nil, judge.Finding{Verdict: judge.Unmodelled, Reason: reason, Detail: err.Error()}
	}
	blocks, slow, err := machine.Blocks(img, fn)
	if err != nil {
		return unmodelled(err)
	}
	code, err := machine.Decode(img, fn)
	if err != nil {
		return unmodelled(err)
	}
	printed := printedChecks(ast)
	blocks = slices.DeleteFunc(blocks, func(va uint64) bool {
		return slices.Contains(slow, va) && !printed[checkIn(img, code, va)]
	})
	outcomes, err := machine.Outcomes(img, fn, blocks)
	if err != nil {
		return unmodelled(err)
	}
	s := &search{
		inputs: newInputs(img, fn, code, ast, cfg.Seed), fn: fn, ast: ast, cfg: cfg, loc: judge.ReturnOf(img, fn),
		blocks: map[uint64]bool{}, points: map[goal]bool{}, free: map[goal]bool{},
		done: map[goal]bool{}, had: map[goal]bool{}, covered: map[goal]bool{}, tries: map[goal]int{}, ways: map[goal][]uint64{}, gone: map[uint64]int{},
		queued: map[goal]int{}, endless: map[goal]bool{},
	}
	for _, va := range blocks {
		s.blocks[va] = false
	}
	ways, err := machine.Ways(img, fn)
	if err != nil {
		return unmodelled(err)
	}
	for _, o := range outcomes {
		g := goal{pc: o.PC, outcome: true, held: o.Held}
		s.points[g] = false
		for _, g.via = range ways[o.PC] {
			s.points[g] = false
		}
	}
	for _, c := range text.Conditions(ast) {
		s.points[goal{asked: c.X, outcome: true, held: c.Held}] = false
	}
	return s, judge.Finding{}
}

// printedChecks are the implicit checks that the text makes: calls of their stubs, and
// operators that throw when they divide by zero.
func printedChecks(ast *text.Func) map[string]bool {
	out := map[string]bool{}
	for _, x := range text.Exprs(ast) {
		if text.Divisor(x) != nil {
			out[machine.DivisionByZero] = true
		}
		if x, ok := x.(*text.Call); ok {
			if id, ok := x.Fn.(*text.Ident); ok {
				out[machine.CheckName(id.Name)] = true
			}
		}
	}
	return out
}

// checkIn names the implicit check that the block at va throws for, "" if it does not.
func checkIn(img *facts.Image, code *machine.Decoded, va uint64) string {
	for {
		i, ok := code.At(va)
		if !ok {
			return ""
		}
		if m, _ := machine.Model(img.Version, img.Arch, i.Stub); m.Effect == machine.Throws && m.Implicit {
			return machine.CheckName(i.Stub)
		}
		if len(i.Next) != 1 || i.Next[0] != i.End {
			return ""
		}
		va = i.End
	}
}

// reachable is the number of points that count as coverage.
func (s *search) reachable() int {
	n := len(s.blocks)
	for g, covered := range s.points {
		if covered || !s.isFixed(g) {
			n++
		}
	}
	return n
}

func (s *search) reached() int {
	n := 0
	for _, yes := range s.blocks {
		if yes {
			n++
		}
	}
	for _, yes := range s.points {
		if yes {
			n++
		}
	}
	return n
}

// isFixed reports whether an outcome is wanted for a way on which nothing from outside had a
// part in what was compared: the code comes with constants there.
func (s *search) isFixed(g goal) bool {
	if g.via == 0 {
		return false
	}
	free, seen := s.free[goal{pc: g.pc, via: g.via}]
	return seen && !free
}

func (s *search) run() {
	if s.takesDescriptor() {
		s.descriptors = descriptorsFor(s.img, s.fn, len(s.ast.Params))
	}
	for n := range bases * max(1, len(s.descriptors)) {
		if s.over() {
			return
		}
		s.try(s.base(n))
	}
	for n := 0; !s.over(); n++ {
		if p, ok := s.next(n); ok {
			s.reach(p)
			continue
		}
		first := bases * max(1, len(s.descriptors))
		switch {
		case len(s.seen) == 0 && n >= first:
			return
		case len(s.seen) < bases && n < first:
			// The first ones have faulted, or have turned out to be no inputs.
			s.try(s.base(first + n))
		case len(s.findings) >= enough && s.verdict() == judge.Equal && s.hasTriedAll():
			return
		default:
			from := s.seen[n%min(len(s.seen), first)]
			v, changed := s.variation(from.v, from.tr, n)
			if !changed {
				v = s.base(2*first + n) // no number to vary
			}
			s.try(v)
		}
	}
}

// over reports whether the search has come to its end: at a difference, which decides the
// verdict, or when it has used up its vectors, runs or steps. What cannot be modelled can lie
// behind one of several ways through the function, and a difference on another one counts
// more. But if none of the first vectors can be modelled, that is unlikely.
func (s *search) over() bool {
	unmodelled := 0
	for _, f := range s.findings {
		switch f.Verdict {
		case judge.Differs:
			return true
		case judge.Unmodelled:
			unmodelled++
		}
	}
	if s.err != nil || s.isSpent() || unmodelled == len(s.findings) && unmodelled >= bases {
		return true
	}
	if len(s.findings) < s.cfg.Vectors && s.runs < runsFor*s.cfg.Vectors {
		return false
	}
	// A function that can still be equal gets half as many again for each of its points. Any
	// other verdict would only change with a difference, which the first ones have looked for.
	most := s.cfg.Vectors + s.cfg.Vectors*s.reachable()/2 + softTries*s.numberGoals
	if len(s.findings) >= most || s.runs >= runsFor*most {
		return true
	}
	switch s.verdict() {
	case judge.Equal:
		return false
	case judge.Thin:
		return len(s.findings)-s.lastNew >= 2*s.cfg.Vectors // what is open is probably impossible
	}
	return true
}

// verdict is what the vectors say so far.
func (s *search) verdict() judge.Verdict {
	return judge.Combine(s.findings, s.reached(), s.reachable()).Verdict
}

// hasTriedAll reports whether nothing is left that a vector could still show.
func (s *search) hasTriedAll() bool {
	s.soft = s.open(s.soft, softTries)
	return len(s.soft) == 0
}

// open are the proposals for a goal that is still open and has not been tried so often.
func (s *search) open(queue []proposal, tries int) []proposal {
	return slices.DeleteFunc(queue, func(p proposal) bool { return s.tries[p.goal] >= tries || s.met(p.goal) })
}

// isSpent reports whether the runs have taken all the steps that a function gets.
func (s *search) isSpent() bool { return s.steps >= budget*s.cfg.MaxSteps }

// machine runs a vector. When enough long runs have been judged, the others are stopped
// early.
func (s *search) machine(m *mem.Memory, in machine.Input) (*machine.Trace, error) {
	limit := s.cfg.MaxSteps
	if s.long >= longRuns {
		limit = max(1, limit/shortRun)
	}
	tr, err := machine.Run(s.img, s.fn, m, in, limit)
	if s.runs++; err != nil {
		return nil, err
	}
	s.steps += tr.Steps
	return tr, nil
}

// next is the next proposal for a goal that is still open. What no run has done comes first,
// and what is no point of coverage takes turns with other numbers.
func (s *search) next(turn int) (proposal, bool) {
	take := func(queue *[]proposal, n int) (proposal, bool) {
		p := (*queue)[n]
		*queue = slices.Delete(*queue, n, n+1)
		s.tries[p.goal]++
		return p, true
	}
	if s.hard = s.open(s.hard, hardTries); len(s.hard) > 0 {
		for _, isNew := range []func(g goal) bool{
			func(g goal) bool { return g.via == 0 && !s.done[g] || g.via != 0 && !s.done[g.anyWay()] },
			func(g goal) bool { return !s.done[g] },
		} {
			if n := slices.IndexFunc(s.hard, func(p proposal) bool { return isNew(p.goal) }); n >= 0 {
				return take(&s.hard, n)
			}
		}
		return take(&s.hard, 0)
	}
	// Other numbers are also the last resort for what nothing else has reached. Behind the
	// vectors that every function gets they are no more than that.
	isLate, isOpen := len(s.findings) >= s.cfg.Vectors, s.reached() < s.reachable()
	if turn%2 == 1 && (isOpen || turn%4 == 1 && !isLate) || s.hasTriedAll() {
		return proposal{}, false
	}
	// A way that few vectors have gone is one that much depends on. The numbers wait until all
	// points of coverage are reached, without which the function is not equal anyway.
	rarest := -1
	for n, p := range s.soft {
		if p.number != 0 && isOpen {
			continue
		}
		if rarest < 0 || s.gone[p.way] < s.gone[s.soft[rarest].way] {
			rarest = n
		}
	}
	if rarest < 0 {
		return proposal{}, false
	}
	return take(&s.soft, rarest)
}

func (s *search) met(g goal) bool {
	if g.block {
		covered, counts := s.blocks[g.pc]
		return covered || !counts
	}
	if _, counts := s.points[g.ordered(0)]; (g.outcome || g.negative) && !counts {
		return true // it leads to a slow path only
	}
	if g.number != 0 && s.endless[g.inAnyWay()] {
		return true
	}
	return s.covered[g] || s.hopeless && s.had[g] || s.isFixed(g)
}

// try runs and judges a vector, after the repairs that it needs. A vector that no program
// could have made says nothing.
func (s *search) try(v *vector) {
	faults, others := 0, 0
	for !s.isSpent() {
		m, in := s.memory(v), s.input(v)
		tr, err := s.machine(m, in)
		if err != nil {
			s.err = err
			return
		}
		if s.learn(v, tr) {
			s.recount()
		}
		if tr.Exit == machine.Fault {
			if faults++; faults <= maxRepairs && s.repairFault(v, tr.BadBase) {
				continue
			}
			if faults <= maxRepairs && s.repairTested(v, tr) {
				continue
			}
			if s.excuse(tr.BadBase) {
				// The last thing that the text has asked there is no question for an input either.
				if a := asDecisions(replay.Run(s.ast, tr, m, s.img, in, 0).Answers); len(a) > 0 {
					last := a[len(a)-1]
					delete(s.points, goal{asked: last.goal.asked, outcome: true, held: last.Held})
				}
			}
			if len(s.seen) == 0 {
				s.propose(v, tr, nil) // another class, or another outcome, may lead out of here
			}
			return
		}
		others++
		mayRepair := others <= maxRepairs
		// The class comes first, since it says what the fields of an object can hold.
		if mayRepair && (s.repairTested(v, tr) || s.repairNumbers(v, tr)) {
			continue
		}
		if tr.Exit == machine.Steps || len(tr.Events) > longRun {
			// The hundredth turn of a loop says what the second one has said, for much more
			// time in the replay.
			if s.long++; s.long > longRuns {
				return
			}
		}
		s.prove(v, tr, m)
		out := replay.Run(s.ast, tr, m, s.img, in, 0)
		if mayRepair && s.repairUnknown(v, tr, out) {
			continue
		}
		if !s.isPlausible(v, tr) {
			return
		}
		f := s.compare(tr, out, m, in)
		if is, _ := f.Difference(); f.Verdict == judge.Honest && !is && !f.Covers() && s.hasLeast(v) {
			return // the replay cannot read that number everywhere, which says nothing about the text
		}
		if len(s.seen) == 0 {
			// What led out of a fault leads into it again. Now there is a better start.
			s.startOver()
		}
		s.record(judged{v: v, tr: tr, answers: out.Answers, f: f, whole: out.Exit != machine.Unmodelled})
		s.propose(v, tr, out.Answers)
		return
	}
}

func (s *search) propose(v *vector, tr *machine.Trace, answers []replay.Answer) {
	way := s.wayOf(tr)
	for _, p := range s.proposals(v, tr, answers) {
		if p.outcome || p.block || p.negative || p.objects || p.odd != (mem.Loc{}) {
			if _, counts := s.points[p.goal]; !counts {
				p.via = 0
			}
			switch {
			case s.met(p.goal):
			case p.isLast:
				s.hard = slices.Insert(s.hard, 0, p)
			default:
				s.hard = append(s.hard, p)
			}
			continue
		}
		ways := s.ways[p.goal]
		if !slices.Contains(ways, way) {
			if len(ways) == waysTried {
				continue
			}
			s.ways[p.goal] = append(ways, way)
		}
		// Of the proposals for one goal the first ones are taken first, and no more of them.
		if p.way = way; s.queued[p.goal] < softTries && !s.met(p.goal) {
			if s.queued[p.goal]++; p.number != 0 && s.queued[p.goal] == 1 {
				s.numberGoals++
			}
			s.soft = append(s.soft, p)
		}
	}
}

// reach tries a proposal. The order of two operands has been tried in the way of the
// vector that it comes from if they have it in the changed vector.
func (s *search) reach(p proposal) {
	before, long := len(s.seen), s.long
	s.try(s.apply(p))
	wanted := p.goal.inAnyWay()
	if p.number != 0 && s.long > long {
		s.endless[wanted] = true
	}
	if p.way == 0 || len(s.seen) <= before {
		return
	}
	last := s.seen[len(s.seen)-1]
	_, reached := last.reaches()
	if p.number != 0 {
		reached = s.numbersReached(s.uses(last.v, last.tr), s.allDecisions(last.tr, last.answers), 0)
	}
	if slices.Contains(reached, wanted) {
		s.covered[p.goal] = true
	}
}

// reaches lists the outcomes that a vector has had, of the code and of the text, and the
// orders of operands.
func (j judged) reaches() (outcomes, orders []goal) {
	for _, d := range slices.Concat(ofCode(j.tr), asDecisions(j.answers)) {
		g := d.goal
		if order, ok := orderOf(d.Decision); ok {
			g.order = order
			orders = append(orders, g)
			g.order = 0
		}
		g.outcome, g.held = true, d.Held
		if outcomes = append(outcomes, g); d.Via != 0 {
			g.via = d.Via
			outcomes = append(outcomes, g)
		}
	}
	return outcomes, orders
}

// excuse takes an outcome out of what has to be covered if every run that has it ends in the
// fault b: the straight line of code behind it puts null into a register and goes through
// that. So ends a switch over a sealed class for an object of no class in it. It reports
// whether that is so.
func (s *search) excuse(b *machine.BadBase) bool {
	if b.Base != mem.Null || len(b.From) > 0 {
		return false
	}
	at, ok := s.code.At(b.After.PC)
	if !ok || len(at.Next) != 2 {
		return false
	}
	dead := at.Next[0]
	if b.After.Held {
		dead = at.Next[1]
	}
	reserved := uint32(1<<sdk.X86THR | 1<<sdk.X86PP)
	if s.img.Arch == binfmt.ArchARM64 {
		reserved = 1<<sdk.ARM64NullReg | 1<<sdk.ARM64THR | 1<<sdk.ARM64PP
	}
	var made uint32 // registers that the line has set to constants
	va := dead
	for n := 0; va != b.PC; n++ {
		i, _ := s.code.At(va)
		if len(i.Next) != 1 || i.Call || n > 32 {
			return false
		}
		if made &^= i.Writes; i.Reads&^(reserved|made) == 0 {
			made |= i.Writes
		}
		va = i.Next[0]
	}
	if i, _ := s.code.At(b.PC); i.Reads&made == 0 {
		return false
	}
	maps.DeleteFunc(s.points, func(g goal, _ bool) bool { return g.pc == b.After.PC && g.held == b.After.Held })
	entries := 0
	for _, from := range s.code.All() {
		if i, _ := s.code.At(from); slices.Contains(i.Next, dead) {
			entries++
		}
	}
	if entries == 1 {
		delete(s.blocks, dead)
		maps.DeleteFunc(s.points, func(g goal, _ bool) bool { return g.via == dead })
	}
	return true
}

// recount judges by the vectors that are still plausible, after something has been learned
// about the places that they fill.
func (s *search) recount() {
	all := s.seen
	s.seen, s.findings, s.lastNew, s.hopeless = nil, nil, 0, false
	clear(s.queued) // a goal that was met has lost its proposals, and can be open again
	s.done, s.had, s.covered, s.free = map[goal]bool{}, map[goal]bool{}, map[goal]bool{}, map[goal]bool{}
	for va := range s.blocks {
		s.blocks[va] = false
	}
	for g := range s.points {
		s.points[g] = false
	}
	for _, j := range all {
		if s.isPlausible(j.v, j.tr) {
			s.record(j)
		}
	}
}

// startOver forgets what has been proposed.
func (s *search) startOver() {
	s.hard, s.soft = nil, nil
	s.numberGoals = 0
	clear(s.queued)
	clear(s.tries)
	clear(s.ways)
}

// record takes a finding, and what its vector has reached.
func (s *search) record(j judged) {
	f := s.doubted(j.f, j.v, j.tr) // s.seen keeps the other one, since more can be learned
	covers, before := f.Covers(), s.reached()
	defer func() {
		if s.reached() > before {
			s.lastNew = len(s.seen)
		}
	}()
	s.seen = append(s.seen, j)
	f.Vector = len(s.seen)
	s.findings = append(s.findings, f)
	s.hopeless = s.hopeless || f.Verdict == judge.Honest && !covers
	s.gone[s.wayOf(j.tr)]++
	for va := range j.tr.Blocks {
		if _, counts := s.blocks[va]; counts && covers {
			s.blocks[va] = true
		}
	}
	for _, d := range j.tr.Decisions {
		if at := (goal{pc: d.PC, via: d.Via}); d.Via != 0 {
			s.free[at] = s.free[at] || d.Left.From|d.Right.From != 0
		}
	}
	outcomes, orders := j.reaches()
	u := s.uses(j.v, j.tr)
	// A point that only a vector shows.
	add := func(point goal) {
		if _, known := s.points[point]; !known {
			s.points[point] = false
		}
	}
	counts := func(d machine.Decision, held bool) bool {
		_, counts := s.points[goal{pc: d.PC, outcome: true, held: held}]
		return counts
	}
	var signs []signOf
	for _, d := range j.tr.Decisions {
		if point, reached, ok := s.negatives(u, d); ok && counts(d, point.held) {
			add(point)
			outcomes = append(outcomes, reached...)
		}
		if _, reached, ok := s.pair(j.tr, d); ok && reached {
			outcomes = append(outcomes, goal{pc: d.PC, objects: true})
		}
		for _, sign := range s.signsAsDoubles(u, d) {
			if !counts(d, true) && !counts(d, false) {
				break
			}
			if add(sign.point); sign.reached {
				outcomes = append(outcomes, sign.point)
			}
			if n := slices.Index(sign.words, j.tr.Sources[sign.n].Word); n >= 0 {
				outcomes = append(outcomes, sign.point.ordered(n+1))
				signs = append(signs, sign)
			}
		}
	}
	for _, x := range j.tr.Sources {
		// Where the code throws for the number, it has only compared it.
		if s.isGiven(x.At) && x.Word&1 == 1 && !s.isObject(x.Word) && j.tr.Exit == machine.Returned {
			outcomes = append(outcomes, goal{odd: x.At})
		}
	}
	outcomes = append(outcomes, s.numbersReached(u, s.allDecisions(j.tr, j.answers), s.wayOf(j.tr))...)
	for _, g := range slices.Concat(outcomes, orders) {
		s.done[g], s.had[g] = true, s.had[g] || j.whole
		if covers {
			s.covered[g] = true
			if _, counts := s.points[g]; counts {
				s.points[g] = true
			}
		}
	}
	// If no number that has been tried makes the side negative, the code has seen to that.
	for _, sign := range signs {
		all := covers
		for n := range sign.words {
			all = all && s.covered[sign.point.ordered(n+1)]
		}
		if all {
			s.covered[sign.point], s.points[sign.point] = true, true
		}
	}
}

// takesDescriptor reports whether the code looks into the arguments descriptor. It does so
// before anything else, so a run whose descriptor is some other word shows it.
func (s *search) takesDescriptor() bool {
	v := s.base(0)
	tr, err := s.machine(s.memory(v), s.input(v))
	if err != nil {
		s.err = err
		return false
	}
	s.learn(v, tr)
	return s.tagged[s.descriptorAt()]
}

// descriptorsKey is the key of the table that descriptorsFor keeps with an image: the
// descriptors that direct calls pass, by callee.
type descriptorsKey struct{}

// descriptorsFor are the addresses of the descriptors that callers of fn pass. If no direct
// call shows one, they are the smallest of the pool that have an argument for every printed
// parameter.
func descriptorsFor(img *facts.Image, fn facts.Func, params int) []uint64 {
	found := img.Derived(descriptorsKey{}, func() any { return descriptorsByCallee(img) }).(map[uint64][]int)[fn.VA]
	if len(found) == 0 {
		byCount := map[int]int{}
		for n := 0; ; n++ {
			p, ok := img.Pool(n)
			if !ok {
				break
			}
			if d := p.ArgsDesc; d != nil && d.TypeArgs == 0 && len(d.Names) == 0 && d.Count >= max(params, 1) {
				if _, known := byCount[d.Count]; !known {
					byCount[d.Count] = n
				}
			}
		}
		for count := max(params, 1); count < 16 && len(found) < 2; count++ {
			if n, ok := byCount[count]; ok {
				found = append(found, n)
			}
		}
	}
	var out []uint64
	for _, n := range found {
		out = append(out, img.PoolWord(n))
	}
	return out
}

func descriptorsByCallee(img *facts.Image) map[uint64][]int {
	out := map[uint64][]int{}
	for _, fn := range img.Funcs() {
		d, err := machine.Decode(img, fn)
		if err != nil {
			continue
		}
		for _, va := range d.All() {
			i, _ := d.At(va)
			if !i.Call || i.Target == 0 {
				continue
			}
			n, ok := d.Descriptor(i)
			callee, isFunc := img.Func(i.Target)
			if p, _ := img.Pool(n); ok && isFunc && p.ArgsDesc != nil && p.Kind == cluster.PoolTagged && !slices.Contains(out[callee.VA], n) {
				out[callee.VA] = append(out[callee.VA], n)
			}
		}
	}
	for _, found := range out {
		slices.Sort(found) // the order of the instructions is not fixed
	}
	return out
}

// Run runs a case. open gives the image of a sample.
func (c Case) Run(open func(sample string) (*facts.Image, error), cfg Config) (Result, error) {
	if c.IsSynthetic() {
		img, fn := c.image()
		r := Function(img, c.Text, fn, cfg)
		r.Sample = c.Sample
		return r, nil
	}
	img, err := open(c.Sample)
	if err != nil {
		return Result{}, err
	}
	n := slices.IndexFunc(img.Funcs(), func(f facts.Func) bool { return f.Name == c.Func })
	if n < 0 {
		return Result{}, errors.New("self-test case " + c.Name + ": " + c.Sample + " has no function " + c.Func)
	}
	r := Function(img, c.Text, img.Funcs()[n], cfg)
	r.Sample = c.Sample
	return r, nil
}

// image is that of a case with its own code: f, g, which returns at once, and a function that
// calls f and adds 1 to what it returns, so that the result is known to be in X0.
func (c Case) image() (*facts.Image, facts.Func) {
	bytes := func(words ...uint32) []byte {
		var out []byte
		for _, w := range words {
			out = append(out, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
		}
		return out
	}
	const ret = 0xD65F03C0
	f := facts.Func{VA: 0x1000, Size: 4 * len(c.Code), Name: c.Func, Code: bytes(c.Code...)}
	g := facts.Func{VA: 0x2000, Size: 4, Name: "g", Code: bytes(ret)}
	// stp x29, x30, [x15, #-16]!; bl f; add x0, x0, #1; ldp x29, x30, [x15], #16; ret
	caller := facts.Func{VA: 0x3000, Size: 20, Name: "caller", Code: bytes(0xA9BF79FD, 0x97FFF7FF, 0x91000400, 0xA8C179FD, ret)}
	return facts.Synthetic("3.13.0", binfmt.ArchARM64, true, []facts.Func{f, g, caller}, nil, nil), f
}
