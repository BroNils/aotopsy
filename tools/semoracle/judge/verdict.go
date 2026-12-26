// Package judge compares what the machine code of a function did in one run
// (machine.Trace) with what its pseudocode claims (replay.Outcome) and gives a verdict
// (tools/semoracle/RULES.md R1 to R3, R7, R8, R10, R16, R21). `differs` accuses the
// text of a false statement, `equal` ends the search. What is not proved is neither.
//
// # What is compared
//
// The calls, one after the other: kind, callee and arguments. In front of every call and
// of the exit, the stores since the call before. At every call and at the exit, the new
// objects that somebody else can see by then. At last the exit itself. The first
// difference decides, wherever a component that the text leaves open lies in front of it:
// an open component only limits agreement, also within one effect.
//
// Two orders of effects count as the same if nothing can observe the difference:
//
//   - Stores to different addresses between the same two calls. A Dart isolate has no
//     other observer than code that is called, and what the function itself loads is
//     evaluated in the order of the text. Stores to one address keep their order, and
//     none of them may be missing, even if a later one hides it. Stores that overlap
//     without starting at the same address leave the verdict open (store-order).
//   - Allocations, and stores into a new object, up to the point where a call can reach
//     the object or the function returns (R2). Nothing else knows the object.
//   - A store in front of, or behind, a range, null, late initialisation or division
//     check: the text does not print them (R21), so it cannot say where they are.
//
// A type test is no observer when it passes, but one that fails throws. A store on the
// other side of a type test therefore leaves the verdict open (store-order).
//
// # Runs that end in an implicit check (R21)
//
// If the text prints the check that the machine ended in, both have come to an end, and
// everything is compared as at a return. The text does not say which check of a kind it
// prints. If it does not print as many as the code has, the machine can have ended in one
// that is not printed, and what only the text does by then proves nothing. The verdict
// stays open (honest, implicit-check): coverage does not ask for a block that only throws,
// so no other vector would answer for what the text does in front of it.
//
// If the text prints this check and has gone past it to an end, its condition is wrong
// (throw-missing, or thrown if it ends in another one), again only if it prints as many as
// the code has. If it has given up, it may have been behind the check or in front of it, and
// the verdict stays open. If it does not print this kind of check, the run is as good as its
// beginning (thin, implicit-check), and what comes behind has to be covered by another vector.
//
// What the machine has done counts in any case: its calls and stores, and the last value in
// each slot of a new object that somebody else can see, which some store of the text to that
// slot has to have.
//
// # Integers (R1)
//
// At a place that holds tagged values the text has to give the Dart integer. A literal
// that is the raw word there is a false statement (smi-literal), a computed value that
// agrees only as the raw word leaves the verdict open (smi-notation), and a value that is
// passed on unchanged is compared by word. At a place with untagged integers a number
// agrees with itself only. What place is which follows from what the machine writes there
// (a compressed field, a pointer, an odd word that is no pointer) and from what the code
// does with it (reader.signARM64). If nothing says it, the agreement of an integer rests
// on a claim about the place.
//
// Each place is read in one way in all vectors, so a claim that one vector rests on can be
// proved by another: a word that is a pointer shows a tagged place, an odd one that is no
// pointer an untagged one. Combine puts them together. The same holds for the parameters.
// The replay reads them as the raw words they are (R9) and marks from where on that made a
// difference (replay.Outcome.RawFrom). A parameter is shown to be untagged when a vector
// gave it an odd word that is no pointer and the code ran to a compared end: code tests
// the tag of a tagged int and would have read behind it. The exception is code that knows
// a parameter to be a Smi and does not test it. The compiler passes an int that is not
// null untagged, but not to closures, dynamic invocation forwarders and, in 2.10, members
// of the number classes (SDK @2.10.0
// pkg/vm/lib/transformations/type_flow/unboxing_info.dart:105-114, 194-216, @3.13.0
// :115-133, 209-271), so the parameters of these are never shown to be untagged. Natives
// and functions that the VM knows by name take tagged ones as well. The snapshot does not
// say which those are; if one of them does arithmetic on a parameter without testing its
// tag, the text's words pass for integers here.
//
// # Marks
//
// Behind Outcome.RawFrom a difference is real only if the parameters are untagged. If the
// code proves that, it counts. Otherwise it leaves the verdict open (smi-notation), until
// Combine finds another vector that proves it: that `<` stands for `<=` can show for one
// number only, and that one can be even. Behind Outcome.BoxFrom agreement leaves the verdict open
// (box-assumed), and a difference is one: the vector has made the object a box, and the
// text is wrong for it. The same holds behind Outcome.AddressFrom (address-bits), where the text
// says something about the address of an object. Behind Outcome.ObjectsFrom agreement does so too (object-equality), and a
// difference is one only if the text is wrong whatever the class of the objects says is equal, see
// Finding.Difference. Differences in front of the marks are never touched.
//
// # Reasons
//
// A Finding of Compare that is not equal has one of these reasons, or, if the machine or
// the replay has given up, the reason of package machine or replay:
//
//	differs     call-missing, call-extra      the text makes another number of calls
//	            callee, selector              another callee, for certain
//	            argument, argument-extra      a wrong argument, or one too many: more than the
//	                                          code passes, or in a register that some caller
//	                                          of the function has lost by then
//	            store-missing, store-extra    a store that only one side makes
//	            store-value                   another value stored
//	            object                        a new object where the other side has none,
//	                                          or one object where the other has two
//	            object-class, object-length   another class or length
//	            object-slot                   another content of a new object
//	            result, result-kind           another result; one value instead of a record
//	            thrown                        another error or another exception
//	            throw-missing, throw-extra    only one side throws
//	            smi-literal                   an integer literal in the wrong notation
//	            text-steps                    the text does not end
//	honest      args                          the callee takes an argument that is not
//	                                          printed, or a printed one that it may not take
//	            argument-open, store-open,    a component that the text leaves open; the
//	            result-open, thrown-open      Detail says why
//	            object-open                   class, length, type arguments or another operand
//	                                          of an allocation that is not printed
//	            callee-open                   the text does not say who is called
//	            call-or-load                  a difference behind an operator that was taken
//	                                          for a call, where another can be that call
//	            implicit-check                both sides end in a check of one kind, of which
//	                                          the code has another number than the text
//	            type-test                     a type test that the text leaves out
//	            store-order                   see above
//	            smi-notation, box-assumed,    see above
//	            object-equality, address-bits
//	            return-location               nobody says where the result is (R3)
//	            record-shape                  nobody says what the fields of a record that is
//	                                          returned in two registers are called
//	            string-content                a string whose characters nobody knows
//	            no-return                     the text goes on behind a call that does not
//	                                          return
//	thin        implicit-check                the run ended in a check that the text does
//	                                          not print (R21); everything before it agrees
//	            machine-steps                 the same at the end of the machine's steps
//
// The empty Verdict means that the vector says nothing: a Fault, which no program would
// have run into (reason fault).
//
// Of the reasons of Combine, no-input says that no vector was left, and coverage that not
// everything that the caller counts was reached.
package judge

import (
	"slices"
	"strings"
)

// Verdict is what the oracle says about a function, or about one vector.
type Verdict string

const (
	Differs    Verdict = "differs"
	Unmodelled Verdict = "unmodelled"
	Unreadable Verdict = "unreadable" // from the caller, when text.Parse refuses the text
	Honest     Verdict = "honest"
	Thin       Verdict = "thin"
	Equal      Verdict = "equal"
)

// Verdicts are all there are, in the order of the table in tools/semoracle/RULES.md: an earlier
// verdict of one vector decides.
var Verdicts = []Verdict{Differs, Unmodelled, Unreadable, Honest, Thin, Equal}

// Finding is a verdict with its reason. Vector is the caller's number of the vector,
// Line the line in the source given to text.Parse and PC the address in the code where
// the decision fell, 0 when there is none.
type Finding struct {
	Verdict Verdict
	Reason  string
	Detail  string
	Vector  int
	Line    int
	PC      uint64
	// NamesUnverified says that a printed callee could not be checked, because nothing in
	// the file names the function that is called (R16).
	NamesUnverified bool

	rests []claim // all that the agreement of this vector rests on
	early string  // with rests: why the run ended in front of the function's end
	shows []claim // what this vector proves
	// wrong is what this finding is if the claims in rests are proved: a difference.
	wrong     *Finding
	onObjects bool // see Difference
}

// Covers reports whether the blocks that the vector's run has executed count as covered:
// everything they compute was compared, and the verdict is equal or, if other vectors prove
// what it rests on, becomes that in Combine.
func (f Finding) Covers() bool {
	return f.Verdict == Equal || f.Verdict == Honest && len(f.rests) > 0 && f.early == "" && f.wrong == nil
}

// Difference reports whether f is a difference, also one that rests on claims, and whether it
// lies behind a comparison of objects whose class decides it (replay.Outcome.ObjectsFrom). Then it
// counts only if there is one too if that comes out otherwise, which the caller has to find out.
func (f Finding) Difference() (is, onObjects bool) {
	return f.Verdict == Differs || f.wrong != nil, f.onObjects
}

// Doubted is f for a caller that does not know whether a program can come to it: a
// difference, also one that rests on claims, leaves the verdict open then, for that reason.
func (f Finding) Doubted(reason, detail string) Finding {
	of := &f
	if f.wrong != nil {
		of = f.wrong
	}
	if of.Verdict != Differs {
		return f
	}
	return Finding{
		Verdict: Honest, Reason: reason, Detail: "differs " + detail + ": " + strings.TrimSpace(of.Reason+" "+of.Detail),
		Vector: f.Vector, Line: of.Line, PC: of.PC, NamesUnverified: f.NamesUnverified,
	}
}

// claim says that a place holds tagged, or untagged, integers.
type claim struct {
	place  place
	tagged bool
}

// place is something that is read in one way in all vectors.
type place struct {
	kind placeKind
	pc   uint64 // of the call or store
	n    int    // number of the parameter, or of the argument's location
}

type placeKind uint8

const (
	parameter placeKind = iota
	argument
	storedAt
	result
)

// Combine gives the verdict of a function from the findings of its vectors, in the order
// of Verdicts. covered of reachable are the blocks that the vectors which Covers reports
// have executed: in a run that ended in an implicit check or out of steps nobody has
// compared what the last blocks computed. Findings without a verdict count for nothing.
func Combine(perVector []Finding, covered, reachable int) Finding {
	names := false
	var decided []Finding
	for _, f := range perVector {
		if f.Verdict != "" {
			decided = append(decided, f)
			names = names || f.NamesUnverified
		}
	}
	if len(decided) == 0 {
		out := Finding{Verdict: Unmodelled, Reason: "no-input"}
		if len(perVector) > 0 {
			out.Detail = perVector[0].Detail
		}
		return out
	}
	settle(decided)
	best := decided[0]
	for _, f := range decided[1:] {
		if slices.Index(Verdicts, f.Verdict) < slices.Index(Verdicts, best.Verdict) {
			best = f
		}
	}
	switch {
	case best.Verdict == Thin && slices.ContainsFunc(decided, func(f Finding) bool { return f.Verdict == Equal }):
		// Some runs ended early. Others did not, and only those count as coverage.
		best = Finding{Verdict: Equal}
		fallthrough
	case best.Verdict == Equal:
		if covered < reachable {
			best = Finding{Verdict: Thin, Reason: "coverage"}
		}
	}
	best.NamesUnverified = names
	best.rests, best.early, best.shows, best.wrong = nil, "", nil, nil
	return best
}

// settle turns findings that only rest on claims into equal ones, or into differences, where
// another vector has proved the claims and none has proved the opposite (R1).
func settle(findings []Finding) {
	shown := map[claim]bool{}
	for _, f := range findings {
		for _, c := range f.shows {
			shown[c] = true
		}
	}
	for n := range findings {
		f := &findings[n]
		if f.Verdict != Honest || len(f.rests) == 0 {
			continue
		}
		if !slices.ContainsFunc(f.rests, func(c claim) bool {
			return !shown[c] || shown[claim{c.place, !c.tagged}]
		}) {
			switch {
			case f.wrong != nil:
				f.Verdict, f.Reason, f.Detail, f.Line, f.PC = f.wrong.Verdict, f.wrong.Reason, f.wrong.Detail, f.wrong.Line, f.wrong.PC
			case f.early != "":
				f.Verdict, f.Reason, f.Detail = Thin, f.early, ""
			default:
				f.Verdict, f.Reason, f.Detail = Equal, "", ""
			}
		}
	}
}

// memberOf is a function's name without its class.
func memberOf(name string) string { return name[strings.LastIndexByte(name, '.')+1:] }
