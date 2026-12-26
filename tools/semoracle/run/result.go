// Package run judges one function as a whole: it makes input vectors for its machine code,
// runs code and text on each (packages machine and replay), compares them (package judge) and
// combines the findings (tools/semoracle/RULES.md R4 and R5). It also holds the
// self-test, which shows that the oracle tells right texts from wrong ones. Function needs
// the build tag semoracle.
//
// # Vectors
//
// A vector is a seed, which decides every word that nothing else does, and words, kinds of
// words and classes for some places. A parameter has the same word in every place where a
// calling convention can have it (R9). The first vectors have only a seed. Between them they
// have every combination of the states of the stack limit and of the allocation area and, if
// the code looks into the arguments descriptor, the descriptors that direct callers pass.
//
// What a place holds follows from how the code uses it, which machine.Trace says. A word
// that the code goes through is a pointer; one that it compares with a bool is a bool; one
// that it computes with, or asks to be less than something, is a number, in the form that
// the place has: a double, any integer,
// a Smi in a tagged field, or what does not fit a Smi in a _Mint. An integer is never an
// address of the oracle. An object gets a class if the code decides something on its header,
// or if the replay says that it needs one: that of a box where the code reads the number in
// it, or the class that the object is known to have, because it is the first argument of a
// member of that class or has passed a type test for it. What the text calls a field is no
// evidence of a class. An object that the text takes for a number gets no other class than
// that of a box: for another one, right text would be wrong as well.
//
// The replay and the judge take a class for a fact only if it is known in that way, or if
// the code has compared the class id with it and found it.
//
// A vector is repaired until this holds, and is judged only then. A repair changes a word
// only to one of a more certain sort (seeded, number, pointer, chosen) or gives an object its
// first class, so that no repair undoes another, and there are at most maxRepairs of pointers
// and as many of all others. A vector that still faults says nothing, nor does one that no program
// can make (inputs.isPlausible). If a later run shows that some place holds a tagged word,
// the vectors that had something else there are dropped.
//
// From there, each comparison that a run or the text has made is taken as a lead. The words
// that had a part in it are changed so that the comparison goes the other way, or so that its
// operands become equal or one apart, or a double is NaN. That uses the constants of code and
// text without looking for them. Outcomes that no run has had come first. The others are tried
// in up to waysTried different ways through the function, the rarest first, because equal
// operands show a wrong comparison only where the result depends on it. In turn with these,
// numbers are set to boundary values (limits, doubles and extremes).
//
// The search ends with a difference; when the text is equal and nothing is left to try, after
// at least enough vectors; or when it has used up the vectors of the Config, or its budget: as
// many steps (machine.Trace.Steps) as so many runs of the longest sort take. A function that
// can still be equal gets half of the Config's vectors again for each of its points, unless it
// is only thin and nothing new has been reached for long. Of the runs with more events than
// longRun, or without an end, only longRuns are judged, and later runs are stopped early
// (shortRun). All of this is counted, not timed.
//
// # Coverage
//
// A function is equal only if vectors have reached every point of its code and its text, and
// thin otherwise. The points are
//
//   - the basic blocks that a path from the entry leads to (machine.Blocks);
//   - both outcomes of every instruction with a condition in them (machine.Outcomes):
//     conditional branches, selects, sets and comparisons, and the minimum and maximum of
//     doubles, whose outcome is the operand that they take;
//   - the same outcomes for each way into the block, if there are several (machine.Ways):
//     what is compared can come from another place on each of them;
//   - for every comparison without sign, a number that is negative as one with sign, on the
//     side that is no length: the text may have lost that there is no sign;
//   - for every integer that is compared as a double, a negative number at least as large as
//     the other side: the text may have lost the sign, and a smaller one does not show it; and
//   - both answers to every question of the text (text.Conditions), so that nothing is
//     printed that no vector has replayed.
//
// A point counts only when the vector's comparison was complete and agrees
// (judge.Finding.Covers). Blocks that only call a stub which the text leaves out by design
// are no points, nor are the outcomes that lead to them (R4, R21). But if the text prints an
// implicit check, by a call of its stub or by an operator that divides, the blocks that
// throw for it are points. An outcome behind which the code goes through its own null, such
// as the default of a switch over a sealed class, is none: no program gets there. Nor is one
// for a way on which the code compares only constants with each other.
//
// Some outcomes are impossible for reasons that the search does not know, as in `if (a < b)
// ... if (a <= b) ... if (a > b) ... if (a >= b)`, or because of what holds in every turn of
// a loop (bwRMinMax on x86-64). Such a function stays thin.
//
// # Results
//
// A Result depends on the arguments of Function only, not on other functions, on the order of
// calls or on what runs at the same time. Beyond the reasons of package judge a Finding here
// can have
//
//	unreadable  syntax         package text refuses the text
//	honest      length-open    a difference for a number below zero, in a place where a
//	                           growable list has its length, of an object that can be one
//	thin        budget        the steps were used up
//	            vectors        the vectors were, and something was left to try
//	unmodelled  indirect-jump  a jump whose targets nobody knows
//	            code           code that nobody can decode
//	            engine         Unicorn has failed
package run

import (
	"fmt"
	"strings"

	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/judge"
)

// Config bounds the work on one function. A zero field has its default.
type Config struct {
	Vectors  int    // that are judged, 48, see the package comment for when there are more
	MaxSteps int    // of one run, 20000, see machine.Trace.Steps
	Seed     uint64 // 1
}

// Result is what the oracle says about one function. Function leaves Population, Sample, Size,
// Quick and TextPath, where the text came from (R19), to its caller.
type Result struct {
	Population   string
	Sample, Func string
	VA           uint64
	// ID stands for the function where its name and address may not be shown, see Key.
	ID      string `json:",omitempty"`
	Size    int    // of the code in bytes
	Finding judge.Finding
	// AfterCall says that a difference needs a call that changes memory (R7).
	AfterCall bool
	Vectors   int // that were judged
	// Covered of Reachable are the points of code and text that vectors with a complete
	// comparison have reached, see the package comment.
	Covered, Reachable int
	NamesUnverified    bool
	TextPath           string
	// Quick says that the function is in the quick tier too.
	Quick bool
}

// Key is what a function is called in a results file and in a baseline: its address and its
// name, or for a function of a real app the Rank that it was drawn by, #<16 hex digits> (R17).
func (r Result) Key() string {
	switch {
	case r.ID != "":
		return r.ID
	case IsRealApp(r.Sample):
		return hiddenKey(r.Sample, facts.Func{VA: r.VA})
	}
	return strings.TrimSpace(fmt.Sprintf("%#x %s", r.VA, r.Func))
}

func hiddenKey(sample string, fn facts.Func) string {
	return fmt.Sprintf("#%016x", Rank(sample, fn.VA))
}

// public is what may be shown of a result, to a file, to the terminal or to a reader of the
// repository. Of a function of a real app that is its key, but no name, address, size, or
// anything else with text or a place in it; of a held-out function it is the verdict alone.
// Whatever prints or stores results goes through this first. Doing it twice changes nothing.
func (r Result) public() Result {
	switch {
	case r.Population == HeldOut:
		return Result{Population: r.Population, Quick: r.Quick, Finding: judge.Finding{Verdict: r.Finding.Verdict}}
	case !IsRealApp(r.Sample):
		return r
	}
	reason := r.Finding.Reason
	if words := strings.Fields(reason); len(words) > 2 {
		reason = words[0] // "stub new C": only a stub of the VM has a name of one word
	}
	return Result{
		Population: r.Population, Sample: r.Sample, ID: r.Key(), AfterCall: r.AfterCall, Vectors: r.Vectors,
		Covered: r.Covered, Reachable: r.Reachable, NamesUnverified: r.NamesUnverified, TextPath: r.TextPath, Quick: r.Quick,
		Finding: judge.Finding{Verdict: r.Finding.Verdict, Reason: reason},
	}
}
