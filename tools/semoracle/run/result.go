package run

import "aotopsy/tools/semoracle/judge"

// Config bounds the work on one function. A zero field has its default.
type Config struct {
	Vectors  int    // that are judged, 48
	MaxSteps int    // instructions of one run, 20000
	Seed     uint64 // 1
}

// Result is what the oracle says about one function. Function leaves Sample and TextPath,
// where the text came from (R19), to its caller.
type Result struct {
	Sample, Func string
	VA           uint64
	Finding      judge.Finding
	Vectors      int // that were judged
	// Covered of Reachable are the points of the code that vectors with a complete
	// comparison have reached, see the package comment.
	Covered, Reachable int
	NamesUnverified    bool
	TextPath           string
}
