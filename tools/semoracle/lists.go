// Package semoracle holds what the code of the execution oracle needs of testdata at build
// time. It is built in and not read, so that no run can go on without it.
package semoracle

import _ "embed"

// NeverHeldOut are the names of functions, one on each line, that somebody has read before
// the population held-out was drawn (RULES.md R17). They are of our own reference builds.
//
//go:embed testdata/never-held-out.txt
var NeverHeldOut string
