package facts

import (
	"strings"
	"testing"

	"aotopsy/internal/binfmt"
)

// The dispatch rows are worked out from the heirs of every class, which grow with the square
// of the length of a chain of superclasses. A chain far longer than any program's is refused.
func TestLongSuperclassChainsAreRefused(t *testing.T) {
	const first = 500
	chain := func(n int) []Class {
		var out []Class
		for i := range n {
			super := int32(-1)
			if i > 0 {
				super = int32(first + i - 1)
			}
			out = append(out, Class{ID: int32(first + i), Super: super})
		}
		return out
	}
	index := func(classes []Class) error {
		return Synthetic("3.13.0", binfmt.ArchARM64, true, nil, classes, nil).indexDispatch()
	}
	if err := index(chain(maxSuperChain)); err != nil {
		t.Errorf("a chain of %d classes: %v", maxSuperChain, err)
	}
	cycle := []Class{{ID: first, Super: first + 1}, {ID: first + 1, Super: first}}
	for what, classes := range map[string][]Class{"one more": chain(maxSuperChain + 1), "a cycle": cycle} {
		if err := index(classes); err == nil || !strings.Contains(err.Error(), "superclasses") {
			t.Errorf("%s: %v", what, err)
		}
	}
}
