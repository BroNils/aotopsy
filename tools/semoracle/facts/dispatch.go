package facts

import (
	"fmt"
	"maps"
	"math"
	"slices"
)

// dispatchSlot is one element of the dispatch table: the payload it leads to, 0
// for the null error stub, and the known functions that share it.
type dispatchSlot struct {
	va      uint64
	members []member
}

// member is a function by its class and its name in there, with library key.
type member struct {
	owner int32
	name  string
}

// dispatchRows is the dispatch table by selector offset.
type dispatchRows struct {
	targets map[int][]uint64
	// unexplained are the slots with code of which no function is known that a
	// class can inherit.
	unexplained map[int]uint64
}

// DispatchTargets lists the payloads a dispatch table call can reach, by address.
// selectorOffset is the SDK's: the table index is class id + selectorOffset, and
// the immediate in the code is lower by sdk.DispatchTableOriginElement (SDK
// @3.13.0 runtime/vm/compiler/backend/flow_graph_compiler_arm64.cc:627).
//
// The table packs the rows of all selectors into each other. A row has a slot for
// every concrete class that inherits an implementation from itself or a
// superclass, not from an interface, and the slots of abstract classes in between
// are free for other rows (SDK @2.10.0
// runtime/vm/compiler/aot/dispatch_table_generator.cc:493-529, @3.13.0 :498-534).
// Overrides are compiled for the classes the program allocates (SDK @3.13.0
// runtime/vm/compiler/aot/precompiler.cc:1675); any other class can have its
// superclass's code instead. So a function can be in the row at an offset only if
// it lies in the slot of a concrete class that inherits it, and if every concrete,
// allocated class below its own, that one included, that declares the name itself
// has its own function in its slot.
//
// What a class of the snapshot finds in its slot is never missing if the snapshot
// has the Function. The precompiler drops some (SDK @3.13.0
// runtime/vm/compiler/aot/precompiler.cc:2143). When such a function shares its
// code with one that is still there, only the latter is considered; when no
// function that a class can inherit is known for the code, it is listed wherever a
// concrete class has it in its slot.
//
// The result can be empty for a real call. There can also be too many targets:
// selectors that no class has in common can have the same offset, and where a class
// only inherits, a neighbouring row can look like its own.
func (i *Image) DispatchTargets(selectorOffset int) []uint64 {
	out := slices.Clone(i.rows.targets[selectorOffset])
	for n, va := range i.rows.unexplained {
		id := n - selectorOffset
		if id < 0 || id > math.MaxInt32 || i.hierarchy.Abstract[id] {
			continue
		}
		if _, ok := i.classes[int32(id)]; ok {
			out = append(out, va)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// maxSuperChain bounds the classes of a chain of superclasses. The rows are worked out
// from the heirs of every class, which grow with the square of that length. No class of
// the sample corpus has more than 30 ancestors, its interfaces included.
const maxSuperChain = 256

// indexDispatch works out i.rows from i.dispatch. It refuses a longer chain than
// maxSuperChain, which a cycle of a malformed snapshot is too.
func (i *Image) indexDispatch() error {
	// The concrete classes that inherit from each class, itself included.
	heirs := map[int32][]int32{}
	for _, id := range slices.Sorted(maps.Keys(i.classes)) {
		if i.hierarchy.Abstract[int(id)] {
			continue
		}
		at := id
		for n := 0; ; n++ {
			c, ok := i.classes[at]
			if !ok {
				break
			}
			if n == maxSuperChain {
				return fmt.Errorf("class %d has more than %d superclasses", id, maxSuperChain-1)
			}
			heirs[at] = append(heirs[at], id)
			at = c.Super
		}
	}

	i.rows = dispatchRows{targets: map[int][]uint64{}, unexplained: map[int]uint64{}}
	slotsOf := map[member][]int{}
	for n, s := range i.dispatch {
		explained := false
		for _, m := range s.members {
			if len(heirs[m.owner]) > 0 {
				explained = true
				slotsOf[m] = append(slotsOf[m], n)
			}
		}
		if s.va != 0 && !explained {
			i.rows.unexplained[n] = s.va
		}
	}
	for m, slots := range slotsOf {
		type declaration struct {
			class int32
			va    uint64
		}
		var own []declaration
		for _, id := range heirs[m.owner] {
			if at := slotsOf[member{id, m.name}]; len(at) > 0 && !i.idle[id] {
				own = append(own, declaration{id, i.dispatch[at[0]].va})
			}
		}
		va := i.dispatch[slots[0]].va
		seen := map[int]bool{}
		for _, n := range slots {
			for _, id := range heirs[m.owner] {
				offset := n - int(id)
				if seen[offset] {
					continue
				}
				seen[offset] = true
				if !slices.ContainsFunc(own, func(d declaration) bool {
					at := int(d.class) + offset
					return at < 0 || at >= len(i.dispatch) || i.dispatch[at].va != d.va
				}) {
					i.rows.targets[offset] = append(i.rows.targets[offset], va)
				}
			}
		}
	}
	return nil
}
