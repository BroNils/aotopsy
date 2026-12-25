package replay

import (
	"testing"

	"aotopsy/internal/binfmt"
	"aotopsy/tools/semoracle/facts"
	"aotopsy/tools/semoracle/mem"
)

// objectOf is a world with these classes and nothing else, whose first parameter points at an
// object of the class with id. The code reads 4 bytes of it at each of the offsets.
func objectOf(t *testing.T, id int32, classes []facts.Class, offsets ...uint64) (*world, uint64) {
	t.Helper()
	w := newWorld(t)
	w.img = facts.Synthetic("3.13.0", binfmt.ArchARM64, true, nil, classes, nil)
	w.m = mem.New(1, mem.Layout{Compressed: true, WordSize: 8, DartVersion: "3.13.0"})
	w.img.Populate(w.m)
	p := w.m.Pointer(4)
	w.arg(0, p)
	w.m.SetClass(p, uint32(id))
	for _, off := range offsets {
		w.reads(p-1+off, 4, false)
	}
	return w, p
}

// The text prints a private name with its library key, which facts leaves out.
func TestPrivateFieldNames(t *testing.T) {
	const load = "return arg0._x@0150898;"
	one := []facts.Class{{ID: classShape, Name: "Shape", Super: -1, SizeBytes: 16, Fields: map[int]string{8: "_x"}}}
	w, p := objectOf(t, classShape, one, 8)
	if o := w.run("dynamic arg0", load); o.Ret.Kind == Tainted || uint32(o.Ret.Bits) != uint32(w.m.Load(p+7, 4, 0, mem.Machine)) {
		t.Errorf("a private field is %v", o.Ret)
	}

	// Without the key nobody knows which of two fields of one name the text means, not even
	// where the code reads only one of them.
	for what, classes := range map[string][]facts.Class{
		"two of one class": {{ID: classRect, Name: "Rect", Super: -1, SizeBytes: 24, Fields: map[int]string{8: "_x", 12: "_x"}}},
		"one of a superclass": {
			{ID: classShape, Name: "Shape", Super: -1, SizeBytes: 16, Fields: map[int]string{8: "_x"}},
			{ID: classRect, Name: "Rect", Super: classShape, SizeBytes: 24, Fields: map[int]string{12: "_x"}},
		},
		"one of a superclass of the superclass": {
			{ID: classShape, Name: "Shape", Super: -1, SizeBytes: 16, Fields: map[int]string{8: "_x"}},
			{ID: classCircle, Name: "Circle", Super: classShape, SizeBytes: 16},
			{ID: classRect, Name: "Rect", Super: classCircle, SizeBytes: 24, Fields: map[int]string{12: "_x"}},
		},
	} {
		for _, read := range []uint64{8, 12} {
			w, _ := objectOf(t, classRect, classes, read)
			if o := w.run("dynamic arg0", load); o.Ret.Kind != Tainted || o.Ret.Why != "ambiguous field _x@0150898" {
				t.Errorf("%s, the code reads offset %d: %v", what, read, o.Ret)
			}
		}
	}
}
