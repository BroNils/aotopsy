package replay

import (
	"unicode/utf16"

	"aotopsy/tools/semoracle/machine"
	"aotopsy/tools/semoracle/text"
)

// Strings. `s[i]` is a String of one character, and s.codeUnitAt(i) the number of that
// character (SDK @3.13.0 sdk/lib/core/string.dart, String.[] and String.codeUnitAt). The code
// makes both without a call where it can: it loads the code unit, and the String from a table
// of the VM, see facts.Image.Populate.

// stringElement is why `x[i]` is open where only the code says that x is a String.
const stringElement = "string-element"

// isString reports whether v is a String for certain.
func (r *replayer) isString(v Value) bool {
	class := int32(-1)
	switch v.Kind {
	case Str:
		return true
	case Fresh:
		if v.off == 0 {
			class = r.fresh(v).class
		}
	case Ref:
		class = r.knownClassAt(v.Bits)
	}
	return r.isStringClass(class)
}

func (r *replayer) isStringClass(class int32) bool {
	return class >= 0 && (int(class) == r.ct.OneByteString || int(class) == r.ct.TwoByteString)
}

// codeUnit is the number of character i of s. ok is false if s is no String, or if nobody knows
// the number: then why it is not known is the result.
func (r *replayer) codeUnit(s, i Value, at any) (Value, bool) {
	if s.Kind != Str {
		v, e := r.index(s, i, at)
		return v, e.isString && v.Kind != Tainted
	}
	if s.Origin == Literal && len(r.strings(s.Str)) == 0 {
		return tainted("string identity"), false // the printer may have cut it off
	}
	i, why := r.integer(i, "[]")
	if why != "" {
		return tainted(why), false
	}
	n, ok := r.settle(i)
	if !ok {
		return tainted("smi-notation"), false
	}
	units := utf16.Encode([]rune(s.Str))
	if n >= uint64(len(units)) {
		return tainted("index out of range"), false // Dart throws
	}
	return Value{Kind: Int, Bits: uint64(units[n]), Origin: Loaded}, true
}

// character is the String with one code unit.
func (r *replayer) character(unit Value) Value {
	if unit.Kind == Tainted {
		return unit
	}
	n, ok := r.settle(unit)
	switch {
	case unit.Kind != Int || !ok:
		return tainted("smi-notation")
	case n > 0xffff || utf16.IsSurrogate(rune(n)):
		return tainted("string-content")
	}
	return Value{Kind: Str, Str: string(rune(n)), Origin: Computed}
}

// codeUnitAt is s.codeUnitAt(i) where the code computes it itself. ok is false where the text
// says that it calls the method. If the code does not, and s or i is open, so is the number.
func (r *replayer) codeUnitAt(s, i Value, at any) (v Value, ok bool) {
	fits := r.fits("codeUnitAt")
	if fits == yes {
		return Value{}, false
	}
	v, ok = r.codeUnit(s, i, at)
	isOpen := s.Kind == Tainted || i.Kind == Tainted || s.Kind == Str && s.Origin == Literal && len(r.strings(s.Str)) == 0
	return v, ok || fits == no && isOpen || r.stoppedInCheck()
}

// fromCharCode is String.fromCharCode(n), with or without `new`, in the same way.
func (r *replayer) fromCharCode(args []text.Arg) (v Value, ok bool) {
	if len(args) != 1 || r.fits("fromCharCode") != no {
		return Value{}, false
	}
	n, why := r.integer(r.unbox(r.eval(args[0].Value)), "[]")
	if why != "" {
		return tainted(why), true
	}
	return r.character(n), true
}

// equalStrings is a == b where one of them is a String for certain and the code calls the `==` of
// a String for it. It can be the one of either: for a String both say the same, and the compiler
// calls that of the constant for `s == "x"` too.
func (r *replayer) equalStrings(a, b Value, at any) (v Value, ok bool) {
	if !r.isString(a) && !r.isString(b) || r.namesNextCallee() {
		return Value{}, false
	}
	for _, args := range [][]Value{{a, b}, {b, a}} {
		if r.fits("==", args...) == yes {
			return r.invoke("==", args, at), true
		}
	}
	return Value{}, false
}

// stoppedInCheck reports whether the machine has ended in a check that a text leaves out, and
// calls nothing more in front of that (R21).
func (r *replayer) stoppedInCheck() bool {
	if r.upcoming() != nil || r.tr.Exit != machine.Threw {
		return false
	}
	m, _ := machine.Model(r.img.Version, r.img.Arch, r.tr.ExitStub)
	return m.Implicit
}
