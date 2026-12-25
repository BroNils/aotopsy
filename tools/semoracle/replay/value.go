package replay

import (
	"math"
	"slices"

	"aotopsy/tools/semoracle/mem"
)

// Kind is the sort of thing a Value is. The zero Kind is no value at all, as in
// the Val of a call.
type Kind uint8

const (
	Int     Kind = iota + 1 // Bits: a number, or a machine word the text does not say how to read
	Double                  // Bits: IEEE 754
	Bool                    // Bits: the address of true or false
	Null                    // Bits: the address of null
	Ref                     // Bits: the full tagged address of an object the machine sees too
	Str                     // Str: the characters of a literal
	Fresh                   // Bits: the number of an object the text allocates, from 1; see Alloc effects
	Pair                    // a record of two values, only as the result: Outcome.Ret and Ret2
	Tainted                 // Why: the text does not say the value
)

// Origin is where a value came from.
type Origin uint8

const (
	Literal  Origin = iota // printed as such
	Loaded                 // read from memory, and passed on unchanged
	Computed               // the result of an operation or an allocation
	FromCall               // the result of call number Call, unchanged
	Param                  // a parameter, unchanged
)

// Value is one value of the text. Bits is what comes out when every machine word
// in the text's expressions is read as it is. A tagged word can also stand for the
// Dart integer in it, and the text does not say which (docs/rsi/ORACLE.md R1):
// Alts are the results under the other readings, those equal to Bits left out. The
// same goes for an integer that the text stores into a tagged field and reads again.
// Alts is set in effects and results only.
type Value struct {
	Kind   Kind
	Bits   uint64
	Str    string
	Origin Origin
	Why    string // of Tainted
	Call   int    // of FromCall: the n-th machine.Call event, whose other result registers may be meant
	Alts   []uint64

	// readings are what the value is under each way to read the words it was made
	// from. The first is Bits. A nil slice means that the reading does not matter.
	readings []reading
	bare     bool  // a word that nothing has been done with
	off      int64 // of Fresh: how far the address lies behind the object's own
}

// reading is one possible value. The bits of known say which sites it depends on,
// those of dart which of them it reads as a Dart integer instead of a raw word. A
// site is a place of the text that yields a word: it is read in one way throughout.
type reading struct {
	bits        uint64
	known, dart uint64
}

// maxReadings bounds the readings of one value. Beyond it the value is tainted.
const maxReadings = 16

func tainted(why string) Value { return Value{Kind: Tainted, Origin: Computed, Why: why} }

func number(v int64) Value { return Value{Kind: Int, Bits: uint64(v), Origin: Computed} }

func double(f float64) Value {
	return Value{Kind: Double, Bits: math.Float64bits(f), Origin: Computed}
}

func (v Value) float() float64 { return math.Float64frombits(v.Bits) }

// as returns v with another origin.
func (v Value) as(o Origin) Value {
	v.Origin = o
	return v
}

// all are the readings of v, at least one.
func (v Value) all() []reading {
	if v.readings == nil {
		return []reading{{bits: v.Bits}}
	}
	return v.readings
}

// same reports whether all readings give one value.
func same(rs []reading) bool {
	return !slices.ContainsFunc(rs, func(r reading) bool { return r.bits != rs[0].bits })
}

// raw is v read as the machine word it is.
func (v Value) raw() Value {
	v.readings, v.bare = nil, false
	return v
}

// withReadings is a value of kind k with the given readings.
func (r *replayer) withReadings(k Kind, rs []reading) Value {
	if len(rs) == 0 {
		return tainted("smi-notation")
	}
	v := Value{Kind: k, Bits: rs[0].bits, Origin: Computed}
	switch {
	case same(rs):
	case len(rs) > maxReadings:
		return tainted("smi-notation")
	default:
		v.readings = rs
	}
	return v
}

// live leaves out the readings that contradict what the replay has assumed.
func (r *replayer) live(v Value) []reading {
	rs := v.all()
	if r.assumed == 0 || v.readings == nil {
		return rs
	}
	return slices.DeleteFunc(slices.Clone(rs), func(x reading) bool { return x.dart&r.assumed != 0 })
}

// settle is the one value that v has under every reading. Where only the reading of
// parameters matters, they are taken for the raw words they are, and the outcome
// says from where on (R1, R9).
func (r *replayer) settle(v Value) (uint64, bool) {
	rs := r.live(v)
	if same(rs) {
		return rs[0].bits, true
	}
	var params uint64
	for _, x := range rs {
		params |= x.dart & r.params
	}
	kept := slices.DeleteFunc(slices.Clone(rs), func(x reading) bool { return x.dart&params != 0 })
	if params == 0 || !same(kept) {
		return 0, false
	}
	r.assumed |= params
	if r.out.RawFrom < 0 {
		r.out.RawFrom = len(r.out.Effects)
	}
	return kept[0].bits, true
}

// site is the bit of the place at that yields a word, 0 when there are too many.
func (r *replayer) site(at any) uint64 {
	bit, ok := r.sites[at]
	if !ok {
		if len(r.sites) < 64 {
			bit = 1 << len(r.sites)
		}
		r.sites[at] = bit
	}
	return bit
}

// isPointer reports whether a full-width word is a tagged address in the heap.
func isPointer(w uint64) bool { return w&1 == 1 && w-mem.HeapBase < 1<<32 }

// object is the Value of a word that has only one reading.
func (r *replayer) object(w uint64, o Origin) Value {
	v := Value{Kind: Int, Bits: w, Origin: o}
	switch {
	case w == r.img.Null():
		v.Kind = Null
	case w == r.img.Bool(true) || w == r.img.Bool(false):
		v.Kind = Bool
	case isPointer(w):
		v.Kind = Ref
	}
	return v
}

// word is the Value of a machine word that can be a tagged one. at is its site.
func (r *replayer) word(w uint64, o Origin, at any) Value {
	v := r.object(w, o)
	var dart []uint64
	switch v.Kind {
	case Bool:
	default:
		if w&1 == 0 {
			dart = []uint64{r.untag(w)}
			break
		}
		// Code reads the integer behind any odd word that it takes for a Mint.
		dart = r.payloads(w, false)
	}
	raws := []uint64{w}
	if narrow := uint64(int64(int32(w))); r.compressed && v.Kind == Int && w>>32 == 0 && narrow != w {
		raws = append(raws, narrow) // the upper half of a compressed Smi is undefined
	}
	if len(dart) == 0 && len(raws) == 1 {
		return v
	}
	bit := r.site(at)
	if bit == 0 {
		return tainted("smi-notation")
	}
	for _, x := range raws {
		v.readings = append(v.readings, reading{x, bit, 0})
	}
	for _, x := range dart {
		v.readings = append(v.readings, reading{x, bit, bit})
	}
	if same(v.readings) {
		return v.raw()
	}
	v.bare = true
	return v
}

// untag is the integer in a Smi word: 31 bits with compressed pointers, whose upper
// half is undefined (SDK @3.13.0 runtime/vm/globals.h:40-42).
func (r *replayer) untag(w uint64) uint64 {
	if r.compressed {
		return uint64(int64(int32(w)) >> 1)
	}
	return uint64(int64(w) >> 1)
}

// isSmi reports whether v fits a Smi: 31 bits with compressed pointers, else 63 (SDK
// @3.13.0 runtime/vm/globals.h:40-42).
func (r *replayer) isSmi(v int64) bool {
	if r.compressed {
		return v == int64(int32(v<<1))>>1
	}
	return v == v<<1>>1
}

// payloads are the 8 bytes the machine found in the box at a tagged address, read
// as the wanted class of number. A Mint and a Double hold their value at the same
// offset. A box does not change, so it does not matter when the machine read it.
func (r *replayer) payloads(box uint64, fp bool) []uint64 {
	var out []uint64
	at := box - 1 + uint64(r.core.MintValueOff)
	for _, a := range r.loads[at] {
		if a.Width != 8 || a.FP != fp {
			continue
		}
		if v := r.m.Load(at, 8, a.Epoch, mem.Machine); !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// unknownBox reports whether the machine reads 8 bytes behind the pointer v, where a
// box holds its number, although the object is not known to be such a box. Either it is
// meant to be one and the vector has not said so, or the text has lost the field that
// the code reads.
func (r *replayer) unknownBox(v Value) bool {
	if v.Kind != Ref {
		return false
	}
	class := int(r.classAt(v.Bits))
	return class != r.ct.Double && len(r.payloads(v.Bits, true)) > 0 || class != r.ct.Mint && len(r.payloads(v.Bits, false)) > 0
}

// give is v as it leaves the replay: a box is the number in it, and Alts are the
// readings that are still possible.
func (r *replayer) give(v Value) Value {
	v = r.unbox(v)
	switch {
	case v.Kind == Pair:
		return tainted("record")
	case v.Kind == Fresh && v.off != 0:
		return tainted("interior-pointer")
	case v.readings != nil:
		rs := r.live(v)
		v.Bits = rs[0].bits
		for _, x := range rs {
			if x.bits != v.Bits && !slices.Contains(v.Alts, x.bits) {
				v.Alts = append(v.Alts, x.bits)
			}
		}
	}
	v.readings, v.bare, v.off = nil, false, 0
	return v
}

// unbox is the number in a box that the text allocates, and any other value itself.
func (r *replayer) unbox(v Value) Value {
	if v.Kind != Fresh || v.off != 0 || !r.fresh(v).box {
		return v
	}
	return r.loadFresh(v, r.core.DoubleValueOff-1, 8, nil)
}
