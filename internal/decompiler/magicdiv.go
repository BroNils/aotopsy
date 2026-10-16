package decompiler

import (
	"fmt"
	"math/big"
	"regexp"
	"strconv"
)

// x64 integer division by a constant (F-027).
//
// EmitInt64ModTruncDiv (il_x64.cc, the same sequence at 2.12.0 and 3.9.2:
// 5685-5733) never divides by a constant |c| >= 2; it multiplies by a magic
// number and keeps the high half:
//
//	mov  TMP, RAX              ; numerator x
//	mov  RAX, magic            ; LoadImmediate (a pool load for a 64-bit magic)
//	imul TMP                   ; RDX:RAX = x * magic
//	add  RDX, TMP | sub RDX, TMP   when c > 0 && magic < 0 | c < 0 && magic > 0
//	sar  RDX, shift            ; when shift != 0
//	mov  RAX, RDX
//	shr  RDX, 63
//	add  RDX, RAX              ; RDX = x ~/ c
//
// with (magic, shift) = Utils::CalculateMagicAndShiftForDivRem(c)
// (runtime/platform/utils.cc, identical in every supported version). The
// one-operand IMUL is lifted to mulHigh64(x, magic) -- the high 64 bits of the
// 128-bit product, which is what RDX holds -- and the final add folds the
// whole sequence back to `x ~/ c`, c being the one divisor whose magic and
// shift are exactly those (divisorForMagic).

// mulHighExpr is RDX after `imul x` with RAX holding the constant m.
func mulHighExpr(x string, m int64) string { return fmt.Sprintf("mulHigh64(%s, %d)", x, m) }

// calculateMagicAndShift is Utils::CalculateMagicAndShiftForDivRem.
func calculateMagicAndShift(divisor int64) (magic, shift int64) {
	p := int64(63)
	const exp = uint64(1) << 63
	absD := uint64(divisor)
	if divisor < 0 {
		absD = -uint64(divisor)
	}
	signBit := uint64(divisor) >> 63
	tmp := exp + signBit
	absNc := tmp - 1 - tmp%absD
	q1, r1 := exp/absNc, exp%absNc
	q2, r2 := exp/absD, exp%absD
	var delta uint64
	for {
		p++
		q1, r1 = 2*q1, 2*r1
		if r1 >= absNc {
			q1++
			r1 -= absNc
		}
		q2, r2 = 2*q2, 2*r2
		if r2 >= absD {
			q2++
			r2 -= absD
		}
		delta = absD - r2
		if !(q1 < delta || (q1 == delta && r1 == 0)) {
			break
		}
	}
	if divisor > 0 {
		magic = int64(q2 + 1)
	} else {
		magic = -int64(q2) - 1
	}
	return magic, p - 64
}

// divisorForMagic returns the divisor c the sequence divides by: the c with
// CalculateMagicAndShiftForDivRem(c) = (magic, shift) and whose sign agrees
// with the numerator correction the code applied ("+" adds it, "-" subtracts
// it, "" neither). magic is about 2^(64+shift)/|c|, read as unsigned when the
// correction compensates for its sign; the candidates around that estimate are
// checked exactly.
func divisorForMagic(magic, shift int64, correction string) (int64, bool) {
	if shift < 0 || shift > 63 {
		return 0, false
	}
	num := new(big.Int).Lsh(big.NewInt(1), uint(64+shift))
	two64 := new(big.Int).Lsh(big.NewInt(1), 64)
	absMagic := new(big.Int).Abs(big.NewInt(magic))
	var found int64
	hits := 0
	// The effective multiplier: magic itself, magic + 2^64 (an added
	// numerator), or 2^64 - |magic| (a subtracted one).
	for _, m := range []*big.Int{new(big.Int).SetUint64(uint64(magic)), absMagic, new(big.Int).Sub(two64, absMagic)} {
		if m.Sign() == 0 {
			continue
		}
		est := new(big.Int).Quo(num, m)
		for delta := int64(-1); delta <= 1; delta++ {
			c := new(big.Int).Add(est, big.NewInt(delta))
			if !c.IsInt64() || c.Int64() < 2 {
				continue
			}
			for _, d := range []int64{c.Int64(), -c.Int64()} {
				gm, gs := calculateMagicAndShift(d)
				if gm != magic || gs != shift {
					continue
				}
				want := ""
				switch {
				case d > 0 && magic < 0:
					want = "+"
				case d < 0 && magic > 0:
					want = "-"
				}
				if want != correction || d == found {
					continue
				}
				found = d
				hits++
			}
		}
	}
	return found, hits == 1
}

var (
	mulHighRe     = regexp.MustCompile(`^mulHigh64\((.+), (-?\d+)\)$`)
	mulHighCorrRe = regexp.MustCompile(`^\(mulHigh64\((.+), (-?\d+)\) ([+-]) (.+)\)$`)
	sarAmountRe   = regexp.MustCompile(`^\((.+) >> (\d+)\)$`)
)

// magicQuotient folds the final `add rdx, rax` of the sequence: lhs is
// `(t >>> 63)` and rhs is t, t being the (shifted, corrected) high half.
func magicQuotient(lhs, rhs string) (string, bool) {
	if lhs != "("+rhs+" >>> 63)" {
		return "", false
	}
	high, shift := rhs, int64(0)
	if m := sarAmountRe.FindStringSubmatch(rhs); m != nil && (mulHighRe.MatchString(m[1]) || mulHighCorrRe.MatchString(m[1])) {
		high = m[1]
		shift, _ = strconv.ParseInt(m[2], 10, 64)
	}
	var x, correction string
	var magic int64
	if m := mulHighRe.FindStringSubmatch(high); m != nil {
		x = m[1]
		magic, _ = strconv.ParseInt(m[2], 10, 64)
	} else if m := mulHighCorrRe.FindStringSubmatch(high); m != nil && m[4] == m[1] {
		x, correction = m[1], m[3]
		magic, _ = strconv.ParseInt(m[2], 10, 64)
	} else {
		return "", false
	}
	d, ok := divisorForMagic(magic, shift, correction)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("(%s ~/ %d)", x, d), true
}
