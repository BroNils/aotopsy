//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package query

import (
	"errors"
	"fmt"
	"reflect"
	"syscall"
	"time"
)

// waitReadable blocks until fd is readable or timeout elapses, using select(2)
// through package syscall (no net, no cgo). It reports false on timeout or
// EINTR. A listening socket becomes readable when a connection is pending.
//
// The accept loop uses it instead of SO_RCVTIMEO: that option governs receive
// calls, and whether accept(2) honours it is kernel-specific.
func waitReadable(fd int, timeout time.Duration) (bool, error) {
	var set syscall.FdSet
	word, mask, err := fdSetSlot(&set, fd)
	if err != nil {
		return false, err
	}
	word.SetBits(mask)
	tv := syscall.NsecToTimeval(int64(timeout))
	if err := selectRead(fd+1, &set, &tv); err != nil {
		if errors.Is(err, syscall.EINTR) {
			return false, nil
		}
		return false, err
	}
	word, mask, _ = fdSetSlot(&set, fd)
	return word.Bits()&mask != 0, nil
}

// fdSetWord addresses one word of an fd_set bitmap. The element type of
// syscall.FdSet.Bits differs per GOOS and GOARCH (int32, int64, uint32,
// uint64), so the word is reached by reflection over its first field.
type fdSetWord struct{ v reflect.Value }

func (w fdSetWord) Bits() uint64 {
	if w.v.CanInt() {
		return uint64(w.v.Int())
	}
	return w.v.Uint()
}

func (w fdSetWord) SetBits(mask uint64) {
	if w.v.CanInt() {
		w.v.SetInt(w.v.Int() | int64(mask))
		return
	}
	w.v.SetUint(w.v.Uint() | mask)
}

func fdSetSlot(set *syscall.FdSet, fd int) (fdSetWord, uint64, error) {
	bitmap := reflect.ValueOf(set).Elem().Field(0)
	wordBits := bitmap.Type().Elem().Bits()
	if fd < 0 || fd >= bitmap.Len()*wordBits {
		return fdSetWord{}, 0, fmt.Errorf("fd %d exceeds select(2) limit of %d", fd, bitmap.Len()*wordBits)
	}
	return fdSetWord{bitmap.Index(fd / wordBits)}, 1 << (uint(fd) % uint(wordBits)), nil
}
