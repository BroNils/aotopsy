//go:build linux

package query

import "syscall"

func selectRead(nfd int, set *syscall.FdSet, tv *syscall.Timeval) error {
	_, err := syscall.Select(nfd, set, nil, nil, tv)
	return err
}
