//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package query

import "syscall"

func selectRead(nfd int, set *syscall.FdSet, tv *syscall.Timeval) error {
	return syscall.Select(nfd, set, nil, nil, tv)
}
