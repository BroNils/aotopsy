//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package query

// checkPeerUID is a no-op where package syscall has no peer-credential query
// (macOS and the BSDs expose LOCAL_PEERCRED/getpeereid only through cgo or
// x/sys). The client's ValidateSocketDir check, which requires a 0700 directory
// owned by the current user, is the protection there.
func checkPeerUID(fd int) error { return nil }
