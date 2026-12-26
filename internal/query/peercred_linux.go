//go:build linux

package query

import (
	"fmt"
	"os"
	"syscall"
)

// checkPeerUID refuses a daemon that runs as another user. The private socket
// directory already implies it; SO_PEERCRED confirms it for the connected peer.
func checkPeerUID(fd int) error {
	cred, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return fmt.Errorf("read peer credentials: %w", err)
	}
	if int(cred.Uid) != os.Getuid() {
		return fmt.Errorf("daemon runs as uid %d, not the current uid %d", cred.Uid, os.Getuid())
	}
	return nil
}
