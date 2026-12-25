//go:build linux

package center

import (
	"fmt"
	"net"
	"syscall"
)

func extractUnixPeerCred(conn net.Conn) opsPeerInfo {
	uc, ok := conn.(*net.UnixConn)
	if !ok || uc == nil {
		return opsPeerInfo{Label: "unix:cred_error", CredFailed: true}
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return opsPeerInfo{Label: "unix:cred_error", CredFailed: true}
	}
	var cred *syscall.Ucred
	var credErr error
	if ctrlErr := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); ctrlErr != nil || credErr != nil || cred == nil {
		return opsPeerInfo{Label: "unix:cred_error", CredFailed: true}
	}
	return opsPeerInfo{
		Label:  fmt.Sprintf("unix:uid=%d,pid=%d", cred.Uid, cred.Pid),
		UID:    cred.Uid,
		HasUID: true,
	}
}
