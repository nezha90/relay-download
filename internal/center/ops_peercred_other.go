//go:build !linux

package center

import "net"

func extractUnixPeerCred(_ net.Conn) opsPeerInfo {
	return opsPeerInfo{Label: "unix"}
}
