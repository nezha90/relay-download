//go:build !linux

package agenta

import "net"

func getTCPConnInfo(net.Conn) (tcpConnInfo, bool) {
	return tcpConnInfo{}, false
}
