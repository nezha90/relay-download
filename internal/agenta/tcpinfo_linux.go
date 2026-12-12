//go:build linux

package agenta

import (
	"net"

	"golang.org/x/sys/unix"
)

func getTCPConnInfo(c net.Conn) (tcpConnInfo, bool) {
	sc, ok := unwrapSyscallConn(c)
	if !ok {
		return tcpConnInfo{}, false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return tcpConnInfo{}, false
	}
	var (
		out  tcpConnInfo
		gErr error
	)
	if ctrlErr := raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil || info == nil {
			gErr = err
			return
		}
		out = tcpConnInfo{
			BytesSent:    info.Bytes_sent,
			BytesRetrans: info.Bytes_retrans,
			DeliveryRate: info.Delivery_rate,
			PacingRate:   info.Pacing_rate,
			BusyTimeUS:   info.Busy_time,
			SegsOut:      info.Segs_out,
			TotalRetrans: info.Total_retrans,
		}
	}); ctrlErr != nil || gErr != nil {
		return tcpConnInfo{}, false
	}
	return out, true
}
