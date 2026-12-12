package agenta

import (
	"crypto/tls"
	"math"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// tcpConnInfo holds the subset of kernel TCP_INFO metrics used to detect
// high-loss BBR/ISP-policed sockets without affecting clean WAN links.
type tcpConnInfo struct {
	BytesSent    uint64
	BytesRetrans uint64
	DeliveryRate uint64 // bytes/sec
	PacingRate   uint64 // bytes/sec
	BusyTimeUS   uint64 // microseconds
	SegsOut      uint32
	TotalRetrans uint32
}

type streamConnMetaKey struct{}

type streamConnMeta struct {
	createdAt  time.Time
	conn       net.Conn
	isStream   atomic.Bool
	protoMajor atomic.Int32
	retired    atomic.Bool
}

const (
	// Minimum retransmission ratio to consider a TCP connection under WAN packet loss.
	// Clean off-peak links (< 3% loss) never trigger connection retirement.
	retireMinLossPct = 3.0
	// Minimum bytes/segments sent before judging a socket's loss ratio so tiny
	// metadata files (.info.json) don't cause premature churn.
	retireMinBytesSent = 256 << 10
	retireMinSegsOut   = 200
	// Under WAN loss (>= 3%), retire degraded/ratcheted sockets below 350 KiB/s
	// once they have been actively sending for at least 5 seconds.
	retireDegradedBusySec = 5.0
	retireDegradedRateBps = 350 * 1024
	// Under WAN loss (>= 3%), also retire aged sockets past 35s unless they are
	// still sustaining >= 700 KiB/s (e.g. a fast ECMP path).
	retireAgedBusySec = 35.0
	retireAgedRateBps = 700 * 1024
	// Sanity upper bound to ignore kernel UINT64_MAX "unlimited" pacing_rate on non-BBR sockets.
	maxValidPacingRateBps = 100 << 30
)

// shouldRetireStreamConn returns true when an HTTP/1.1 data-plane TCP socket shows
// sustained WAN packet loss AND has degraded (e.g., BBR v1 PROBE_BW ratchet-down,
// bad ECMP hash, or ISP per-flow long-connection QoS policing).
// On clean WAN links (< 3% loss), it always returns false so keep-alive sockets persist.
func shouldRetireStreamConn(wallAge time.Duration, info tcpConnInfo) bool {
	var lossPct float64
	switch {
	case info.BytesSent >= retireMinBytesSent:
		lossPct = float64(info.BytesRetrans) * 100.0 / float64(info.BytesSent)
	case info.SegsOut >= retireMinSegsOut:
		lossPct = float64(info.TotalRetrans) * 100.0 / float64(info.SegsOut)
	default:
		return false
	}
	if lossPct < retireMinLossPct {
		return false
	}

	busySec := float64(info.BusyTimeUS) / 1e6
	if busySec <= 0 {
		busySec = wallAge.Seconds()
	}

	var pacing uint64
	if info.PacingRate > 0 && info.PacingRate < maxValidPacingRateBps && info.PacingRate != math.MaxUint64 {
		pacing = info.PacingRate
	}
	liveRate := info.DeliveryRate
	if pacing > liveRate {
		liveRate = pacing
	}

	var avgGoodput float64
	if busySec >= 1.0 && info.BytesSent > info.BytesRetrans {
		avgGoodput = float64(info.BytesSent-info.BytesRetrans) / busySec
	}

	if busySec >= retireDegradedBusySec {
		if liveRate > 0 && liveRate < retireDegradedRateBps {
			return true
		}
		if liveRate == 0 && busySec >= 10.0 && avgGoodput > 0 && avgGoodput < 300*1024 {
			return true
		}
	}

	if busySec >= retireAgedBusySec {
		if liveRate == 0 || liveRate < retireAgedRateBps {
			return true
		}
	}
	return false
}

func (a *Agent) readConnTCPInfo(c net.Conn) (tcpConnInfo, bool) {
	if a.tcpInfoHook != nil {
		return a.tcpInfoHook(c)
	}
	return getTCPConnInfo(c)
}

func unwrapSyscallConn(c net.Conn) (syscall.Conn, bool) {
	for c != nil {
		if sc, ok := c.(syscall.Conn); ok {
			return sc, true
		}
		if tc, ok := c.(*tls.Conn); ok {
			c = tc.NetConn()
			continue
		}
		if uc, ok := c.(interface{ NetConn() net.Conn }); ok {
			c = uc.NetConn()
			continue
		}
		break
	}
	return nil, false
}
