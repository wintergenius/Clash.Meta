package socks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
)

func parseAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		ap := a.AddrPort()
		if ap.IsValid() {
			return ap, true
		}
	case *net.UDPAddr:
		ap := a.AddrPort()
		if ap.IsValid() {
			return ap, true
		}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return ap, true
}

func openSessionUDP(ctx context.Context, conn net.Conn, lc C.InboundListenConfig) (net.PacketConn, error) {
	localAP, ok := parseAddrPort(conn.LocalAddr())
	if !ok {
		return nil, socks5.ErrAddressNotSupported
	}
	localIP := localAP.Addr().Unmap()
	// Bind an ephemeral UDP socket on the TCP local IP without SO_REUSEADDR/SO_REUSEPORT
	// so another local process cannot hijack this session's UDP port.
	return lc.ListenPacket(ctx, "udp", net.JoinHostPort(localIP.String(), "0"))
}

func serveSessionUDP(
	pc net.PacketConn,
	tunnel C.Tunnel,
	closed *atomic.Bool,
	clientIP netip.Addr,
	declaredPort uint16,
	additions ...inbound.Addition,
) {
	enhancePC := N.NewEnhancePacketConn(pc)
	for {
		data, put, remoteAddr, err := enhancePC.WaitReadFrom()
		if err != nil {
			if put != nil {
				put()
			}
			if closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		srcAP, ok := parseAddrPort(remoteAddr)
		if !ok || srcAP.Addr().Unmap() != clientIP || (declaredPort != 0 && srcAP.Port() != declaredPort) {
			if put != nil {
				put()
			}
			continue
		}
		handleSocksUDP(pc, tunnel, data, put, remoteAddr, additions...)
	}
}

func handleSocksUDP(pc net.PacketConn, tunnel C.Tunnel, buf []byte, put func(), addr net.Addr, additions ...inbound.Addition) {
	target, payload, err := socks5.DecodeUDPPacket(buf)
	if err != nil {
		// Unresolved UDP packet, return buffer to the pool
		if put != nil {
			put()
		}
		return
	}
	packet := &packet{
		pc:      pc,
		rAddr:   addr,
		payload: payload,
		put:     put,
	}
	tunnel.HandleUDPPacket(inbound.NewPacket(target, packet, C.SOCKS5, additions...))
}
