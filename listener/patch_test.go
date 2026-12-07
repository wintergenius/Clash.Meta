package listener

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	LC "github.com/metacubex/mihomo/listener/config"
	inboundListener "github.com/metacubex/mihomo/listener/inbound"
	D "github.com/miekg/dns"
)

type noopTunnel struct{}

func (noopTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) { _ = conn.Close() }
func (noopTunnel) HandleUDPPacket(pkt C.UDPPacket, _ *C.Metadata) {
	pkt.Drop()
}
func (noopTunnel) NatTable() C.NatTable { return nil }

type noopDNSService struct{}

func (noopDNSService) ServeMsg(_ context.Context, r *D.Msg) (*D.Msg, error) {
	m := new(D.Msg)
	m.SetReply(r)
	return m, nil
}

func reservePort(t *testing.T) int {
	t.Helper()
	var lastErr error
	for i := 0; i < 64; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		addr := pc.LocalAddr().(*net.UDPAddr)
		ln, tcpErr := net.Listen("tcp", addr.String())
		_ = pc.Close()
		if tcpErr != nil {
			lastErr = tcpErr
			continue
		}
		_ = ln.Close()
		return addr.Port
	}
	t.Fatalf("could not reserve free TCP+UDP port: %v", lastErr)
	return 0
}

func assertPortFree(t *testing.T, network, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var err error
		if network == "tcp" {
			var ln net.Listener
			ln, err = net.Listen("tcp", addr)
			if err == nil {
				_ = ln.Close()
				return
			}
		} else {
			var pc net.PacketConn
			pc, err = net.ListenPacket("udp", addr)
			if err == nil {
				_ = pc.Close()
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s port %s remained bound after StopListener: %v", network, addr, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestStopListenerClosesAllListenersInboundsTunnelsAndDNS(t *testing.T) {
	t.Cleanup(StopListener)
	SetAllowLan(false)
	SetBindAddress("127.0.0.1")

	socksPort := reservePort(t)
	mixedPort := reservePort(t)
	httpPort := reservePort(t)
	inboundPort := reservePort(t)
	tunnelPort := reservePort(t)
	dnsPort := reservePort(t)

	tun := noopTunnel{}
	ReCreateSocks(socksPort, tun)
	ReCreateMixed(mixedPort, tun)
	ReCreateHTTP(httpPort, tun)

	inb, err := inboundListener.NewMixed(&inboundListener.MixedOption{
		BaseOption: inboundListener.BaseOption{
			NameStr: "test-mixed-inbound",
			Listen:  "127.0.0.1",
			Port:    strconv.Itoa(inboundPort),
		},
		UDP: true,
	})
	if err != nil {
		t.Fatalf("NewMixed inbound: %v", err)
	}
	PatchInboundListeners(map[string]C.InboundListener{"test-mixed-inbound": inb}, tun, true)

	tunnelAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(tunnelPort))
	PatchTunnel([]LC.Tunnel{{
		Network: []string{"tcp", "udp"},
		Address: tunnelAddr,
		Target:  "127.0.0.1:9",
		Proxy:   "DIRECT",
	}}, tun)

	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
	dns.ReCreateServer(dnsAddr, inbound.NewListenConfig(), noopDNSService{})

	ports := GetPorts()
	if ports.SocksPort != socksPort || ports.MixedPort != mixedPort || ports.Port != httpPort {
		t.Fatalf("GetPorts() = %+v, want socks=%d mixed=%d http=%d", ports, socksPort, mixedPort, httpPort)
	}

	StopListener()

	after := GetPorts()
	if after.SocksPort != 0 || after.MixedPort != 0 || after.Port != 0 {
		t.Fatalf("GetPorts() after StopListener = %+v, want all zero", after)
	}

	inboundMux.Lock()
	inbCount := len(inboundListeners)
	inboundMux.Unlock()
	if inbCount != 0 {
		t.Fatalf("inboundListeners len = %d after StopListener, want 0", inbCount)
	}

	tunnelMux.Lock()
	tcpTunCount := len(tunnelTCPListeners)
	udpTunCount := len(tunnelUDPListeners)
	tunnelMux.Unlock()
	if tcpTunCount != 0 || udpTunCount != 0 {
		t.Fatalf("tunnel listeners remaining tcp=%d udp=%d after StopListener, want 0", tcpTunCount, udpTunCount)
	}

	assertPortFree(t, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)))
	assertPortFree(t, "udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)))
	assertPortFree(t, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort)))
	assertPortFree(t, "udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort)))
	assertPortFree(t, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)))
	assertPortFree(t, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(inboundPort)))
	assertPortFree(t, "tcp", tunnelAddr)
	assertPortFree(t, "udp", tunnelAddr)
	assertPortFree(t, "tcp", dnsAddr)
	assertPortFree(t, "udp", dnsAddr)
}

func TestStopListenerConcurrentWithReCreateAndAccessors(t *testing.T) {
	t.Cleanup(StopListener)
	SetAllowLan(false)
	SetBindAddress("127.0.0.1")

	socksPort := reservePort(t)
	mixedPort := reservePort(t)
	httpPort := reservePort(t)
	tun := noopTunnel{}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent readers
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = GetPorts()
				_ = GetTunConf()
				_ = GetTuicConf()
				_, _ = TunStatus()
				_ = AllowLan()
				_ = BindAddress()
			}
		}
	}()

	// Concurrent ReCreate / Patch / config updates
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 12; i++ {
			SetAllowLan(false)
			SetBindAddress("127.0.0.1")
			ReCreateSocks(socksPort, tun)
			ReCreateMixed(mixedPort, tun)
			ReCreateHTTP(httpPort, tun)
			PatchInboundListeners(nil, tun, true)
			PatchTunnel(nil, tun)
		}
	}()

	// Concurrent StopListener
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 12; i++ {
			StopListener()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	time.Sleep(50 * time.Millisecond)
	close(stop)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock detected during concurrent StopListener / ReCreate / GetPorts")
	}

	StopListener()
	assertPortFree(t, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)))
	assertPortFree(t, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort)))
	assertPortFree(t, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)))
}
