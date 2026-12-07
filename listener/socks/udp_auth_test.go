package socks_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
	inboundListener "github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/listener/mixed"
	"github.com/metacubex/mihomo/listener/socks"
	"github.com/metacubex/mihomo/transport/socks5"
)

func allowAllIPsForTest(t *testing.T) {
	t.Helper()
	prevAllowed := inbound.AllowedIPs()
	prevDisallowed := inbound.DisAllowedIPs()
	prevSkip := inbound.SkipAuthPrefixes()
	inbound.SetAllowedIPs([]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	})
	inbound.SetDisAllowedIPs(nil)
	inbound.SetSkipAuthPrefixes(nil)
	t.Cleanup(func() {
		inbound.SetAllowedIPs(prevAllowed)
		inbound.SetDisAllowedIPs(prevDisallowed)
		inbound.SetSkipAuthPrefixes(prevSkip)
	})
}

type capturedUDP struct {
	data   []byte
	inUser string
	typ    C.Type
	dst    string
}

type mockTunnel struct {
	mu       sync.Mutex
	packets  chan capturedUDP
	echoBack bool
}

func newMockTunnel(echoBack bool) *mockTunnel {
	return &mockTunnel{
		packets:  make(chan capturedUDP, 16),
		echoBack: echoBack,
	}
}

func (m *mockTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	_ = conn.Close()
}

func (m *mockTunnel) HandleUDPPacket(pkt C.UDPPacket, md *C.Metadata) {
	payload := append([]byte(nil), pkt.Data()...)
	if m.echoBack {
		_, _ = pkt.WriteBack(payload, md.UDPAddr())
	}
	pkt.Drop()
	m.packets <- capturedUDP{
		data:   payload,
		inUser: md.InUser,
		typ:    md.Type,
		dst:    md.RemoteAddress(),
	}
}

func (m *mockTunnel) NatTable() C.NatTable { return nil }

func socks5UDPAssociate(t *testing.T, tcpAddr, user, pass string, declaredPort uint16) (net.Conn, byte, *net.UDPAddr, []byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", tcpAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if user != "" || pass != "" {
		if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		mReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, mReply); err != nil {
			t.Fatalf("read method reply: %v", err)
		}
		if !bytes.Equal(mReply, []byte{5, 2}) {
			t.Fatalf("method reply = %v, want [5 2]", mReply)
		}
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 1, byte(len(user)))
		authReq = append(authReq, user...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		if _, err := conn.Write(authReq); err != nil {
			t.Fatalf("write auth: %v", err)
		}
		aReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, aReply); err != nil {
			t.Fatalf("read auth reply: %v", err)
		}
		if aReply[1] != 0 {
			return conn, 0, nil, aReply
		}
	} else {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			t.Fatalf("write anon greeting: %v", err)
		}
		mReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, mReply); err != nil {
			t.Fatalf("read anon method reply: %v", err)
		}
		if mReply[1] != 0 {
			return conn, 0, nil, mReply
		}
	}

	req := []byte{5, socks5.CmdUDPAssociate, 0, socks5.AtypIPv4, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(req[8:10], declaredPort)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write udp associate: %v", err)
	}

	hdr := make([]byte, 3)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("read udp associate hdr: %v", err)
	}
	buf := make([]byte, socks5.MaxAddrLen)
	bnd, err := socks5.ReadAddr(conn, buf)
	if err != nil {
		t.Fatalf("read udp associate bnd: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, hdr[1], bnd.UDPAddr(), nil
}

func waitUDPPortRebindable(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		pc, err := net.ListenPacket("udp", addr)
		if err == nil {
			_ = pc.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ephemeral UDP socket %s remained open after teardown: %v", addr, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestNoStaticUDPPortBoundOnSocksAndMixed(t *testing.T) {
	tun := newMockTunnel(false)
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}}))

	sl, err := socks.NewWithConfig(LC.AuthServer{
		Enable:    true,
		Listen:    "127.0.0.1:0",
		AuthStore: store,
		UDP:       true,
	}, inbound.NewListenConfig(), tun)
	if err != nil {
		t.Fatalf("socks.NewWithConfig: %v", err)
	}
	defer sl.Close()

	// Binding UDP directly on the TCP listener's exact IP:port MUST succeed because
	// no unauthenticated static UDP socket is bound there anymore.
	pc1, err := net.ListenPacket("udp", sl.Address())
	if err != nil {
		t.Fatalf("unexpected static UDP socket bound on socks port %s: %v", sl.Address(), err)
	}
	_ = pc1.Close()

	ml, err := mixed.NewWithConfig(LC.AuthServer{
		Enable:    true,
		Listen:    "127.0.0.1:0",
		AuthStore: store,
		UDP:       true,
	}, inbound.NewListenConfig(), tun)
	if err != nil {
		t.Fatalf("mixed.NewWithConfig: %v", err)
	}
	defer ml.Close()

	pc2, err := net.ListenPacket("udp", ml.Address())
	if err != nil {
		t.Fatalf("unexpected static UDP socket bound on mixed port %s: %v", ml.Address(), err)
	}
	_ = pc2.Close()
}

func TestAuthenticatedPerSessionUDPRelayAndPeerValidation(t *testing.T) {
	allowAllIPsForTest(t)
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}}))

	for _, kind := range []string{"socks", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			tun := newMockTunnel(true)
			cfg := LC.AuthServer{
				Enable:    true,
				Listen:    "127.0.0.1:0",
				AuthStore: store,
				UDP:       true,
			}
			var (
				tcpAddr string
				closer  io.Closer
			)
			if kind == "socks" {
				l, err := socks.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("socks.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			} else {
				l, err := mixed.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("mixed.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			}
			defer closer.Close()

			// 1. Bad credentials rejected with RFC 1929 [1 1].
			badConn, _, _, authReply := socks5UDPAssociate(t, tcpAddr, "gh", "wrong", 0)
			_ = badConn.Close()
			if !bytes.Equal(authReply, []byte{1, 1}) {
				t.Fatalf("wrong password auth reply = %v, want [1 1]", authReply)
			}

			// 2. Bind client UDP socket and declare its exact port in UDP ASSOCIATE.
			clientUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen client udp: %v", err)
			}
			defer clientUDP.Close()
			clientPort := uint16(clientUDP.LocalAddr().(*net.UDPAddr).Port)

			ctrlConn, rep, bndAddr, authReply := socks5UDPAssociate(t, tcpAddr, "gh", "s3cret", clientPort)
			if authReply != nil {
				t.Fatalf("valid auth failed with reply %v", authReply)
			}
			if rep != 0 {
				t.Fatalf("UDP ASSOCIATE REP = %d, want 0", rep)
			}
			if bndAddr == nil || bndAddr.Port == 0 {
				t.Fatalf("invalid BND.ADDR: %v", bndAddr)
			}
			if bndAddr.String() == tcpAddr {
				t.Fatalf("BND.ADDR %s equals TCP listener address; expected ephemeral UDP port", bndAddr)
			}

			targetAddr := socks5.ParseAddr("8.8.8.8:53")
			spoofPkt, err := socks5.EncodeUDPPacket(targetAddr, []byte("spoofed"))
			if err != nil {
				t.Fatalf("encode spoof packet: %v", err)
			}

			// 3. Datagram from a DIFFERENT local UDP port MUST be dropped (declaredPort enforcement).
			rogueUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen rogue udp: %v", err)
			}
			defer rogueUDP.Close()
			if _, err := rogueUDP.WriteTo(spoofPkt, bndAddr); err != nil {
				t.Fatalf("send rogue udp: %v", err)
			}
			select {
			case pkt := <-tun.packets:
				t.Fatalf("rogue UDP packet from wrong port was forwarded: %+v", pkt)
			case <-time.After(120 * time.Millisecond):
			}

			// 4. Datagram from the authenticated client IP + declared port succeeds and propagates InUser.
			validPkt, err := socks5.EncodeUDPPacket(targetAddr, []byte("hello-udp"))
			if err != nil {
				t.Fatalf("encode valid packet: %v", err)
			}
			if _, err := clientUDP.WriteTo(validPkt, bndAddr); err != nil {
				t.Fatalf("send valid udp: %v", err)
			}

			select {
			case pkt := <-tun.packets:
				if string(pkt.data) != "hello-udp" {
					t.Fatalf("payload = %q, want hello-udp", pkt.data)
				}
				if pkt.inUser != "gh" {
					t.Fatalf("InUser = %q, want gh", pkt.inUser)
				}
				if pkt.typ != C.SOCKS5 {
					t.Fatalf("Type = %v, want SOCKS5", pkt.typ)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for valid UDP packet in tunnel")
			}

			// Verify WriteBack reply reaches clientUDP.
			_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
			replyBuf := make([]byte, 512)
			n, _, err := clientUDP.ReadFrom(replyBuf)
			if err != nil {
				t.Fatalf("read echoed UDP reply: %v", err)
			}
			_, echoPayload, err := socks5.DecodeUDPPacket(replyBuf[:n])
			if err != nil {
				t.Fatalf("decode echoed UDP reply: %v", err)
			}
			if string(echoPayload) != "hello-udp" {
				t.Fatalf("echo payload = %q, want hello-udp", echoPayload)
			}

			// 5. Closing TCP control connection immediately tears down the ephemeral UDP socket.
			_ = ctrlConn.Close()
			waitUDPPortRebindable(t, bndAddr.String())
		})
	}
}

func TestUDPAssociateClosesWhenParentListenerCloses(t *testing.T) {
	allowAllIPsForTest(t)
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}}))
	for _, kind := range []string{"socks", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			tun := newMockTunnel(false)
			cfg := LC.AuthServer{
				Enable:    true,
				Listen:    "127.0.0.1:0",
				AuthStore: store,
				UDP:       true,
			}
			var (
				tcpAddr string
				closer  io.Closer
			)
			if kind == "socks" {
				l, err := socks.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("socks.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			} else {
				l, err := mixed.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("mixed.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			}

			ctrlConn, rep, bndAddr, authReply := socks5UDPAssociate(t, tcpAddr, "gh", "s3cret", 0)
			defer ctrlConn.Close()
			if authReply != nil || rep != 0 || bndAddr == nil {
				t.Fatalf("unexpected UDP associate failure: auth=%v rep=%d bnd=%v", authReply, rep, bndAddr)
			}

			// Close parent listener while TCP control conn is still open.
			if err := closer.Close(); err != nil {
				t.Fatalf("close listener: %v", err)
			}

			// TCP control connection must observe EOF/close and ephemeral UDP port must close.
			_ = ctrlConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			one := make([]byte, 1)
			if _, err := ctrlConn.Read(one); err == nil {
				t.Fatal("expected TCP control connection to close on listener Close")
			}
			waitUDPPortRebindable(t, bndAddr.String())
		})
	}
}

func TestUDPDisabledRejectsUDPAssociate(t *testing.T) {
	allowAllIPsForTest(t)
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}}))
	for _, kind := range []string{"socks", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			tun := newMockTunnel(false)
			cfg := LC.AuthServer{
				Enable:    true,
				Listen:    "127.0.0.1:0",
				AuthStore: store,
				UDP:       false,
			}
			var (
				tcpAddr string
				closer  io.Closer
			)
			if kind == "socks" {
				l, err := socks.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("socks.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			} else {
				l, err := mixed.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("mixed.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			}
			defer closer.Close()

			ctrlConn, rep, bndAddr, authReply := socks5UDPAssociate(t, tcpAddr, "gh", "s3cret", 0)
			defer ctrlConn.Close()
			if authReply != nil {
				t.Fatalf("unexpected auth failure: %v", authReply)
			}
			if rep != byte(socks5.ErrCommandNotSupported) {
				t.Fatalf("REP = %d, want %d (ErrCommandNotSupported)", rep, socks5.ErrCommandNotSupported)
			}
			if bndAddr != nil && bndAddr.Port != 0 {
				t.Fatalf("expected zero BND.PORT when UDP disabled, got %v", bndAddr)
			}
		})
	}
}

func TestUDPAssociatePeerIPMismatchDropped(t *testing.T) {
	allowAllIPsForTest(t)
	// Skip gracefully if the OS loopback interface does not allow binding 127.0.0.2.
	otherLoopback, err := net.ListenPacket("udp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 unavailable on this host: %v", err)
	}
	defer otherLoopback.Close()

	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}}))
	tun := newMockTunnel(false)
	l, err := socks.NewWithConfig(LC.AuthServer{
		Enable:    true,
		Listen:    "127.0.0.1:0",
		AuthStore: store,
		UDP:       true,
	}, inbound.NewListenConfig(), tun)
	if err != nil {
		t.Fatalf("socks.NewWithConfig: %v", err)
	}
	defer l.Close()

	ctrlConn, rep, bndAddr, authReply := socks5UDPAssociate(t, l.Address(), "gh", "s3cret", 0)
	defer ctrlConn.Close()
	if authReply != nil || rep != 0 || bndAddr == nil {
		t.Fatalf("UDP associate failed: auth=%v rep=%d bnd=%v", authReply, rep, bndAddr)
	}

	pkt, err := socks5.EncodeUDPPacket(socks5.AddrFromStdAddrPort(netip.MustParseAddrPort("8.8.8.8:53")), []byte("wrong-ip"))
	if err != nil {
		t.Fatalf("encode udp packet: %v", err)
	}
	if _, err := otherLoopback.WriteTo(pkt, bndAddr); err != nil {
		t.Fatalf("write from 127.0.0.2: %v", err)
	}

	select {
	case got := <-tun.packets:
		t.Fatalf("packet from mismatched IP 127.0.0.2 was forwarded: %+v", got)
	case <-time.After(150 * time.Millisecond):
	}
}

func reserveInboundPort(t *testing.T) int {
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

func TestInboundMixedAndSocksRespectUDPFlagAndNoStaticUDP(t *testing.T) {
	allowAllIPsForTest(t)
	users := inboundListener.AuthUsers{{Username: "gh", Password: "s3cret"}}

	for _, kind := range []string{"inbound-mixed", "inbound-socks"} {
		for _, udpEnabled := range []bool{false, true} {
			name := kind + "/udp=" + strconv.FormatBool(udpEnabled)
			t.Run(name, func(t *testing.T) {
				tun := newMockTunnel(false)
				port := reserveInboundPort(t)
				base := inboundListener.BaseOption{
					NameStr: name,
					Listen:  "127.0.0.1",
					Port:    strconv.Itoa(port),
				}
				var l C.InboundListener
				var err error
				if kind == "inbound-mixed" {
					l, err = inboundListener.NewMixed(&inboundListener.MixedOption{
						BaseOption: base,
						Users:      users,
						UDP:        udpEnabled,
					})
				} else {
					l, err = inboundListener.NewSocks(&inboundListener.SocksOption{
						BaseOption: base,
						Users:      users,
						UDP:        udpEnabled,
					})
				}
				if err != nil {
					t.Fatalf("new inbound %s: %v", name, err)
				}
				if err := l.Listen(tun); err != nil {
					t.Fatalf("Listen %s: %v", name, err)
				}
				defer l.Close()

				// No static UDP socket bound on TCP port even when udp=true.
				pc, err := net.ListenPacket("udp", l.Address())
				if err != nil {
					t.Fatalf("static UDP port bound for %s at %s: %v", name, l.Address(), err)
				}
				_ = pc.Close()

				ctrlConn, rep, bndAddr, authReply := socks5UDPAssociate(t, l.Address(), "gh", "s3cret", 0)
				defer ctrlConn.Close()
				if authReply != nil {
					t.Fatalf("unexpected auth failure: %v", authReply)
				}
				if !udpEnabled {
					if rep != byte(socks5.ErrCommandNotSupported) {
						t.Fatalf("udp=false REP = %d, want %d", rep, socks5.ErrCommandNotSupported)
					}
					return
				}
				if rep != 0 || bndAddr == nil || bndAddr.Port == 0 {
					t.Fatalf("udp=true failed: rep=%d bnd=%v", rep, bndAddr)
				}
				_ = ctrlConn.Close()
				waitUDPPortRebindable(t, bndAddr.String())
			})
		}
	}
}

func TestUDPAssociateConcurrentSessionCapAndRelease(t *testing.T) {
	allowAllIPsForTest(t)
	prevLimit := socks.SetMaxConcurrentUDPSessions(2)
	t.Cleanup(func() { socks.SetMaxConcurrentUDPSessions(prevLimit) })

	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}}))
	for _, kind := range []string{"socks", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			tun := newMockTunnel(false)
			cfg := LC.AuthServer{
				Enable:    true,
				Listen:    "127.0.0.1:0",
				AuthStore: store,
				UDP:       true,
			}
			var (
				tcpAddr string
				closer  io.Closer
			)
			if kind == "socks" {
				l, err := socks.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("socks.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			} else {
				l, err := mixed.NewWithConfig(cfg, inbound.NewListenConfig(), tun)
				if err != nil {
					t.Fatalf("mixed.NewWithConfig: %v", err)
				}
				tcpAddr, closer = l.Address(), l
			}
			defer closer.Close()

			c1, rep1, bnd1, auth1 := socks5UDPAssociate(t, tcpAddr, "gh", "s3cret", 0)
			if auth1 != nil || rep1 != 0 || bnd1 == nil {
				t.Fatalf("session 1 failed: auth=%v rep=%d bnd=%v", auth1, rep1, bnd1)
			}
			defer c1.Close()

			c2, rep2, bnd2, auth2 := socks5UDPAssociate(t, tcpAddr, "gh", "s3cret", 0)
			if auth2 != nil || rep2 != 0 || bnd2 == nil {
				t.Fatalf("session 2 failed: auth=%v rep=%d bnd=%v", auth2, rep2, bnd2)
			}
			defer c2.Close()

			// 3rd concurrent UDP ASSOCIATE MUST exceed the cap (2) and return ErrGeneralFailure (0x01).
			c3, rep3, bnd3, auth3 := socks5UDPAssociate(t, tcpAddr, "gh", "s3cret", 0)
			_ = c3.Close()
			if auth3 != nil {
				t.Fatalf("session 3 unexpected auth failure: %v", auth3)
			}
			if rep3 != byte(socks5.ErrGeneralFailure) {
				t.Fatalf("session 3 REP = %d, want %d (ErrGeneralFailure)", rep3, socks5.ErrGeneralFailure)
			}
			if bnd3 != nil && bnd3.Port != 0 {
				t.Fatalf("session 3 unexpectedly opened UDP port %v", bnd3)
			}

			// Closing session 1 frees its slot so a new session immediately succeeds.
			_ = c1.Close()
			waitUDPPortRebindable(t, bnd1.String())

			deadline := time.Now().Add(2 * time.Second)
			for {
				c4, rep4, bnd4, auth4 := socks5UDPAssociate(t, tcpAddr, "gh", "s3cret", 0)
				if auth4 == nil && rep4 == 0 && bnd4 != nil && bnd4.Port != 0 {
					_ = c4.Close()
					waitUDPPortRebindable(t, bnd4.String())
					break
				}
				_ = c4.Close()
				if time.Now().After(deadline) {
					t.Fatalf("slot was never released after session 1 closed (last rep=%d)", rep4)
				}
				time.Sleep(15 * time.Millisecond)
			}
		})
	}
}
