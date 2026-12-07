package socks

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/contextutils"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/auth"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/reality"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/mihomo/transport/socks4"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/metacubex/tls"
)

const DefaultMaxConcurrentUDPSessions int32 = 256

var maxConcurrentUDPSessions atomic.Int32

func init() {
	maxConcurrentUDPSessions.Store(DefaultMaxConcurrentUDPSessions)
}

// MaxConcurrentUDPSessions returns the per-listener cap for concurrent SOCKS5
// UDP ASSOCIATE sessions.
func MaxConcurrentUDPSessions() int32 {
	if n := maxConcurrentUDPSessions.Load(); n > 0 {
		return n
	}
	return DefaultMaxConcurrentUDPSessions
}

// SetMaxConcurrentUDPSessions sets the per-listener cap for new listeners and
// returns the previous value. Non-positive values reset to the default cap.
func SetMaxConcurrentUDPSessions(limit int32) int32 {
	if limit <= 0 {
		limit = DefaultMaxConcurrentUDPSessions
	}
	return maxConcurrentUDPSessions.Swap(limit)
}

// UDPSessionLimiter bounds concurrent SOCKS5 UDP ASSOCIATE sessions on a listener.
type UDPSessionLimiter struct {
	active atomic.Int32
	limit  int32
}

func NewUDPSessionLimiter(limit int32) *UDPSessionLimiter {
	if limit <= 0 {
		limit = DefaultMaxConcurrentUDPSessions
	}
	return &UDPSessionLimiter{limit: limit}
}

func (l *UDPSessionLimiter) Acquire() bool {
	if l == nil {
		return true
	}
	for {
		cur := l.active.Load()
		if cur >= l.limit {
			return false
		}
		if l.active.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (l *UDPSessionLimiter) Release() {
	if l == nil {
		return
	}
	l.active.Add(-1)
}

func (l *UDPSessionLimiter) Active() int32 {
	if l == nil {
		return 0
	}
	return l.active.Load()
}

type Listener struct {
	listener   net.Listener
	addr       string
	closed     atomic.Bool
	ctx        context.Context
	cancel     context.CancelFunc
	udpLimiter *UDPSessionLimiter
}

// RawAddress implements C.Listener
func (l *Listener) RawAddress() string {
	return l.addr
}

// Address implements C.Listener
func (l *Listener) Address() string {
	return l.listener.Addr().String()
}

// Close implements C.Listener
func (l *Listener) Close() error {
	l.closed.Store(true)
	if l.cancel != nil {
		l.cancel()
	}
	return l.listener.Close()
}

func defaultConfig(addr string) LC.AuthServer {
	return LC.AuthServer{Enable: true, Listen: addr, AuthStore: authStore.Default, UDP: true}
}

func New(addr string, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	return NewWithConfig(defaultConfig(addr), inbound.NewListenConfig(), tunnel, additions...)
}

func NewWithConfig(config LC.AuthServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	isDefault := false
	if len(additions) == 0 {
		isDefault = true
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-SOCKS"),
			inbound.WithSpecialRules(""),
		}
	}

	l, err := lc.Listen(context.Background(), "tcp", config.Listen)
	if err != nil {
		return nil, err
	}

	tlsConfig := &tls.Config{Time: ntp.Now}
	var realityBuilder *reality.Builder

	if config.Certificate != "" && config.PrivateKey != "" {
		certLoader, err := ca.NewTLSKeyPairLoader(config.Certificate, config.PrivateKey)
		if err != nil {
			_ = l.Close()
			return nil, err
		}
		tlsConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certLoader()
		}

		if config.EchKey != "" {
			err = ech.LoadECHKey(config.EchKey, tlsConfig)
			if err != nil {
				_ = l.Close()
				return nil, err
			}
		}
	}
	tlsConfig.ClientAuth = ca.ClientAuthTypeFromString(config.ClientAuthType)
	if len(config.ClientAuthCert) > 0 {
		if tlsConfig.ClientAuth == tls.NoClientCert {
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	if tlsConfig.ClientAuth == tls.VerifyClientCertIfGiven || tlsConfig.ClientAuth == tls.RequireAndVerifyClientCert {
		pool, err := ca.LoadCertificates(config.ClientAuthCert)
		if err != nil {
			_ = l.Close()
			return nil, err
		}
		tlsConfig.ClientCAs = pool
	}
	if config.RealityConfig.PrivateKey != "" {
		if tlsConfig.GetCertificate != nil {
			_ = l.Close()
			return nil, errors.New("certificate is unavailable in reality")
		}
		if tlsConfig.ClientAuth != tls.NoClientCert {
			_ = l.Close()
			return nil, errors.New("client-auth is unavailable in reality")
		}
		realityBuilder, err = config.RealityConfig.Build(tunnel)
		if err != nil {
			_ = l.Close()
			return nil, err
		}
	}

	if realityBuilder != nil {
		l = realityBuilder.NewListener(l)
	} else if tlsConfig.GetCertificate != nil {
		l = tls.NewListener(l, tlsConfig)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sl := &Listener{
		listener:   l,
		addr:       config.Listen,
		ctx:        ctx,
		cancel:     cancel,
		udpLimiter: NewUDPSessionLimiter(MaxConcurrentUDPSessions()),
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if sl.closed.Load() {
					break
				}
				continue
			}
			store := config.AuthStore
			if isDefault || store == authStore.Default { // only apply on default listener
				if !inbound.IsRemoteAddrDisAllowed(c.RemoteAddr()) {
					_ = c.Close()
					continue
				}
				if inbound.SkipAuthRemoteAddr(c.RemoteAddr()) {
					store = authStore.Nil
				}
			}
			go handleSocks(sl.ctx, c, tunnel, store, lc, config.UDP, sl.udpLimiter, additions...)
		}
	}()

	return sl, nil
}

func handleSocks(
	ctx context.Context,
	conn net.Conn,
	tunnel C.Tunnel,
	store auth.AuthStore,
	lc C.InboundListenConfig,
	udpEnabled bool,
	udpLimiter *UDPSessionLimiter,
	additions ...inbound.Addition,
) {
	bufConn := N.NewBufferedConn(conn)
	head, err := bufConn.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}

	switch head[0] {
	case socks4.Version:
		HandleSocks4(bufConn, tunnel, store, additions...)
	case socks5.Version:
		HandleSocks5WithOptions(ctx, bufConn, tunnel, store, lc, udpEnabled, udpLimiter, additions...)
	default:
		_ = conn.Close()
	}
}

func HandleSocks4(conn net.Conn, tunnel C.Tunnel, store auth.AuthStore, additions ...inbound.Addition) {
	authenticator := store.Authenticator()
	addr, _, user, err := socks4.ServerHandshake(conn, authenticator)
	if err != nil {
		_ = conn.Close()
		return
	}
	additions = append(additions[:len(additions):len(additions)], inbound.WithInUser(user))
	tunnel.HandleTCPConn(inbound.NewSocket(socks5.ParseAddr(addr), conn, C.SOCKS4, additions...))
}

func HandleSocks5(conn net.Conn, tunnel C.Tunnel, store auth.AuthStore, additions ...inbound.Addition) {
	HandleSocks5WithOptions(context.Background(), conn, tunnel, store, inbound.NewListenConfig(), true, nil, additions...)
}

func HandleSocks5WithOptions(
	ctx context.Context,
	conn net.Conn,
	tunnel C.Tunnel,
	store auth.AuthStore,
	lc C.InboundListenConfig,
	udpEnabled bool,
	udpLimiter *UDPSessionLimiter,
	additions ...inbound.Addition,
) {
	if ctx == nil {
		ctx = context.Background()
	}
	if lc == nil {
		lc = inbound.NewListenConfig()
	}

	authenticator := store.Authenticator()
	var (
		udpPC       net.PacketConn
		udpAcquired bool
	)
	releaseUDPSlot := func() {
		if udpAcquired {
			udpAcquired = false
			udpLimiter.Release()
		}
	}
	defer releaseUDPSlot()

	onUDPAssociate := func(_ socks5.Addr) (net.Addr, error) {
		if !udpEnabled {
			return nil, socks5.ErrCommandNotSupported
		}
		if ctx.Err() != nil {
			return nil, socks5.ErrGeneralFailure
		}
		if !udpLimiter.Acquire() {
			return nil, socks5.ErrGeneralFailure
		}
		udpAcquired = true
		pc, err := openSessionUDP(ctx, conn, lc)
		if err != nil {
			return nil, err
		}
		udpPC = pc
		return pc.LocalAddr(), nil
	}

	target, command, user, err := socks5.ServerHandshakeWithUDPAssociate(conn, authenticator, onUDPAssociate)
	if err != nil {
		if udpPC != nil {
			_ = udpPC.Close()
		}
		_ = conn.Close()
		return
	}

	additions = append(additions[:len(additions):len(additions)], inbound.WithInUser(user))

	if command == socks5.CmdUDPAssociate {
		if udpPC == nil {
			_ = conn.Close()
			return
		}
		clientTCPAddr, ok := parseAddrPort(conn.RemoteAddr())
		if !ok {
			_ = udpPC.Close()
			_ = conn.Close()
			return
		}
		clientIP := clientTCPAddr.Addr().Unmap()
		var declaredPort uint16
		if declared := target.UDPAddr(); declared != nil && declared.Port > 0 && declared.Port <= 65535 {
			declaredPort = uint16(declared.Port)
		}

		var sessionClosed atomic.Bool
		stopCancel := contextutils.AfterFunc(ctx, func() {
			sessionClosed.Store(true)
			_ = conn.Close()
			_ = udpPC.Close()
		})
		defer stopCancel()

		udpDone := make(chan struct{})
		go func() {
			defer close(udpDone)
			serveSessionUDP(udpPC, tunnel, &sessionClosed, clientIP, declaredPort, additions...)
		}()

		_, _ = io.Copy(io.Discard, conn)
		sessionClosed.Store(true)
		_ = udpPC.Close()
		_ = conn.Close()
		<-udpDone
		return
	}

	tunnel.HandleTCPConn(inbound.NewSocket(target, conn, C.SOCKS5, additions...))
}
