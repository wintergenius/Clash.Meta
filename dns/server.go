package dns

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

var (
	serverMu sync.Mutex
	address  string
	server   = &Server{}

	dnsDefaultTTL uint32 = 600
)

type Server struct {
	serviceMu sync.RWMutex
	service   resolver.Service
	tcpServer *D.Server
	udpServer *D.Server
}

type serverHandler struct {
	*Server
	isUDP bool
}

// ServeDNS implement D.Handler ServeDNS
func (s serverHandler) ServeDNS(w D.ResponseWriter, r *D.Msg) {
	service := s.getService()
	if service == nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}
	msg, err := service.ServeMsg(context.Background(), r)
	if err != nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		// does not matter if this write fails
		_ = w.WriteMsg(m)
		return
	}
	if s.isUDP {
		// RFC 6891: fit the reply into the client's advertised buffer size,
		// setting the TC bit if records must be dropped; 512 when no OPT present
		msg.Truncate(resolver.RequestUDPSize(r))
	}
	msg.Compress = true
	_ = w.WriteMsg(msg)
}

func (s *Server) UDPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: true}
}

func (s *Server) TCPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: false}
}

func (s *Server) SetService(service resolver.Service) {
	s.serviceMu.Lock()
	s.service = service
	s.serviceMu.Unlock()
}

func (s *Server) getService() resolver.Service {
	s.serviceMu.RLock()
	svc := s.service
	s.serviceMu.RUnlock()
	return svc
}

const dnsShutdownTimeout = 2 * time.Second

func shutdownDNSServer(srv *D.Server) {
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsShutdownTimeout)
	defer cancel()
	_ = srv.ShutdownContext(ctx)
}

func startDNSServerAndWait(s *D.Server) bool {
	started := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	s.NotifyStartedFunc = func() {
		once.Do(func() { close(started) })
	}
	go func() {
		defer close(done)
		_ = s.ActivateAndServe()
	}()
	select {
	case <-started:
		return true
	case <-done:
		return false
	}
}

func ReCreateServer(addr string, lc C.InboundListenConfig, service resolver.Service) {
	serverMu.Lock()
	defer serverMu.Unlock()

	if addr != "" && addr == address && service != nil {
		server.SetService(service)
		return
	}

	if server.tcpServer != nil {
		shutdownDNSServer(server.tcpServer)
		server.tcpServer = nil
	}

	if server.udpServer != nil {
		shutdownDNSServer(server.udpServer)
		server.udpServer = nil
	}

	server.SetService(nil)
	address = ""

	if addr == "" || lc == nil || service == nil {
		return
	}

	var err error
	defer func() {
		if err != nil {
			log.Errorln("Start DNS server error: %s", err.Error())
		}
	}()

	_, port, err := net.SplitHostPort(addr)
	if port == "0" || port == "" || err != nil {
		return
	}

	newSrv := &Server{}
	newSrv.SetService(service)

	if p, udpErr := lc.ListenPacket(context.Background(), "udp", addr); udpErr != nil {
		log.Errorln("Start DNS server(UDP) error: %s", udpErr.Error())
	} else {
		if reuseErr := sockopt.UDPReuseaddr(p); reuseErr != nil {
			log.Warnln("Failed to Reuse UDP Address: %s", reuseErr)
		}
		log.Infoln("DNS server(UDP) listening at: %s", p.LocalAddr().String())
		udpSrv := &D.Server{Addr: addr, PacketConn: p, Handler: newSrv.UDPHandler()}
		if startDNSServerAndWait(udpSrv) {
			newSrv.udpServer = udpSrv
		} else {
			_ = p.Close()
		}
	}

	if l, tcpErr := lc.Listen(context.Background(), "tcp", addr); tcpErr != nil {
		log.Errorln("Start DNS server(TCP) error: %s", tcpErr.Error())
	} else {
		log.Infoln("DNS server(TCP) listening at: %s", l.Addr().String())
		tcpSrv := &D.Server{Addr: addr, Listener: l, Handler: newSrv.TCPHandler()}
		if startDNSServerAndWait(tcpSrv) {
			newSrv.tcpServer = tcpSrv
		} else {
			_ = l.Close()
		}
	}

	if newSrv.udpServer == nil && newSrv.tcpServer == nil {
		newSrv.SetService(nil)
		return
	}

	address = addr
	server = newSrv
}
