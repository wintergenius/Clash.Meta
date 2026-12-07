package dns

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	D "github.com/miekg/dns"
)

type stubDNSService struct {
	ip string
}

func (s stubDNSService) ServeMsg(_ context.Context, r *D.Msg) (*D.Msg, error) {
	m := new(D.Msg)
	m.SetReply(r)
	if len(r.Question) > 0 {
		rr, err := D.NewRR(fmt.Sprintf("%s 60 IN A %s", r.Question[0].Name, s.ip))
		if err == nil {
			m.Answer = append(m.Answer, rr)
		}
	}
	return m, nil
}

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	// Find a port free on both UDP and TCP simultaneously (UDP first avoids
	// Windows/Hyper-V excluded UDP port blocks).
	var lastErr error
	for i := 0; i < 64; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		addr := pc.LocalAddr().String()
		ln, tcpErr := net.Listen("tcp", addr)
		_ = pc.Close()
		if tcpErr != nil {
			lastErr = tcpErr
			continue
		}
		_ = ln.Close()
		return addr
	}
	t.Fatalf("could not reserve a free TCP+UDP loopback port: %v", lastErr)
	return ""
}

func queryDNS(t *testing.T, network, addr string) string {
	t.Helper()
	c := &D.Client{Net: network, Timeout: 2 * time.Second}
	q := new(D.Msg)
	q.SetQuestion("example.test.", D.TypeA)
	resp, _, err := c.Exchange(q, addr)
	if err != nil {
		t.Fatalf("%s DNS query to %s failed: %v", network, addr, err)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("%s DNS reply empty", network)
	}
	a, ok := resp.Answer[0].(*D.A)
	if !ok {
		t.Fatalf("unexpected RR type %T", resp.Answer[0])
	}
	return a.A.String()
}

func TestReCreateServerStartSwapStop(t *testing.T) {
	t.Cleanup(func() { ReCreateServer("", nil, nil) })

	addr := reserveFreeLoopbackAddr(t)
	lc := inbound.NewListenConfig()

	ReCreateServer(addr, lc, stubDNSService{ip: "1.2.3.4"})
	if got := queryDNS(t, "udp", addr); got != "1.2.3.4" {
		t.Fatalf("UDP answer = %q, want 1.2.3.4", got)
	}
	if got := queryDNS(t, "tcp", addr); got != "1.2.3.4" {
		t.Fatalf("TCP answer = %q, want 1.2.3.4", got)
	}

	// Same-address fast path swaps service thread-safely without rebinding.
	ReCreateServer(addr, lc, stubDNSService{ip: "5.6.7.8"})
	if got := queryDNS(t, "udp", addr); got != "5.6.7.8" {
		t.Fatalf("UDP swapped answer = %q, want 5.6.7.8", got)
	}
	if got := queryDNS(t, "tcp", addr); got != "5.6.7.8" {
		t.Fatalf("TCP swapped answer = %q, want 5.6.7.8", got)
	}

	// Teardown must close both TCP and UDP synchronously before returning.
	ReCreateServer("", nil, nil)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("TCP port %s remained bound after ReCreateServer stop: %v", addr, err)
	}
	_ = ln.Close()

	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("UDP port %s remained bound after ReCreateServer stop: %v", addr, err)
	}
	_ = pc.Close()
}

func TestReCreateServerConcurrentRaceFree(t *testing.T) {
	t.Cleanup(func() { ReCreateServer("", nil, nil) })

	addr := reserveFreeLoopbackAddr(t)
	lc := inbound.NewListenConfig()
	svc1 := stubDNSService{ip: "1.1.1.1"}
	svc2 := stubDNSService{ip: "2.2.2.2"}

	var wg sync.WaitGroup
	stopQueries := make(chan struct{})

	// Concurrent queriers hitting UDP and TCP during server create/swap/stop churn.
	for i := 0; i < 2; i++ {
		netKind := "udp"
		if i == 1 {
			netKind = "tcp"
		}
		wg.Add(1)
		go func(kind string) {
			defer wg.Done()
			c := &D.Client{Net: kind, Timeout: 100 * time.Millisecond}
			q := new(D.Msg)
			q.SetQuestion("race.test.", D.TypeA)
			for {
				select {
				case <-stopQueries:
					return
				default:
					_, _, _ = c.Exchange(q, addr)
				}
			}
		}(netKind)
	}

	var mutWG sync.WaitGroup
	for g := 0; g < 3; g++ {
		mutWG.Add(1)
		go func(id int) {
			defer mutWG.Done()
			for i := 0; i < 8; i++ {
				switch (i + id) % 3 {
				case 0:
					ReCreateServer(addr, lc, svc1)
				case 1:
					ReCreateServer(addr, lc, svc2)
				case 2:
					ReCreateServer("", nil, nil)
				}
			}
		}(g)
	}

	mutWG.Wait()
	close(stopQueries)
	wg.Wait()

	// Final teardown must leave zero open sockets.
	ReCreateServer("", nil, nil)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("TCP port %s leaked after concurrent ReCreateServer churn: %v", addr, err)
	}
	_ = ln.Close()

	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("UDP port %s leaked after concurrent ReCreateServer churn: %v", addr, err)
	}
	_ = pc.Close()
}
