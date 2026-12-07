package dns

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	D "github.com/miekg/dns"
)

type spyDNSClient struct {
	addr   string
	resets atomic.Int32
}

func (s *spyDNSClient) Address() string { return s.addr }
func (s *spyDNSClient) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	return m, nil
}
func (s *spyDNSClient) ResetConnection() {
	s.resets.Add(1)
}

func TestAtomicDNSClientsConcurrentRace(t *testing.T) {
	var holder atomicDNSClients
	c1 := &spyDNSClient{addr: "1.1.1.1:53"}
	c2 := &spyDNSClient{addr: "8.8.8.8:53"}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Writers swapping DNS servers concurrently (mirrors Android UpdateSystemDNS).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			switch i % 3 {
			case 0:
				holder.Store([]dnsClient{c1})
			case 1:
				holder.Store([]dnsClient{c1, c2})
			case 2:
				holder.Store(nil)
			}
		}
		close(stop)
	}()

	// Concurrent readers (getDnsClients) and ResetConnection callers.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					for _, c := range holder.Load() {
						_ = c.Address()
					}
					holder.ResetConnection()
				}
			}
		}()
	}

	wg.Wait()
	holder.Store([]dnsClient{c1, c2})
	before := c1.resets.Load()
	holder.ResetConnection()
	if c1.resets.Load() <= before {
		t.Fatal("expected ResetConnection to propagate to stored clients")
	}
	holder.Store(nil)
	if got := holder.Load(); got != nil {
		t.Fatalf("expected nil after Store(nil), got %v", got)
	}
}
