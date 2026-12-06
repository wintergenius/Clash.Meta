package provider

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type spyHealthProxy struct {
	C.Proxy
	name   string
	checks atomic.Int32
}

func (p *spyHealthProxy) Name() string { return p.name }
func (p *spyHealthProxy) AliveForTestUrl(string) bool {
	return true
}
func (p *spyHealthProxy) LastDelayForTestUrl(string) uint16 {
	return 10
}
func (p *spyHealthProxy) URLTest(_ context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.checks.Add(1)
	return 10, nil
}

func TestHealthCheckProcessRespectsLazyOnStartup(t *testing.T) {
	lazyProxy := &spyHealthProxy{name: "WG-Lazy"}
	hcLazy := NewHealthCheck([]C.Proxy{lazyProxy}, "https://1.1.1.1/cdn-cgi/trace", 1000, 60, true, nil)
	go hcLazy.process()
	time.Sleep(40 * time.Millisecond)
	hcLazy.close()
	if got := lazyProxy.checks.Load(); got != 0 {
		t.Fatalf("lazy healthcheck ran %d startup probes, want 0", got)
	}

	eagerProxy := &spyHealthProxy{name: "WG-Eager"}
	hcEager := NewHealthCheck([]C.Proxy{eagerProxy}, "https://1.1.1.1/cdn-cgi/trace", 1000, 60, false, nil)
	go hcEager.process()
	deadline := time.Now().Add(time.Second)
	for eagerProxy.checks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	hcEager.close()
	if got := eagerProxy.checks.Load(); got == 0 {
		t.Fatal("non-lazy healthcheck did not run startup probe")
	}
}
