package provider

import (
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

type spyProviderOutbound struct {
	outbound.ProxyAdapter
	name       string
	typ        C.AdapterType
	closeCount atomic.Int32
}

func (s *spyProviderOutbound) Name() string        { return s.name }
func (s *spyProviderOutbound) Type() C.AdapterType { return s.typ }
func (s *spyProviderOutbound) Close() error {
	s.closeCount.Add(1)
	return nil
}

func TestProxySetProviderSetProxiesClosesReplacedStatefulOutbounds(t *testing.T) {
	direct := outbound.NewDirect()

	oldWG := &spyProviderOutbound{ProxyAdapter: direct, name: "WG-Old", typ: C.WireGuard}
	oldTS := &spyProviderOutbound{ProxyAdapter: direct, name: "TS-Old", typ: C.Tailscale}
	oldZT := &spyProviderOutbound{ProxyAdapter: direct, name: "ZT-Old", typ: C.ZeroTier}
	oldET := &spyProviderOutbound{ProxyAdapter: direct, name: "ET-Old", typ: C.EasyTier}
	keptWG := &spyProviderOutbound{ProxyAdapter: direct, name: "WG-Kept", typ: C.WireGuard}
	oldStateless := &spyProviderOutbound{ProxyAdapter: direct, name: "SS-Old", typ: C.Shadowsocks}
	newWG := &spyProviderOutbound{ProxyAdapter: direct, name: "WG-New", typ: C.WireGuard}

	keptProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(keptWG))
	newProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(newWG))
	statelessProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldStateless))
	t.Cleanup(func() {
		_ = keptProxy.Close()
		_ = newProxy.Close()
		_ = statelessProxy.Close()
	})

	hc := NewHealthCheck(nil, "", 0, 0, true, nil)
	t.Cleanup(hc.close)

	pp := &ProxySetProvider{
		proxySetProvider: &proxySetProvider{
			baseProvider: baseProvider{
				name:        "auto_pool",
				healthCheck: hc,
			},
		},
	}

	// Initial load: includes duplicate reference to oldWG to verify deduplicated Close().
	oldWGProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldWG))
	pp.setProxies([]C.Proxy{
		oldWGProxy,
		oldWGProxy,
		adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldTS)),
		adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldZT)),
		adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldET)),
		keptProxy,
		statelessProxy,
	})

	// Background refresh replaces old stateful + stateless proxies while retaining keptProxy.
	pp.setProxies([]C.Proxy{
		newProxy,
		keptProxy,
	})

	if got := oldWG.closeCount.Load(); got != 1 {
		t.Fatalf("oldWG closeCount = %d, want 1", got)
	}
	if got := oldTS.closeCount.Load(); got != 1 {
		t.Fatalf("oldTS closeCount = %d, want 1", got)
	}
	if got := oldZT.closeCount.Load(); got != 1 {
		t.Fatalf("oldZT closeCount = %d, want 1", got)
	}
	if got := oldET.closeCount.Load(); got != 1 {
		t.Fatalf("oldET closeCount = %d, want 1", got)
	}
	if got := keptWG.closeCount.Load(); got != 0 {
		t.Fatalf("keptWG closeCount = %d, want 0", got)
	}
	if got := newWG.closeCount.Load(); got != 0 {
		t.Fatalf("newWG closeCount = %d, want 0", got)
	}
	if got := oldStateless.closeCount.Load(); got != 0 {
		t.Fatalf("oldStateless closeCount = %d, want 0 (stateless proxies drain via autoCloseProxyAdapter)", got)
	}
}

func TestProxySetProviderLateSetProxiesAfterCloseClosesStatefulOutbounds(t *testing.T) {
	direct := outbound.NewDirect()

	initialWG := &spyProviderOutbound{ProxyAdapter: direct, name: "WG-Init", typ: C.WireGuard}
	lateWG := &spyProviderOutbound{ProxyAdapter: direct, name: "WG-Late", typ: C.WireGuard}
	lateTS := &spyProviderOutbound{ProxyAdapter: direct, name: "TS-Late", typ: C.Tailscale}
	lateStateless := &spyProviderOutbound{ProxyAdapter: direct, name: "SS-Late", typ: C.Shadowsocks}

	initialProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(initialWG))
	lateStatelessProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(lateStateless))
	t.Cleanup(func() {
		_ = initialProxy.Close()
		_ = lateStatelessProxy.Close()
	})

	hc := NewHealthCheck(nil, "https://example.com", 60, 1000, false, nil)
	pp := &ProxySetProvider{
		proxySetProvider: &proxySetProvider{
			baseProvider: baseProvider{
				name:        "auto_pool",
				proxies:     []C.Proxy{initialProxy},
				healthCheck: hc,
			},
		},
	}

	if err := pp.Close(); err != nil {
		t.Fatalf("pp.Close(): %v", err)
	}

	// Simulate an in-flight Fetcher finishing after UpdateProxies closed the old provider.
	pp.setProxies([]C.Proxy{
		adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(lateWG)),
		adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(lateTS)),
		lateStatelessProxy,
	})

	if got := lateWG.closeCount.Load(); got != 1 {
		t.Fatalf("lateWG closeCount = %d, want 1 (must close stateful WG arriving after Close)", got)
	}
	if got := lateTS.closeCount.Load(); got != 1 {
		t.Fatalf("lateTS closeCount = %d, want 1", got)
	}
	if got := lateStateless.closeCount.Load(); got != 0 {
		t.Fatalf("lateStateless closeCount = %d, want 0", got)
	}
	if got := len(pp.Proxies()); got != 1 || pp.Proxies()[0] != initialProxy {
		t.Fatalf("closed provider proxies mutated: got %d entries", got)
	}
}
