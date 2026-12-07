package tunnel_test

import (
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
)

type spyLifecycleAdapter struct {
	outbound.ProxyAdapter
	typ        C.AdapterType
	name       string
	resets     atomic.Int32
	losses     atomic.Int32
	closeCount atomic.Int32
}

func (s *spyLifecycleAdapter) Name() string        { return s.name }
func (s *spyLifecycleAdapter) Type() C.AdapterType { return s.typ }
func (s *spyLifecycleAdapter) ResetNetwork()       { s.resets.Add(1) }
func (s *spyLifecycleAdapter) OnNetworkLost()      { s.losses.Add(1) }
func (s *spyLifecycleAdapter) Close() error {
	s.closeCount.Add(1)
	return nil
}

func newSpyProvider(t *testing.T, name string, proxies ...C.Proxy) P.ProxyProvider {
	t.Helper()
	hc := provider.NewHealthCheck(proxies, "", 0, 0, true, nil)
	pd, err := provider.NewCompatibleProvider(name, proxies, hc)
	if err != nil {
		t.Fatalf("NewCompatibleProvider(%s): %v", name, err)
	}
	return pd
}

type closableSpyProvider struct {
	P.ProxyProvider
	closeCount atomic.Int32
}

func (p *closableSpyProvider) Close() error {
	p.closeCount.Add(1)
	if c, ok := p.ProxyProvider.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

func TestResetOutboundsNetworkAndLostAcrossProxiesAndProviders(t *testing.T) {
	direct := outbound.NewDirect()

	// Wrapped with autoCloseProxyAdapter (and SingMux) to match adapter.ParseProxy.
	spyTop := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.WireGuard, name: "WG-Top"}
	topWrapped := outbound.NewAutoCloseProxyAdapter(spyTop)
	t.Cleanup(func() { _ = topWrapped.Close() })
	topProxy := adapter.NewProxy(topWrapped)

	// Two providers holding distinct nodes with the same name plus a shared reference to topProxy.
	spyProvA := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.WireGuard, name: "WG-SharedName"}
	provAWrapped := outbound.NewAutoCloseProxyAdapter(spyProvA)
	t.Cleanup(func() { _ = provAWrapped.Close() })

	spyProvB := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.WireGuard, name: "WG-SharedName"}
	smuxB, err := outbound.NewSingMux(outbound.SingMuxOption{Enabled: true}, spyProvB)
	if err != nil {
		t.Fatalf("NewSingMux: %v", err)
	}
	provBWrapped := outbound.NewAutoCloseProxyAdapter(smuxB)
	t.Cleanup(func() { _ = provBWrapped.Close() })

	tunnel.UpdateProxies(
		map[string]C.Proxy{
			"WG-Top": topProxy,
			"DIRECT": adapter.NewProxy(direct),
		},
		map[string]P.ProxyProvider{
			"auto_pool":   newSpyProvider(t, "auto_pool", topProxy, adapter.NewProxy(provAWrapped)),
			"manual_pool": newSpyProvider(t, "manual_pool", adapter.NewProxy(provBWrapped)),
		},
	)
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })

	tunnel.ResetOutboundsNetwork()
	if spyTop.resets.Load() != 1 || spyProvA.resets.Load() != 1 || spyProvB.resets.Load() != 1 {
		t.Fatalf("ResetNetwork counts got top=%d provA=%d provB=%d, want 1 each",
			spyTop.resets.Load(), spyProvA.resets.Load(), spyProvB.resets.Load())
	}

	tunnel.NotifyOutboundsNetworkLost()
	if spyTop.losses.Load() != 1 || spyProvA.losses.Load() != 1 || spyProvB.losses.Load() != 1 {
		t.Fatalf("OnNetworkLost counts got top=%d provA=%d provB=%d, want 1 each",
			spyTop.losses.Load(), spyProvA.losses.Load(), spyProvB.losses.Load())
	}
}

func TestUpdateProxiesClosesReplacedStatefulOutboundsAcrossProxiesAndProviders(t *testing.T) {
	direct := outbound.NewDirect()

	oldTopWG := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.WireGuard, name: "WG-Top"}
	oldProvWG := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.WireGuard, name: "WG-Prov"}
	oldProvTailscale := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.Tailscale, name: "TS-Prov"}
	retainedProvWG := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.WireGuard, name: "WG-Keep"}
	oldStateless := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.Shadowsocks, name: "SS-Old"}

	retainedProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(retainedProvWG))
	t.Cleanup(func() { _ = retainedProxy.Close() })

	tunnel.UpdateProxies(
		map[string]C.Proxy{
			"WG-Top": adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldTopWG)),
			"SS-Old": adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldStateless)),
		},
		map[string]P.ProxyProvider{
			"auto_pool": newSpyProvider(
				t,
				"auto_pool",
				adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldProvWG)),
				adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(oldProvTailscale)),
				retainedProxy,
			),
		},
	)

	// Reload replacing oldTopWG, oldProvWG, oldProvTailscale, oldStateless while retaining retainedProxy.
	newProvWG := &spyLifecycleAdapter{ProxyAdapter: direct, typ: C.WireGuard, name: "WG-Prov"}
	newProvProxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(newProvWG))
	t.Cleanup(func() {
		tunnel.UpdateProxies(nil, nil)
		_ = newProvProxy.Close()
	})

	tunnel.UpdateProxies(
		map[string]C.Proxy{
			"DIRECT": adapter.NewProxy(direct),
		},
		map[string]P.ProxyProvider{
			"auto_pool": newSpyProvider(t, "auto_pool", newProvProxy, retainedProxy),
		},
	)

	if oldTopWG.closeCount.Load() != 1 {
		t.Fatalf("oldTopWG closeCount = %d, want 1", oldTopWG.closeCount.Load())
	}
	if oldProvWG.closeCount.Load() != 1 {
		t.Fatalf("oldProvWG closeCount = %d, want 1 (must close replaced WG inside oldProviders)", oldProvWG.closeCount.Load())
	}
	if oldProvTailscale.closeCount.Load() != 1 {
		t.Fatalf("oldProvTailscale closeCount = %d, want 1", oldProvTailscale.closeCount.Load())
	}
	if retainedProvWG.closeCount.Load() != 0 {
		t.Fatalf("retainedProvWG closeCount = %d, want 0", retainedProvWG.closeCount.Load())
	}
	if oldStateless.closeCount.Load() != 0 {
		t.Fatalf("oldStateless closeCount = %d, want 0 (stateless proxies drain via autoCloseProxyAdapter)", oldStateless.closeCount.Load())
	}
}

func TestUpdateProxiesClosesReplacedProvidersOnly(t *testing.T) {
	direct := outbound.NewDirect()
	proxyA := adapter.NewProxy(direct)

	replacedProv := &closableSpyProvider{ProxyProvider: newSpyProvider(t, "replaced_pool", proxyA)}
	retainedProv := &closableSpyProvider{ProxyProvider: newSpyProvider(t, "retained_pool", proxyA)}

	tunnel.UpdateProxies(
		map[string]C.Proxy{"DIRECT": proxyA},
		map[string]P.ProxyProvider{
			"replaced_pool": replacedProv,
			"retained_pool": retainedProv,
		},
	)
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })

	// Reload drops replacedProv while keeping retainedProv.
	tunnel.UpdateProxies(
		map[string]C.Proxy{"DIRECT": proxyA},
		map[string]P.ProxyProvider{
			"retained_pool": retainedProv,
		},
	)

	if got := replacedProv.closeCount.Load(); got != 1 {
		t.Fatalf("replacedProv closeCount = %d, want 1", got)
	}
	if got := retainedProv.closeCount.Load(); got != 0 {
		t.Fatalf("retainedProv closeCount = %d, want 0", got)
	}
}
