package sing_tun

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	mTunnel "github.com/metacubex/mihomo/tunnel"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/control"
	"github.com/metacubex/sing/common/x/list"
)

type fakeDefaultInterfaceMonitor struct {
	mu                sync.Mutex
	defaultIface      *control.Interface
	callbacks         list.List[tun.DefaultInterfaceUpdateCallback]
	unregisteredCount atomic.Int32
	closedCount       atomic.Int32
}

func (m *fakeDefaultInterfaceMonitor) Start() error {
	m.mu.Lock()
	m.defaultIface = &control.Interface{Name: "eth0", Index: 7}
	iface := m.defaultIface
	var cbs []tun.DefaultInterfaceUpdateCallback
	for e := m.callbacks.Front(); e != nil; e = e.Next() {
		cbs = append(cbs, e.Value)
	}
	m.mu.Unlock()
	// Mirror real sing-tun Start(): synchronously emit initial interface to any
	// callbacks that were already registered before Start().
	for _, cb := range cbs {
		cb(iface, 0)
	}
	return nil
}

func (m *fakeDefaultInterfaceMonitor) Close() error {
	m.closedCount.Add(1)
	return nil
}

func (m *fakeDefaultInterfaceMonitor) DefaultInterface() *control.Interface {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.defaultIface
}

func (m *fakeDefaultInterfaceMonitor) OverrideAndroidVPN() bool { return false }
func (m *fakeDefaultInterfaceMonitor) AndroidVPNEnabled() bool  { return false }

func (m *fakeDefaultInterfaceMonitor) RegisterCallback(cb tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callbacks.PushBack(cb)
}

func (m *fakeDefaultInterfaceMonitor) UnregisterCallback(el *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unregisteredCount.Add(1)
	m.callbacks.Remove(el)
}

func (m *fakeDefaultInterfaceMonitor) snapshotCallbacks() []tun.DefaultInterfaceUpdateCallback {
	m.mu.Lock()
	defer m.mu.Unlock()
	var cbs []tun.DefaultInterfaceUpdateCallback
	for e := m.callbacks.Front(); e != nil; e = e.Next() {
		cbs = append(cbs, e.Value)
	}
	return cbs
}

func (m *fakeDefaultInterfaceMonitor) emit(iface *control.Interface) {
	m.mu.Lock()
	m.defaultIface = iface
	var cbs []tun.DefaultInterfaceUpdateCallback
	for e := m.callbacks.Front(); e != nil; e = e.Next() {
		cbs = append(cbs, e.Value)
	}
	m.mu.Unlock()
	for _, cb := range cbs {
		cb(iface, 0)
	}
}

type spyMonitorOutbound struct {
	outbound.ProxyAdapter
	name                  string
	resets                atomic.Int32
	losses                atomic.Int32
	resetWithNilFinder    atomic.Int32
	resetWithActiveFinder atomic.Int32
	onReset               func()
}

func (s *spyMonitorOutbound) Name() string        { return s.name }
func (s *spyMonitorOutbound) Type() C.AdapterType { return C.WireGuard }
func (s *spyMonitorOutbound) ResetNetwork() {
	s.resets.Add(1)
	if dialer.DefaultInterfaceFinder.Load() == nil {
		s.resetWithNilFinder.Add(1)
	} else {
		s.resetWithActiveFinder.Add(1)
	}
	if s.onReset != nil {
		s.onReset()
	}
}
func (s *spyMonitorOutbound) OnNetworkLost() { s.losses.Add(1) }

func TestStartDefaultInterfaceMonitorInstallsFinderBeforeCallback(t *testing.T) {
	prevFinder := dialer.DefaultInterfaceFinder.Swap(nil)
	t.Cleanup(func() {
		dialer.DefaultInterfaceFinder.Store(prevFinder)
	})

	spy := &spyMonitorOutbound{ProxyAdapter: outbound.NewDirect(), name: "WG-Monitor-Test"}
	wrapped := outbound.NewAutoCloseProxyAdapter(spy)
	t.Cleanup(func() { _ = wrapped.Close() })
	mTunnel.UpdateProxies(map[string]C.Proxy{"WG-Monitor-Test": adapter.NewProxy(wrapped)}, nil)
	t.Cleanup(func() { mTunnel.UpdateProxies(nil, nil) })

	mon := &fakeDefaultInterfaceMonitor{}
	l := &Listener{tunName: "Meta"}
	t.Cleanup(func() { _ = l.Close() })

	if err := startDefaultInterfaceMonitor(l, mon, true, "Meta"); err != nil {
		t.Fatalf("startDefaultInterfaceMonitor: %v", err)
	}

	// 1. Startup MUST NOT fire ResetOutboundsNetwork while DefaultInterfaceFinder is nil.
	if got := spy.resetWithNilFinder.Load(); got != 0 {
		t.Fatalf("ResetOutboundsNetwork called %d times with nil DefaultInterfaceFinder (routing-loop hazard)", got)
	}
	if got := spy.resets.Load(); got != 0 {
		t.Fatalf("startup fired ResetOutboundsNetwork %d times, want 0 (caller rebinds after finder install)", got)
	}
	// 2. DefaultInterfaceFinder MUST now be installed and return the monitor's initial interface.
	finder := dialer.DefaultInterfaceFinder.Load()
	if finder == nil {
		t.Fatal("dialer.DefaultInterfaceFinder is nil after startDefaultInterfaceMonitor")
	}
	if got := finder.FindInterfaceName(netip.MustParseAddr("198.51.100.2")); got != "eth0" {
		t.Fatalf("FindInterfaceName() = %q, want %q", got, "eth0")
	}

	// 3. Subsequent runtime interface change MUST fire ResetOutboundsNetwork with active finder.
	mon.emit(&control.Interface{Name: "wlan0", Index: 9})
	if spy.resets.Load() != 1 || spy.resetWithActiveFinder.Load() != 1 || spy.resetWithNilFinder.Load() != 0 {
		t.Fatalf("runtime change got resets=%d activeFinder=%d nilFinder=%d, want 1/1/0",
			spy.resets.Load(), spy.resetWithActiveFinder.Load(), spy.resetWithNilFinder.Load())
	}

	// 4. Subsequent runtime interface loss MUST fire NotifyOutboundsNetworkLost.
	mon.emit(nil)
	if spy.losses.Load() != 1 {
		t.Fatalf("runtime loss got losses=%d, want 1", spy.losses.Load())
	}
	if l.HasDefaultInterface() {
		t.Fatal("HasDefaultInterface() = true when DefaultInterface() == nil, want false")
	}
	mon.emit(&control.Interface{Name: "wlan0", Index: 9})
	if !l.HasDefaultInterface() {
		t.Fatal("HasDefaultInterface() = false when DefaultInterface() != nil, want true")
	}

	// 5. After l.Close(): callback MUST be unregistered, HasDefaultInterface() MUST
	//    be false, and BOTH subsequent monitor emits AND any pre-snapshotted in-flight
	//    callback MUST produce 0 ResetOutboundsNetwork / NotifyOutboundsNetworkLost calls.
	preCloseCallbacks := mon.snapshotCallbacks()
	resetsBeforeClose := spy.resets.Load()
	lossesBeforeClose := spy.losses.Load()

	if err := l.Close(); err != nil {
		t.Fatalf("l.Close(): %v", err)
	}
	if mon.unregisteredCount.Load() != 1 {
		t.Fatalf("UnregisterCallback count = %d, want 1", mon.unregisteredCount.Load())
	}
	if mon.closedCount.Load() != 1 {
		t.Fatalf("defaultInterfaceMonitor Close count = %d, want 1", mon.closedCount.Load())
	}
	if l.HasDefaultInterface() {
		t.Fatal("HasDefaultInterface() = true after Close(), want false")
	}

	mon.emit(&control.Interface{Name: "eth1", Index: 12})
	mon.emit(nil)
	for _, cb := range preCloseCallbacks {
		cb(&control.Interface{Name: "eth2", Index: 13}, 0)
		cb(nil, 0)
	}
	if spy.resets.Load() != resetsBeforeClose || spy.losses.Load() != lossesBeforeClose {
		t.Fatalf("post-Close callbacks mutated outbounds: resets=%d (want %d), losses=%d (want %d)",
			spy.resets.Load(), resetsBeforeClose, spy.losses.Load(), lossesBeforeClose)
	}
}

func TestListenerCloseDrainsInFlightCallbackAndIsConcurrentSafe(t *testing.T) {
	prevFinder := dialer.DefaultInterfaceFinder.Swap(nil)
	t.Cleanup(func() {
		dialer.DefaultInterfaceFinder.Store(prevFinder)
	})

	cbEntered := make(chan struct{})
	releaseCb := make(chan struct{})
	var finderStillLiveAtEnd atomic.Bool

	spy := &spyMonitorOutbound{
		ProxyAdapter: outbound.NewDirect(),
		name:         "WG-Drain-Test",
		onReset: func() {
			close(cbEntered)
			<-releaseCb
			// DefaultInterfaceFinder MUST still be installed until the in-flight callback drains.
			finderStillLiveAtEnd.Store(dialer.DefaultInterfaceFinder.Load() != nil)
		},
	}
	wrapped := outbound.NewAutoCloseProxyAdapter(spy)
	t.Cleanup(func() { _ = wrapped.Close() })
	mTunnel.UpdateProxies(map[string]C.Proxy{"WG-Drain-Test": adapter.NewProxy(wrapped)}, nil)
	t.Cleanup(func() { mTunnel.UpdateProxies(nil, nil) })

	mon := &fakeDefaultInterfaceMonitor{}
	l := &Listener{tunName: "Meta"}
	if err := startDefaultInterfaceMonitor(l, mon, true, "Meta"); err != nil {
		t.Fatalf("startDefaultInterfaceMonitor: %v", err)
	}

	// Start an in-flight monitor callback on a background goroutine.
	emitDone := make(chan struct{})
	go func() {
		defer close(emitDone)
		mon.emit(&control.Interface{Name: "wlan0", Index: 9})
	}()
	<-cbEntered

	// BOTH concurrent Close() callers MUST wait until the in-flight callback drains
	// and DefaultInterfaceFinder is cleared (sync.Once guarantees every caller waits).
	closeDone1 := make(chan struct{})
	closeDone2 := make(chan struct{})
	go func() {
		defer close(closeDone1)
		_ = l.Close()
	}()
	go func() {
		defer close(closeDone2)
		_ = l.Close()
	}()

	select {
	case <-closeDone1:
		t.Fatal("Close() #1 returned while monitor callback was still in flight")
	case <-closeDone2:
		t.Fatal("Close() #2 returned while monitor callback was still in flight")
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseCb)
	<-emitDone
	for idx, ch := range []chan struct{}{closeDone1, closeDone2} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("Close() #%d did not return after in-flight callback finished", idx+1)
		}
	}

	if !finderStillLiveAtEnd.Load() {
		t.Fatal("DefaultInterfaceFinder was cleared while monitor callback was still in flight")
	}
	if dialer.DefaultInterfaceFinder.Load() != nil {
		t.Fatal("DefaultInterfaceFinder was not cleared after Close() finished draining")
	}
}
