package outbound

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

type fakeWireGuardDevice struct {
	mu              sync.Mutex
	upCount         atomic.Int32
	downCount       atomic.Int32
	bindUpdateCount atomic.Int32
	keepaliveCount  atomic.Int32
	closeCount      atomic.Int32
	expireKeys      []string
	handshakeKeys   []string
	bindUpdateAt    time.Time
	expireAt        time.Time
	handshakeAt     time.Time
	handshakeErr    error
	bindUpdateErr   error
	upErr           error
	onBindUpdate    func()
	onDown          func()
}

func (f *fakeWireGuardDevice) Close()                                   { f.closeCount.Add(1) }
func (f *fakeWireGuardDevice) IpcSet(string) error                      { return nil }
func (f *fakeWireGuardDevice) SendKeepalivesToPeersWithCurrentKeypair() { f.keepaliveCount.Add(1) }

func (f *fakeWireGuardDevice) Up() error {
	f.upCount.Add(1)
	f.mu.Lock()
	err := f.upErr
	f.mu.Unlock()
	return err
}

func (f *fakeWireGuardDevice) Down() error {
	f.downCount.Add(1)
	f.mu.Lock()
	cb := f.onDown
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	return nil
}

func (f *fakeWireGuardDevice) BindUpdate() error {
	f.bindUpdateCount.Add(1)
	f.mu.Lock()
	f.bindUpdateAt = time.Now()
	err := f.bindUpdateErr
	cb := f.onBindUpdate
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	return err
}

func (f *fakeWireGuardDevice) ExpirePeerKeypairs(hexKey string) error {
	f.mu.Lock()
	if f.expireAt.IsZero() {
		f.expireAt = time.Now()
	}
	f.expireKeys = append(f.expireKeys, hexKey)
	f.mu.Unlock()
	return nil
}

func (f *fakeWireGuardDevice) SendPeerHandshakeInitiation(hexKey string) error {
	f.mu.Lock()
	if f.handshakeAt.IsZero() {
		f.handshakeAt = time.Now()
	}
	f.handshakeKeys = append(f.handshakeKeys, hexKey)
	err := f.handshakeErr
	f.mu.Unlock()
	return err
}

func (f *fakeWireGuardDevice) snapshot() (expires []string, handshakes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.expireKeys...), append([]string(nil), f.handshakeKeys...)
}

func (f *fakeWireGuardDevice) timestamps() (bindUpdateAt, expireAt, handshakeAt time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bindUpdateAt, f.expireAt, f.handshakeAt
}

type fakeTrackedInnerConn struct {
	C.Conn
	closeCount atomic.Int32
	refs       []any
}

func (c *fakeTrackedInnerConn) Close() error {
	c.closeCount.Add(1)
	return nil
}

func (c *fakeTrackedInnerConn) AddRef(ref any) {
	c.refs = append(c.refs, ref)
}

type fakeTrackedInnerPacketConn struct {
	C.PacketConn
	closeCount atomic.Int32
	refs       []any
}

func (c *fakeTrackedInnerPacketConn) Close() error {
	c.closeCount.Add(1)
	return nil
}

func (c *fakeTrackedInnerPacketConn) AddRef(ref any) {
	c.refs = append(c.refs, ref)
}

func newTestWireGuardWithFakeDevice(dev *fakeWireGuardDevice, opt WireGuardOption) *WireGuard {
	ctx, cancel := context.WithCancel(context.Background())
	if opt.Name == "" {
		opt.Name = "WG-Test"
	}
	if opt.PublicKey == "" && len(opt.Peers) == 0 {
		opt.PublicKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	}
	w := &WireGuard{
		Base:       NewBase(BaseOption{Name: opt.Name, Type: C.WireGuard}),
		device:     dev,
		runCtx:     ctx,
		runCancel:  cancel,
		bindDialer: newWGBindDialer(nil, ctx),
		option:     opt,
	}
	w.initOk.Store(true)
	return w
}

func TestWireGuardActiveConnsIdleVsActiveAwgRoam(t *testing.T) {
	awgOpt := WireGuardOption{
		Name: "AWG-NL",
		AmneziaWGOption: &AmneziaWGOption{
			Version: 3,
			JC:      3,
			I1:      "<b 0xabcd>",
		},
	}

	t.Run("idle AWG CPS expires keypairs only with zero wire packets", func(t *testing.T) {
		dev := &fakeWireGuardDevice{}
		w := newTestWireGuardWithFakeDevice(dev, awgOpt)
		defer w.Close()

		// Online switch (!wasDown) calls BindUpdate() once and Up() 0 times.
		w.ResetNetwork()

		if dev.upCount.Load() != 0 || dev.bindUpdateCount.Load() != 1 {
			t.Fatalf("online switch got up=%d bindUpdate=%d, want 0/1", dev.upCount.Load(), dev.bindUpdateCount.Load())
		}
		if dev.keepaliveCount.Load() != 0 {
			t.Fatalf("idle AWG sent %d keepalives, want 0", dev.keepaliveCount.Load())
		}
		expires, handshakes := dev.snapshot()
		if len(expires) != 1 || len(handshakes) != 0 {
			t.Fatalf("idle AWG got expires=%d handshakes=%d, want 1/0", len(expires), len(handshakes))
		}
	})

	t.Run("active AWG CPS waits 30ms gap and sends handshake with rollback on error", func(t *testing.T) {
		dev := &fakeWireGuardDevice{handshakeErr: errors.New("network unreachable")}
		w := newTestWireGuardWithFakeDevice(dev, awgOpt)
		defer w.Close()

		inner := &fakeTrackedInnerConn{}
		tracked := w.trackConn(inner)
		if w.activeConns.Load() != 1 {
			t.Fatalf("activeConns = %d, want 1", w.activeConns.Load())
		}

		// Verify Upstream(), AddRef(), and replaceable hints are preserved.
		if tracked.(interface{ Upstream() any }).Upstream() != inner {
			t.Fatal("wgTrackedConn.Upstream() did not return inner C.Conn")
		}
		tracked.(AddRef).AddRef("owner")
		if len(inner.refs) != 1 || inner.refs[0] != "owner" {
			t.Fatalf("wgTrackedConn.AddRef did not forward to inner: %+v", inner.refs)
		}

		start := time.Now()
		w.ResetNetwork()
		elapsed := time.Since(start)
		if elapsed < 25*time.Millisecond {
			t.Fatalf("active AWG ResetNetwork elapsed %v, expected >=25ms anti-flood gap", elapsed)
		}

		// Anti-flood gap MUST precede ExpirePeerKeypairs so active TX during the
		// 30ms sleep cannot trigger a premature handshake bypassing the gap.
		bindUpdateAt, expireAt, handshakeAt := dev.timestamps()
		if expireAt.Sub(bindUpdateAt) < 25*time.Millisecond {
			t.Fatalf("ExpirePeerKeypairs ran %v after BindUpdate, want >=25ms gap before expire", expireAt.Sub(bindUpdateAt))
		}
		if handshakeAt.Before(expireAt) {
			t.Fatalf("SendPeerHandshakeInitiation (%v) ran before ExpirePeerKeypairs (%v)", handshakeAt, expireAt)
		}

		expires, handshakes := dev.snapshot()
		// 1 initial expire + 1 rollback expire on handshakeErr.
		if len(expires) != 2 || len(handshakes) != 1 {
			t.Fatalf("active AWG error rollback got expires=%d handshakes=%d, want 2/1", len(expires), len(handshakes))
		}

		// Concurrent/repeated Close must decrement activeConns exactly once.
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = tracked.Close()
			}()
		}
		wg.Wait()
		if w.activeConns.Load() != 0 {
			t.Fatalf("activeConns after repeated Close = %d, want 0", w.activeConns.Load())
		}
	})

	t.Run("standard WG sends keepalive only when active", func(t *testing.T) {
		dev := &fakeWireGuardDevice{}
		w := newTestWireGuardWithFakeDevice(dev, WireGuardOption{Name: "Plain-WG"})
		defer w.Close()

		// Idle: 0 keepalives.
		w.ResetNetwork()
		if dev.keepaliveCount.Load() != 0 {
			t.Fatalf("idle standard WG sent %d keepalives, want 0", dev.keepaliveCount.Load())
		}

		// Active UDP stream via trackPacketConn: 1 keepalive.
		innerPC := &fakeTrackedInnerPacketConn{}
		trackedPC := w.trackPacketConn(innerPC)
		trackedPC.(AddRef).AddRef("pc-owner")
		if len(innerPC.refs) != 1 || innerPC.refs[0] != "pc-owner" {
			t.Fatalf("wgTrackedPacketConn.AddRef did not forward: %+v", innerPC.refs)
		}
		w.ResetNetwork()
		if dev.keepaliveCount.Load() != 1 {
			t.Fatalf("active standard WG sent %d keepalives, want 1", dev.keepaliveCount.Load())
		}
		_ = trackedPC.Close()
		_ = trackedPC.Close()
		if w.activeConns.Load() != 0 {
			t.Fatalf("activeConns after packetConn close = %d, want 0", w.activeConns.Load())
		}
	})

	t.Run("chained WG brings device down when idle on ResetNetwork", func(t *testing.T) {
		dev := &fakeWireGuardDevice{}
		opt := awgOpt
		opt.DialerProxy = "UpstreamProxy"
		w := newTestWireGuardWithFakeDevice(dev, opt)
		defer w.Close()

		w.ResetNetwork()
		if dev.downCount.Load() != 1 || dev.bindUpdateCount.Load() != 0 {
			t.Fatalf("idle chained WG got down=%d bindUpdate=%d, want 1/0", dev.downCount.Load(), dev.bindUpdateCount.Load())
		}
		if !w.bindClosed.Load() {
			t.Fatal("expected bindClosed=true after idle chained WG ResetNetwork")
		}
	})

	t.Run("BindUpdate failure marks bindClosed and brings device down for lazy retry", func(t *testing.T) {
		dev := &fakeWireGuardDevice{bindUpdateErr: errors.New("transient bind failure")}
		w := newTestWireGuardWithFakeDevice(dev, awgOpt)
		defer w.Close()

		w.ResetNetwork()
		if !w.bindClosed.Load() {
			t.Fatal("expected bindClosed=true after BindUpdate error")
		}
		if dev.downCount.Load() != 1 {
			t.Fatalf("downCount after BindUpdate error = %d, want 1 (stop timers)", dev.downCount.Load())
		}
		if dev.upCount.Load() != 0 || dev.bindUpdateCount.Load() != 1 {
			t.Fatalf("failed online switch got up=%d bindUpdate=%d, want 0/1", dev.upCount.Load(), dev.bindUpdateCount.Load())
		}

		// Clear transient error: next ensureBindOpen() recovers via Up() ONLY (0 extra BindUpdate).
		dev.mu.Lock()
		dev.bindUpdateErr = nil
		dev.mu.Unlock()
		w.ensureBindOpen()
		if w.bindClosed.Load() {
			t.Fatal("expected bindClosed=false after lazy ensureBindOpen recovery")
		}
		if dev.upCount.Load() != 1 || dev.bindUpdateCount.Load() != 1 {
			t.Fatalf("recovery counts got up=%d bindUpdate=%d, want 1/1 (Up only after Down)", dev.upCount.Load(), dev.bindUpdateCount.Load())
		}
	})

	t.Run("Down -> ResetNetwork calls Up once with zero redundant BindUpdate", func(t *testing.T) {
		// 1. Idle AWG: Up() once, 0 extra BindUpdate, 0 handshakes/expires.
		devIdle := &fakeWireGuardDevice{}
		wIdle := newTestWireGuardWithFakeDevice(devIdle, awgOpt)
		defer wIdle.Close()
		wIdle.OnNetworkLost()
		wIdle.ResetNetwork()
		if devIdle.upCount.Load() != 1 || devIdle.bindUpdateCount.Load() != 0 {
			t.Fatalf("idle Down->Reset got up=%d bindUpdate=%d, want 1/0", devIdle.upCount.Load(), devIdle.bindUpdateCount.Load())
		}
		expIdle, hsIdle := devIdle.snapshot()
		if len(expIdle) != 0 || len(hsIdle) != 0 {
			t.Fatalf("idle Down->Reset got expires=%d handshakes=%d, want 0/0", len(expIdle), len(hsIdle))
		}

		// 2. Active AWG with persistent-keepalive == 0: Up() once, 0 extra BindUpdate, 1 handshake.
		devActive := &fakeWireGuardDevice{}
		wActive := newTestWireGuardWithFakeDevice(devActive, awgOpt)
		defer wActive.Close()
		wActive.activeConns.Store(1)
		wActive.OnNetworkLost()
		wActive.ResetNetwork()
		if devActive.upCount.Load() != 1 || devActive.bindUpdateCount.Load() != 0 {
			t.Fatalf("active AWG Down->Reset got up=%d bindUpdate=%d, want 1/0", devActive.upCount.Load(), devActive.bindUpdateCount.Load())
		}
		_, hsActive := devActive.snapshot()
		if len(hsActive) != 1 {
			t.Fatalf("active AWG (keepalive=0) Down->Reset handshakes=%d, want 1", len(hsActive))
		}

		// 3. Active AWG with persistent-keepalive > 0: upLocked() already sends keepalive -> 0 duplicate handshakes.
		kaOpt := awgOpt
		kaOpt.PersistentKeepalive = 25
		devKA := &fakeWireGuardDevice{}
		wKA := newTestWireGuardWithFakeDevice(devKA, kaOpt)
		defer wKA.Close()
		wKA.activeConns.Store(1)
		wKA.OnNetworkLost()
		wKA.ResetNetwork()
		if devKA.upCount.Load() != 1 || devKA.bindUpdateCount.Load() != 0 {
			t.Fatalf("active AWG (keepalive=25) Down->Reset got up=%d bindUpdate=%d, want 1/0", devKA.upCount.Load(), devKA.bindUpdateCount.Load())
		}
		_, hsKA := devKA.snapshot()
		if len(hsKA) != 0 {
			t.Fatalf("active AWG (keepalive=25) Down->Reset handshakes=%d, want 0 (upLocked handles keepalive)", len(hsKA))
		}

		// 4. Active plain WG with persistent-keepalive == 0: Up() once, 0 extra BindUpdate, initiates handshake (not no-op keepalive).
		devPlain := &fakeWireGuardDevice{}
		wPlain := newTestWireGuardWithFakeDevice(devPlain, WireGuardOption{Name: "Plain-Down-Active"})
		defer wPlain.Close()
		wPlain.activeConns.Store(1)
		wPlain.OnNetworkLost()
		wPlain.ResetNetwork()
		if devPlain.upCount.Load() != 1 || devPlain.bindUpdateCount.Load() != 0 {
			t.Fatalf("active plain WG Down->Reset got up=%d bindUpdate=%d, want 1/0", devPlain.upCount.Load(), devPlain.bindUpdateCount.Load())
		}
		_, hsPlain := devPlain.snapshot()
		if len(hsPlain) != 1 || devPlain.keepaliveCount.Load() != 0 {
			t.Fatalf("active plain WG Down->Reset got handshakes=%d keepalives=%d, want 1/0", len(hsPlain), devPlain.keepaliveCount.Load())
		}
	})
}

func TestWireGuardOnNetworkLostAndLazyEnsureBindOpen(t *testing.T) {
	dev := &fakeWireGuardDevice{}
	w := newTestWireGuardWithFakeDevice(dev, WireGuardOption{
		Name: "AWG-Offline",
		AmneziaWGOption: &AmneziaWGOption{
			Version: 3,
			I1:      "<r 16>",
		},
	})
	defer w.Close()

	// Uninitialized must no-op.
	w.initOk.Store(false)
	w.OnNetworkLost()
	w.ResetNetwork()
	if dev.downCount.Load() != 0 || dev.bindUpdateCount.Load() != 0 {
		t.Fatal("uninitialized WireGuard must ignore OnNetworkLost/ResetNetwork")
	}

	w.initOk.Store(true)
	w.OnNetworkLost()
	w.OnNetworkLost() // idempotent
	if dev.downCount.Load() != 1 {
		t.Fatalf("downCount = %d, want 1 (Down stops timers and closes bind)", dev.downCount.Load())
	}
	if !w.bindClosed.Load() {
		t.Fatal("expected bindClosed=true after OnNetworkLost")
	}

	// Lazy reopen via ensureBindOpen() transitions Down -> Up via Up() ONLY (0 extra BindUpdate).
	w.ensureBindOpen()
	w.ensureBindOpen() // fast path no-op
	if dev.upCount.Load() != 1 || dev.bindUpdateCount.Load() != 0 {
		t.Fatalf("lazy reopen got up=%d bindUpdate=%d, want 1/0 (Up only after Down)", dev.upCount.Load(), dev.bindUpdateCount.Load())
	}
	if w.bindClosed.Load() {
		t.Fatal("expected bindClosed=false after ensureBindOpen")
	}
	expires, handshakes := dev.snapshot()
	if len(expires) != 0 || len(handshakes) != 0 {
		t.Fatalf("lazy reopen AWG got expires=%d handshakes=%d, want 0/0 (Down already wiped keypairs)", len(expires), len(handshakes))
	}

	// Close() during active AWG 30ms gap must interrupt without deadlocking and
	// before expiring or initiating handshakes.
	w.activeConns.Store(1)
	inReset := make(chan struct{})
	dev.mu.Lock()
	dev.onBindUpdate = func() { close(inReset) }
	dev.mu.Unlock()
	done := make(chan struct{})
	go func() {
		w.ResetNetwork()
		close(done)
	}()
	<-inReset
	_ = w.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ResetNetwork did not return promptly after Close()")
	}
	expiresAfterClose, handshakesAfterClose := dev.snapshot()
	if len(expiresAfterClose) != 0 || len(handshakesAfterClose) != 0 {
		t.Fatalf("Close during 30ms gap still mutated AWG state: expires=%d handshakes=%d, want 0/0",
			len(expiresAfterClose), len(handshakesAfterClose))
	}
}

func TestWireGuardOnNetworkLostUnblocksSleepingBindDialerBeforeDown(t *testing.T) {
	// Simulate Peer.SendBuffers() holding device.net.RLock() while blocked in
	// wgBindDialer.waitBeforeRetry(5s), and Down() acquiring device.net.Lock().
	var netMu sync.RWMutex
	dev := &fakeWireGuardDevice{
		onDown: func() {
			netMu.Lock()
			netMu.Unlock()
		},
	}
	w := newTestWireGuardWithFakeDevice(dev, WireGuardOption{Name: "WG-Unblock-Down"})
	defer w.Close()

	w.bindDialer.errCount.Store(6)
	w.bindDialer.delayFn = func(int32) time.Duration { return 5 * time.Second }

	enteredWait := make(chan struct{})
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		netMu.RLock()
		defer netMu.RUnlock()
		close(enteredWait)
		_ = w.bindDialer.waitBeforeRetry(context.Background())
	}()

	<-enteredWait
	time.Sleep(15 * time.Millisecond)

	start := time.Now()
	w.OnNetworkLost()
	elapsed := time.Since(start)
	<-sendDone

	if elapsed > 200*time.Millisecond {
		t.Fatalf("OnNetworkLost stalled for %v waiting on sleeping wgBindDialer (want <200ms)", elapsed)
	}
	if dev.downCount.Load() != 1 {
		t.Fatalf("downCount = %d, want 1", dev.downCount.Load())
	}
}

type failingDialer struct {
	C.Dialer
	calls atomic.Int32
	err   error
}

func (d *failingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.calls.Add(1)
	return nil, d.err
}

func (d *failingDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	d.calls.Add(1)
	return nil, d.err
}

func TestWGBindDialerExponentialBackoffAndReset(t *testing.T) {
	// 1. Verify exact base exponential schedule capped at 5s.
	wantBase := []time.Duration{
		0,
		100 * time.Millisecond,
		250 * time.Millisecond,
		500 * time.Millisecond,
		1 * time.Second,
		2 * time.Second,
		5 * time.Second,
		5 * time.Second,
		5 * time.Second,
	}
	for errs, want := range wantBase {
		if got := wgBindBackoffBase(int32(errs)); got != want {
			t.Fatalf("wgBindBackoffBase(%d) = %v, want %v", errs, got, want)
		}
	}

	// 2. Verify +/-20% jitter boundaries.
	base := 1 * time.Second
	lo := applyBackoffJitter(base, func(int64) int64 { return 0 })
	hi := applyBackoffJitter(base, func(n int64) int64 { return n - 1 })
	if lo != 800*time.Millisecond || hi != 1200*time.Millisecond {
		t.Fatalf("jitter bounds for 1s = [%v, %v], want [800ms, 1200ms]", lo, hi)
	}

	// 3. Verify errCount progression, Reset() waking blocked retry, and canceled ctx -> net.ErrClosed.
	baseDialer := &failingDialer{err: errors.New("EPERM")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bd := newWGBindDialer(baseDialer, ctx)

	var observedErrs []int32
	bd.delayFn = func(errs int32) time.Duration {
		observedErrs = append(observedErrs, errs)
		if errs >= 6 {
			return 10 * time.Second // verify Reset() wakes immediately
		}
		return time.Millisecond
	}

	for i := 0; i < 6; i++ {
		_, err := bd.DialContext(ctx, "udp", "198.51.100.1:51820")
		if err == nil {
			t.Fatalf("attempt %d unexpectedly succeeded", i)
		}
	}
	if bd.errCount.Load() != 6 {
		t.Fatalf("errCount = %d, want 6", bd.errCount.Load())
	}
	if len(observedErrs) != 5 || observedErrs[4] != 5 {
		t.Fatalf("observed retry errCounts = %v, want [1 2 3 4 5]", observedErrs)
	}

	// 7th attempt blocks on 10s delay; Reset() must wake it immediately.
	woke := make(chan error, 1)
	go func() {
		_, err := bd.DialContext(ctx, "udp", "198.51.100.1:51820")
		woke <- err
	}()
	time.Sleep(15 * time.Millisecond)
	startReset := time.Now()
	bd.Reset()
	select {
	case <-woke:
		if time.Since(startReset) > 500*time.Millisecond {
			t.Fatalf("Reset() took too long to wake blocked retry: %v", time.Since(startReset))
		}
	case <-time.After(time.Second):
		t.Fatal("Reset() did not wake blocked retry")
	}

	// Canceled context must return net.ErrClosed.
	cancel()
	_, err := bd.DialContext(ctx, "udp", "198.51.100.1:51820")
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("canceled DialContext error = %v, want net.ErrClosed", err)
	}
}

func TestWGBindDialerConcurrentResetNoStaleSleep(t *testing.T) {
	ctx := context.Background()
	bd := newWGBindDialer(&failingDialer{err: errors.New("EPERM")}, ctx)
	bd.delayFn = func(errs int32) time.Duration {
		return 5 * time.Second
	}

	// Hammer waitBeforeRetry concurrently with Reset() to verify errCount and
	// resetCh are synchronized coherently under d.mu with zero stale 5s sleeps.
	for i := 0; i < 100; i++ {
		bd.errCount.Store(6)
		done := make(chan error, 1)
		go func() {
			done <- bd.waitBeforeRetry(ctx)
		}()
		bd.Reset()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("iter %d: waitBeforeRetry returned %v, want nil", i, err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("iter %d: waitBeforeRetry slept past Reset() (TOCTOU race)", i)
		}
	}
}

func TestAutoCloseAndSingMuxForwardResetAndLostToWireGuard(t *testing.T) {
	devRegular := &fakeWireGuardDevice{}
	wgRegular := newTestWireGuardWithFakeDevice(devRegular, WireGuardOption{Name: "WG-AutoClose"})
	wrappedRegular := NewAutoCloseProxyAdapter(wgRegular)
	defer wrappedRegular.Close()

	wrappedRegular.(interface{ ResetNetwork() }).ResetNetwork()
	wrappedRegular.(interface{ OnNetworkLost() }).OnNetworkLost()
	if devRegular.bindUpdateCount.Load() != 1 || devRegular.downCount.Load() != 1 {
		t.Fatalf("autoCloseProxyAdapter forwarding got bindUpdate=%d down=%d, want 1/1",
			devRegular.bindUpdateCount.Load(), devRegular.downCount.Load())
	}

	devSmux := &fakeWireGuardDevice{}
	wgSmux := newTestWireGuardWithFakeDevice(devSmux, WireGuardOption{Name: "WG-SingMux"})
	smux, err := NewSingMux(SingMuxOption{Enabled: true}, wgSmux)
	if err != nil {
		t.Fatalf("NewSingMux: %v", err)
	}
	wrappedSmux := NewAutoCloseProxyAdapter(smux)
	defer wrappedSmux.Close()

	wrappedSmux.(interface{ ResetNetwork() }).ResetNetwork()
	wrappedSmux.(interface{ OnNetworkLost() }).OnNetworkLost()
	if devSmux.bindUpdateCount.Load() != 1 || devSmux.downCount.Load() != 1 {
		t.Fatalf("autoCloseProxyAdapter+SingMux forwarding got bindUpdate=%d down=%d, want 1/1",
			devSmux.bindUpdateCount.Load(), devSmux.downCount.Load())
	}
}

func TestWireGuardInit0BringsDeviceUpSynchronously(t *testing.T) {
	priv := base64.StdEncoding.EncodeToString([]byte{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
	})
	pub := base64.StdEncoding.EncodeToString([]byte{
		32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17,
		16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
	})
	w, err := NewWireGuard(WireGuardOption{
		Name:       "AWG-Sync-Init",
		Ip:         "10.10.0.2/32",
		PrivateKey: priv,
		UDP:        true,
		IPStack:    IPStackOption{Mode: ipStackMips},
		WireGuardPeerOption: WireGuardPeerOption{
			Server:    "198.51.100.2",
			Port:      51820,
			PublicKey: pub,
		},
		AmneziaWGOption: &AmneziaWGOption{
			Version: 3,
			JC:      2,
			JMin:    10,
			JMax:    20,
		},
	})
	if err != nil {
		t.Fatalf("NewWireGuard: %v", err)
	}
	defer w.Close()

	if err := w.init(context.Background()); err != nil {
		t.Fatalf("w.init: %v", err)
	}
	// Verify no asynchronous tun.EventUp is sitting in Events() that could race
	// with an immediate OnNetworkLost() and flip the device back to Up.
	if got := len(w.tunDevice.Events()); got != 0 {
		t.Fatalf("pending tun events after init = %d, want 0", got)
	}

	// Immediate OnNetworkLost() right after init() must bring the real device Down
	// cleanly and leave bindClosed=true (no async EventUp flipping it back Up).
	w.OnNetworkLost()
	if !w.bindClosed.Load() {
		t.Fatal("expected bindClosed=true after immediate OnNetworkLost()")
	}
	time.Sleep(20 * time.Millisecond)
	if !w.bindClosed.Load() {
		t.Fatal("bindClosed changed unexpectedly while offline")
	}

	// ResetNetwork() brings the real device back Up cleanly.
	w.ResetNetwork()
	if w.bindClosed.Load() {
		t.Fatal("expected bindClosed=false after ResetNetwork()")
	}
}

type fakeBlockingTunDevice struct {
	wireguardDevice
	dialTCPFn func(ctx context.Context, network string, source, destination netip.AddrPort) (net.Conn, error)
}

func (d *fakeBlockingTunDevice) DialTCP(ctx context.Context, network string, source, destination netip.AddrPort) (net.Conn, error) {
	return d.dialTCPFn(ctx, network, source, destination)
}

func TestWireGuardDialContextCountsInFlightDialAsActive(t *testing.T) {
	dev := &fakeWireGuardDevice{}
	opt := WireGuardOption{
		Name:        "WG-Chained-Dial",
		BasicOption: BasicOption{DialerProxy: "UpstreamProxy"},
	}
	w := newTestWireGuardWithFakeDevice(dev, opt)
	defer w.Close()

	dialEntered := make(chan struct{})
	releaseDial := make(chan struct{})
	var blockOnce sync.Once
	var dialErr error
	var dialConn net.Conn
	w.tunDevice = &fakeBlockingTunDevice{
		dialTCPFn: func(ctx context.Context, network string, source, destination netip.AddrPort) (net.Conn, error) {
			blockOnce.Do(func() {
				close(dialEntered)
				<-releaseDial
			})
			return dialConn, dialErr
		},
	}

	meta := &C.Metadata{
		DstIP:   netip.MustParseAddr("198.51.100.10"),
		DstPort: 443,
	}

	// 1. Failing DialTCP: activeConns == 1 during dial so concurrent ResetNetwork()
	//    on a chained WG does NOT bring the device Down mid-dial; error decrements back to 0.
	dialErr = errors.New("handshake timeout")
	errCh := make(chan error, 1)
	go func() {
		_, err := w.DialContext(context.Background(), meta)
		errCh <- err
	}()
	<-dialEntered
	if got := w.activeConns.Load(); got != 1 {
		t.Fatalf("activeConns during in-flight DialTCP = %d, want 1", got)
	}

	w.ResetNetwork()
	if dev.downCount.Load() != 0 {
		t.Fatalf("concurrent ResetNetwork during in-flight DialTCP called Down() %d times, want 0", dev.downCount.Load())
	}
	if dev.bindUpdateCount.Load() != 1 {
		t.Fatalf("concurrent ResetNetwork during in-flight DialTCP bindUpdateCount = %d, want 1", dev.bindUpdateCount.Load())
	}

	close(releaseDial)
	if err := <-errCh; err == nil {
		t.Fatal("expected DialContext error")
	}
	if got := w.activeConns.Load(); got != 0 {
		t.Fatalf("activeConns after failed DialContext = %d, want 0", got)
	}

	// 2. Succeeding DialTCP: ownership transfers cleanly with NO double increment.
	c1, c2 := net.Pipe()
	defer c2.Close()
	dialErr = nil
	dialConn = c1

	gotConn, err := w.DialContext(context.Background(), meta)
	if err != nil {
		t.Fatalf("succeeding DialContext: %v", err)
	}
	if got := w.activeConns.Load(); got != 1 {
		t.Fatalf("activeConns after succeeding DialContext = %d, want 1 (no double increment)", got)
	}
	_ = gotConn.Close()
	if got := w.activeConns.Load(); got != 0 {
		t.Fatalf("activeConns after closing returned conn = %d, want 0", got)
	}
}
