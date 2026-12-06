//go:build !android

package dns

import (
	"errors"
	"sync/atomic"
	"testing"
)

func TestSystemClientNegativeCacheAndResetConnection(t *testing.T) {
	var readCalls atomic.Int32
	var failRead atomic.Bool
	failRead.Store(true)

	c := newSystemClient()
	c.readConfig = func() ([]string, error) {
		readCalls.Add(1)
		if failRead.Load() {
			return nil, errors.New("offline / no resolv.conf")
		}
		return []string{"1.1.1.1"}, nil
	}

	// Repeated queries while offline must hit the 5s negative cache (1 OS read, not N).
	for i := 0; i < 5; i++ {
		clients, err := c.getDnsClients()
		if len(clients) != 0 || err == nil {
			t.Fatalf("iter %d: got clients=%d err=%v, want 0 and error", i, len(clients), err)
		}
	}
	if got := readCalls.Load(); got != 1 {
		t.Fatalf("readConfig called %d times during offline negative cache window, want 1", got)
	}

	// ResetConnection clears the negative cache immediately so the next query refreshes.
	failRead.Store(false)
	c.ResetConnection()

	clients, err := c.getDnsClients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("after ResetConnection: got clients=%d err=%v, want 1 and nil", len(clients), err)
	}
	if got := readCalls.Load(); got != 2 {
		t.Fatalf("readConfig called %d times after ResetConnection, want 2", got)
	}

	// Post-reset transient read error must NOT return stale pre-roam DNS servers
	// and must not lock out recovery for 5s.
	c.ResetConnection()
	failRead.Store(true)
	clients, err = c.getDnsClients()
	if len(clients) != 0 || err == nil {
		t.Fatalf("transient error after ResetConnection: got clients=%d err=%v, want 0 and error (no stale pre-roam DNS)", len(clients), err)
	}
	failRead.Store(false)
	clients, err = c.getDnsClients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("recovery after post-reset transient error: got clients=%d err=%v, want 1 and nil", len(clients), err)
	}

	// Post-reset empty DHCP bring-up must allow immediate retry on the next query,
	// while a subsequent steady-state offline empty list arms the 5s negative cache.
	c.ResetConnection()
	var emptyCalls atomic.Int32
	c.readConfig = func() ([]string, error) {
		n := emptyCalls.Add(1)
		if n == 1 {
			return nil, nil // transient empty DHCP bring-up
		}
		return []string{"8.8.8.8"}, nil
	}
	clients, err = c.getDnsClients()
	if err != nil || len(clients) != 0 {
		t.Fatalf("first empty DHCP read after ResetConnection: got clients=%d err=%v, want 0 and nil", len(clients), err)
	}
	clients, err = c.getDnsClients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("DHCP bring-up recovery on second read: got clients=%d err=%v, want 1 and nil", len(clients), err)
	}

	// Steady-state empty nameserver list (second consecutive empty read after reset)
	// must arm the 5s negative cache so repeated queries do not spam OS reads.
	c.ResetConnection()
	var steadyEmptyCalls atomic.Int32
	c.readConfig = func() ([]string, error) {
		steadyEmptyCalls.Add(1)
		return nil, nil
	}
	for i := 0; i < 6; i++ {
		_, _ = c.getDnsClients()
	}
	if got := steadyEmptyCalls.Load(); got != 2 {
		t.Fatalf("readConfig called %d times for steady-state empty negative cache after reset, want 2 (1 grace + 1 cached)", got)
	}
}
