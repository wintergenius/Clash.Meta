package dns

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
)

const (
	SystemDnsFlushTime    = 5 * time.Minute
	SystemDnsDeleteTimes  = 12 // 12*5 = 60min
	negativeFlushCooldown = 5 * time.Second
)

// atomicDNSClients provides lock-free copy-on-write storage for platform-pushed
// system DNS clients (e.g. Android UpdateSystemDNS), preventing slice data races
// with concurrent DNS queries and ResetConnection().
type atomicDNSClients struct {
	ptr atomic.Pointer[[]dnsClient]
}

func (a *atomicDNSClients) Store(clients []dnsClient) {
	if len(clients) == 0 {
		a.ptr.Store(nil)
		return
	}
	copied := append([]dnsClient(nil), clients...)
	a.ptr.Store(&copied)
}

func (a *atomicDNSClients) Load() []dnsClient {
	if p := a.ptr.Load(); p != nil {
		return *p
	}
	return nil
}

func (a *atomicDNSClients) ResetConnection() {
	for _, r := range a.Load() {
		r.ResetConnection()
	}
}

type systemDnsClient struct {
	disableTimes uint32
	dnsClient
}

type systemClient struct {
	mu           sync.Mutex
	dnsClients   map[string]*systemDnsClient
	lastFlush    time.Time
	lastNegFlush time.Time
	lastNegErr   error
	justReset    bool
	readConfig   func() ([]string, error)
	defaultNS    []dnsClient
}

func (c *systemClient) ExchangeContext(ctx context.Context, m *D.Msg) (msg *D.Msg, err error) {
	dnsClients, err := c.getDnsClients()
	if len(dnsClients) == 0 && len(c.defaultNS) > 0 {
		dnsClients = c.defaultNS
		err = nil
	}
	if err != nil {
		return
	}
	msg, _, err = batchExchange(ctx, dnsClients, m)
	return
}

// Address implements dnsClient
func (c *systemClient) Address() string {
	dnsClients, _ := c.getDnsClients()
	isDefault := ""
	if len(dnsClients) == 0 && len(c.defaultNS) > 0 {
		dnsClients = c.defaultNS
		isDefault = "[defaultNS]"
	}
	addrs := make([]string, 0, len(dnsClients))
	for _, c := range dnsClients {
		addrs = append(addrs, c.Address())
	}
	return fmt.Sprintf("system%s(%s)", isDefault, strings.Join(addrs, ","))
}

var _ dnsClient = (*systemClient)(nil)

func newSystemClient() *systemClient {
	return &systemClient{
		dnsClients: map[string]*systemDnsClient{},
	}
}

func init() {
	r := NewResolver(Config{})
	c := newSystemClient()
	c.defaultNS = transform([]NameServer{{Addr: "114.114.114.114:53"}, {Addr: "8.8.8.8:53"}}, nil)
	r.main = []dnsClient{c}
	resolver.SystemResolver = r
}
