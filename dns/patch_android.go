//go:build android

package dns

import (
	"github.com/metacubex/mihomo/component/resolver"
)

var systemResolver atomicDNSClients

func FlushCacheWithDefaultResolver() {
	resolver.ClearCache()
	resolver.ResetConnection()
}

func UpdateSystemDNS(addr []string) {
	if len(addr) == 0 {
		systemResolver.Store(nil)
		return
	}

	ns := make([]NameServer, 0, len(addr))
	for _, d := range addr {
		ns = append(ns, NameServer{Addr: d})
	}

	systemResolver.Store(transform(ns, nil))
}

func (c *systemClient) getDnsClients() ([]dnsClient, error) {
	return systemResolver.Load(), nil
}

func (c *systemClient) ResetConnection() {
	systemResolver.ResetConnection()
}
