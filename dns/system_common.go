//go:build !android

package dns

import (
	"net"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"

	"golang.org/x/exp/slices"
)

func (c *systemClient) getDnsClients() ([]dnsClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	shouldRefresh := time.Since(c.lastFlush) > SystemDnsFlushTime
	if shouldRefresh && !c.lastNegFlush.IsZero() && time.Since(c.lastNegFlush) < negativeFlushCooldown {
		shouldRefresh = false
		err = c.lastNegErr
	}
	if shouldRefresh {
		postReset := c.justReset
		c.justReset = false
		readCfg := c.readConfig
		if readCfg == nil {
			readCfg = dnsReadConfig
		}
		var nameservers []string
		if nameservers, err = readCfg(); err == nil {
			log.Debugln("[DNS] system dns update to %s", nameservers)
			for _, addr := range nameservers {
				if resolver.IsSystemDnsBlacklisted(addr) {
					continue
				}
				if _, ok := c.dnsClients[addr]; !ok {
					clients := transform(
						[]NameServer{{
							Addr: net.JoinHostPort(addr, "53"),
							Net:  "udp",
						}},
						nil,
					)
					if len(clients) > 0 {
						c.dnsClients[addr] = &systemDnsClient{
							disableTimes: 0,
							dnsClient:    clients[0],
						}
					}
				}
			}
			available := 0
			for nameserver, sdc := range c.dnsClients {
				if slices.Contains(nameservers, nameserver) {
					sdc.disableTimes = 0 // enable
					available++
				} else {
					if sdc.disableTimes > SystemDnsDeleteTimes {
						delete(c.dnsClients, nameserver) // drop too old dnsClient
					} else {
						sdc.disableTimes++
					}
				}
			}
			if available > 0 {
				c.lastFlush = time.Now()
				c.lastNegFlush = time.Time{}
				c.lastNegErr = nil
			} else if !postReset {
				c.lastNegFlush = time.Now()
				c.lastNegErr = nil
			}
		} else if !postReset {
			c.lastNegFlush = time.Now()
			c.lastNegErr = err
		}
	}
	dnsClients := make([]dnsClient, 0, len(c.dnsClients))
	for _, sdc := range c.dnsClients {
		if sdc.disableTimes == 0 {
			dnsClients = append(dnsClients, sdc.dnsClient)
		}
	}
	if len(dnsClients) > 0 {
		return dnsClients, nil
	}
	return nil, err
}

func (c *systemClient) ResetConnection() {
	c.mu.Lock()
	c.lastFlush = time.Time{}
	c.lastNegFlush = time.Time{}
	c.lastNegErr = nil
	c.justReset = true
	clients := make([]dnsClient, 0, len(c.dnsClients))
	for _, sdc := range c.dnsClients {
		if sdc.disableTimes == 0 {
			sdc.disableTimes = 1
		}
		clients = append(clients, sdc.dnsClient)
	}
	c.mu.Unlock()
	for _, r := range clients {
		r.ResetConnection()
	}
}
