package adapter

import (
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
)

type testNetworkResetter interface {
	ResetNetwork()
}

type testNetworkLostHandler interface {
	OnNetworkLost()
}

// unwrapToWireGuard walks wrapper structs (autoCloseProxyAdapter, SingMux) to
// verify the real parsed *outbound.WireGuard sits underneath.
func unwrapToWireGuard(v any) *outbound.WireGuard {
	for v != nil {
		if wg, ok := v.(*outbound.WireGuard); ok {
			return wg
		}
		rv := reflect.ValueOf(v)
		if rv.Kind() == reflect.Ptr {
			rv = rv.Elem()
		}
		if rv.Kind() != reflect.Struct {
			return nil
		}
		field := rv.FieldByName("ProxyAdapter")
		if !field.IsValid() || field.IsNil() {
			return nil
		}
		v = field.Interface()
	}
	return nil
}

func TestParseProxyForwardsNetworkLifecycleThroughWrappers(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))

	cases := []struct {
		name string
		cfg  map[string]any
	}{
		{
			name: "wireguard wrapped by autoCloseProxyAdapter",
			cfg: map[string]any{
				"name":        "WG-Regular",
				"type":        "wireguard",
				"server":      "198.51.100.2",
				"port":        51820,
				"ip":          "10.10.0.2/32",
				"private-key": key,
				"public-key":  key,
				"udp":         true,
			},
		},
		{
			name: "wireguard wrapped by SingMux and autoCloseProxyAdapter",
			cfg: map[string]any{
				"name":        "WG-SMUX",
				"type":        "wireguard",
				"server":      "198.51.100.3",
				"port":        51820,
				"ip":          "10.10.0.3/32",
				"private-key": key,
				"public-key":  key,
				"udp":         true,
				"smux": map[string]any{
					"enabled": true,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proxy, err := ParseProxy(tc.cfg)
			if err != nil {
				t.Fatalf("ParseProxy(%s): %v", tc.name, err)
			}
			defer proxy.Close()

			if unwrapToWireGuard(proxy.Adapter()) == nil {
				t.Fatalf("expected parsed adapter %T to wrap *outbound.WireGuard", proxy.Adapter())
			}

			resetter, ok := proxy.Adapter().(testNetworkResetter)
			if !ok {
				t.Fatalf("parsed proxy adapter %T does not implement ResetNetwork()", proxy.Adapter())
			}
			lostHandler, ok := proxy.Adapter().(testNetworkLostHandler)
			if !ok {
				t.Fatalf("parsed proxy adapter %T does not implement OnNetworkLost()", proxy.Adapter())
			}

			// Must execute cleanly on uninitialized parsed WireGuard without panic.
			resetter.ResetNetwork()
			lostHandler.OnNetworkLost()
		})
	}
}
