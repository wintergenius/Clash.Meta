package listener

import "github.com/metacubex/mihomo/dns"

func StopListener() {
	socksMux.Lock()
	if socksListener != nil {
		_ = socksListener.Close()
		socksListener = nil
	}
	socksMux.Unlock()

	httpMux.Lock()
	if httpListener != nil {
		_ = httpListener.Close()
		httpListener = nil
	}
	httpMux.Unlock()

	redirMux.Lock()
	if redirListener != nil {
		_ = redirListener.Close()
		redirListener = nil
	}
	if redirUDPListener != nil {
		_ = redirUDPListener.Close()
		redirUDPListener = nil
	}
	redirMux.Unlock()

	tproxyMux.Lock()
	if tproxyListener != nil {
		_ = tproxyListener.Close()
		tproxyListener = nil
	}
	if tproxyUDPListener != nil {
		_ = tproxyUDPListener.Close()
		tproxyUDPListener = nil
	}
	tproxyMux.Unlock()

	mixedMux.Lock()
	if mixedListener != nil {
		_ = mixedListener.Close()
		mixedListener = nil
	}
	mixedMux.Unlock()

	tunMux.Lock()
	closeTunListener()
	tunMux.Unlock()

	ssMux.Lock()
	if shadowSocksListener != nil {
		_ = shadowSocksListener.Close()
		shadowSocksListener = nil
	}
	ssMux.Unlock()

	vmessMux.Lock()
	if vmessListener != nil {
		_ = vmessListener.Close()
		vmessListener = nil
	}
	vmessMux.Unlock()

	tuicMux.Lock()
	if tuicListener != nil {
		_ = tuicListener.Close()
		tuicListener = nil
	}
	tuicMux.Unlock()

	inboundMux.Lock()
	for name, l := range inboundListeners {
		_ = l.Close()
		delete(inboundListeners, name)
	}
	inboundMux.Unlock()

	tunnelMux.Lock()
	for key, l := range tunnelTCPListeners {
		_ = l.Close()
		delete(tunnelTCPListeners, key)
	}
	for key, l := range tunnelUDPListeners {
		_ = l.Close()
		delete(tunnelUDPListeners, key)
	}
	tunnelMux.Unlock()

	dns.ReCreateServer("", nil, nil)
}
