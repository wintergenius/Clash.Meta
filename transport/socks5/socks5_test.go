package socks5

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/metacubex/mihomo/component/auth"
)

type addrPipeConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *addrPipeConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *addrPipeConn) RemoteAddr() net.Addr { return c.remoteAddr }

func newTestConnPair(localAddr, remoteAddr net.Addr) (client net.Conn, server net.Conn) {
	c, s := net.Pipe()
	return &addrPipeConn{Conn: c, localAddr: remoteAddr, remoteAddr: localAddr},
		&addrPipeConn{Conn: s, localAddr: localAddr, remoteAddr: remoteAddr}
}

func TestServerHandshakeWithUDPAssociateSuccess(t *testing.T) {
	cases := []struct {
		name     string
		bindAddr *net.UDPAddr
		wantAtyp byte
	}{
		{
			name:     "IPv4",
			bindAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234},
			wantAtyp: AtypIPv4,
		},
		{
			name:     "IPv6",
			bindAddr: &net.UDPAddr{IP: net.IPv6loopback, Port: 41235},
			wantAtyp: AtypIPv6,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newTestConnPair(
				&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7890},
				&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000},
			)
			defer client.Close()
			defer server.Close()

			authenticator := auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}})
			var cbClientAddr Addr
			cbCalled := false

			done := make(chan struct{})
			var (
				gotCmd  Command
				gotUser string
				gotErr  error
			)
			go func() {
				defer close(done)
				_, gotCmd, gotUser, gotErr = ServerHandshakeWithUDPAssociate(server, authenticator, func(clientAddr Addr) (net.Addr, error) {
					cbCalled = true
					cbClientAddr = append(Addr(nil), clientAddr...)
					return tc.bindAddr, nil
				})
			}()

			// Greeting: VER=5, NMETHODS=1, METHOD=2 (user/pass)
			if _, err := client.Write([]byte{5, 1, 2}); err != nil {
				t.Fatalf("write greeting: %v", err)
			}
			methodReply := make([]byte, 2)
			if _, err := io.ReadFull(client, methodReply); err != nil {
				t.Fatalf("read method reply: %v", err)
			}
			if !bytes.Equal(methodReply, []byte{5, 2}) {
				t.Fatalf("method reply = %v, want [5 2]", methodReply)
			}

			// RFC 1929 auth
			authReq := []byte{1, 2, 'g', 'h', 6, 's', '3', 'c', 'r', 'e', 't'}
			if _, err := client.Write(authReq); err != nil {
				t.Fatalf("write auth: %v", err)
			}
			authReply := make([]byte, 2)
			if _, err := io.ReadFull(client, authReply); err != nil {
				t.Fatalf("read auth reply: %v", err)
			}
			if !bytes.Equal(authReply, []byte{1, 0}) {
				t.Fatalf("auth reply = %v, want [1 0]", authReply)
			}

			// UDP ASSOCIATE request with 0.0.0.0:12345
			req := []byte{5, CmdUDPAssociate, 0, AtypIPv4, 0, 0, 0, 0, 0x30, 0x39}
			if _, err := client.Write(req); err != nil {
				t.Fatalf("write udp associate: %v", err)
			}

			hdr := make([]byte, 3)
			if _, err := io.ReadFull(client, hdr); err != nil {
				t.Fatalf("read reply hdr: %v", err)
			}
			if !bytes.Equal(hdr, []byte{5, 0, 0}) {
				t.Fatalf("reply hdr = %v, want [5 0 0]", hdr)
			}
			buf := make([]byte, MaxAddrLen)
			bndAddr, err := ReadAddr(client, buf)
			if err != nil {
				t.Fatalf("read bind addr: %v", err)
			}
			if bndAddr[0] != tc.wantAtyp {
				t.Fatalf("atyp = %d, want %d", bndAddr[0], tc.wantAtyp)
			}
			if got := bndAddr.String(); got != tc.bindAddr.String() {
				t.Fatalf("BND.ADDR = %q, want %q", got, tc.bindAddr.String())
			}

			<-done
			if gotErr != nil {
				t.Fatalf("ServerHandshakeWithUDPAssociate error: %v", gotErr)
			}
			if !cbCalled {
				t.Fatal("onUDPAssociate callback was not invoked")
			}
			if gotCmd != CmdUDPAssociate {
				t.Fatalf("cmd = %d, want %d", gotCmd, CmdUDPAssociate)
			}
			if gotUser != "gh" {
				t.Fatalf("user = %q, want gh", gotUser)
			}
			if cbClientAddr.UDPAddr().Port != 12345 {
				t.Fatalf("clientAddr port = %d, want 12345", cbClientAddr.UDPAddr().Port)
			}
		})
	}
}

func TestServerHandshakeWithUDPAssociateAuthFailureDoesNotInvokeCallback(t *testing.T) {
	client, server := newTestConnPair(
		&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7890},
		&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50001},
	)
	defer client.Close()
	defer server.Close()

	authenticator := auth.NewAuthenticator([]auth.AuthUser{{User: "gh", Pass: "s3cret"}})
	cbCalled := false

	done := make(chan error, 1)
	go func() {
		_, _, _, err := ServerHandshakeWithUDPAssociate(server, authenticator, func(Addr) (net.Addr, error) {
			cbCalled = true
			return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41236}, nil
		})
		done <- err
	}()

	_, _ = client.Write([]byte{5, 1, 2})
	reply := make([]byte, 2)
	_, _ = io.ReadFull(client, reply)
	// Wrong password
	_, _ = client.Write([]byte{1, 2, 'g', 'h', 5, 'w', 'r', 'o', 'n', 'g'})
	authReply := make([]byte, 2)
	if _, err := io.ReadFull(client, authReply); err != nil {
		t.Fatalf("read auth failure reply: %v", err)
	}
	if !bytes.Equal(authReply, []byte{1, 1}) {
		t.Fatalf("auth reply = %v, want [1 1]", authReply)
	}

	if err := <-done; !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if cbCalled {
		t.Fatal("onUDPAssociate callback must not run on failed auth")
	}
}

func TestServerHandshakeRejectsNilCallbackAndUnsupportedCommands(t *testing.T) {
	cases := []struct {
		name    string
		cmd     Command
		cb      UDPAssociateHandler
		wantRep byte
		wantErr error
	}{
		{
			name:    "nil callback on UDP ASSOCIATE",
			cmd:     CmdUDPAssociate,
			cb:      nil,
			wantRep: byte(ErrCommandNotSupported),
			wantErr: ErrCommandNotSupported,
		},
		{
			name:    "CmdBind rejected",
			cmd:     CmdBind,
			cb:      func(Addr) (net.Addr, error) { return nil, nil },
			wantRep: byte(ErrCommandNotSupported),
			wantErr: ErrCommandNotSupported,
		},
		{
			name:    "unknown command rejected",
			cmd:     0x42,
			cb:      func(Addr) (net.Addr, error) { return nil, nil },
			wantRep: byte(ErrCommandNotSupported),
			wantErr: ErrCommandNotSupported,
		},
		{
			name:    "callback ErrCommandNotSupported preserved",
			cmd:     CmdUDPAssociate,
			cb:      func(Addr) (net.Addr, error) { return nil, ErrCommandNotSupported },
			wantRep: byte(ErrCommandNotSupported),
			wantErr: ErrCommandNotSupported,
		},
		{
			name:    "callback generic error maps to ErrGeneralFailure",
			cmd:     CmdUDPAssociate,
			cb:      func(Addr) (net.Addr, error) { return nil, errors.New("bind failed") },
			wantRep: byte(ErrGeneralFailure),
		},
		{
			name:    "callback nil bindAddr maps to ErrAddressNotSupported",
			cmd:     CmdUDPAssociate,
			cb:      func(Addr) (net.Addr, error) { return nil, nil },
			wantRep: byte(ErrAddressNotSupported),
			wantErr: ErrAddressNotSupported,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newTestConnPair(
				&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7890},
				&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50002},
			)
			defer client.Close()
			defer server.Close()

			done := make(chan error, 1)
			go func() {
				_, _, _, err := ServerHandshakeWithUDPAssociate(server, nil, tc.cb)
				done <- err
			}()

			_, _ = client.Write([]byte{5, 1, 0})
			methodReply := make([]byte, 2)
			if _, err := io.ReadFull(client, methodReply); err != nil {
				t.Fatalf("read method reply: %v", err)
			}

			req := []byte{5, tc.cmd, 0, AtypIPv4, 127, 0, 0, 1, 0, 0}
			binary.BigEndian.PutUint16(req[8:10], 8080)
			if _, err := client.Write(req); err != nil {
				t.Fatalf("write request: %v", err)
			}

			reply := make([]byte, 10)
			if _, err := io.ReadFull(client, reply); err != nil {
				t.Fatalf("read error reply: %v", err)
			}
			if reply[0] != Version || reply[1] != tc.wantRep {
				t.Fatalf("reply = %v, want VER=5 REP=%d", reply, tc.wantRep)
			}

			err := <-done
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
