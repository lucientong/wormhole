package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/inspector"
	"github.com/lucientong/wormhole/pkg/p2p"
	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClient(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)
	require.NotNil(t, c)

	assert.False(t, c.IsConnected())
	assert.False(t, c.IsP2PMode())
	assert.NotNil(t, c.inspector)
	assert.NotNil(t, c.p2p.manager)
	assert.NotNil(t, c.closeCh)
}

func TestNewClient_WithCustomConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "example.com:9000"
	cfg.LocalPort = 3000
	cfg.LocalHost = "0.0.0.0"
	cfg.P2PEnabled = false

	c := NewClient(cfg)
	require.NotNil(t, c)
	assert.Equal(t, "example.com:9000", c.config.ServerAddr)
	assert.Equal(t, 3000, c.config.LocalPort)
	assert.Equal(t, "0.0.0.0", c.config.LocalHost)
	assert.False(t, c.config.P2PEnabled)
}

func TestClient_IsConnected(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	assert.False(t, c.IsConnected())

	// Simulate connected state.
	atomic.StoreUint32(&c.relay.connected, 1)
	assert.True(t, c.IsConnected())

	// Simulate disconnected state.
	atomic.StoreUint32(&c.relay.connected, 0)
	assert.False(t, c.IsConnected())
}

func TestClient_IsP2PMode(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	assert.False(t, c.IsP2PMode())

	// Simulate P2P mode.
	atomic.StoreUint32(&c.p2p.mode, 1)
	assert.True(t, c.IsP2PMode())

	// Simulate relay mode.
	atomic.StoreUint32(&c.p2p.mode, 0)
	assert.False(t, c.IsP2PMode())
}

func TestClient_GetStats(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Initial stats should be zero.
	stats := c.GetStats()
	assert.Equal(t, uint64(0), stats.BytesIn)
	assert.Equal(t, uint64(0), stats.BytesOut)
	assert.Equal(t, uint64(0), stats.Requests)
	assert.Equal(t, uint64(0), stats.Reconnects)
}

func TestClient_GetStats_AfterActivity(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Simulate activity.
	atomic.AddUint64(&c.stats.BytesIn, 1024)
	atomic.AddUint64(&c.stats.BytesOut, 2048)
	atomic.AddUint64(&c.stats.Requests, 10)
	atomic.AddUint64(&c.stats.Reconnects, 3)

	stats := c.GetStats()
	assert.Equal(t, uint64(1024), stats.BytesIn)
	assert.Equal(t, uint64(2048), stats.BytesOut)
	assert.Equal(t, uint64(10), stats.Requests)
	assert.Equal(t, uint64(3), stats.Reconnects)
}

func TestClient_GetPublicURL(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Initially empty.
	c.relay.mu.Lock()
	assert.Equal(t, "", c.relay.publicURL)
	c.relay.mu.Unlock()

	// Set a public URL.
	c.relay.mu.Lock()
	c.relay.publicURL = "https://myapp.worm.io"
	c.relay.mu.Unlock()

	c.relay.mu.Lock()
	assert.Equal(t, "https://myapp.worm.io", c.relay.publicURL)
	c.relay.mu.Unlock()
}

func TestClient_Close(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Close should succeed.
	err := c.Close()
	assert.NoError(t, err)

	// Double close should be no-op.
	err = c.Close()
	assert.NoError(t, err)
}

func TestClient_Close_Idempotent(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Close multiple times concurrently.
	done := make(chan struct{}, 5)
	for i := 0; i < 5; i++ {
		go func() {
			_ = c.Close()
			done <- struct{}{}
		}()
	}

	for range 5 {
		<-done
	}

	// Should be closed.
	assert.Equal(t, uint32(1), atomic.LoadUint32(&c.closed))
}

func TestClient_ParseEndpoint(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantIP  string
		wantPrt int
		wantErr bool
	}{
		{
			name:    "valid IPv4",
			addr:    "1.2.3.4:5000",
			wantIP:  "1.2.3.4",
			wantPrt: 5000,
		},
		{
			name:    "valid IPv6",
			addr:    "[::1]:8080",
			wantIP:  "::1",
			wantPrt: 8080,
		},
		{
			name:    "valid hostname",
			addr:    "example.com:443",
			wantIP:  "example.com",
			wantPrt: 443,
		},
		{
			name:    "invalid no port",
			addr:    "1.2.3.4",
			wantErr: true,
		},
		{
			name:    "invalid empty",
			addr:    "",
			wantErr: true,
		},
		{
			name:    "invalid port",
			addr:    "1.2.3.4:abc",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep, err := parseP2PEndpoint(tt.addr)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantIP, ep.IP)
				assert.Equal(t, tt.wantPrt, ep.Port)
			}
		})
	}
}

func TestClient_FallbackToRelay_NotInP2PMode(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Not in P2P mode, should be a no-op.
	c.p2p.fallbackToRelay("test reason")
	assert.False(t, c.IsP2PMode())
}

func TestClient_FallbackToRelay_InP2PMode(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Simulate being in P2P mode.
	atomic.StoreUint32(&c.p2p.mode, 1)
	assert.True(t, c.IsP2PMode())

	c.p2p.fallbackToRelay("read error")

	assert.False(t, c.IsP2PMode())
	assert.Nil(t, c.p2p.udpMux)
	assert.Nil(t, c.p2p.conn)
	assert.Nil(t, c.p2p.peer)
	assert.Nil(t, c.p2p.keyPair)
	assert.Nil(t, c.p2p.cipher)
}

func TestClient_GetInspector(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	insp := c.GetInspector()
	require.NotNil(t, insp)
}

func TestClient_GetP2PManager(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	mgr := c.GetP2PManager()
	require.NotNil(t, mgr)
}

func TestClient_StartInspector_ZeroPort(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Port 0 should be a no-op.
	err := c.StartInspector(0)
	assert.NoError(t, err)
}

// --- Helper: create a mux pair for integration tests ---

// newUDPConnPair creates two connected in-memory UDP socket pairs for testing.
// It returns (conn1, conn2, addr1, addr2) where conn1 sends to addr2 and
// conn2 sends to addr1.
func newUDPConnPair(t *testing.T) (net.PacketConn, net.PacketConn, *net.UDPAddr, *net.UDPAddr) {
	t.Helper()

	ln1, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	ln2, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	addr1 := ln1.LocalAddr().(*net.UDPAddr)
	addr2 := ln2.LocalAddr().(*net.UDPAddr)

	t.Cleanup(func() {
		_ = ln1.Close()
		_ = ln2.Close()
	})
	return ln1, ln2, addr1, addr2
}

func newClientMuxPair(t *testing.T) (*tunnel.Mux, *tunnel.Mux) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	cfg := tunnel.DefaultMuxConfig()
	cfg.KeepAliveInterval = 0

	clientMux, err := tunnel.Client(clientConn, cfg)
	require.NoError(t, err)
	serverMux, err := tunnel.Server(serverConn, cfg)
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = clientMux.Close()
		_ = serverMux.Close()
	})
	return clientMux, serverMux
}

// --- Client Integration Tests ---

func TestClient_Authenticate_Success(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "valid-token"
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Server goroutine: accept stream, validate token, send success.
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.AuthRequest == nil {
			return
		}

		// Validate token matches.
		require.Equal(t, "valid-token", msg.AuthRequest.Token)

		// Send success response.
		resp := proto.NewAuthResponse(true, "", "mysubdomain", "", "session-123")
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.authenticate(context.Background())
	require.NoError(t, err)

	c.relay.mu.Lock()
	assert.Equal(t, "mysubdomain", c.relay.config.Subdomain)
	c.relay.mu.Unlock()
}

// TestClient_Authenticate_SendsRealCapabilities verifies that the
// AuthRequest carries the client's actual feature set (reflecting
// Config.P2PEnabled) instead of an empty/placeholder list.
func TestClient_Authenticate_SendsRealCapabilities(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "valid-token"
	cfg.P2PEnabled = true
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	reqCh := make(chan *proto.AuthRequest, 1)
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}
		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.AuthRequest == nil {
			return
		}
		reqCh <- msg.AuthRequest

		resp := proto.NewAuthResponse(true, "", "mysubdomain", "", "session-123")
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	require.NoError(t, c.relay.authenticate(context.Background()))

	req := <-reqCh
	assert.Contains(t, req.Capabilities, "multi-tunnel")
	assert.Contains(t, req.Capabilities, "p2p")
}

// TestClient_Authenticate_StoresServerCapabilities verifies that the
// server's advertised Capabilities from AuthResponse are retained so
// serverSupports can gate optional client behavior on them.
func TestClient_Authenticate_StoresServerCapabilities(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "valid-token"
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		if _, err := stream.Read(buf); err != nil {
			return
		}

		resp := proto.NewAuthResponse(true, "", "mysubdomain", "", "session-123")
		resp.AuthResponse.Capabilities = []string{"multi-tunnel"} // No "p2p".
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	require.NoError(t, c.relay.authenticate(context.Background()))

	assert.True(t, c.relay.ServerSupports("multi-tunnel"))
	assert.False(t, c.relay.ServerSupports("p2p"))
}

// TestClient_ServerSupports_UnknownDefaultsTrue verifies that before any
// AuthResponse has been received (or against an older server that never
// sends Capabilities), serverSupports treats every capability as
// supported rather than blocking behavior on missing information.
func TestClient_ServerSupports_UnknownDefaultsTrue(t *testing.T) {
	c := NewClient(DefaultConfig())
	assert.True(t, c.relay.ServerSupports("p2p"))
	assert.True(t, c.relay.ServerSupports("anything"))
}

func TestClient_Capabilities_ReflectsP2PConfig(t *testing.T) {
	cfgWith := DefaultConfig()
	cfgWith.P2PEnabled = true
	withP2P := NewClient(cfgWith)
	assert.Contains(t, withP2P.relay.capabilities(), "p2p")

	cfgWithout := DefaultConfig()
	cfgWithout.P2PEnabled = false
	withoutP2P := NewClient(cfgWithout)
	assert.NotContains(t, withoutP2P.relay.capabilities(), "p2p")
}

func TestClient_Authenticate_Failure(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "invalid-token"
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Server goroutine: reject auth.
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		if n == 0 {
			return
		}

		resp := proto.NewAuthResponse(false, "bad credentials", "", "", "")
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.authenticate(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rejected authentication")
}

func TestClient_Authenticate_NilMux(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "token"
	c := NewClient(cfg)

	// mux is nil.
	err := c.relay.authenticate(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not connected")
}

func TestClient_RegisterTunnel_Success(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 8080
	cfg.Subdomain = "myapp"
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Server goroutine: accept stream, read register, send success.
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.RegisterRequest == nil {
			return
		}

		assert.Equal(t, uint32(8080), msg.RegisterRequest.LocalPort)
		assert.Equal(t, proto.ProtocolHTTP, msg.RegisterRequest.Protocol)

		resp := proto.NewRegisterResponse(true, "", "tunnel-123", "https://myapp.example.com", 0)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.registerTunnel(context.Background())
	require.NoError(t, err)

	c.relay.mu.Lock()
	assert.Equal(t, "tunnel-123", c.relay.tunnelID)
	assert.Equal(t, "https://myapp.example.com", c.relay.publicURL)
	c.relay.mu.Unlock()
}

func TestClient_RegisterTunnel_Failure(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 8080
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		if n == 0 {
			return
		}

		resp := proto.NewRegisterResponse(false, "server busy", "", "", 0)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.registerTunnel(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registration failed")
}

func TestClient_RegisterTunnel_NilMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	err := c.relay.registerTunnel(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not connected")
}

func TestClient_RegisterTunnel_InvalidPort(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = -1
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Server side not needed since it will fail before writing.
	_ = serverMux

	err := c.relay.registerTunnel(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid local port")
}

// TestClient_CreateTunnel_Success verifies the full end-to-end handshake
// for the imperative CreateTunnel: registration succeeds and the new
// tunnel becomes visible via ListActiveTunnels.
func TestClient_CreateTunnel_Success(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}
		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.RegisterRequest == nil {
			return
		}
		assert.Equal(t, uint32(5432), msg.RegisterRequest.LocalPort)

		resp := proto.NewRegisterResponse(true, "", "tunnel-db", "tcp://relay.example.com:12345", 12345)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	at, err := c.CreateTunnel(context.Background(), TunnelDef{Name: "db", LocalPort: 5432, Protocol: protocolTCP})
	require.NoError(t, err)
	assert.Equal(t, "tunnel-db", at.TunnelID)

	list := c.ListActiveTunnels()
	require.Len(t, list, 1)
	assert.Equal(t, "db", list[0].Def.Name)
}

// TestClient_CreateTunnel_DuplicateName verifies CreateTunnel rejects a
// name collision without opening a new stream/registration at all.
func TestClient_CreateTunnel_DuplicateName(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)
	c.relay.activeTunnels = map[string]*ActiveTunnel{
		"db": {Def: TunnelDef{Name: "db", LocalPort: 5432}, TunnelID: "tid-existing"},
	}

	_, err := c.CreateTunnel(context.Background(), TunnelDef{Name: "db", LocalPort: 9999})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
}

// TestClient_DeleteTunnel_Success verifies the full end-to-end
// CloseRequest handshake for the imperative DeleteTunnel, and that the
// tunnel is removed from the active set afterward.
func TestClient_DeleteTunnel_Success(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()
	c.relay.activeTunnels = map[string]*ActiveTunnel{
		"db": {Def: TunnelDef{Name: "db", LocalPort: 5432}, TunnelID: "tunnel-db"},
	}

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}
		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.CloseRequest == nil {
			return
		}
		assert.Equal(t, "tunnel-db", msg.CloseRequest.TunnelID)

		resp := proto.NewCloseResponse(true)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	require.NoError(t, c.DeleteTunnel(context.Background(), "db"))
	assert.Empty(t, c.ListActiveTunnels())
}

// TestClient_DeleteTunnel_NotFound verifies DeleteTunnel rejects an
// unknown tunnel name without touching the mux.
func TestClient_DeleteTunnel_NotFound(t *testing.T) {
	c := NewClient(DefaultConfig())
	err := c.DeleteTunnel(context.Background(), "missing")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

// TestClient_ReloadTunnels_DelegatesToRelay verifies Client.ReloadTunnels
// is a thin pass-through to relayClient.ReloadTunnels (already covered
// in depth by TestRelayClient_ReloadTunnels_* in relay_client_test.go) by
// checking the same add/remove/keep outcome is visible via the public
// *Client API.
func TestClient_ReloadTunnels_DelegatesToRelay(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Tunnels = []TunnelDef{{Name: "a", LocalPort: 8001, Subdomain: "a"}}
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()
	c.relay.activeTunnels = map[string]*ActiveTunnel{
		"a": {Def: cfg.Tunnels[0], TunnelID: "tid-a"},
	}

	// serveFakeRegistryPeer (relay_client_test.go) answers both the
	// CloseRequest for the removed "a" tunnel and the RegisterRequest for
	// the newly-added "b" tunnel — a single one-shot handler would only
	// accept one of the two streams ReloadTunnels opens and leave the
	// other blocked reading a response that never arrives.
	registered, _ := serveFakeRegistryPeer(t, serverMux)

	c.ReloadTunnels(context.Background(), []TunnelDef{{Name: "b", LocalPort: 8002, Subdomain: "b"}})

	select {
	case subdomain := <-registered:
		assert.Equal(t, "b", subdomain)
	case <-time.After(2 * time.Second):
		t.Fatal("newly added tunnel \"b\" was never registered with the server")
	}
	list := c.ListActiveTunnels()
	require.Len(t, list, 1)
	assert.Equal(t, "b", list[0].Def.Name)
}

func TestClient_SendPing_Success(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeartbeatTimeout = 5 * time.Second
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Server goroutine: accept stream, read ping, send pong.
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.PingRequest == nil {
			return
		}

		assert.Equal(t, uint64(42), msg.PingRequest.PingID)

		resp := proto.NewPingResponse(msg.PingRequest.PingID)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.sendPing(context.Background(), 42)
	require.NoError(t, err)
}

// TestClient_SendPing_RejectsMismatchedPingID verifies that sendPing
// validates the echoed PingID rather than treating any successfully
// read response as confirmation of this specific ping.
func TestClient_SendPing_RejectsMismatchedPingID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeartbeatTimeout = 5 * time.Second
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.PingRequest == nil {
			return
		}

		// Respond with a stale/mismatched PingID, as could happen if a
		// response to an earlier timed-out ping arrived late.
		resp := proto.NewPingResponse(msg.PingRequest.PingID + 1)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.sendPing(context.Background(), 42)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pong ID mismatch")
}

func TestClient_SendPing_NilMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	err := c.relay.sendPing(context.Background(), 1)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not connected")
}

func TestClient_DeriveP2PCipher_Success(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Generate a local key pair.
	localKeyPair, err := p2p.GenerateKeyPair()
	require.NoError(t, err)

	c.p2p.mu.Lock()
	c.p2p.keyPair = localKeyPair
	c.p2p.mu.Unlock()

	// Generate a peer key pair.
	peerKeyPair, err := p2p.GenerateKeyPair()
	require.NoError(t, err)

	peerPubB64 := base64.StdEncoding.EncodeToString(peerKeyPair.Public)

	err = c.p2p.deriveP2PCipher(peerPubB64)
	require.NoError(t, err)

	c.p2p.mu.Lock()
	assert.NotNil(t, c.p2p.cipher)
	c.p2p.mu.Unlock()
}

func TestClient_DeriveP2PCipher_InvalidBase64(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	localKeyPair, err := p2p.GenerateKeyPair()
	require.NoError(t, err)
	c.p2p.mu.Lock()
	c.p2p.keyPair = localKeyPair
	c.p2p.mu.Unlock()

	err = c.p2p.deriveP2PCipher("not-valid-base64!!!")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decode peer public key")
}

func TestClient_DeriveP2PCipher_NilKeyPair(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// No local key pair.
	peerKeyPair, err := p2p.GenerateKeyPair()
	require.NoError(t, err)
	peerPubB64 := base64.StdEncoding.EncodeToString(peerKeyPair.Public)

	err = c.p2p.deriveP2PCipher(peerPubB64)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "local key pair not generated")
}

func TestClient_HandleStream_StreamRequest(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 19999 // A port likely not in use.
	cfg.LocalHost = "127.0.0.1"
	c := NewClient(cfg)

	// Disable inspector capture to avoid forwardHTTPWithInspect trying to parse HTTP.
	c.inspector.SetEnabled(false)

	clientMux, serverMux := newClientMuxPair(t)

	// Server opens a stream to client, sends a StreamRequest.
	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	// Use ProtocolTCP so handleStream hits the raw TCP dial-failure path
	// immediately without waiting for HTTP request bytes.
	req := proto.NewStreamRequest("", "req-1", "1.2.3.4:1234", proto.ProtocolTCP)
	err = proto.WriteControlMessage(serverStream, req)
	require.NoError(t, err)

	// Client accepts and handles the stream.
	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	// handleStream blocks until forwarding completes; run it with a timeout.
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.relay.handleStream(context.Background(), clientStream)
	}()

	// Wait for handleStream to finish (it should fail to dial quickly).
	select {
	case <-done:
		// ok
	case <-time.After(10 * time.Second):
		t.Fatal("handleStream timed out")
	}

	// Close server stream to unblock its goroutines.
	_ = serverStream.Close()

	// Requests counter should be incremented.
	assert.Equal(t, uint64(1), atomic.LoadUint64(&c.stats.Requests))
}

func TestClient_Close_WithMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientConn, _ := net.Pipe()
	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)

	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.conn = clientConn
	c.relay.mu.Unlock()

	err = c.Close()
	assert.NoError(t, err)
	assert.True(t, clientMux.IsClosed())
}

func TestClient_StartInspector_WithPort(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Use port 0 to let the OS pick a free port. But StartInspector(0) returns early.
	// Use a specific port instead.
	err := c.StartInspector(19876)
	assert.NoError(t, err)

	// Verify the server was created.
	c.mu.Lock()
	assert.NotNil(t, c.inspectorServer)
	assert.NotNil(t, c.inspectorHandler)
	c.mu.Unlock()

	// Cleanup.
	_ = c.Close()
}

// --- forwardHTTPWithInspect tests ---

// TestClient_ForwardHTTPWithInspect_Success verifies the full HTTP-aware
// forwarding path: stream → parse HTTP → forward to local httptest.Server →
// write response back to stream, with inspector capture.
func TestClient_ForwardHTTPWithInspect_Success(t *testing.T) {
	// Start a local HTTP server to receive forwarded requests.
	localServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify the request was forwarded correctly.
		assert.Equal(t, "GET", r.Method)
		assert.Equal(t, "/api/test", r.URL.Path)

		w.Header().Set("X-Test-Header", "test-value")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("response from local"))
	}))
	defer localServer.Close()

	// Parse the local server's address.
	localAddr := localServer.Listener.Addr().String()
	host, portStr, _ := net.SplitHostPort(localAddr)
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = host
	cfg.LocalPort = port
	c := NewClient(cfg)
	// Enable inspector capture.
	c.inspector.SetEnabled(true)

	clientMux, serverMux := newClientMuxPair(t)

	// Server opens a stream to the client.
	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	// Client accepts the stream.
	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "fwd-test-1",
		Protocol:  proto.ProtocolHTTP,
	}

	// Write a raw HTTP request to the stream (simulating what the server handler does).
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardHTTPWithInspect(context.Background(), clientStream, sreq)
	}()

	// Write raw HTTP request to server stream.
	httpReqStr := "GET /api/test HTTP/1.1\r\n" +
		"Host: myapp.example.com\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"
	_, err = serverStream.Write([]byte(httpReqStr))
	require.NoError(t, err)

	// Read the HTTP response from the server stream.
	br := bufio.NewReader(serverStream)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "response from local", string(body))
	assert.Equal(t, "test-value", resp.Header.Get("X-Test-Header"))

	_ = serverStream.Close()
	<-done

	// Verify inspector captured the request.
	records := c.inspector.Records(10, 0)
	require.NotEmpty(t, records, "inspector should capture the request/response")
	assert.Equal(t, http.StatusOK, records[0].Status)
}

// TestClient_ForwardHTTPWithInspect_LargeBodyNotTruncated verifies the
// streaming tee capture fix: a request larger than Inspector.MaxBodySize()
// is forwarded 100% intact to the local service while the inspector record
// only stores up to MaxBodySize bytes and true wire bytes are tracked in
// client stats.
func TestClient_ForwardHTTPWithInspect_LargeBodyTruncated(t *testing.T) {
	var receivedBodyLen int
	localServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedBodyLen = len(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer localServer.Close()

	host, portStr, _ := net.SplitHostPort(localServer.Listener.Addr().String())
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = host
	cfg.LocalPort = port
	c := NewClient(cfg)
	c.inspector = inspector.New(inspector.Config{MaxBodySize: 16, EnableCapture: true})

	clientMux, serverMux := newClientMuxPair(t)
	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)
	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{RequestID: "fwd-large-body", Protocol: proto.ProtocolHTTP}

	// A body much larger than MaxBodySize (16 bytes).
	largeBody := bytes.Repeat([]byte("x"), 10*1024)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardHTTPWithInspect(context.Background(), clientStream, sreq)
	}()

	req, err := http.NewRequest(http.MethodPost, "http://myapp.example.com/upload", bytes.NewReader(largeBody))
	require.NoError(t, err)
	req.Header.Set("Host", "myapp.example.com")
	require.NoError(t, req.Write(serverStream))

	br := bufio.NewReader(serverStream)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)

	_ = serverStream.Close()
	<-done

	assert.Equal(t, len(largeBody), receivedBodyLen, "local service must receive 100%% of the upload untouched")
	assert.Equal(t, uint64(len(largeBody)), c.GetStats().BytesIn, "client stats must track true wire bytes")

	records := c.inspector.Records(10, 0)
	require.NotEmpty(t, records)
	assert.Len(t, records[0].Body, 16, "inspector captured body must remain capped at MaxBodySize")
}

// TestClient_ForwardHTTPWithInspect_LocalDown verifies that when the local
// service is unavailable, a 502 response is written back.
func TestClient_ForwardHTTPWithInspect_LocalDown(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = 19998 // Port with nothing listening.
	c := NewClient(cfg)
	c.inspector.SetEnabled(true)

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "fwd-test-502",
		Protocol:  proto.ProtocolHTTP,
	}

	// Read the 502 response in a goroutine to avoid deadlock:
	// forwardHTTPWithInspect writes the response then returns, but
	// http.Response.Write uses chunked encoding (no ContentLength set),
	// so ReadAll blocks until the stream closes. We read in parallel
	// and let the function complete → stream close → body EOF.
	type readResult struct {
		statusCode int
		body       string
		err        error
	}
	resultCh := make(chan readResult, 1)
	go func() {
		br := bufio.NewReader(serverStream)
		resp, readErr := http.ReadResponse(br, nil)
		if readErr != nil {
			resultCh <- readResult{err: readErr}
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		resultCh <- readResult{statusCode: resp.StatusCode, body: string(body)}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardHTTPWithInspect(context.Background(), clientStream, sreq)
	}()

	// Write a valid HTTP request.
	httpReqStr := "GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
	_, _ = serverStream.Write([]byte(httpReqStr))

	// Wait for forwardHTTPWithInspect to complete.
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("forwardHTTPWithInspect timed out")
	}

	// Close the client stream so the reader goroutine sees EOF on body.
	_ = clientStream.Close()

	// Read result.
	select {
	case res := <-resultCh:
		require.NoError(t, res.err)
		assert.Equal(t, http.StatusBadGateway, res.statusCode)
		assert.Contains(t, res.body, "Local service unavailable")
	case <-time.After(5 * time.Second):
		t.Fatal("reading 502 response timed out")
	}

	_ = serverStream.Close()
}

// --- heartbeatLoop tests ---

// TestClient_HeartbeatLoop verifies that the heartbeat loop sends periodic
// pings and exits when the context is canceled.
func TestClient_HeartbeatLoop(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeartbeatInterval = 50 * time.Millisecond
	cfg.HeartbeatTimeout = 2 * time.Second
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Count pings received by the server.
	var pingCount int32
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		for {
			stream, err := serverMux.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				buf := make([]byte, 4096)
				n, err := stream.Read(buf)
				if err != nil {
					return
				}
				msg, err := proto.DecodeControlMessage(buf[:n])
				if err != nil || msg.PingRequest == nil {
					return
				}

				atomic.AddInt32(&pingCount, 1)

				// Send pong.
				resp := proto.NewPingResponse(msg.PingRequest.PingID)
				data, _ := resp.Encode()
				_, _ = stream.Write(data)
			}()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())

	// heartbeatLoop expects closeWg to be set up.
	c.closeWg.Add(1)
	go c.relay.heartbeatLoop(ctx)

	// Let it run for enough time to send several pings.
	time.Sleep(250 * time.Millisecond)
	cancel()

	c.closeWg.Wait()

	count := atomic.LoadInt32(&pingCount)
	assert.GreaterOrEqual(t, count, int32(3),
		"should have sent at least 3 pings in 250ms with 50ms interval, got %d", count)

	_ = serverMux.Close()
	<-serverDone
}

// TestClient_HeartbeatLoop_MuxClosed verifies that the heartbeat loop exits
// gracefully when the mux is closed.
func TestClient_HeartbeatLoop_MuxClosed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeartbeatInterval = 50 * time.Millisecond
	cfg.HeartbeatTimeout = 1 * time.Second
	c := NewClient(cfg)

	clientMux, _ := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Close mux immediately.
	_ = clientMux.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c.closeWg.Add(1)
	go c.relay.heartbeatLoop(ctx)

	// Should exit quickly since mux is closed.
	done := make(chan struct{})
	go func() {
		c.closeWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// ok
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeatLoop should exit when mux is closed")
	}
}

// TestClient_HeartbeatLoop_ClosesMuxAfterConsecutiveFailures verifies that
// after maxConsecutiveHeartbeatFailures consecutive ping failures, the
// heartbeat loop force-closes the mux, which is what allows
// handleConnection's CloseNotify wait to unblock and trigger a reconnect.
func TestClient_HeartbeatLoop_ClosesMuxAfterConsecutiveFailures(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeartbeatInterval = 20 * time.Millisecond
	cfg.HeartbeatTimeout = 30 * time.Millisecond
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	defer serverMux.Close()
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Server side never accepts/responds to any stream, so every ping
	// times out after HeartbeatTimeout and counts as a failure.

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c.closeWg.Add(1)
	go c.relay.heartbeatLoop(ctx)

	done := make(chan struct{})
	go func() {
		c.closeWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		assert.True(t, clientMux.IsClosed(), "mux should be closed after consecutive heartbeat failures")
	case <-time.After(5 * time.Second):
		t.Fatal("heartbeatLoop should close the mux and exit after consecutive failures")
	}
}

// --- connectWithRetry tests ---

// TestClient_ConnectWithRetry_MaxAttempts verifies that connectWithRetry
// returns an error after exhausting maximum reconnection attempts.
func TestClient_ConnectWithRetry_MaxAttempts(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "127.0.0.1:1" // Unreachable port.
	cfg.MaxReconnectAttempts = 2
	cfg.ReconnectInterval = 10 * time.Millisecond
	cfg.ReconnectBackoff = 1.0
	cfg.MaxReconnectInterval = 50 * time.Millisecond
	c := NewClient(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := c.relay.Run(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "max reconnection attempts reached")

	// Reconnects is incremented only for attempts that are followed by a retry.
	// The final attempt (that triggers the max error) does not increment.
	stats := c.GetStats()
	assert.Equal(t, uint64(1), stats.Reconnects)
}

// TestClient_ConnectWithRetry_ContextCancel verifies that connectWithRetry
// returns ctx.Err() when the context is canceled during backoff.
func TestClient_ConnectWithRetry_ContextCancel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "127.0.0.1:1"
	cfg.MaxReconnectAttempts = 0 // Infinite.
	cfg.ReconnectInterval = 5 * time.Second
	cfg.ReconnectBackoff = 1.0
	c := NewClient(cfg)

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		errCh <- c.relay.Run(ctx)
	}()

	// Cancel after first failure's backoff starts.
	time.Sleep(200 * time.Millisecond)
	cancel()

	err := <-errCh
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
}

// TestClient_ConnectWithRetry_CloseCh verifies that connectWithRetry
// returns nil when closeCh is signaled.
func TestClient_ConnectWithRetry_CloseCh(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "127.0.0.1:1"
	cfg.MaxReconnectAttempts = 0
	cfg.ReconnectInterval = 5 * time.Second
	c := NewClient(cfg)

	ctx := context.Background()

	errCh := make(chan error, 1)
	go func() {
		errCh <- c.relay.Run(ctx)
	}()

	// Signal close.
	time.Sleep(200 * time.Millisecond)
	close(c.closeCh)

	err := <-errCh
	assert.NoError(t, err)
}

// TestClient_HandleConnection_UnblocksOnMuxClose verifies that
// handleConnection returns as soon as the mux dies (e.g. due to a
// network failure), not only when ctx is canceled. This is what allows
// connectWithRetry's loop to actually attempt a reconnect after a dropped
// connection instead of hanging forever.
func TestClient_HandleConnection_UnblocksOnMuxClose(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeartbeatInterval = time.Hour // Don't let heartbeat interfere.
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	defer serverMux.Close()
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.relay.handleConnection(ctx)
	}()

	// Simulate a network failure: close the mux out-of-band, without
	// canceling ctx and without going through c.Close().
	_ = clientMux.Close()

	select {
	case <-done:
		// Expected: handleConnection unblocks on mux death.
	case <-time.After(3 * time.Second):
		t.Fatal("handleConnection should return promptly when the mux is closed externally")
	}

	assert.Equal(t, uint32(0), c.relay.connected)
}

// --- handleConnection + acceptStreams tests ---

// TestClient_AcceptStreams verifies that acceptStreams dispatches incoming
// tunnel streams to handleStream correctly.
func TestClient_AcceptStreams(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 19997
	cfg.LocalHost = "127.0.0.1"
	c := NewClient(cfg)
	c.inspector.SetEnabled(false)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())

	c.closeWg.Add(1)
	go c.relay.acceptStreams(ctx)

	// Server opens 3 streams, each with a StreamRequest.
	for i := 0; i < 3; i++ {
		stream, err := serverMux.OpenStream()
		require.NoError(t, err)

		req := proto.NewStreamRequest("", fmt.Sprintf("req-%d", i), "10.0.0.1:1234", proto.ProtocolHTTP)
		_ = proto.WriteControlMessage(stream, req)

		// Read response (error response since local is not listening).
		buf := make([]byte, 4096)
		_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _ = stream.Read(buf)
		_ = stream.Close()
	}

	// Give time for all streams to be processed.
	time.Sleep(100 * time.Millisecond)

	// Verify requests were counted.
	assert.Equal(t, uint64(3), atomic.LoadUint64(&c.stats.Requests))

	cancel()
	c.closeWg.Wait()
}

// TestClient_SendP2PResult verifies that sendP2PResult sends the correct
// P2P result message through the mux.
func TestClient_SendP2PResult_Success(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.tunnelID = "tunnel-42"
	c.relay.mu.Unlock()

	// Server goroutine: accept stream, read P2P result.
	resultCh := make(chan *proto.P2PResult, 1)
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.P2PResult == nil {
			return
		}
		resultCh <- msg.P2PResult
	}()

	c.p2p.sendP2PResult(context.Background(), c.relay, true, "5.6.7.8:9000", "")

	select {
	case result := <-resultCh:
		assert.True(t, result.Success)
		assert.Equal(t, "5.6.7.8:9000", result.PeerAddr)
		assert.Equal(t, "tunnel-42", result.TunnelID)
	case <-time.After(3 * time.Second):
		t.Fatal("did not receive P2P result")
	}
}

// TestClient_SendP2PResult_ClosedMux verifies sendP2PResult is a no-op
// when the mux is already closed.
func TestClient_SendP2PResult_ClosedMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, _ := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Close mux.
	_ = clientMux.Close()

	// Should not panic or block.
	c.p2p.sendP2PResult(context.Background(), c.relay, false, "", "test error")
}

// TestClient_HandleP2PNotification verifies that handleP2PNotification
// generates a key pair and derives a cipher when valid peer info is provided.
func TestClient_HandleP2PNotification_KeyDerivation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.P2PEnabled = true
	c := NewClient(cfg)

	// Generate a peer key pair to provide in the notification.
	peerKP, err := p2p.GenerateKeyPair()
	require.NoError(t, err)
	peerPubB64 := base64.StdEncoding.EncodeToString(peerKP.Public)

	resp := &proto.P2POfferResponse{
		Success:       true,
		PeerAddr:      "10.0.0.1:5000",
		PeerNATType:   "Full Cone",
		PeerPublicKey: peerPubB64,
	}

	// handleP2PNotification will start attemptP2P in a goroutine,
	// which will fail (no real peer). We just verify key derivation works.
	c.p2p.HandleNotification(context.Background(), c.relay, resp, nil)

	// Give a moment for the goroutine to start.
	time.Sleep(50 * time.Millisecond)

	c.p2p.mu.Lock()
	assert.NotNil(t, c.p2p.keyPair, "key pair should be generated")
	assert.NotNil(t, c.p2p.cipher, "cipher should be derived from peer key")
	c.p2p.mu.Unlock()
}

// TestClient_HandleP2PNotification_NoSuccess verifies that handleP2PNotification
// is a no-op when the response indicates failure.
func TestClient_HandleP2PNotification_NoSuccess(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	resp := &proto.P2POfferResponse{
		Success:  false,
		PeerAddr: "",
	}

	// Should return immediately without generating keys.
	c.p2p.HandleNotification(context.Background(), c.relay, resp, nil)

	c.p2p.mu.Lock()
	assert.Nil(t, c.p2p.keyPair)
	c.p2p.mu.Unlock()
}

// TestClient_ForwardToLocal_HTTPWithInspector verifies that when the inspector
// is enabled and protocol is HTTP, forwardToLocal delegates to forwardHTTPWithInspect.
func TestClient_ForwardToLocal_HTTPWithInspector(t *testing.T) {
	// Start a local HTTP server.
	localServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer localServer.Close()

	localAddr := localServer.Listener.Addr().String()
	host, portStr, _ := net.SplitHostPort(localAddr)
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = host
	cfg.LocalPort = port
	c := NewClient(cfg)
	c.inspector.SetEnabled(true) // Inspector enabled + HTTP protocol → forwardHTTPWithInspect.

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "http-inspect-test",
		Protocol:  proto.ProtocolHTTP,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardToLocal(context.Background(), clientStream, sreq)
	}()

	// Write a valid HTTP request.
	httpReq := "GET /test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
	_, _ = serverStream.Write([]byte(httpReq))

	// Read the response.
	br := bufio.NewReader(serverStream)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	_ = serverStream.Close()
	<-done
}

// TestClient_ForwardToLocal_InspectorDisabled verifies that when the
// inspector is disabled, forwardToLocal still uses the shared HTTP keep-alive
// path (forwardHTTPStream) for ProtocolHTTP, returning 502 Bad Gateway when
// the local service is unavailable.
func TestClient_ForwardToLocal_InspectorDisabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 19996
	cfg.LocalHost = "127.0.0.1"
	c := NewClient(cfg)
	assert.False(t, c.inspector.IsEnabled(), "inspector capture should default to disabled when InspectorPort == 0")

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "fwd-disabled",
		Protocol:  proto.ProtocolHTTP,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardToLocal(context.Background(), clientStream, sreq)
	}()

	_, err = serverStream.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"))
	require.NoError(t, err)

	br := bufio.NewReader(serverStream)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("forwardToLocal did not return after 502 error response")
	}

	_ = serverStream.Close()
}

// --- resolveLocalAddr tests (multi-tunnel local dispatch) ---

// TestClient_ResolveLocalAddr_KnownTunnelID verifies that a TunnelID
// matching an active multi-tunnel entry resolves to that tunnel's own
// LocalHost/LocalPort, not the top-level single-tunnel config.
func TestClient_ResolveLocalAddr_KnownTunnelID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = 9999 // Should NOT be used when TunnelID matches.
	c := NewClient(cfg)

	c.relay.activeTunnelsMu.Lock()
	c.relay.activeTunnels["web"] = &ActiveTunnel{
		Def:      TunnelDef{Name: "web", LocalHost: "127.0.0.1", LocalPort: 3000},
		TunnelID: "web-tunnel-id",
	}
	c.relay.activeTunnels["api"] = &ActiveTunnel{
		Def:      TunnelDef{Name: "api", LocalHost: "10.0.0.5", LocalPort: 8080},
		TunnelID: "api-tunnel-id",
	}
	c.relay.activeTunnelsMu.Unlock()

	host, port := c.relay.ResolveLocalAddr("api-tunnel-id")
	assert.Equal(t, "10.0.0.5", host)
	assert.Equal(t, 8080, port)

	host, port = c.relay.ResolveLocalAddr("web-tunnel-id")
	assert.Equal(t, "127.0.0.1", host)
	assert.Equal(t, 3000, port)
}

// TestClient_ResolveLocalAddr_UnknownOrEmptyTunnelID verifies the fallback
// path: an empty TunnelID (legacy single-tunnel mode) or one that doesn't
// match any active tunnel falls back to the top-level config.
func TestClient_ResolveLocalAddr_UnknownOrEmptyTunnelID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = 4000
	c := NewClient(cfg)

	host, port := c.relay.ResolveLocalAddr("")
	assert.Equal(t, "127.0.0.1", host)
	assert.Equal(t, 4000, port)

	c.relay.activeTunnelsMu.Lock()
	c.relay.activeTunnels["web"] = &ActiveTunnel{
		Def:      TunnelDef{Name: "web", LocalHost: "127.0.0.1", LocalPort: 3000},
		TunnelID: "web-tunnel-id",
	}
	c.relay.activeTunnelsMu.Unlock()

	host, port = c.relay.ResolveLocalAddr("unknown-tunnel-id")
	assert.Equal(t, "127.0.0.1", host)
	assert.Equal(t, 4000, port)
}

// --- dialAndProxy success path tests ---

// TestClient_DialAndProxy_Success verifies the full bidirectional proxy path:
// client stream ↔ local TCP server, with BytesIn/BytesOut stats updated.
func TestClient_DialAndProxy_Success(t *testing.T) {
	// Start a local TCP echo server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Echo: read data and write it back.
				buf := make([]byte, 4096)
				n, readErr := c.Read(buf)
				if readErr != nil {
					return
				}
				_, _ = c.Write(buf[:n])
			}(conn)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = port
	c := NewClient(cfg)
	c.inspector.SetEnabled(false)

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "proxy-test",
		Protocol:  proto.ProtocolHTTP,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardRawTCP(context.Background(), clientStream, sreq)
	}()

	// Write data from the "remote" side.
	testData := []byte("hello from tunnel")
	_, err = serverStream.Write(testData)
	require.NoError(t, err)

	// Read the echoed response from the local server.
	buf := make([]byte, 4096)
	_ = serverStream.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, readErr := serverStream.Read(buf)
	require.NoError(t, readErr)
	assert.Equal(t, "hello from tunnel", string(buf[:n]))

	// Close the server stream to unblock proxy goroutines.
	_ = serverStream.Close()
	<-done

	// Verify BytesIn and BytesOut were updated.
	stats := c.GetStats()
	assert.Greater(t, stats.BytesIn, uint64(0), "BytesIn should be incremented")
	assert.Greater(t, stats.BytesOut, uint64(0), "BytesOut should be incremented")
}

func TestClient_DialAndProxy_ReturnsOnContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = port
	c := NewClient(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	reader, writer := io.Pipe()
	defer writer.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.dialAndProxy(ctx, reader, io.Discard, &proto.StreamRequest{Protocol: proto.ProtocolTCP})
	}()

	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("local service did not receive dialAndProxy connection")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dialAndProxy did not return after context cancellation")
	}
}

// TestClient_ForwardRawTCPWithReader verifies the custom reader path.
func TestClient_ForwardRawTCPWithReader(t *testing.T) {
	// Start a local TCP server that reads data and responds.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, readErr := c.Read(buf)
				if readErr != nil {
					return
				}
				_, _ = c.Write([]byte("echo:" + string(buf[:n])))
			}(conn)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = port
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "reader-test",
		Protocol:  proto.ProtocolTCP,
	}

	// Create a custom reader wrapping some pre-buffered data + stream.
	prefixData := []byte("prefix-data")
	customReader := io.MultiReader(bytes.NewReader(prefixData), clientStream)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardRawTCPWithReader(context.Background(), customReader, clientStream, sreq)
	}()

	// Read echoed response.
	buf := make([]byte, 4096)
	_ = serverStream.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, readErr := serverStream.Read(buf)
	require.NoError(t, readErr)
	// The echo server should see the prefix data.
	assert.Contains(t, string(buf[:n]), "echo:prefix-data")

	_ = serverStream.Close()
	<-done
}

// TestClient_HandleStream_DefaultBranch exercises the default (unknown message) branch.
func TestClient_HandleStream_DefaultBranch(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)

	// Server opens a stream and sends a message with no StreamRequest or P2POfferResponse.
	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	// Send a PingRequest which is not handled by handleStream's switch.
	msg := proto.NewPingRequest(99)
	err = proto.WriteControlMessage(serverStream, msg)
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.relay.handleStream(context.Background(), clientStream)
	}()

	select {
	case <-done:
		// handleStream should log warning and return without incrementing Requests.
	case <-time.After(5 * time.Second):
		t.Fatal("handleStream should return quickly for unknown message type")
	}

	// Requests counter should NOT be incremented for unknown types.
	assert.Equal(t, uint64(0), atomic.LoadUint64(&c.stats.Requests))
	_ = serverStream.Close()
}

// TestClient_HandleStream_ReadError exercises the read error path.
func TestClient_HandleStream_ReadError(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)

	// Server opens a stream but closes it immediately.
	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)
	_ = serverStream.Close()

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.relay.handleStream(context.Background(), clientStream)
	}()

	select {
	case <-done:
		// Should return due to read error (EOF).
	case <-time.After(5 * time.Second):
		t.Fatal("handleStream should return on read error")
	}
}

// TestClient_HandleStream_DecodeError exercises the decode error path.
func TestClient_HandleStream_DecodeError(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	// Send garbage data that can't be decoded.
	_, err = serverStream.Write([]byte("this is not a valid proto message"))
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.relay.handleStream(context.Background(), clientStream)
	}()

	select {
	case <-done:
		// Should return due to decode error.
	case <-time.After(5 * time.Second):
		t.Fatal("handleStream should return on decode error")
	}

	_ = serverStream.Close()
}

// TestClient_ForwardToLocal_TCPProtocol verifies that TCP protocol uses raw TCP path
// even when the inspector is enabled.
func TestClient_ForwardToLocal_TCPProtocol(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 19994
	cfg.LocalHost = "127.0.0.1"
	c := NewClient(cfg)
	c.inspector.SetEnabled(true)

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "tcp-proto-test",
		Protocol:  proto.ProtocolTCP,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardToLocal(context.Background(), clientStream, sreq)
	}()

	// Raw TCP path: since no local service is listening, dialAndProxy
	// returns without writing anything to the stream — the public side
	// just proxies raw bytes, so writing an encoded StreamResponse here
	// would leak protocol framing onto its socket.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("forwardToLocal did not return after local dial failure")
	}

	buf := make([]byte, 4096)
	_ = serverStream.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, _ := serverStream.Read(buf)
	assert.Zero(t, n, "expected no data written to the stream on local dial failure")

	_ = serverStream.Close()
}

// TestClient_HandleStream_P2POfferResponse exercises the P2POfferResponse branch.
func TestClient_HandleStream_P2POfferResponse(t *testing.T) {
	cfg := DefaultConfig()
	cfg.P2PEnabled = true
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)

	// Generate a peer key pair.
	peerKP, err := p2p.GenerateKeyPair()
	require.NoError(t, err)
	peerPubB64 := base64.StdEncoding.EncodeToString(peerKP.Public)

	// Server sends a P2POfferResponse via a stream.
	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	resp := proto.NewP2POfferResponse(true, "", "10.0.0.1:5000", "Full Cone", peerPubB64, "")
	err = proto.WriteControlMessage(serverStream, resp)
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.relay.handleStream(context.Background(), clientStream)
	}()

	select {
	case <-done:
		// handleStream should process the P2POfferResponse and return.
	case <-time.After(5 * time.Second):
		t.Fatal("handleStream with P2POfferResponse timed out")
	}

	// Give time for the async handleP2PNotification goroutine to run.
	time.Sleep(100 * time.Millisecond)

	// The P2P key pair should have been generated and cipher derived.
	c.p2p.mu.Lock()
	assert.NotNil(t, c.p2p.keyPair, "key pair should be generated from P2POfferResponse")
	assert.NotNil(t, c.p2p.cipher, "cipher should be derived from P2POfferResponse")
	c.p2p.mu.Unlock()

	_ = serverStream.Close()
}

// TestClient_HandleStream_P2PCandidatesThenOfferResponse verifies that
// when the server writes a P2PCandidates message followed by
// the terminal P2POfferResponse on the same notification stream (both
// length-prefixed via proto.WriteControlMessage), handleStream loop-reads
// past the candidates message instead of misclassifying/dropping it, and
// still correctly processes the terminal offer response.
func TestClient_HandleStream_P2PCandidatesThenOfferResponse(t *testing.T) {
	cfg := DefaultConfig()
	cfg.P2PEnabled = true
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)

	peerKP, err := p2p.GenerateKeyPair()
	require.NoError(t, err)
	peerPubB64 := base64.StdEncoding.EncodeToString(peerKP.Public)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	// Server writes candidates first, then the terminal offer response —
	// mirroring notifyPeerOfP2P's Symmetric+Symmetric NAT port prediction path.
	candidates := []string{"1.2.3.4:40001", "1.2.3.4:40002", "1.2.3.4:40003"}
	candidatesMsg := proto.NewP2PCandidates("tunnel-1", candidates)
	require.NoError(t, proto.WriteControlMessage(serverStream, candidatesMsg))

	resp := proto.NewP2POfferResponse(true, "", "10.0.0.1:5000", "Symmetric", peerPubB64, "")
	require.NoError(t, proto.WriteControlMessage(serverStream, resp))

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.relay.handleStream(context.Background(), clientStream)
	}()

	select {
	case <-done:
		// handleStream should loop past the candidates message and
		// process the terminal P2POfferResponse.
	case <-time.After(5 * time.Second):
		t.Fatal("handleStream with candidates+offer response timed out")
	}

	time.Sleep(100 * time.Millisecond)

	c.p2p.mu.Lock()
	assert.NotNil(t, c.p2p.keyPair, "key pair should be generated from the terminal P2POfferResponse")
	assert.NotNil(t, c.p2p.cipher, "cipher should be derived from the terminal P2POfferResponse")
	c.p2p.mu.Unlock()

	_ = serverStream.Close()
}

// --- P2P data handling tests ---

// TestClient_AcceptP2PStreams_ForwardsRequest verifies that acceptP2PStreams
// accepts incoming P2P mux streams and dispatches them to forwardToLocal.
func TestClient_AcceptP2PStreams_ForwardsRequest(t *testing.T) {
	// Start a local TCP server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			conn.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = port
	cfg.P2PEnabled = true
	c := NewClient(cfg)
	c.inspector.SetEnabled(false)

	// Create a pair of in-memory UDP connections.
	conn1, conn2, peer1Addr, peer2Addr := newUDPConnPair(t)

	// Server-side mux (isInitiator=true, opens streams).
	serverMux := p2p.NewUDPMux(conn1, peer2Addr, p2p.DefaultTransportConfig(), nil, true)
	defer serverMux.Close()

	// Client-side mux (isInitiator=false, accepts streams).
	clientMux := p2p.NewUDPMux(conn2, peer1Addr, p2p.DefaultTransportConfig(), nil, false)

	closeCh := make(chan struct{})
	go c.p2p.acceptP2PStreams(context.Background(), clientMux, closeCh, c.p2p.sessionGen)

	// Server opens a stream and sends a StreamRequest.
	stream, err := serverMux.OpenStream()
	require.NoError(t, err)

	req := proto.NewStreamRequest("", "p2p-stream-1", "1.2.3.4:1234", proto.ProtocolHTTP)
	err = proto.WriteControlMessage(stream, req)
	require.NoError(t, err)

	// Give the accept loop time to process.
	time.Sleep(300 * time.Millisecond)

	// Requests counter should be incremented.
	assert.Equal(t, uint64(1), atomic.LoadUint64(&c.stats.Requests))

	close(closeCh)
	_ = clientMux.Close()
}

// TestClient_AcceptP2PStreams_FallbackOnClose verifies that acceptP2PStreams
// triggers relay fallback when the mux is closed.
func TestClient_AcceptP2PStreams_FallbackOnClose(t *testing.T) {
	cfg := DefaultConfig()
	cfg.P2PEnabled = true
	c := NewClient(cfg)

	conn1, conn2, _, peer2Addr := newUDPConnPair(t)
	defer conn1.Close()

	clientMux := p2p.NewUDPMux(conn2, peer2Addr, p2p.DefaultTransportConfig(), nil, false)
	atomic.StoreUint32(&c.p2p.mode, 1)

	closeCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.p2p.acceptP2PStreams(context.Background(), clientMux, closeCh, c.p2p.sessionGen)
	}()

	// Close the mux to trigger fallback.
	_ = clientMux.Close()

	select {
	case <-done:
		// Accept loop should have exited.
	case <-time.After(3 * time.Second):
		t.Fatal("acceptP2PStreams did not exit after mux close")
	}
	assert.False(t, c.IsP2PMode())
}

// TestClient_HandleP2POfferResponse_FailureDoesNotAttemptP2P verifies that
// an unsuccessful offer response (no peer/target matched) never triggers a
// hole-punch attempt, regardless of whether the client is in "connect" mode
// or plain "expose" mode (which both take the early-return failure path,
// just with different user-facing messaging).
func TestClient_HandleP2POfferResponse_FailureDoesNotAttemptP2P(t *testing.T) {
	for _, connectTarget := range []string{"", "myapp"} {
		t.Run(fmt.Sprintf("ConnectTarget=%q", connectTarget), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.ConnectTarget = connectTarget
			c := NewClient(cfg)

			resp := &proto.P2POfferResponse{Success: false, Error: "no target specified"}
			c.p2p.handleOfferResponse(context.Background(), c.relay, resp, nil)

			// No hole-punch attempt means p2pMode stays 0 and no cipher/key
			// pair gets derived from a (non-existent) peer key.
			assert.False(t, c.IsP2PMode())
			c.p2p.mu.Lock()
			assert.Nil(t, c.p2p.cipher)
			c.p2p.mu.Unlock()
		})
	}
}

// TestClient_ProxyConnectConn_ForwardsStreamRequestAndBytes verifies that
// proxyConnectConn (the `wormhole connect` initiator side) opens a P2P
// stream, sends a StreamRequest addressed to the peer's tunnel, and proxies
// bytes bidirectionally between the local connection and the stream.
func TestClient_ProxyConnectConn_ForwardsStreamRequestAndBytes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ConnectTarget = "myapp"
	c := NewClient(cfg)

	conn1, conn2, peer1Addr, peer2Addr := newUDPConnPair(t)

	// Initiator mux (this client, opens the connect-mode stream).
	initiatorMux := p2p.NewUDPMux(conn1, peer2Addr, p2p.DefaultTransportConfig(), nil, true)
	defer initiatorMux.Close()

	// Peer mux (the target being connected to; accepts and echoes).
	peerMux := p2p.NewUDPMux(conn2, peer1Addr, p2p.DefaultTransportConfig(), nil, false)
	defer peerMux.Close()

	// Local TCP "client" that proxyConnectConn will forward.
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer localLn.Close()

	localServerConnCh := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := localLn.Accept()
		if acceptErr == nil {
			localServerConnCh <- conn
		}
	}()

	localClientConn, err := net.Dial(protocolTCP, localLn.Addr().String())
	require.NoError(t, err)
	defer localClientConn.Close()

	localServerConn := <-localServerConnCh
	defer localServerConn.Close()

	go c.p2p.proxyConnectConn(initiatorMux, localServerConn, "peer-tunnel-42")

	// Peer side: accept the stream, verify the StreamRequest, then echo.
	peerStream, err := peerMux.AcceptStream()
	require.NoError(t, err)
	defer peerStream.Close()

	msg, err := proto.ReadControlMessage(peerStream)
	require.NoError(t, err)
	require.NotNil(t, msg.StreamRequest)
	assert.Equal(t, "peer-tunnel-42", msg.StreamRequest.TunnelID)
	assert.Equal(t, proto.ProtocolTCP, msg.StreamRequest.Protocol)
	assert.NotEmpty(t, msg.StreamRequest.RequestID)

	go func() {
		buf := make([]byte, 4096)
		for {
			n, readErr := peerStream.Read(buf)
			if n > 0 {
				_, _ = peerStream.Write(buf[:n])
			}
			if readErr != nil {
				return
			}
		}
	}()

	_, err = localClientConn.Write([]byte("hello peer"))
	require.NoError(t, err)

	_ = localClientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 32)
	n, err := localClientConn.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "hello peer", string(buf[:n]))
}

// TestClient_StartConnectListener_ProxiesLocalConnections verifies the
// end-to-end `wormhole connect` local listener: a connection dialed to the
// configured LocalHost:LocalPort is proxied over the P2P mux to the peer.
func TestClient_StartConnectListener_ProxiesLocalConnections(t *testing.T) {
	// Reserve a free port, then release it for startConnectListener to bind.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, portStr, _ := net.SplitHostPort(probe.Addr().String())
	require.NoError(t, probe.Close())
	port := 0
	_, err = fmt.Sscanf(portStr, "%d", &port)
	require.NoError(t, err)

	cfg := DefaultConfig()
	cfg.LocalHost = "127.0.0.1"
	cfg.LocalPort = port
	cfg.ConnectTarget = "myapp"
	c := NewClient(cfg)

	conn1, conn2, peer1Addr, peer2Addr := newUDPConnPair(t)
	initiatorMux := p2p.NewUDPMux(conn1, peer2Addr, p2p.DefaultTransportConfig(), nil, true)
	defer initiatorMux.Close()
	peerMux := p2p.NewUDPMux(conn2, peer1Addr, p2p.DefaultTransportConfig(), nil, false)
	defer peerMux.Close()

	closeCh := make(chan struct{})
	defer close(closeCh)
	go c.p2p.startConnectListener(context.Background(), initiatorMux, "peer-tunnel-1", closeCh)

	// Give the listener a moment to bind before dialing.
	time.Sleep(100 * time.Millisecond)

	go func() {
		peerStream, acceptErr := peerMux.AcceptStream()
		if acceptErr != nil {
			return
		}
		defer peerStream.Close()
		_, _ = proto.ReadControlMessage(peerStream) // consume StreamRequest header
		buf := make([]byte, 4096)
		for {
			n, readErr := peerStream.Read(buf)
			if n > 0 {
				_, _ = peerStream.Write(buf[:n])
			}
			if readErr != nil {
				return
			}
		}
	}()

	localConn, err := net.Dial(protocolTCP, net.JoinHostPort(cfg.LocalHost, portStr))
	require.NoError(t, err)
	defer localConn.Close()

	_, err = localConn.Write([]byte("ping"))
	require.NoError(t, err)

	_ = localConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	n, err := localConn.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf[:n]))
}

// TestClient_ForwardHTTPWithInspect_InvalidHTTP verifies the fallback to raw TCP
// when the stream data is not valid HTTP.
func TestClient_ForwardHTTPWithInspect_InvalidHTTP(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 19990
	cfg.LocalHost = "127.0.0.1"
	c := NewClient(cfg)
	c.inspector.SetEnabled(true)

	clientMux, serverMux := newClientMuxPair(t)

	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)

	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	sreq := &proto.StreamRequest{
		RequestID: "invalid-http",
		Protocol:  proto.ProtocolHTTP,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.forwardHTTPWithInspect(context.Background(), clientStream, sreq)
	}()

	// Write non-HTTP data with enough content to be buffered.
	_, _ = serverStream.Write([]byte("NOT HTTP DATA\x00\x01\x02"))
	// Close to trigger EOF so the reader finishes.
	_ = serverStream.Close()

	select {
	case <-done:
		// Should fall back to raw TCP and eventually return.
	case <-time.After(10 * time.Second):
		t.Fatal("forwardHTTPWithInspect should return after invalid HTTP fallback")
	}
}

// TestClient_Close_WithP2PResources verifies that Close properly cleans up P2P resources.
func TestClient_Close_WithP2PResources(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Set up P2P state without creating a real transport (which starts goroutines).
	pConn, _ := net.Pipe()

	kp, _ := p2p.GenerateKeyPair()
	peerKP, _ := p2p.GenerateKeyPair()
	cipher, _ := p2p.DeriveSession(kp.Private, peerKP.Public)

	c.p2p.mu.Lock()
	c.p2p.conn = newFakePacketConn(pConn)
	// p2pTransport intentionally nil — Close handles nil transport gracefully.
	c.p2p.peer = &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 5000}
	c.p2p.sessionCloseCh = make(chan struct{})
	c.p2p.keyPair = kp
	c.p2p.cipher = cipher
	c.p2p.mu.Unlock()

	err := c.Close()
	assert.NoError(t, err)

	// Verify P2P resources were cleaned up.
	c.p2p.mu.Lock()
	assert.Nil(t, c.p2p.conn)
	assert.Nil(t, c.p2p.peer)
	c.p2p.mu.Unlock()
}

// TestClient_FallbackToRelay_WithResources verifies fallbackToRelay properly
// cleans up P2P transport, conn, cipher, and key pair.
func TestClient_FallbackToRelay_WithResources(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// Set up full P2P state without real transport.
	pConn, _ := net.Pipe()

	kp, _ := p2p.GenerateKeyPair()
	peerKP, _ := p2p.GenerateKeyPair()
	cipher, _ := p2p.DeriveSession(kp.Private, peerKP.Public)

	c.p2p.mu.Lock()
	c.p2p.conn = newFakePacketConn(pConn)
	// p2pTransport nil — fallback handles nil gracefully.
	c.p2p.peer = &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 5000}
	c.p2p.sessionCloseCh = make(chan struct{})
	c.p2p.keyPair = kp
	c.p2p.cipher = cipher
	c.p2p.mu.Unlock()
	atomic.StoreUint32(&c.p2p.mode, 1)

	c.p2p.fallbackToRelay("test reason with resources")

	assert.False(t, c.IsP2PMode())
	c.p2p.mu.Lock()
	assert.Nil(t, c.p2p.conn)
	assert.Nil(t, c.p2p.peer)
	assert.Nil(t, c.p2p.keyPair)
	assert.Nil(t, c.p2p.cipher)
	assert.Nil(t, c.p2p.sessionCloseCh, "close channel should be nil after fallback")
	c.p2p.mu.Unlock()
}

// TestClient_Connect_DialFailure verifies that connect returns an error when
// the server address is unreachable.
func TestClient_Connect_DialFailure(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "127.0.0.1:1" // Unreachable port.
	c := NewClient(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := c.relay.connect(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dial server")
}

// TestClient_Authenticate_UnexpectedResponse verifies authenticate handles
// a response with no AuthResponse field.
func TestClient_Authenticate_UnexpectedResponse(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "some-token"
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		if n == 0 {
			return
		}

		// Send a PingResponse instead of AuthResponse.
		resp := proto.NewPingResponse(1)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.authenticate(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected response type")
}

// TestClient_RegisterTunnel_UnexpectedResponse verifies registerTunnel handles
// a response with no RegisterResponse field.
func TestClient_RegisterTunnel_UnexpectedResponse(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 8080
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		if n == 0 {
			return
		}

		// Send a PingResponse instead of RegisterResponse.
		resp := proto.NewPingResponse(1)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.relay.registerTunnel(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected response type")
}

// --- fakePacketConn for P2P transport testing ---

// fakePacketConn wraps a net.Conn to satisfy the net.PacketConn interface.
type fakePacketConn struct {
	conn net.Conn
}

func newFakePacketConn(conn net.Conn) *fakePacketConn {
	return &fakePacketConn{conn: conn}
}

func (f *fakePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = f.conn.Read(p)
	return n, &net.UDPAddr{}, err
}

func (f *fakePacketConn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	return f.conn.Write(p)
}

func (f *fakePacketConn) Close() error {
	return f.conn.Close()
}

func (f *fakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}
}

func (f *fakePacketConn) SetDeadline(t time.Time) error {
	return f.conn.SetDeadline(t)
}

func (f *fakePacketConn) SetReadDeadline(t time.Time) error {
	return f.conn.SetReadDeadline(t)
}

func (f *fakePacketConn) SetWriteDeadline(t time.Time) error {
	return f.conn.SetWriteDeadline(t)
}

// ============================================================================
// P0-2 Multi-Protocol: parseProtocol Tests
// ============================================================================

// TestParseProtocol verifies parseProtocol maps protocol strings correctly.
func TestParseProtocol(t *testing.T) {
	tests := []struct {
		input    string
		expected proto.Protocol
	}{
		{protocolHTTP, proto.ProtocolHTTP},
		{"HTTP", proto.ProtocolHTTP},
		{"Http", proto.ProtocolHTTP},
		{"", proto.ProtocolHTTP},
		{"https", proto.ProtocolHTTPS},
		{"HTTPS", proto.ProtocolHTTPS},
		{protocolTCP, proto.ProtocolTCP},
		{"TCP", proto.ProtocolTCP},
		{"ws", proto.ProtocolWebSocket},
		{"websocket", proto.ProtocolWebSocket},
		{"WebSocket", proto.ProtocolWebSocket},
		{"grpc", proto.ProtocolGRPC},
		{"gRPC", proto.ProtocolGRPC},
		{"unknown", proto.ProtocolHTTP},
		{"ftp", proto.ProtocolHTTP},
		// udp is deliberately unrecognized by parseProtocol: the server
		// has no UDP dataplane, so ValidateProtocolString rejects it before
		// parseProtocol would ever see it in practice; here it just falls
		// through to the same "unrecognized" default as any other bogus
		// value, which is the safe behavior if validation is ever bypassed.
		{protocolUDP, proto.ProtocolHTTP},
		{"UDP", proto.ProtocolHTTP},
	}

	for _, tt := range tests {
		t.Run("protocol_"+tt.input, func(t *testing.T) {
			result := parseProtocol(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// ============================================================================
// ValidateProtocolString Tests
// ============================================================================

// TestValidateProtocolString verifies the accepted/rejected protocol
// strings for --protocol and the YAML config file's protocol field,
// notably that "udp" gets a specific, actionable rejection message: the
// server has no UDP dataplane, so silently treating it as HTTP would
// be misleading.
func TestValidateProtocolString(t *testing.T) {
	valid := []string{"", "http", "HTTP", "https", "tcp", "TCP", "ws", "websocket", "grpc"}
	for _, in := range valid {
		t.Run("valid_"+in, func(t *testing.T) {
			assert.NoError(t, ValidateProtocolString(in))
		})
	}

	err := ValidateProtocolString(protocolUDP)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "UDP")

	err = ValidateProtocolString("UDP")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "UDP")

	err = ValidateProtocolString("ftp")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid protocol")
}

// ============================================================================
// P0-1 TLS: buildTLSConfig Tests
// ============================================================================

// TestBuildTLSConfig_Defaults verifies TLS config defaults.
func TestBuildTLSConfig_Defaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "example.com:7000"
	cfg.TLSEnabled = true

	c := NewClient(cfg)
	tlsCfg, err := c.relay.buildTLSConfig()
	require.NoError(t, err)

	assert.Equal(t, uint16(tls.VersionTLS12), tlsCfg.MinVersion)
	assert.False(t, tlsCfg.InsecureSkipVerify)
	assert.Equal(t, "example.com", tlsCfg.ServerName)
	assert.Nil(t, tlsCfg.RootCAs) // No custom CA.
}

// TestBuildTLSConfig_Insecure verifies InsecureSkipVerify when TLSInsecure is set.
func TestBuildTLSConfig_Insecure(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "example.com:7000"
	cfg.TLSEnabled = true
	cfg.TLSInsecure = true

	c := NewClient(cfg)
	tlsCfg, err := c.relay.buildTLSConfig()
	require.NoError(t, err)

	assert.True(t, tlsCfg.InsecureSkipVerify)
	assert.Equal(t, "example.com", tlsCfg.ServerName)
}

// TestBuildTLSConfig_ServerNameFromAddr verifies SNI extraction.
func TestBuildTLSConfig_ServerNameFromAddr(t *testing.T) {
	tests := []struct {
		name       string
		serverAddr string
		expectSNI  string
	}{
		{"host:port", "myserver.io:7000", "myserver.io"},
		{"IP:port", "10.0.0.1:7000", "10.0.0.1"},
		{"no port", "myserver.io", "myserver.io"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.ServerAddr = tt.serverAddr
			cfg.TLSEnabled = true

			c := NewClient(cfg)
			tlsCfg, err := c.relay.buildTLSConfig()
			require.NoError(t, err)
			assert.Equal(t, tt.expectSNI, tlsCfg.ServerName)
		})
	}
}

// TestBuildTLSConfig_InvalidCAFile verifies error on missing CA file.
func TestBuildTLSConfig_InvalidCAFile(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ServerAddr = "example.com:7000"
	cfg.TLSEnabled = true
	cfg.TLSCACert = "/nonexistent/ca-cert.pem"

	c := NewClient(cfg)
	_, err := c.relay.buildTLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "read CA certificate")
}

// TestBuildTLSConfig_InvalidCACert verifies error on invalid PEM content.
func TestBuildTLSConfig_InvalidCACert(t *testing.T) {
	// Create a temp file with invalid PEM content.
	tmpFile, err := os.CreateTemp(t.TempDir(), "invalid-ca-*.pem")
	require.NoError(t, err)

	_, err = tmpFile.WriteString("this is not a valid PEM certificate")
	require.NoError(t, err)
	require.NoError(t, tmpFile.Close())

	cfg := DefaultConfig()
	cfg.ServerAddr = "example.com:7000"
	cfg.TLSEnabled = true
	cfg.TLSCACert = tmpFile.Name()

	c := NewClient(cfg)
	_, err = c.relay.buildTLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse CA certificate")
}

// ============================================================================
// P0 Config: New Fields Tests
// ============================================================================

// TestDefaultConfig_NewP0Fields verifies that new P0 config fields have correct defaults.
func TestDefaultConfig_NewP0Fields(t *testing.T) {
	cfg := DefaultConfig()

	// P0-3: InspectorHost not set in DefaultConfig (empty string → caller uses "127.0.0.1").
	assert.Empty(t, cfg.InspectorHost)

	// P0-1: TLS defaults to disabled.
	assert.False(t, cfg.TLSEnabled)
	assert.False(t, cfg.TLSInsecure)
	assert.Empty(t, cfg.TLSCACert)

	// P0-2: Protocol defaults to empty (interpreted as "http").
	assert.Empty(t, cfg.Protocol)
	assert.Empty(t, cfg.Hostname)
	assert.Empty(t, cfg.PathPrefix)
}

// TestConfigFields_CanBeSet verifies P0 config fields can be set.
func TestConfigFields_CanBeSet(t *testing.T) {
	cfg := DefaultConfig()
	cfg.InspectorHost = "0.0.0.0"
	cfg.TLSEnabled = true
	cfg.TLSInsecure = true
	cfg.TLSCACert = "/path/to/ca.pem"
	cfg.Protocol = "tcp"
	cfg.Hostname = "custom.example.com"
	cfg.PathPrefix = "/api/v1"

	assert.Equal(t, "0.0.0.0", cfg.InspectorHost)
	assert.True(t, cfg.TLSEnabled)
	assert.True(t, cfg.TLSInsecure)
	assert.Equal(t, "/path/to/ca.pem", cfg.TLSCACert)
	assert.Equal(t, "tcp", cfg.Protocol)
	assert.Equal(t, "custom.example.com", cfg.Hostname)
	assert.Equal(t, "/api/v1", cfg.PathPrefix)
}

// ============================================================================
// P1-2 Control Protocol: RequestStats / CloseTunnel Integration Tests
// ============================================================================

// TestClient_RequestStats_Success verifies that RequestStats sends a StatsRequest
// and correctly parses the StatsResponse from the server.
func TestClient_RequestStats_Success(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.sessionID = "session-abc"
	c.relay.mu.Unlock()

	// Server goroutine: accept stream, read StatsRequest, send StatsResponse.
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.StatsRequest == nil {
			return
		}

		// Validate session ID matches.
		require.Equal(t, "session-abc", msg.StatsRequest.SessionID)

		resp := proto.NewStatsResponse(2, 5, 1024, 2048, 100, 3600)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	stats, err := c.RequestStats(context.Background())
	require.NoError(t, err)
	require.NotNil(t, stats)

	assert.Equal(t, uint32(2), stats.ActiveTunnels)
	assert.Equal(t, uint32(5), stats.ActiveConnections)
	assert.Equal(t, uint64(1024), stats.BytesSent)
	assert.Equal(t, uint64(2048), stats.BytesReceived)
	assert.Equal(t, uint64(100), stats.RequestsHandled)
	assert.Equal(t, uint64(3600), stats.UptimeSeconds)
}

// TestClient_RequestStats_NilMux verifies RequestStats returns an error when not connected.
func TestClient_RequestStats_NilMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// mux is nil.
	stats, err := c.RequestStats(context.Background())
	require.Error(t, err)
	assert.Nil(t, stats)
	assert.Contains(t, err.Error(), "not connected")
}

// TestClient_RequestStats_ClosedMux verifies RequestStats returns an error when mux is closed.
func TestClient_RequestStats_ClosedMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, _ := newClientMuxPair(t)
	_ = clientMux.Close()

	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	stats, err := c.RequestStats(context.Background())
	require.Error(t, err)
	assert.Nil(t, stats)
	assert.Contains(t, err.Error(), "not connected")
}

// TestClient_RequestStats_UnexpectedResponse verifies RequestStats handles
// a response with no StatsResponse field.
func TestClient_RequestStats_UnexpectedResponse(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		if n == 0 {
			return
		}

		// Send a PingResponse instead of StatsResponse.
		resp := proto.NewPingResponse(1)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	stats, err := c.RequestStats(context.Background())
	require.Error(t, err)
	assert.Nil(t, stats)
	assert.Contains(t, err.Error(), "unexpected response type")
}

// TestClient_CloseTunnel_Success verifies that CloseTunnel sends a CloseRequest
// and correctly handles a successful CloseResponse.
func TestClient_CloseTunnel_Success(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	// Server goroutine: accept stream, read CloseRequest, send success CloseResponse.
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.CloseRequest == nil {
			return
		}

		// Validate tunnel ID and reason.
		require.Equal(t, "tunnel-xyz", msg.CloseRequest.TunnelID)
		require.Equal(t, "user requested", msg.CloseRequest.Reason)

		resp := proto.NewCloseResponse(true)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.CloseTunnel(context.Background(), "tunnel-xyz", "user requested")
	require.NoError(t, err)
}

// TestClient_CloseTunnel_Rejected verifies CloseTunnel handles server rejection.
func TestClient_CloseTunnel_Rejected(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		if n == 0 {
			return
		}

		resp := proto.NewCloseResponse(false)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.CloseTunnel(context.Background(), "tunnel-404", "test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server rejected close request")
}

// TestClient_CloseTunnel_NilMux verifies CloseTunnel returns an error when not connected.
func TestClient_CloseTunnel_NilMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	// mux is nil.
	err := c.CloseTunnel(context.Background(), "tunnel-1", "test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not connected")
}

// TestClient_CloseTunnel_ClosedMux verifies CloseTunnel returns an error when mux is closed.
func TestClient_CloseTunnel_ClosedMux(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, _ := newClientMuxPair(t)
	_ = clientMux.Close()

	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	err := c.CloseTunnel(context.Background(), "tunnel-closed", "test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not connected")
}

// TestClient_CloseTunnel_UnexpectedResponse verifies CloseTunnel handles
// a response with no CloseResponse field.
func TestClient_CloseTunnel_UnexpectedResponse(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.mu.Unlock()

	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		if n == 0 {
			return
		}

		// Send a PingResponse instead of CloseResponse.
		resp := proto.NewPingResponse(1)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.CloseTunnel(context.Background(), "tunnel-bad", "test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected response type")
}

// TestClient_Close_GracefulShutdown verifies that Close() sends a CloseRequest
// to the server when mux is connected and tunnelID is set.
func TestClient_Close_GracefulShutdown(t *testing.T) {
	cfg := DefaultConfig()
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	c.relay.mu.Lock()
	c.relay.mux = clientMux
	c.relay.tunnelID = "tunnel-graceful"
	c.relay.mu.Unlock()

	// Server goroutine: accept the close stream and respond.
	closeReceived := make(chan string, 1)
	go func() {
		stream, err := serverMux.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}

		msg, err := proto.DecodeControlMessage(buf[:n])
		if err != nil || msg.CloseRequest == nil {
			return
		}

		closeReceived <- msg.CloseRequest.TunnelID

		resp := proto.NewCloseResponse(true)
		data, _ := resp.Encode()
		_, _ = stream.Write(data)
	}()

	err := c.Close()
	assert.NoError(t, err)

	// Verify the server received the CloseRequest.
	select {
	case tunnelID := <-closeReceived:
		assert.Equal(t, "tunnel-graceful", tunnelID)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not receive CloseRequest during graceful shutdown")
	}
}

func TestClient_ForwardHTTPStream_KeepAliveReuse(t *testing.T) {
	localServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("path=" + r.URL.Path))
	}))
	defer localServer.Close()

	host, portStr, _ := net.SplitHostPort(localServer.Listener.Addr().String())
	port := 0
	fmt.Sscanf(portStr, "%d", &port)

	cfg := DefaultConfig()
	cfg.LocalHost = host
	cfg.LocalPort = port
	c := NewClient(cfg)

	clientMux, serverMux := newClientMuxPair(t)
	serverStream, err := serverMux.OpenStream()
	require.NoError(t, err)
	clientStream, err := clientMux.AcceptStream()
	require.NoError(t, err)

	require.False(t, c.relay.supportsHTTPReuse())
	c.relay.serverCapabilities = []string{"multi-tunnel"}
	require.False(t, c.relay.supportsHTTPReuse())
	c.relay.serverCapabilities = []string{proto.HTTPStreamReuse}
	sreq := &proto.StreamRequest{RequestID: "ka-test", Protocol: proto.ProtocolHTTP}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer clientStream.Close()
		c.forwardHTTPStream(context.Background(), clientStream, sreq)
	}()

	br := bufio.NewReader(serverStream)
	for _, path := range []string{"/one", "/two"} {
		raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", path)
		_, err = serverStream.Write([]byte(raw))
		require.NoError(t, err)

		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "1", resp.Header.Get("X-Wormhole-Stream-Keepalive"))
		assert.Equal(t, "path="+path, string(body))
	}

	_ = serverStream.Close()
	<-done
	assert.Equal(t, uint64(1), c.GetStats().Requests, "first request is counted by handleStream; second keep-alive request is counted by forwardHTTPStream")
}

func TestIsUpgradeRequest(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://localhost/ws", nil)
	req.Header.Set("Connection", "keep-alive, Upgrade")
	req.Header.Set("Upgrade", "websocket")
	assert.True(t, isUpgradeRequest(req))

	req2, _ := http.NewRequest(http.MethodGet, "http://localhost/", nil)
	req2.Header.Set("Connection", "keep-alive")
	assert.False(t, isUpgradeRequest(req2))
}

func TestClient_ParseEndpoint_StrictPortValidation(t *testing.T) {
	for _, bad := range []string{"1.2.3.4:0", "1.2.3.4:-1", "1.2.3.4:65536", "1.2.3.4:99999", "1.2.3.4:80abc"} {
		_, err := parseP2PEndpoint(bad)
		assert.Error(t, err, "expected error for %q", bad)
	}
}
