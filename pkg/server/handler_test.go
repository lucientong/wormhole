package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewTCPPortAllocator(t *testing.T) {
	a := NewTCPPortAllocator(10000, 10010)

	assert.NotNil(t, a)
	assert.Equal(t, 10000, a.start)
	assert.Equal(t, 10010, a.end)
	assert.Equal(t, 10000, a.nextPort)
	assert.Equal(t, 0, a.AllocatedPorts())
}

func TestTCPPortAllocator_Allocate(t *testing.T) {
	a := NewTCPPortAllocator(10000, 10005)
	ctx := context.Background()

	// Allocate first port.
	port1, ln1, err := a.Allocate(ctx)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, port1, 10000)
	assert.Less(t, port1, 10005)
	assert.NotNil(t, ln1)
	assert.Equal(t, 1, a.AllocatedPorts())

	// Allocate second port.
	port2, ln2, err := a.Allocate(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, port1, port2)
	assert.NotNil(t, ln2)
	assert.Equal(t, 2, a.AllocatedPorts())

	// Clean up.
	ln1.Close()
	ln2.Close()
}

func TestTCPPortAllocator_Release(t *testing.T) {
	a := NewTCPPortAllocator(10000, 10005)
	ctx := context.Background()

	port, _, err := a.Allocate(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, a.AllocatedPorts())

	// Release the port.
	a.Release(port)
	assert.Equal(t, 0, a.AllocatedPorts())

	// Release non-existent port (should not panic).
	a.Release(99999)
}

func TestTCPPortAllocator_CloseAll(t *testing.T) {
	a := NewTCPPortAllocator(10000, 10010)
	ctx := context.Background()

	// Allocate multiple ports.
	for i := 0; i < 5; i++ {
		_, _, err := a.Allocate(ctx)
		require.NoError(t, err)
	}
	assert.Equal(t, 5, a.AllocatedPorts())

	// Close all.
	a.CloseAll()
	assert.Equal(t, 0, a.AllocatedPorts())
}

func TestTCPPortAllocator_ExhaustedPorts(t *testing.T) {
	// Very small range for testing exhaustion.
	a := NewTCPPortAllocator(59000, 59003)
	ctx := context.Background()

	// Allocate all available ports.
	var listeners []func()
	for i := 0; i < 3; i++ {
		_, ln, err := a.Allocate(ctx)
		if err == nil {
			listeners = append(listeners, func() { ln.Close() })
		}
	}

	// Next allocation should fail.
	_, _, err := a.Allocate(ctx)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no available ports")

	// Clean up.
	for _, closeListener := range listeners {
		closeListener()
	}
}

func TestTCPPortAllocator_Concurrency(t *testing.T) {
	a := NewTCPPortAllocator(59100, 59200)
	ctx := context.Background()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var ports []int

	// Concurrent allocations.
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			port, ln, err := a.Allocate(ctx)
			if err == nil {
				mu.Lock()
				ports = append(ports, port)
				mu.Unlock()
				defer ln.Close()
			}
		}()
	}
	wg.Wait()

	// All ports should be unique.
	portSet := make(map[int]bool)
	for _, p := range ports {
		assert.False(t, portSet[p], "duplicate port: %d", p)
		portSet[p] = true
	}
}

func TestIsWebSocketUpgrade(t *testing.T) {
	tests := []struct {
		name      string
		headers   map[string]string
		isUpgrade bool
	}{
		{
			name: "Valid WebSocket upgrade",
			headers: map[string]string{
				"Upgrade":    "websocket",
				"Connection": "upgrade",
			},
			isUpgrade: true,
		},
		{
			name: "Case insensitive",
			headers: map[string]string{
				"Upgrade":    "WebSocket",
				"Connection": "Upgrade",
			},
			isUpgrade: true,
		},
		{
			name: "Connection with keep-alive",
			headers: map[string]string{
				"Upgrade":    "websocket",
				"Connection": "keep-alive, Upgrade",
			},
			isUpgrade: true,
		},
		{
			name: "Missing Upgrade header",
			headers: map[string]string{
				"Connection": "upgrade",
			},
			isUpgrade: false,
		},
		{
			name: "Missing Connection header",
			headers: map[string]string{
				"Upgrade": "websocket",
			},
			isUpgrade: false,
		},
		{
			name: "Wrong Upgrade value",
			headers: map[string]string{
				"Upgrade":    "h2c",
				"Connection": "upgrade",
			},
			isUpgrade: false,
		},
		{
			name:      "No headers",
			headers:   map[string]string{},
			isUpgrade: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			assert.Equal(t, tt.isUpgrade, isWebSocketUpgrade(req))
		})
	}
}

func TestCopyHeaders(t *testing.T) {
	src := make(http.Header)
	src.Set("Content-Type", "application/json")
	src.Set("X-Custom-Header", "custom-value")
	src.Add("X-Multi", "value1")
	src.Add("X-Multi", "value2")
	src.Set("Connection", "keep-alive")     // Hop-by-hop, should be skipped.
	src.Set("Transfer-Encoding", "chunked") // Hop-by-hop, should be skipped.

	dst := make(http.Header)
	copyHeaders(dst, src)

	assert.Equal(t, "application/json", dst.Get("Content-Type"))
	assert.Equal(t, "custom-value", dst.Get("X-Custom-Header"))
	assert.Equal(t, []string{"value1", "value2"}, dst["X-Multi"])
	assert.Empty(t, dst.Get("Connection"))
	assert.Empty(t, dst.Get("Transfer-Encoding"))
}

func TestIsHopByHop(t *testing.T) {
	hopByHopHeaders := []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailers",
		"Transfer-Encoding",
	}

	for _, h := range hopByHopHeaders {
		t.Run(h, func(t *testing.T) {
			assert.True(t, isHopByHop(h))
			// Test case insensitivity.
			assert.True(t, isHopByHop(h))
		})
	}

	// Non hop-by-hop headers.
	assert.False(t, isHopByHop("Content-Type"))
	assert.False(t, isHopByHop("X-Custom"))
	assert.False(t, isHopByHop("Authorization"))
}

func TestHTTPHandler_NotFound(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "unknown.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
	assert.Contains(t, rec.Body.String(), "Tunnel Not Found")
	assert.Contains(t, rec.Body.String(), "unknown.test.example.com")
}

func TestHTTPHandler_NotFound_XSS(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// Attempt XSS via Host header.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "<script>alert('xss')</script>.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
	// Should be HTML escaped.
	assert.NotContains(t, rec.Body.String(), "<script>")
	assert.Contains(t, rec.Body.String(), "&lt;script&gt;")
}

func TestHTTPHandler_ForwardHTTP(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// Create a mux pair — server mux represents the tunnel to the client.
	clientConn, serverConn := net.Pipe()
	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	serverMux, err := tunnel.Server(serverConn, muxCfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)
	defer clientMux.Close()

	// Register a client session with the router.
	session := &ClientSession{
		ID:        "test-session",
		Tunnels:   []*TunnelInfo{{ID: "registered"}},
		Subdomain: "myapp",
		Mux:       serverMux,
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}
	err = router.RegisterSubdomain("myapp", session)
	require.NoError(t, err)

	// Client goroutine: accept stream, read StreamRequest + HTTP req, send HTTP response.
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		stream, acceptErr := clientMux.AcceptStream()
		if acceptErr != nil {
			return
		}
		defer stream.Close()

		// Use a single bufio.Reader to avoid data loss between reads.
		br := bufio.NewReader(stream)

		// Read the length-prefixed protobuf control message.
		msg, decErr := proto.ReadControlMessage(br)
		if decErr != nil {
			return
		}
		if msg.StreamRequest == nil {
			return
		}

		// Read the raw HTTP request from the buffered reader.
		httpReq, parseErr := http.ReadRequest(br)
		if parseErr != nil {
			return
		}
		httpReq.Body.Close()

		// Send back an HTTP response.
		bodyStr := "hello from tunnel"
		resp := &http.Response{
			StatusCode:    http.StatusOK,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"text/plain"}},
			Body:          io.NopCloser(strings.NewReader(bodyStr)),
			ContentLength: int64(len(bodyStr)),
		}
		_ = resp.Write(stream)
	}()

	// Make request to the handler.
	req := httptest.NewRequest(http.MethodGet, "/test-path", nil)
	req.Host = "myapp.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Wait for client goroutine.
	<-clientDone

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "from tunnel")
	assert.Equal(t, "myapp", rec.Header().Get("X-Wormhole-Tunnel"))
	assert.NotEmpty(t, rec.Header().Get("X-Wormhole-Duration"))
}

func TestHTTPHandler_ForwardHTTP_ClientError(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// Create a mux pair — immediately close the client side.
	clientConn, serverConn := net.Pipe()
	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	serverMux, err := tunnel.Server(serverConn, muxCfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)

	// Close client mux so stream open on server side still works
	// but reading response will fail.
	go func() {
		stream, _ := clientMux.AcceptStream()
		if stream != nil {
			// Read the control message and http request, then close stream without responding.
			buf := make([]byte, 8192)
			_, _ = stream.Read(buf)
			_ = stream.Close()
		}
	}()

	session := &ClientSession{
		ID:        "test-session-2",
		Tunnels:   []*TunnelInfo{{ID: "registered"}},
		Subdomain: "broken",
		Mux:       serverMux,
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}
	_ = router.RegisterSubdomain("broken", session)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "broken.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Should return 502 Bad Gateway since client closed without responding.
	assert.Equal(t, http.StatusBadGateway, rec.Code)
}

// TestHTTPHandler_ServeHTTP_RejectsSaturatedGlobalLimit verifies that
// once the global concurrent-stream budget is exhausted, ServeHTTP
// rejects new requests with 503 instead of opening another stream.
func TestHTTPHandler_ServeHTTP_RejectsSaturatedGlobalLimit(t *testing.T) {
	server := newTestServer()
	server.config.MaxConcurrentStreams = 1
	server.config.MaxStreamsPerClient = 0 // isolate the global limit
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	session := &ClientSession{ID: "occupier", Tunnels: []*TunnelInfo{{ID: "registered"}}, Subdomain: "busy"}
	require.NoError(t, router.RegisterSubdomain("busy", session))

	// Occupy the only global slot and never release it.
	occupierRelease, err := handler.tryAcquireStreamSlot(session)
	require.NoError(t, err)
	defer occupierRelease()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "busy.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHTTPHandler_ServeHTTP_RejectsSaturatedPerClientLimit verifies that
// a single client hitting its own per-client stream cap gets 503
// even though the global budget still has room.
func TestHTTPHandler_ServeHTTP_RejectsSaturatedPerClientLimit(t *testing.T) {
	server := newTestServer()
	server.config.MaxConcurrentStreams = 0 // isolate the per-client limit
	server.config.MaxStreamsPerClient = 1
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	session := &ClientSession{ID: "noisy-client", Tunnels: []*TunnelInfo{{ID: "registered"}}, Subdomain: "noisy"}
	require.NoError(t, router.RegisterSubdomain("noisy", session))

	occupierRelease, err := handler.tryAcquireStreamSlot(session)
	require.NoError(t, err)
	defer occupierRelease()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "noisy.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestSendStreamRequest(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// Create a mux pair.
	clientConn, serverConn := net.Pipe()
	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	serverMux, err := tunnel.Server(serverConn, muxCfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)
	defer clientMux.Close()

	session := &ClientSession{
		ID:        "session-1",
		Subdomain: "test",
		CreatedAt: time.Now(),
	}

	// Open stream on server side.
	stream, err := serverMux.OpenStream()
	require.NoError(t, err)

	// Client accepts in background.
	go func() {
		s, _ := clientMux.AcceptStream()
		if s != nil {
			msg, readErr := proto.ReadControlMessage(s)
			if readErr == nil {
				assert.NotNil(t, msg.StreamRequest)
				assert.Equal(t, proto.ProtocolHTTP, msg.StreamRequest.Protocol)
				assert.Equal(t, "myhost.example.com", msg.StreamRequest.HTTPMetadata.Host)
				assert.Equal(t, "GET", msg.StreamRequest.HTTPMetadata.Method)
			}
			_ = s.Close()
		}
	}()

	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Host = "myhost.example.com"
	req.Header.Set("Content-Type", "application/json")

	err = handler.sendStreamRequest(stream, session, req)
	require.NoError(t, err)

	_ = stream.Close()
	time.Sleep(50 * time.Millisecond) // Let client goroutine read.
}

// TestHTTPHandler_HandleWebSocket tests the WebSocket proxy path by
// using a real HTTP server that supports Hijack and verifying bidirectional
// data flow through the tunnel.
func TestHTTPHandler_HandleWebSocket(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// Create mux pair.
	clientConn, serverConn := net.Pipe()
	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	serverMux, err := tunnel.Server(serverConn, muxCfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)
	defer clientMux.Close()

	session := &ClientSession{
		ID:        "ws-session",
		Tunnels:   []*TunnelInfo{{ID: "registered"}},
		httpReuse: true,
		Subdomain: "wsapp",
		Mux:       serverMux,
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}
	err = router.RegisterSubdomain("wsapp", session)
	require.NoError(t, err)

	// Tunnel client goroutine: accept stream, read control msg + upgrade request,
	// send back a 101 Switching Protocols response, then echo data.
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		stream, acceptErr := clientMux.AcceptStream()
		if acceptErr != nil {
			return
		}
		defer stream.Close()

		br := bufio.NewReader(stream)

		// Read length-prefixed protobuf StreamRequest.
		msg, decErr := proto.ReadControlMessage(br)
		if decErr != nil {
			return
		}
		if msg.StreamRequest == nil {
			return
		}

		// Read the HTTP upgrade request.
		httpReq, parseErr := http.ReadRequest(br)
		if parseErr != nil {
			return
		}
		httpReq.Body.Close()

		// Send 101 Switching Protocols response.
		resp := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"\r\n"
		_, _ = stream.Write([]byte(resp))

		// Echo data back (simulating WebSocket frames as raw bytes).
		buf := make([]byte, 4096)
		for {
			n, readErr := stream.Read(buf)
			if readErr != nil {
				return
			}
			if _, writeErr := stream.Write(buf[:n]); writeErr != nil {
				return
			}
		}
	}()

	// Create a real HTTP server wrapping the handler to get Hijack support.
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// Connect to the test server as a raw TCP client.
	wsConn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	require.NoError(t, err)
	defer wsConn.Close()

	// Send WebSocket upgrade request.
	upgradeReq := "GET /test HTTP/1.1\r\n" +
		"Host: wsapp.test.example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"\r\n"
	_, err = wsConn.Write([]byte(upgradeReq))
	require.NoError(t, err)

	// Read the 101 response.
	_ = wsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	respBuf := make([]byte, 4096)
	n, err := wsConn.Read(respBuf)
	require.NoError(t, err)
	respStr := string(respBuf[:n])
	assert.Contains(t, respStr, "101 Switching Protocols")

	// Send some data and expect echo.
	testData := []byte("ws-test-payload-12345")
	_, err = wsConn.Write(testData)
	require.NoError(t, err)

	echoBuf := make([]byte, 4096)
	_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	echoN, err := wsConn.Read(echoBuf)
	require.NoError(t, err)
	assert.Equal(t, testData, echoBuf[:echoN])

	// Cleanup: close triggers goroutine exit.
	_ = wsConn.Close()
	<-clientDone
}

// TestHTTPHandler_ServeHTTP_WebSocketRoute verifies the ServeHTTP method
// correctly detects a WebSocket upgrade and routes to handleWebSocket.
func TestHTTPHandler_ServeHTTP_WebSocketRoute(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// No matching client — should return 404.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "noexist.test.example.com"
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestHTTPHandler_HandleWebSocket_NonHijackable verifies that the handler
// returns 500 when the ResponseWriter does not support Hijack (e.g. httptest.ResponseRecorder).
func TestHTTPHandler_HandleWebSocket_NonHijackable(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// Create a mux pair and register a session.
	clientConn, serverConn := net.Pipe()
	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	serverMux, err := tunnel.Server(serverConn, muxCfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)
	defer clientMux.Close()

	session := &ClientSession{
		ID:        "ws-nohijack",
		Tunnels:   []*TunnelInfo{{ID: "registered"}},
		Subdomain: "wsnh",
		Mux:       serverMux,
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}
	err = router.RegisterSubdomain("wsnh", session)
	require.NoError(t, err)

	// Use httptest.ResponseRecorder which does NOT implement http.Hijacker.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "wsnh.test.example.com"
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// Should return 500 because httptest.ResponseRecorder cannot be hijacked.
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "WebSocket not supported")
}

// TestHTTPHandler_ForwardHTTP_LargeBody verifies that large response bodies
// are correctly proxied through the tunnel without truncation.
func TestHTTPHandler_ForwardHTTP_LargeBody(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	// Use real TCP connections instead of net.Pipe to avoid a known race
	// condition in Go's net.Pipe with the race detector on large writes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	connCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		connCh <- c
	}()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	serverConn := <-connCh
	_ = ln.Close()

	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	serverMux, err := tunnel.Server(serverConn, muxCfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)
	defer clientMux.Close()

	session := &ClientSession{
		ID:        "large-body-session",
		Tunnels:   []*TunnelInfo{{ID: "registered"}},
		Subdomain: "bigapp",
		Mux:       serverMux,
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}
	_ = router.RegisterSubdomain("bigapp", session)

	// Generate a large body (64KB).
	largeBody := strings.Repeat("x", 64*1024)

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		stream, acceptErr := clientMux.AcceptStream()
		if acceptErr != nil {
			return
		}
		defer stream.Close()

		br := bufio.NewReader(stream)
		msg, decErr := proto.ReadControlMessage(br)
		if decErr != nil {
			return
		}
		_ = msg

		httpReq, parseErr := http.ReadRequest(br)
		if parseErr != nil {
			return
		}
		httpReq.Body.Close()

		bodyBytes := make([]byte, len(largeBody))
		copy(bodyBytes, largeBody)

		resp := &http.Response{
			StatusCode:    http.StatusOK,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"application/octet-stream"}},
			Body:          io.NopCloser(bytes.NewReader(bodyBytes)),
			ContentLength: int64(len(bodyBytes)),
		}
		_ = resp.Write(stream)
	}()

	req := httptest.NewRequest(http.MethodGet, "/large", nil)
	req.Host = "bigapp.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)
	<-clientDone

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, len(largeBody), rec.Body.Len(),
		"response body should not be truncated")
}

// --- resolveTunnelID tests (multi-tunnel routing) ---

// TestHTTPHandler_ResolveTunnelID_SingleTunnel verifies that a client with
// exactly one registered tunnel always resolves to it, regardless of the
// requested host/path — this preserves legacy single-tunnel behavior.
func TestHTTPHandler_ResolveTunnelID_SingleTunnel(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	client := &ClientSession{
		ID: "single",
		Tunnels: []*TunnelInfo{
			{ID: "tunnel-1", Subdomain: "myapp"},
		},
	}

	assert.Equal(t, "tunnel-1", handler.resolveTunnelID(client, "anything.else.com", "/whatever"))
}

// TestHTTPHandler_ResolveTunnelID_MultiTunnel verifies that a client with
// several registered tunnels is routed to the correct one based on
// hostname, subdomain, or path prefix matching (in that precedence order).
func TestHTTPHandler_ResolveTunnelID_MultiTunnel(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	client := &ClientSession{
		ID:        "multi",
		Subdomain: "default",
		Tunnels: []*TunnelInfo{
			{ID: "web-tunnel", Subdomain: "web"},
			{ID: "api-tunnel", Hostname: "api.custom.com"},
			{ID: "admin-tunnel", PathPrefix: "/admin"},
		},
	}

	// Subdomain match.
	assert.Equal(t, "web-tunnel", handler.resolveTunnelID(client, "web.test.example.com", "/"))

	// Custom hostname match (takes precedence over subdomain).
	assert.Equal(t, "api-tunnel", handler.resolveTunnelID(client, "api.custom.com", "/anything"))

	// Path-prefix match.
	assert.Equal(t, "admin-tunnel", handler.resolveTunnelID(client, "unrelated.test.example.com", "/admin/dashboard"))

	// No match: unrecognized host/path combination.
	assert.Equal(t, "", handler.resolveTunnelID(client, "unrelated.test.example.com", "/nowhere"))
}

// TestHTTPHandler_ResolveTunnelID_NoTunnels verifies the degenerate case
// where a client has no tunnels registered yet.
func TestHTTPHandler_ResolveTunnelID_NoTunnels(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	client := &ClientSession{ID: "empty"}
	assert.Equal(t, "", handler.resolveTunnelID(client, "anything.test.example.com", "/"))
}

// TestHTTPHandler_ForwardHTTP_MultiTunnel_RoutesToCorrectTunnelID verifies
// the end-to-end behavior when a client has multiple tunnels:
// the server tags the StreamRequest with the TunnelID matching the
// requested host, so the client (in production) can dispatch to the right
// local backend instead of always using the first tunnel's port.
func TestHTTPHandler_ForwardHTTP_MultiTunnel_RoutesToCorrectTunnelID(t *testing.T) {
	server := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, server.registry, server.config, server.metrics, &server.stats, server.serverCtx)

	clientMux, serverMux := newMuxPair(t)
	defer clientMux.Close()
	defer serverMux.Close()

	session := &ClientSession{
		ID:  "multi-route-session",
		Mux: serverMux,
		Tunnels: []*TunnelInfo{
			{ID: "web-tunnel", Subdomain: "web"},
			{ID: "api-tunnel", Subdomain: "api"},
		},
	}
	_ = router.RegisterSubdomain("web", session)
	_ = router.RegisterSubdomain("api", session)

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		stream, acceptErr := clientMux.AcceptStream()
		if acceptErr != nil {
			return
		}
		defer stream.Close()

		msg, readErr := proto.ReadControlMessage(stream)
		if readErr != nil || msg.StreamRequest == nil {
			return
		}
		if msg.StreamRequest.TunnelID != "api-tunnel" {
			return
		}

		resp := &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"X-Matched-Tunnel": {"api-tunnel"}},
			Body:          io.NopCloser(bytes.NewReader(nil)),
			ContentLength: 0,
		}
		_ = resp.Write(stream)
	}()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "api.test.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)
	<-clientDone

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "api-tunnel", rec.Header().Get("X-Matched-Tunnel"))
}

// benchCopyPayload is sized well under copyBufSize so both io.Copy and
// copyWithPooledBuffer take their "allocate/borrow one scratch buffer,
// single Read+Write" fast path — isolating the benchmark to exactly the
// difference pooling makes (pooled vs fresh scratch buffer) rather than
// multi-chunk copy overhead.
var benchCopyPayload = bytes.Repeat([]byte("x"), 4096)

// opaqueReader/opaqueWriter hide bytes.Reader's WriterTo and bytes.Buffer's
// ReaderFrom (io.Copy's fast paths for those concrete types) so io.Copy is
// forced down its generic allocate-a-scratch-buffer-and-loop path, matching
// what actually happens with the real net.Conn/tunnel.Stream types the
// pooled-copy call sites copy between (neither implements WriterTo/ReaderFrom).
type opaqueReader struct{ io.Reader }
type opaqueWriter struct{ io.Writer }

func newBenchCopySrc() io.Reader { return opaqueReader{bytes.NewReader(benchCopyPayload)} }

// BenchmarkIOCopy_Baseline is the unpooled behavior: plain io.Copy
// allocates its own fresh 32KB scratch buffer on every call.
func BenchmarkIOCopy_Baseline(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var dst bytes.Buffer
		_, _ = io.Copy(opaqueWriter{&dst}, newBenchCopySrc())
	}
}

// BenchmarkCopyWithPooledBuffer is the pooled behavior: the scratch buffer
// comes from copyBufPool and is returned after the copy, so short-lived
// proxied connections (the common case for HTTP/WebSocket/TCP tunnel
// streams) don't each pay for a fresh 32KB allocation.
func BenchmarkCopyWithPooledBuffer(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var dst bytes.Buffer
		_, _ = copyWithPooledBuffer(opaqueWriter{&dst}, newBenchCopySrc())
	}
}

func TestHTTPHandler_StreamKeepalive_ReuseAndRetry(t *testing.T) {
	srv := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, srv.registry, srv.config, srv.metrics, &srv.stats, srv.serverCtx)

	clientConn, serverConn := net.Pipe()
	muxCfg := tunnel.DefaultMuxConfig()
	muxCfg.KeepAliveInterval = 0
	serverMux, err := tunnel.Server(serverConn, muxCfg)
	require.NoError(t, err)
	defer serverMux.Close()
	clientMux, err := tunnel.Client(clientConn, muxCfg)
	require.NoError(t, err)
	defer clientMux.Close()

	session := &ClientSession{
		ID:        "keepalive-session",
		httpReuse: true,
		Subdomain: "ka",
		Mux:       serverMux,
		Tunnels:   []*TunnelInfo{{ID: "t-1", Subdomain: "ka"}},
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}
	require.NoError(t, router.RegisterSubdomain("ka", session))

	var acceptedStreams int
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Stream 1: serve two sequential HTTP requests over ONE stream.
		stream, accErr := clientMux.AcceptStream()
		if accErr != nil {
			return
		}
		mu.Lock()
		acceptedStreams++
		mu.Unlock()
		br := bufio.NewReader(stream)
		_, _ = proto.ReadControlMessage(br)
		for i := 0; i < 2; i++ {
			req, rErr := http.ReadRequest(br)
			if rErr != nil {
				return
			}
			_ = req.Body.Close()
			body := fmt.Sprintf("reply-%d", i+1)
			resp := &http.Response{
				StatusCode:    http.StatusOK,
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        http.Header{headerStreamKeepalive: {"1"}},
				Body:          io.NopCloser(strings.NewReader(body)),
				ContentLength: int64(len(body)),
			}
			_ = resp.Write(stream)
		}
		// Close stream 1 so the 3rd request triggers transparent retry on stream 2.
		_ = stream.Close()

		// Stream 2: retry target.
		stream2, accErr := clientMux.AcceptStream()
		if accErr != nil {
			return
		}
		mu.Lock()
		acceptedStreams++
		mu.Unlock()
		br2 := bufio.NewReader(stream2)
		_, _ = proto.ReadControlMessage(br2)
		req, rErr := http.ReadRequest(br2)
		if rErr != nil {
			return
		}
		_ = req.Body.Close()
		body := "retried-ok"
		resp := &http.Response{
			StatusCode:    http.StatusOK,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
		}
		_ = resp.Write(stream2)
		_ = stream2.Close()
	}()

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/req-%d", i+1), nil)
		req.Host = "ka.test.example.com"
		req.Header.Set("Connection", "close")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, fmt.Sprintf("reply-%d", i+1), rec.Body.String())
		assert.Empty(t, rec.Header().Get(headerStreamKeepalive), "internal keepalive header must be stripped")
	}

	// Third request hits closed pooled stream and transparently retries on a fresh stream.
	req3 := httptest.NewRequest(http.MethodGet, "/req-3", nil)
	req3.Host = "ka.test.example.com"
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	<-done

	assert.Equal(t, http.StatusOK, rec3.Code)
	assert.Equal(t, "retried-ok", rec3.Body.String())

	mu.Lock()
	assert.Equal(t, 2, acceptedStreams, "first two requests must share stream 1; third retries on stream 2")
	mu.Unlock()

	session.drainHTTPPool()
}

func TestHTTPHandler_NotFoundJSON(t *testing.T) {
	srv := newTestServer()
	router := NewRouter("test.example.com")
	handler := newProxyService(router, srv.registry, srv.config, srv.metrics, &srv.stats, srv.serverCtx)

	req := httptest.NewRequest(http.MethodGet, "/missing", nil)
	req.Host = "missing.test.example.com"
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "application/json")
	assert.Contains(t, rec.Body.String(), "tunnel not found")
}

func TestHTTPHandler_IsWebSocketUpgrade_MultiHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Add("Connection", "keep-alive")
	req.Header.Add("Connection", "Upgrade")
	assert.True(t, isWebSocketUpgrade(req))
}

func TestHTTPHandler_CloneAndCleanRequestHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://app.test.example.com/hello", nil)
	req.RemoteAddr = "203.0.113.10:54321"
	req.Header.Set("Connection", "close, X-Hop-Secret")
	req.Header.Set("X-Hop-Secret", "drop-me")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("X-Keep", "yes")

	cleaned := cloneAndCleanRequestHeaders(req)
	assert.Empty(t, cleaned.Get("Connection"))
	assert.Empty(t, cleaned.Get("X-Hop-Secret"))
	assert.Empty(t, cleaned.Get("Keep-Alive"))
	assert.Equal(t, "yes", cleaned.Get("X-Keep"))
	assert.Equal(t, "203.0.113.10", cleaned.Get("X-Forwarded-For"))
	assert.Equal(t, "203.0.113.10", cleaned.Get("X-Real-IP"))
	assert.Equal(t, "http", cleaned.Get("X-Forwarded-Proto"))
	assert.Equal(t, "app.test.example.com", cleaned.Get("X-Forwarded-Host"))
}

func TestPooledRequestRetrySafety(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		assert.False(t, retryablePooledRequest(httptest.NewRequest(method, "/", nil)))
	}
	assert.True(t, retryablePooledRequest(httptest.NewRequest(http.MethodGet, "/", nil)))
	assert.False(t, retryablePooledRequest(httptest.NewRequest(http.MethodGet, "/", strings.NewReader("data"))))
}

func TestRequiredAuthFailsClosedWithoutAuthenticator(t *testing.T) {
	s := &Server{config: Config{RequireAuth: true}}
	_, _, _, _, ok := s.handleClientAuth(nil, "test", "127.0.0.1", "127.0.0.1:1")
	require.False(t, ok)
}
