package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForwardingBoundary(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ClusterSecret = "local-test"
	ps := &proxyService{cfg: cfg}
	for _, tc := range []struct {
		secret      string
		trusted, ok bool
	}{
		{"", false, true}, {"wrong", false, false}, {cfg.ClusterSecret, true, true},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://edge.test/a", nil)
		r.RemoteAddr = "192.0.2.2:3000"
		if tc.secret != "" {
			r.Header.Set(clusterSecretHeader, tc.secret)
		}
		for k, v := range map[string]string{"X-Real-IP": "192.0.2.1", "X-Forwarded-For": "192.0.2.1", "X-Forwarded-Proto": "http", "X-Forwarded-Host": "origin.test", "Forwarded": "for=unverified", headerStreamKeepalive: "1", "X-Business": "ok"} {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		require.Equal(t, tc.ok, ps.verifyClusterSecret(w, r))
		if !tc.ok {
			require.Equal(t, http.StatusForbidden, w.Code)
			continue
		}
		out := cloneAndCleanRequestHeaders(r)
		assert.Empty(t, out.Get(clusterSecretHeader))
		assert.Empty(t, out.Get(headerStreamKeepalive))
		assert.Equal(t, "ok", out.Get("X-Business"))
		if tc.trusted {
			assert.Equal(t, "192.0.2.1, 192.0.2.2", out.Get("X-Forwarded-For"))
			assert.Equal(t, "192.0.2.1", out.Get("X-Real-IP"))
			assert.Equal(t, "http", out.Get("X-Forwarded-Proto"))
			assert.Equal(t, "origin.test", out.Get("X-Forwarded-Host"))
		} else {
			assert.Empty(t, out.Get("Forwarded"))
			assert.Equal(t, "192.0.2.2", out.Get("X-Forwarded-For"))
			assert.Equal(t, "192.0.2.2", out.Get("X-Real-IP"))
			assert.Equal(t, "https", out.Get("X-Forwarded-Proto"))
			assert.Equal(t, "edge.test", out.Get("X-Forwarded-Host"))
		}
	}
}

func TestRemovedTunnelPool(t *testing.T) {
	l, r := net.Pipe()
	defer r.Close()
	mux, err := tunnel.Server(l, tunnel.DefaultMuxConfig())
	require.NoError(t, err)
	defer mux.Close()
	c := &ClientSession{Tunnels: []*TunnelInfo{{ID: "a", CreatedAt: time.Now()}, {ID: "b", CreatedAt: time.Now()}}}
	defer c.drainHTTPPool()
	open := func() *pooledHTTPStream {
		st, e := mux.OpenStream()
		require.NoError(t, e)
		return &pooledHTTPStream{stream: st, idleSince: time.Now()}
	}
	a, b, late := open(), open(), open()
	defer late.stream.Close()
	require.True(t, c.putHTTPStream("a", a))
	require.True(t, c.putHTTPStream("b", b))
	srv := NewServer(DefaultConfig())
	srv.stats.ActiveTunnels = 2
	srv.releaseTunnelResources(c, removeTunnelFromClient(c, "a"))
	assert.True(t, a.stream.IsClosed())
	assert.False(t, c.putHTTPStream("a", late))
	assert.Same(t, b, c.popHTTPStream("b"))
	closePooledHTTPStream(b)
}

func TestForwardingBoundaryBetweenNodes(t *testing.T) {
	s := newClusterTestServer("node-b", "", nil)
	s.config.ClusterSecret = "synthetic-peer"
	got := make(chan http.Header, 1)
	backend := newCapturingTunnelBackend(t, "session-test", "myapp", "ok", got)
	require.NoError(t, s.registry.router.RegisterSubdomain("myapp", backend.session))
	next := httptest.NewServer(newProxyService(s.registry.router, s.registry, s.config, s.metrics, &s.stats, s.serverCtx))
	defer next.Close()
	edge := newProxyService(nil, nil, s.config, nil, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "https://myapp.test.example.com/path", nil)
	req.RemoteAddr = "192.0.2.1:443"
	req.Header.Set("X-Forwarded-For", "untrusted")
	req.Header.Set("X-Real-IP", "untrusted")
	req.Header.Set("X-Forwarded-Host", "untrusted")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("Connection", clusterSecretHeader+", X-Real-IP")
	rec := httptest.NewRecorder()
	edge.proxyToNode(next.Listener.Addr().String(), rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	select {
	case h := <-got:
		require.Equal(t, "192.0.2.1, 127.0.0.1", h.Get("X-Forwarded-For"))
		require.Equal(t, "192.0.2.1", h.Get("X-Real-IP"))
		require.Equal(t, req.Host, h.Get("X-Forwarded-Host"))
		require.Equal(t, "https", h.Get("X-Forwarded-Proto"))
		require.Empty(t, h.Get(clusterSecretHeader))
	case <-time.After(time.Second):
		t.Fatal("missing request at backend")
	}
}

func TestRejectedTokenDeliveredBeforeShutdown(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RequireAuth = true
	cfg.AuthTokens = []string{"synthetic-allowed"}
	s := NewServer(cfg)
	defer s.Shutdown()
	l, r := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); s.handleClient(r) }()
	m, err := tunnel.Client(l, cfg.MuxConfig)
	require.NoError(t, err)
	defer m.Close()
	st, err := m.OpenStream()
	require.NoError(t, err)
	defer st.Close()
	require.NoError(t, st.SetDeadline(time.Now().Add(time.Second)))
	msg, err := proto.NewAuthRequest("synthetic-invalid", "0.8.1", "").Encode()
	require.NoError(t, err)
	_, err = st.Write(msg)
	require.NoError(t, err)
	buf := make([]byte, 4096)
	n, err := st.Read(buf)
	require.NoError(t, err)
	result, err := proto.DecodeControlMessage(buf[:n])
	require.NoError(t, err)
	require.NotNil(t, result.AuthResponse)
	require.False(t, result.AuthResponse.Success)
	require.Equal(t, "authentication failed", result.AuthResponse.Error)
	require.Empty(t, s.registry.Snapshot())
	// Deliberately don't close the client. The server must stop on its own.
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("authentication drain blocked")
	}
}

func TestProxyToNodeRewrite(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ClusterSecret = "synthetic-peer"
	edge := newProxyService(nil, nil, cfg, nil, nil, nil)
	defer edge.proxyTransport.CloseIdleConnections()
	const host = "app.example.test:8443"
	const uri = "/a%2Fb/%25?q=one&q=two&tag=a%2Bb"
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, host, r.Host)
		assert.Equal(t, uri, r.RequestURI)
		assert.Equal(t, []string{cfg.ClusterSecret}, r.Header.Values(clusterSecretHeader))
		assert.Equal(t, "192.0.2.10", r.Header.Get("X-Real-IP"))
		assert.Equal(t, "192.0.2.10", r.Header.Get("X-Forwarded-For"))
		assert.Equal(t, host, r.Header.Get("X-Forwarded-Host"))
		assert.Equal(t, "https", r.Header.Get("X-Forwarded-Proto"))
		for _, name := range []string{"Forwarded", headerStreamKeepalive, "X-Hop", "Connection"} {
			assert.Empty(t, r.Header.Values(name), name)
		}
		assert.Equal(t, "keep", r.Header.Get("X-Business"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer peer.Close()
	addr := peer.Listener.Addr().String()
	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+uri, nil)
		req.RemoteAddr = "192.0.2.10:1234"
		for _, name := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", clusterSecretHeader, headerStreamKeepalive, "X-Hop"} {
			req.Header.Set(name, "forged")
		}
		req.Header.Set("X-Business", "keep")
		req.Header.Set("Connection", "X-Hop, X-Real-IP, "+clusterSecretHeader)
		rec := httptest.NewRecorder()
		edge.ServeHTTP(rec, req)
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.Empty(t, req.Header.Values(clusterSecretHeader))

		// Exercise the outbound clone independently of ingress authentication.
		req.Header.Set(clusterSecretHeader, "forged")
		rec = httptest.NewRecorder()
		edge.proxyToNode(addr, rec, req)
		require.Equal(t, http.StatusNoContent, rec.Code)
		assert.Equal(t, "forged", req.Header.Get(clusterSecretHeader))
	}
}

func TestProxyToNodeBadGateway(t *testing.T) {
	edge := newProxyService(nil, nil, DefaultConfig(), nil, nil, nil)
	defer edge.proxyTransport.CloseIdleConnections()
	peer := httptest.NewServer(http.NotFoundHandler())
	addr := peer.Listener.Addr().String()
	peer.Close()
	for _, target := range []string{"http://" + addr, addr} {
		rec := httptest.NewRecorder()
		edge.proxyToNode(target, rec, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, http.StatusBadGateway, rec.Code)
	}
}
