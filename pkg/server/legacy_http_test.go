package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/tunnel"
	"github.com/stretchr/testify/require"
)

type legacyRecorder struct{ *httptest.ResponseRecorder }

func (legacyRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	panic("legacy upgrade was hijacked")
}

func TestLegacyHTTPRejectBeforeDispatch(t *testing.T) {
	s := newTestServer()
	router := NewRouter("example.test")
	h := newProxyService(router, s.registry, s.config, s.metrics, &s.stats, s.serverCtx)
	// A nil mux makes any accidental attempt to contact the old client fail.
	session := &ClientSession{ID: "one", Subdomain: "test", Tunnels: []*TunnelInfo{{ID: "legacy"}}}
	require.NoError(t, router.RegisterSubdomain("test", session))
	for _, size := range []int64{-1, legacyBodyLimit + 1, 2 << 20, 0} {
		req := httptest.NewRequest(http.MethodPost, "http://test.example.test/", strings.NewReader("x"))
		req.ContentLength = size
		if size == 0 {
			req.Method = http.MethodGet
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Body = http.NoBody
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(legacyRecorder{rr}, req)
		require.Equal(t, http.StatusBadGateway, rr.Code)
		require.Contains(t, rr.Body.String(), "upgrade the tunnel client")
	}
	require.False(t, legacyUnsafeSize(legacyBodyLimit))
	session.Tunnels = append(session.Tunnels, &TunnelInfo{ID: "modern", streamingHTTP: true})
	require.False(t, session.supportsStreaming("legacy"))
	require.True(t, session.supportsStreaming("modern"))
	require.False(t, session.httpReuse)
}

func TestLegacyHTTPResponseIntegrity(t *testing.T) {
	for _, tc := range []struct {
		name, raw     string
		modern, abort bool
	}{
		{"legacy fixed", "Content-Length: 262145\r\n\r\n", false, false},
		{"legacy chunked", "Transfer-Encoding: chunked\r\n\r\n", false, false},
		{"short fixed", "Content-Length: 9\r\n\r\nx", true, true},
		{"short chunked", "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer()
			router := NewRouter("example.test")
			h := newProxyService(router, srv.registry, srv.config, srv.metrics, &srv.stats, srv.serverCtx)
			a, b := net.Pipe()
			cfg := tunnel.DefaultMuxConfig()
			sm, err := tunnel.Server(a, cfg)
			require.NoError(t, err)
			defer sm.Close()
			cm, err := tunnel.Client(b, cfg)
			require.NoError(t, err)
			defer cm.Close()
			client := &ClientSession{ID: "one", Subdomain: "test", Mux: sm, Tunnels: []*TunnelInfo{{ID: "app", streamingHTTP: tc.modern}}}
			require.NoError(t, router.RegisterSubdomain("test", client))
			done := make(chan error, 1)
			go func() {
				stream, e := cm.AcceptStream()
				if e != nil {
					done <- e
					return
				}
				defer stream.Close()
				br := bufio.NewReader(stream)
				if _, e = proto.ReadControlMessage(br); e != nil {
					done <- e
					return
				}
				req, e := http.ReadRequest(br)
				if e != nil {
					done <- e
					return
				}
				_ = req.Body.Close()
				_, e = io.WriteString(stream, "HTTP/1.1 200 OK\r\nX-Upstream: hidden\r\n"+tc.raw)
				done <- e
			}()
			req := httptest.NewRequest(http.MethodGet, "http://test.example.test/", nil)
			rr := httptest.NewRecorder()
			if tc.abort {
				require.PanicsWithValue(t, http.ErrAbortHandler, func() { h.ServeHTTP(rr, req) })
			} else {
				h.ServeHTTP(rr, req)
				require.Equal(t, http.StatusBadGateway, rr.Code)
				require.Empty(t, rr.Header().Get("X-Upstream"))
			}
			select {
			case err = <-done:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("stream timeout")
			}
		})
	}
}
