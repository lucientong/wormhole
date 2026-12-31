package server

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/stretchr/testify/require"
)

func TestVisitorGate(t *testing.T) {
	s := newTestServer()
	s.config.Domain = "example.test"
	router := NewRouter("example.test")
	h := newProxyService(router, s.registry, s.config, s.metrics, &s.stats, s.serverCtx)
	sum := sha256.Sum256([]byte("synthetic"))
	c := &ClientSession{Tunnels: []*TunnelInfo{{ID: "a", Subdomain: "private", visitorDigest: sum[:]}, {ID: "b", Subdomain: "public"}}}
	require.NoError(t, router.RegisterSubdomain("private", c))
	for _, values := range [][]string{nil, {"bad"}, {"synthetic", "bad"}} {
		for _, ws := range []bool{true, false} {
			r := httptest.NewRequest(http.MethodGet, "http://private.example.test/", nil)
			if ws {
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
			}
			r.Header[visitorHeader] = values
			rr := httptest.NewRecorder()
			h.ServeHTTP(legacyRecorder{rr}, r)
			require.Equal(t, http.StatusUnauthorized, rr.Code)
			require.Empty(t, r.Header.Values(visitorHeader))
		}
	}
	require.True(t, authorizeVisitor(httptest.NewRecorder(), c, "a", []string{"synthetic"}))
	require.True(t, authorizeVisitor(httptest.NewRecorder(), c, "b", nil))
	require.False(t, authorizeVisitor(httptest.NewRecorder(), c, "unknown", nil))
}

func TestVisitorRegistration(t *testing.T) {
	cfg := Config{ListenAddr: "127.0.0.1:7000", HTTPAddr: "127.0.0.1:8080"}
	msg := proto.NewRegisterRequest(1234, proto.ProtocolHTTP, "app", "", "")
	msg.Type = proto.MessageTypeVisitorRegister
	require.False(t, validVisitorRegistration(cfg, msg.Type, msg.RegisterRequest))
	msg.RegisterRequest.VisitorDigest = make([]byte, sha256.Size)
	data, err := msg.Encode()
	require.NoError(t, err)
	got, err := proto.DecodeControlMessage(data)
	require.NoError(t, err)
	require.Equal(t, msg.Type, got.Type)
	require.True(t, validVisitorRegistration(cfg, got.Type, got.RegisterRequest))
	require.False(t, validVisitorRegistration(cfg, proto.MessageTypeRegisterRequest, got.RegisterRequest))
	cfg.HTTPAddr = "0.0.0.0:80"
	require.False(t, validVisitorRegistration(cfg, got.Type, got.RegisterRequest))
	cfg.TLSEnabled = true
	got.RegisterRequest.Protocol = proto.ProtocolTCP
	require.False(t, validVisitorRegistration(cfg, got.Type, got.RegisterRequest))
}

func TestVisitorRouteAfterDelete(t *testing.T) {
	s := newTestServer()
	s.config.Domain = "example.test"
	router := NewRouter(s.config.Domain)
	h := newProxyService(router, s.registry, s.config, s.metrics, &s.stats, s.serverCtx)
	session := &ClientSession{strictRoutes: true, Subdomain: "closed", Tunnels: []*TunnelInfo{{ID: "still-open", Subdomain: "other"}}}
	require.NoError(t, router.RegisterSubdomain("closed", session))
	require.Equal(t, "still-open", h.resolveTunnelID(session, "other.example.test", "/"))
	rr := httptest.NewRecorder()
	h.ServeHTTP(legacyRecorder{rr}, httptest.NewRequest(http.MethodGet, "http://closed.example.test/", nil))
	require.Equal(t, http.StatusNotFound, rr.Code)
}
