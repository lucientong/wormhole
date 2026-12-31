package client

import (
	"bufio"
	"bytes"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/stretchr/testify/require"
)

func TestVerifiedLocalHTTPS(t *testing.T) {
	const publicHost = "shop.example.test"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != publicHost || r.RequestURI != "/x%2Fy?k=1&k=2" {
			t.Error("incorrect origin request")
		}
		_, _ = io.Copy(w, r.Body)
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.LocalPort = server.Listener.Addr().(*net.TCPAddr).Port
	cfg.Protocol = "https"
	cfg.TLSInsecure = true // The control connection must not affect upstream verification.
	cfg.LocalCAFile = filepath.Join(t.TempDir(), "root.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(cfg.LocalCAFile, cert, 0600))
	good := NewClient(cfg)
	defer good.Close()
	good.inspector.SetEnabled(true)
	target := good.relay.localTarget("")
	for _, size := range []int{64, 2 << 20} {
		body := bytes.Repeat([]byte("x"), size)
		req := httptest.NewRequest(http.MethodPost, "http://"+publicHost+"/x%2Fy?k=1&k=2", bytes.NewReader(body))
		var wire bytes.Buffer
		good.roundTripAndWrite(t.Context(), req, bufio.NewWriter(&wire), target.address(), target.scheme())
		resp, err := http.ReadResponse(bufio.NewReader(&wire), req)
		require.NoError(t, err)
		got, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, body, got)
		records := good.inspector.Records(1, 0)
		require.Len(t, records, 1)
		rec := records[0]
		require.EqualValues(t, size, rec.BodySize)
		require.EqualValues(t, size, rec.Response.BodySize)
		status, err := good.replayInspectorRecord(t.Context(), rec)
		if size > int(good.inspector.MaxBodySize()) {
			require.ErrorContains(t, err, "truncated")
		} else {
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status)
			changed := target
			changed.Protocol = protocolHTTP
			_, err = replayURL(rec, changed)
			require.ErrorContains(t, err, "target changed")
		}
	}
	cfg.LocalCAFile = ""
	bad := NewClient(cfg)
	defer bad.Close()
	var out bytes.Buffer
	bad.roundTripAndWrite(t.Context(), httptest.NewRequest(http.MethodGet, "/", nil), bufio.NewWriter(&out), target.address(), target.scheme())
	require.Contains(t, out.String(), "502 Bad Gateway")
	_, err := bad.dialUpgrade(t.Context(), target)
	require.Error(t, err)
}

func TestLocalHTTPSConfiguration(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalCAFile = filepath.Join(t.TempDir(), "invalid.pem")
	require.NoError(t, os.WriteFile(cfg.LocalCAFile, []byte("not PEM"), 0600))
	c := NewClient(cfg)
	defer c.Close()
	require.ErrorContains(t, c.Start(t.Context()), "local CA")
	require.NoError(t, ValidateProtocolString("WSS"))
	require.Equal(t, proto.ProtocolHTTPS, parseProtocol("WSS"))
	c.relay.activeTunnelsByID = map[string]*ActiveTunnel{
		"secure": {Def: TunnelDef{Protocol: "wss", LocalHost: "::1", LocalPort: 9443}},
		"plain":  {Def: TunnelDef{Protocol: "ws", LocalPort: 9000}},
	}
	require.Equal(t, "[::1]:9443", c.relay.localTarget("secure").address())
	require.Equal(t, protocolHTTPS, c.relay.localTarget("secure").scheme())
	require.Equal(t, protocolHTTP, c.relay.localTarget("plain").scheme())
}

func TestWSSUpgrade(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != "demo.example.test" || r.Header.Get("X-Wormhole-Stream-Keepalive") != "" {
			t.Error("incorrect secure upgrade")
		}
		conn, bw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = io.CopyN(conn, bw.Reader, 4)
	}))
	defer origin.Close()
	cfg := DefaultConfig()
	cfg.LocalPort = origin.Listener.Addr().(*net.TCPAddr).Port
	cfg.Protocol = "wss"
	cfg.LocalCAFile = filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(cfg.LocalCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}), 0600))
	c := NewClient(cfg)
	defer c.Close()
	a, b := net.Pipe()
	defer a.Close()
	require.NoError(t, a.SetDeadline(time.Now().Add(5*time.Second)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer b.Close()
		c.forwardHTTPStream(t.Context(), b, &proto.StreamRequest{Protocol: proto.ProtocolHTTP})
	}()
	_, err := io.WriteString(a, "GET /chat HTTP/1.1\r\nHost: demo.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Wormhole-Stream-Keepalive: 1\r\n\r\nping")
	require.NoError(t, err)
	br := bufio.NewReader(a)
	reply, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer reply.Body.Close()
	require.Equal(t, http.StatusSwitchingProtocols, reply.StatusCode)
	msg := make([]byte, 4)
	_, err = io.ReadFull(br, msg)
	require.NoError(t, err)
	require.Equal(t, "ping", string(msg))
	_ = a.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("upgrade did not close")
	}
}
