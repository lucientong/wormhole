package client

import (
	"bufio"
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/stretchr/testify/require"
)

func TestInspectorReuseBoundary(t *testing.T) {
	const marker = "X-Wormhole-Stream-Keepalive"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(marker) != "" {
			t.Error("internal header reached backend")
		}
		w.Header().Set("X-Business", "kept")
		w.Header().Set(marker, "backend")
		_, _ = w.Write([]byte("hello"))
	}))
	defer backend.Close()
	cfg := DefaultConfig()
	cfg.P2PEnabled = false
	c := NewClient(cfg)
	defer c.Close()
	c.inspector.SetEnabled(true)
	c.relay.serverCapabilities = []string{proto.HTTPStreamReuse}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/path", nil)
	req.Header.Set(marker, "injected")
	var wire bytes.Buffer
	require.True(t, c.roundTripAndWrite(t.Context(), req, bufio.NewWriter(&wire), backend.Listener.Addr().String(), protocolHTTP))
	require.Contains(t, wire.String(), marker+": 1")
	records := c.inspector.Records(1, 0)
	require.Len(t, records, 1)
	require.NotContains(t, records[0].Headers, marker)
	require.NotContains(t, records[0].Response.Headers, marker)
	require.Equal(t, "kept", records[0].Response.Headers["X-Business"])
}
