package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/client"
)

func setupE2EBench(b *testing.B, handler http.Handler) (httpAddr, hostHeader string, cleanup func()) {
	b.Helper()

	local := httptest.NewServer(handler)
	localHost, localPort := mustSplitHostPortB(b, local.Listener.Addr().String())

	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		b.Fatal(err)
	}
	srvCfg := DefaultConfig()
	srvCfg.RequireAuth = true
	srvCfg.AuthTokens = []string{hex.EncodeToString(token[:])}
	srvCfg.ListenAddr = "127.0.0.1:0"
	srvCfg.HTTPAddr = "127.0.0.1:0"
	srvCfg.AdminAddr = "127.0.0.1:0"
	srvCfg.MuxConfig.KeepAliveInterval = 0
	srv := NewServer(srvCfg)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvErrCh := make(chan error, 1)
	go func() { srvErrCh <- srv.Start(srvCtx) }()
	<-srv.listenersReady

	tunnelAddr := srv.tunnelListener.Addr().String()
	httpAddr = srv.httpListener.Addr().String()

	clientCfg := client.DefaultConfig()
	clientCfg.Token = srvCfg.AuthTokens[0]
	clientCfg.ServerAddr = tunnelAddr
	clientCfg.LocalHost = localHost
	clientCfg.LocalPort = localPort
	clientCfg.Subdomain = "bench"
	clientCfg.P2PEnabled = false
	clientCfg.MuxConfig.KeepAliveInterval = 0
	clientCfg.ReconnectInterval = 50 * time.Millisecond
	c := client.NewClient(clientCfg)

	clientErrCh := make(chan error, 1)
	go func() { clientErrCh <- c.Start(context.Background()) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.registry.router.LookupSubdomain("bench") != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if srv.registry.router.LookupSubdomain("bench") == nil {
		b.Fatal("client tunnel did not register in time")
	}

	cleanup = func() {
		_ = c.Close()
		<-clientErrCh
		srvCancel()
		<-srvErrCh
		local.Close()
	}
	return httpAddr, "bench." + srvCfg.Domain, cleanup
}

func mustSplitHostPortB(b *testing.B, addr string) (string, int) {
	b.Helper()
	var host string
	var port int
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			host = addr[:i]
			for j := i + 1; j < len(addr); j++ {
				port = port*10 + int(addr[j]-'0')
			}
			break
		}
	}
	return host, port
}

func BenchmarkE2E_HTTP_SmallRequest(b *testing.B) {
	payload := []byte("ok")
	httpAddr, hostHeader, cleanup := setupE2EBench(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(payload)
	}))
	defer cleanup()

	tr := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	url := "http://" + httpAddr + "/ping"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Host = hostHeader
		resp, err := httpClient.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil || !bytes.Equal(body, payload) || resp.StatusCode != http.StatusOK {
			b.Fatalf("status=%d", resp.StatusCode)
		}
	}
	b.StopTimer()
}

func BenchmarkE2E_HTTP_SmallRequest_Parallel(b *testing.B) {
	payload := []byte("ok")
	httpAddr, hostHeader, cleanup := setupE2EBench(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(payload)
	}))
	defer cleanup()

	tr := &http.Transport{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 256,
	}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	url := "http://" + httpAddr + "/ping"

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req, _ := http.NewRequest(http.MethodGet, url, nil)
			req.Host = hostHeader
			resp, err := httpClient.Do(req)
			if err != nil {
				b.Error(err)
				return
			}
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil || !bytes.Equal(body, payload) || resp.StatusCode != http.StatusOK {
				b.Errorf("status=%d", resp.StatusCode)
				return
			}
		}
	})
	b.StopTimer()
}

func BenchmarkE2E_HTTP_1MBDownload(b *testing.B) {
	payload := bytes.Repeat([]byte("A"), 1<<20) // 1 MiB
	httpAddr, hostHeader, cleanup := setupE2EBench(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	}))
	defer cleanup()

	tr := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 32,
	}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	url := "http://" + httpAddr + "/blob"

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Host = hostHeader
		resp, err := httpClient.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			b.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || n != int64(len(payload)) {
			b.Fatalf("TRUNCATED RESPONSE: got %d bytes, want %d bytes", n, len(payload))
		}
	}
	b.StopTimer()
}

func BenchmarkRouter_RouteSubdomain(b *testing.B) {
	r := NewRouter("tunnel.example.com")
	r.RegisterSubdomain("myapp", &ClientSession{ID: "c1"})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if c := r.Route("myapp.tunnel.example.com:8080", "/api/v1/users"); c == nil {
			b.Fatal("expected match")
		}
	}
}
