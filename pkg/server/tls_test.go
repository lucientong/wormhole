package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewTLSManager(t *testing.T) {
	config := DefaultConfig()
	m := NewTLSManager(config)

	assert.NotNil(t, m)
	assert.Equal(t, config, m.config)
	assert.Nil(t, m.manager)
}

func TestTLSManager_TLSConfig_Disabled(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = false
	m := NewTLSManager(config)

	tlsConfig, err := m.TLSConfig()
	assert.NoError(t, err)
	assert.Nil(t, tlsConfig)
}

func TestTLSManager_TLSConfig_AutoTLS_InvalidDomain(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = true
	config.AutoTLS = true
	config.Domain = defaultDomain // Invalid for Let's Encrypt.

	m := NewTLSManager(config)

	_, err := m.TLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "valid domain")
}

func TestTLSManager_TLSConfig_AutoTLS_EmptyDomain(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = true
	config.AutoTLS = true
	config.Domain = ""

	m := NewTLSManager(config)

	_, err := m.TLSConfig()
	assert.Error(t, err)
}

func TestTLSManager_TLSConfig_Manual_MissingCert(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = true
	config.AutoTLS = false
	config.TLSCertFile = ""
	config.TLSKeyFile = "/path/to/key.pem"

	m := NewTLSManager(config)

	_, err := m.TLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "cert/key files not provided")
}

func TestTLSManager_TLSConfig_Manual_MissingKey(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = true
	config.AutoTLS = false
	config.TLSCertFile = "/path/to/cert.pem"
	config.TLSKeyFile = ""

	m := NewTLSManager(config)

	_, err := m.TLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "cert/key files not provided")
}

func TestTLSManager_TLSConfig_Manual_InvalidFiles(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = true
	config.AutoTLS = false
	config.TLSCertFile = "/nonexistent/cert.pem"
	config.TLSKeyFile = "/nonexistent/key.pem"

	m := NewTLSManager(config)

	_, err := m.TLSConfig()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "load TLS cert")
}

func TestTLSManager_TLSConfig_Manual_ValidFiles(t *testing.T) {
	// Create temporary certificate files using Go's crypto packages.
	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "cert.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")

	// Generate a self-signed certificate for testing.
	generateTestCert(t, certFile, keyFile)

	config := DefaultConfig()
	config.TLSEnabled = true
	config.AutoTLS = false
	config.TLSCertFile = certFile
	config.TLSKeyFile = keyFile

	m := NewTLSManager(config)

	tlsConfig, err := m.TLSConfig()
	require.NoError(t, err)
	require.NotNil(t, tlsConfig)

	assert.Equal(t, uint16(tls.VersionTLS12), tlsConfig.MinVersion)
	assert.Equal(t, []string{"h2", "http/1.1"}, tlsConfig.NextProtos)
	assert.Len(t, tlsConfig.Certificates, 1)
}

// generateTestCert generates a self-signed certificate for testing.
func generateTestCert(t *testing.T, certFile, keyFile string) {
	t.Helper()

	// Generate RSA key pair.
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Certificate template.
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "example.com"},
	}

	// Create self-signed certificate.
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	// Write certificate.
	certOut, err := os.Create(certFile)
	require.NoError(t, err)
	err = pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	require.NoError(t, err)
	certOut.Close()

	// Write private key.
	keyOut, err := os.Create(keyFile)
	require.NoError(t, err)
	err = pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	require.NoError(t, err)
	keyOut.Close()
}

func TestTLSManager_HTTPChallengeHandler_NoAutoTLS(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = false

	m := NewTLSManager(config)

	handler := m.HTTPChallengeHandler()
	assert.NotNil(t, handler)

	// Should redirect to HTTPS.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/test", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusMovedPermanently, rec.Code)
	assert.Contains(t, rec.Header().Get("Location"), "https://")
}

func TestRedirectToHTTPS(t *testing.T) {
	tests := []struct {
		url         string
		expectedLoc string
	}{
		{"http://example.com/", "https://example.com/"},
		{"http://example.com/path", "https://example.com/path"},
		{"http://example.com/path?query=1", "https://example.com/path?query=1"},
		{"http://sub.example.com:80/test", "https://sub.example.com:80/test"},
	}

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.url, nil)
			rec := httptest.NewRecorder()

			redirectToHTTPS(rec, req)

			assert.Equal(t, http.StatusMovedPermanently, rec.Code)
			assert.Equal(t, tt.expectedLoc, rec.Header().Get("Location"))
		})
	}
}

func TestTLSManager_CertCacheDir(t *testing.T) {
	config := DefaultConfig()
	m := NewTLSManager(config)

	cacheDir := m.certCacheDir()
	assert.NotEmpty(t, cacheDir)

	// Should contain "wormhole" and "certs".
	assert.Contains(t, cacheDir, "wormhole")
	assert.Contains(t, cacheDir, "certs")
}

// TestTLSManager_TunnelTLSConfig_Disabled verifies that TunnelTLSConfig is
// gated on TunnelTLSEnabled independently of TLSEnabled.
func TestTLSManager_TunnelTLSConfig_Disabled(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = true // HTTP TLS on, tunnel TLS off.
	config.TunnelTLSEnabled = false
	m := NewTLSManager(config)

	tlsConfig, err := m.TunnelTLSConfig()
	assert.NoError(t, err)
	assert.Nil(t, tlsConfig)
}

// TestTLSManager_TunnelTLSConfig_ManualFiles verifies that TunnelTLSConfig
// can be satisfied even when the HTTP-facing TLSEnabled is false — i.e. the
// two listeners' TLS settings are fully decoupled.
func TestTLSManager_TunnelTLSConfig_ManualFiles(t *testing.T) {
	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "cert.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")
	generateTestCert(t, certFile, keyFile)

	config := DefaultConfig()
	config.TLSEnabled = false
	config.TunnelTLSEnabled = true
	config.AutoTLS = false
	config.TLSCertFile = certFile
	config.TLSKeyFile = keyFile
	m := NewTLSManager(config)

	tlsConfig, err := m.TunnelTLSConfig()
	require.NoError(t, err)
	require.NotNil(t, tlsConfig)
	assert.Len(t, tlsConfig.Certificates, 1)
}

func TestTLSManager_WrapTunnelListenerStrict_PropagatesError(t *testing.T) {
	config := DefaultConfig()
	config.TunnelTLSEnabled = true
	config.AutoTLS = false
	config.TLSCertFile = "/nonexistent/cert.pem"
	config.TLSKeyFile = "/nonexistent/key.pem"
	m := NewTLSManager(config)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	wrapped, err := m.WrapTunnelListenerStrict(ln)
	assert.Error(t, err)
	assert.Equal(t, ln, wrapped)
}

// TestTLSManager_WrapTunnelListenerStrict_NoTLS verifies the passthrough
// case returns the original listener with no error.
func TestTLSManager_WrapTunnelListenerStrict_NoTLS(t *testing.T) {
	config := DefaultConfig()
	config.TunnelTLSEnabled = false
	m := NewTLSManager(config)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	wrapped, err := m.WrapTunnelListenerStrict(ln)
	assert.NoError(t, err)
	assert.Equal(t, ln, wrapped)
}

func TestTLSManager_WrapListener_NoTLS(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = false

	m := NewTLSManager(config)

	// Create a real TCP listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	wrapped := m.WrapListener(ln)

	// Should return the same listener (no TLS wrapping).
	assert.Equal(t, ln, wrapped)
}

func TestTLSManager_AutoTLS_HostPolicy(t *testing.T) {
	config := DefaultConfig()
	config.TLSEnabled = true
	config.AutoTLS = true
	config.Domain = "tunnel.example.com"

	m := NewTLSManager(config)
	// Point cache dir under temp dir via HOME override so test leaves no artifacts.
	t.Setenv("HOME", t.TempDir())

	tlsCfg, err := m.TLSConfig()
	require.NoError(t, err)
	require.NotNil(t, tlsCfg)
	require.NotNil(t, m.manager)
	require.NotNil(t, m.manager.HostPolicy)

	assert.NoError(t, m.manager.HostPolicy(t.Context(), "tunnel.example.com"))
	assert.NoError(t, m.manager.HostPolicy(t.Context(), "TUNNEL.EXAMPLE.COM"))
	assert.NoError(t, m.manager.HostPolicy(t.Context(), "myapp.tunnel.example.com"))
	assert.Error(t, m.manager.HostPolicy(t.Context(), "a.b.tunnel.example.com"))
	assert.Error(t, m.manager.HostPolicy(t.Context(), ".tunnel.example.com"))
	assert.Error(t, m.manager.HostPolicy(t.Context(), "-bad.tunnel.example.com"))
	assert.Error(t, m.manager.HostPolicy(t.Context(), "evil.com"))
	assert.Error(t, m.manager.HostPolicy(t.Context(), "tunnel.example.com.evil.com"))
}

func TestTLSManager_WrapListenerStrict(t *testing.T) {
	cfg := DefaultConfig()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	plain, err := NewTLSManager(cfg).WrapListenerStrict(ln)
	require.NoError(t, err)
	require.Same(t, ln, plain)
	cfg.TLSEnabled = true
	failed, err := NewTLSManager(cfg).WrapListenerStrict(ln)
	require.Error(t, err)
	require.Same(t, ln, failed)
	cfg.TLSCertFile, cfg.TLSKeyFile = testTLSPair(t)
	secure, err := NewTLSManager(cfg).WrapListenerStrict(ln)
	require.NoError(t, err)
	require.NotSame(t, ln, secure)
	cfg.TLSKeyFile = ""
	closed := NewTLSManager(cfg).WrapListener(ln)
	require.Same(t, ln, closed)
	require.ErrorIs(t, ln.Close(), net.ErrClosed)
}

func testTLSPair(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	generateTestCert(t, cert, key)
	return cert, key
}

func testTLSConfig(t *testing.T) Config {
	t.Helper()
	cfg := DefaultConfig()
	// Reserve distinct loopback ports until all three addresses are known.
	held := make([]net.Listener, 0, 3)
	for _, dest := range []*string{&cfg.ListenAddr, &cfg.HTTPAddr, &cfg.AdminAddr} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		held = append(held, ln)
		*dest = ln.Addr().String()
	}
	for _, ln := range held {
		require.NoError(t, ln.Close())
	}
	return cfg
}

func requireTLSStartupFailure(t *testing.T, cfg Config, challengeAddr, want string) {
	t.Helper()
	s := NewServer(cfg)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	err := s.start(ctx, challengeAddr)
	require.ErrorContains(t, err, want)
	if want != "listen admin" && want != "listen http" && want != "listen ACME" {
		require.ErrorIs(t, err, ErrTLSConfig)
	}
	select {
	case <-s.listenersReady:
		t.Fatal("published readiness on startup failure")
	default:
	}
	require.True(t, s.isClosed())
	require.ErrorIs(t, s.serverCtx().Err(), context.Canceled)
	require.NoError(t, s.Shutdown())
	for _, addr := range []string{cfg.ListenAddr, cfg.HTTPAddr, cfg.AdminAddr} {
		ln, err := net.Listen("tcp", addr)
		require.NoError(t, err, "rebind %s", addr)
		require.NoError(t, ln.Close())
	}
}

func TestServer_TLSStartupFailsClosed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cert, key := testTLSPair(t)
	_, otherKey := testTLSPair(t)
	broken := filepath.Join(t.TempDir(), "broken.pem")
	require.NoError(t, os.WriteFile(broken, []byte("bad PEM"), 0600))
	for _, tc := range []struct{ name, cert, key, domain, want string }{
		{"missing-cert", "", key, "", "not provided"},
		{"missing-key", cert, "", "", "not provided"},
		{"not-found", cert + ".absent", key, "", "load TLS cert"},
		{"bad-cert", broken, key, "", "load TLS cert"},
		{"bad-key", cert, broken, "", "load TLS cert"},
		{"mismatched", cert, otherKey, "", "load TLS cert"},
		{"local-auto", "", "", "localhost", "valid domain"},
		{"invalid-auto", "", "", "invalid..test", "valid domain"},
		{"ip-auto", "", "", "127.0.0.1", "valid domain"},
	} {
		for _, mode := range []string{"http", "tunnel", "tunnel-auth", "both"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				cfg := testTLSConfig(t)
				cfg.TLSEnabled = mode == "http" || mode == "both"
				cfg.TunnelTLSEnabled = mode != "http"
				cfg.RequireAuth = mode == "tunnel-auth"
				cfg.AuthTokens = []string{"synthetic"}
				cfg.TLSCertFile, cfg.TLSKeyFile = tc.cert, tc.key
				cfg.AutoTLS, cfg.Domain = tc.domain != "", tc.domain
				requireTLSStartupFailure(t, cfg, "127.0.0.1:0", tc.want)
			})
		}
	}
}

func TestServer_TLSRollbackOnBindError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, step := range []string{"http", "admin", "ACME"} {
		t.Run(step, func(t *testing.T) {
			cfg := testTLSConfig(t)
			cfg.TLSEnabled, cfg.TunnelTLSEnabled, cfg.AutoTLS = true, true, true
			cfg.Domain = "tunnel.example.test"
			// Deliberately collide with an earlier bind. Never contact ACME or bind port 80.
			switch step {
			case "http":
				cfg.HTTPAddr = cfg.ListenAddr
			case "admin":
				cfg.AdminAddr = cfg.HTTPAddr
			}
			requireTLSStartupFailure(t, cfg, cfg.AdminAddr, "listen "+step)
		})
	}
}

func TestServer_TLSListeners(t *testing.T) {
	cert, key := testTLSPair(t)
	pemBytes, err := os.ReadFile(cert)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(pemBytes))
	client := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	for _, mode := range []string{"http", "tunnel", "both", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			cfg := testTLSConfig(t)
			cfg.TLSCertFile, cfg.TLSKeyFile = cert, key
			cfg.TLSEnabled = mode == "http" || mode == "both"
			cfg.TunnelTLSEnabled = mode == "tunnel" || mode == "both"
			s := NewServer(cfg)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- s.Start(ctx) }()
			select {
			case <-s.listenersReady:
			case err := <-done:
				cancel()
				t.Fatalf("early exit: %v", err)
			case <-time.After(5 * time.Second):
				cancel()
				t.Fatal("startup timeout")
			}
			defer func() {
				cancel()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("shutdown timeout")
				}
			}()
			if cfg.TunnelTLSEnabled {
				assertTLSPlaintextRejected(t, cfg.ListenAddr, false)
				require.Zero(t, atomic.LoadUint64(&s.stats.TotalClients))
				conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", cfg.ListenAddr, client)
				require.NoError(t, err)
				require.True(t, conn.ConnectionState().HandshakeComplete)
				_ = conn.Close()
			}
			if cfg.TLSEnabled {
				assertTLSPlaintextRejected(t, cfg.HTTPAddr, true)
			}
			transport := &http.Transport{TLSClientConfig: client}
			defer transport.CloseIdleConnections()
			scheme := "http"
			if cfg.TLSEnabled {
				scheme = "https"
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+cfg.HTTPAddr+"/", nil)
			require.NoError(t, err)
			resp, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, cfg.TLSEnabled, resp.TLS != nil)
		})
	}
}

func assertTLSPlaintextRejected(t *testing.T, addr string, isHTTP bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	data, err := io.ReadAll(io.LimitReader(c, 1024))
	require.False(t, errors.Is(err, os.ErrDeadlineExceeded))
	if isHTTP {
		require.True(t, strings.HasPrefix(string(data), "HTTP/1.0 400") && strings.Contains(string(data), "HTTPS server"), string(data))
	} else {
		require.Empty(t, data)
	}
}
