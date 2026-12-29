package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ─── Test helpers ─────────────────────────────────────────────────────────────

func testGenRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

// testBuildJWT creates a signed RS256 JWT using the provided key.
func testBuildJWT(t *testing.T, key *rsa.PrivateKey, issuer, audience, subject string, extra map[string]interface{}, exp int64) string {
	t.Helper()

	hdr := map[string]string{"alg": jwtAlgRS256, "kid": "key-1", "typ": "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)

	payload := map[string]interface{}{
		"iss": issuer,
		"aud": audience,
		"sub": subject,
		"iat": time.Now().Unix(),
		"exp": exp,
	}
	for k, v := range extra {
		payload[k] = v
	}
	payloadJSON, _ := json.Marshal(payload)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	sigInput := hdrB64 + "." + payloadB64
	h := sha256.Sum256([]byte(sigInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	require.NoError(t, err)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return sigInput + "." + sigB64
}

// testFakeOIDCServer starts a minimal OIDC server for the given RSA key.
func testFakeOIDCServer(t *testing.T, key *rsa.PrivateKey) *httptest.Server {
	t.Helper()

	var srv *httptest.Server
	mux := http.NewServeMux()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   srv.URL,
			"jwks_uri": srv.URL + "/.well-known/jwks.json",
		})
	})

	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		pub := &key.PublicKey
		nB64 := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{
				{"kty": jwkKeyTypeRSA, "kid": "key-1", "alg": jwtAlgRS256, "use": "sig", "n": nB64, "e": eB64},
			},
		})
	})

	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// ─── Tests ────────────────────────────────────────────────────────────────────

func TestOIDCValidator_ValidToken(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{
		Issuer:   srv.URL,
		ClientID: "my-client",
	})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "user@example.com", map[string]interface{}{
		claimEmail: "user@example.com",
	}, time.Now().Add(1*time.Hour).Unix())

	claims, err := v.ValidateToken(jwt)
	require.NoError(t, err)
	assert.Equal(t, "user@example.com", claims.TeamName)
	assert.Equal(t, RoleMember, claims.Role)
}

func TestOIDCValidator_GetKey_RefreshSingleflight(t *testing.T) {
	key := testGenRSAKey(t)
	var jwksRequests atomic.Int32

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   srv.URL,
			"jwks_uri": srv.URL + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		jwksRequests.Add(1)
		time.Sleep(50 * time.Millisecond)
		pub := &key.PublicKey
		nB64 := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{
				{"kty": jwkKeyTypeRSA, "kid": "key-1", "alg": jwtAlgRS256, "use": "sig", "n": nB64, "e": eB64},
			},
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "user@example.com", map[string]interface{}{
		claimEmail: "user@example.com",
	}, time.Now().Add(time.Hour).Unix())

	const workers = 12
	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, validateErr := v.ValidateToken(jwt)
			errCh <- validateErr
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)

	for validateErr := range errCh {
		require.NoError(t, validateErr)
	}
	assert.Equal(t, int32(1), jwksRequests.Load(), "concurrent cache miss should trigger one JWKS request")
}

func TestOIDCValidator_ExpiredToken(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "user@example.com", nil,
		time.Now().Add(-1*time.Hour).Unix())

	_, err = v.ValidateToken(jwt)
	require.ErrorIs(t, err, ErrTokenExpired)
}

func TestOIDCValidator_WrongIssuer(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, "https://evil.example.com", "my-client", "user@example.com", nil,
		time.Now().Add(1*time.Hour).Unix())

	_, err = v.ValidateToken(jwt)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "issuer mismatch")
}

func TestOIDCValidator_WrongAudience(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "other-client", "user@example.com", nil,
		time.Now().Add(1*time.Hour).Unix())

	_, err = v.ValidateToken(jwt)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audience mismatch")
}

func TestOIDCValidator_CustomRoleClaim_DowngradesAdminByDefault(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{
		Issuer:   srv.URL,
		ClientID: "my-client",
		ClaimMapping: OIDCClaimMapping{
			TeamClaim: claimEmail,
			RoleClaim: "wormhole_role",
		},
	})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "admin@example.com", map[string]interface{}{
		claimEmail:      "admin@example.com",
		"wormhole_role": "admin",
	}, time.Now().Add(1*time.Hour).Unix())

	claims, err := v.ValidateToken(jwt)
	require.NoError(t, err)
	assert.Equal(t, RoleMember, claims.Role)
	assert.Equal(t, "admin@example.com", claims.TeamName)
}

func TestOIDCValidator_CustomRoleClaim_AllowsAdminWhenEnabled(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{
		Issuer:   srv.URL,
		ClientID: "my-client",
		ClaimMapping: OIDCClaimMapping{
			TeamClaim:      claimEmail,
			RoleClaim:      "wormhole_role",
			AllowAdminRole: true,
		},
	})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "admin@example.com", map[string]interface{}{
		claimEmail:      "admin@example.com",
		"wormhole_role": "admin",
	}, time.Now().Add(1*time.Hour).Unix())

	claims, err := v.ValidateToken(jwt)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, claims.Role)
}

// TestOIDCValidator_RejectsAlgNone verifies the classic JWT `alg:none`
// signature-bypass attack: a token forged with a real `kid` (so the
// JWKS lookup succeeds) but `alg: none` and an empty signature must be
// rejected, not accidentally accepted because no signature check ran.
func TestOIDCValidator_RejectsAlgNone(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	hdr := map[string]string{"alg": "none", "kid": "key-1", "typ": "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)

	payload := map[string]interface{}{
		"iss": srv.URL, "aud": "my-client", "sub": "attacker",
		claimEmail: "attacker@example.com",
		"iat":      time.Now().Unix(),
		"exp":      time.Now().Add(time.Hour).Unix(),
	}
	payloadJSON, _ := json.Marshal(payload)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	// Empty signature segment — the entire point of the attack.
	forged := hdrB64 + "." + payloadB64 + "."

	_, err = v.ValidateToken(forged)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "none")
}

func TestVerifyJWTSignature_RejectsAlgNoneAndEmpty(t *testing.T) {
	err := verifyJWTSignature("none", nil, []byte("signing-input"), []byte{})
	require.Error(t, err)

	err = verifyJWTSignature("", nil, []byte("signing-input"), []byte{})
	require.Error(t, err)
}

// TestOIDCValidator_IssuerTrailingSlashNormalized verifies issuer
// comparison tolerates a trailing slash difference between the configured
// issuer and the token's `iss` claim.
func TestOIDCValidator_IssuerTrailingSlashNormalized(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	// Token issuer has a trailing slash the configured issuer doesn't.
	jwt := testBuildJWT(t, key, srv.URL+"/", "my-client", "user@example.com", map[string]interface{}{
		claimEmail: "user@example.com",
	}, time.Now().Add(1*time.Hour).Unix())

	_, err = v.ValidateToken(jwt)
	require.NoError(t, err)
}

// TestOIDCValidator_NotYetValid verifies a token whose `nbf` is in the
// future (beyond the clock-skew leeway) is rejected.
func TestOIDCValidator_NotYetValid(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "user@example.com", map[string]interface{}{
		claimEmail: "user@example.com",
		"nbf":      time.Now().Add(1 * time.Hour).Unix(),
	}, time.Now().Add(2*time.Hour).Unix())

	_, err = v.ValidateToken(jwt)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not yet valid")
}

// TestOIDCValidator_NbfWithinLeewayAccepted verifies the clock-skew leeway
// tolerates a small `nbf` overshoot instead of rejecting valid tokens
// issued by a provider whose clock is slightly ahead.
func TestOIDCValidator_NbfWithinLeewayAccepted(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "user@example.com", map[string]interface{}{
		claimEmail: "user@example.com",
		"nbf":      time.Now().Add(30 * time.Second).Unix(),
	}, time.Now().Add(time.Hour).Unix())

	_, err = v.ValidateToken(jwt)
	require.NoError(t, err)
}

func TestOIDCValidator_NotAJWT(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	_, err = v.ValidateToken("not-a-jwt")
	require.ErrorIs(t, err, ErrInvalidToken)
}

// ─── ECDSA (ES256) tests ──────────────────────────────────────────────────────

func testGenECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// testBuildES256JWT creates a signed ES256 JWT.
func testBuildES256JWT(t *testing.T, key *ecdsa.PrivateKey, kid, issuer, audience, subject string, exp int64) string {
	t.Helper()

	hdr := map[string]string{"alg": jwtAlgES256, "kid": kid, "typ": "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)

	payload := map[string]interface{}{
		"iss":      issuer,
		"aud":      audience,
		"sub":      subject,
		claimEmail: subject,
		"iat":      time.Now().Unix(),
		"exp":      exp,
	}
	payloadJSON, _ := json.Marshal(payload)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	sigInput := hdrB64 + "." + payloadB64
	h := sha256.Sum256([]byte(sigInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	require.NoError(t, err)

	// Encode signature as fixed-width big-endian R || S (64 bytes for P-256).
	rb := r.Bytes()
	sb := s.Bytes()
	sig := make([]byte, 64)
	copy(sig[32-len(rb):32], rb)
	copy(sig[64-len(sb):64], sb)

	return sigInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func testECFields(t *testing.T, pub *ecdsa.PublicKey) (string, string) {
	t.Helper()
	point, err := pub.Bytes()
	require.NoError(t, err)
	width := (pub.Params().BitSize + 7) / 8
	require.Len(t, point, 1+2*width)
	require.Equal(t, byte(4), point[0])
	return base64.RawURLEncoding.EncodeToString(point[1 : 1+width]), base64.RawURLEncoding.EncodeToString(point[1+width:])
}

// testFakeECOIDCServer starts a minimal OIDC discovery server serving an EC JWK.
func testFakeECOIDCServer(t *testing.T, key *ecdsa.PrivateKey, kid string) *httptest.Server {
	t.Helper()

	var srv *httptest.Server
	mux := http.NewServeMux()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   srv.URL,
			"jwks_uri": srv.URL + "/.well-known/jwks.json",
		})
	})

	xB64, yB64 := testECFields(t, &key.PublicKey)
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{
				{"kty": "EC", "kid": kid, "alg": jwtAlgES256, "use": "sig", "crv": "P-256", "x": xB64, "y": yB64},
			},
		})
	})

	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestOIDCValidator_ES256ValidToken(t *testing.T) {
	key := testGenECKey(t)
	kid := "ec-key-1"
	srv := testFakeECOIDCServer(t, key, kid)

	v, err := NewOIDCValidator(OIDCConfig{
		Issuer:   srv.URL,
		ClientID: "my-client",
	})
	require.NoError(t, err)

	jwt := testBuildES256JWT(t, key, kid, srv.URL, "my-client", "user@example.com",
		time.Now().Add(1*time.Hour).Unix())

	claims, err := v.ValidateToken(jwt)
	require.NoError(t, err)
	assert.Equal(t, "user@example.com", claims.TeamName)
}

func TestOIDCValidator_ES384ValidToken(t *testing.T) {
	testWideECJWT(t, elliptic.P384(), jwtAlgES384, crypto.SHA384, 48)
}

func TestOIDCValidator_ES512ValidToken(t *testing.T) {
	testWideECJWT(t, elliptic.P521(), "ES512", crypto.SHA512, 66)
}

func testWideECJWT(t *testing.T, curve elliptic.Curve, alg string, hash crypto.Hash, keyLen int) {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	kid := "ec-key"

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/.well-known/jwks.json"})
	})
	xB64, yB64 := testECFields(t, &ecKey.PublicKey)
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{
				{"kty": "EC", "kid": kid, "alg": alg, "use": "sig", "crv": curve.Params().Name, "x": xB64, "y": yB64},
			},
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// Build the signed JWT.
	hdr := map[string]string{"alg": alg, "kid": kid, "typ": "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)

	payload := map[string]interface{}{
		"iss": srv.URL, "aud": "cli", "sub": "u@x.com", claimEmail: "u@x.com",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
	payloadJSON, _ := json.Marshal(payload)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sigInput := hdrB64 + "." + payloadB64

	h := hash.New()
	h.Write([]byte(sigInput))
	digest := h.Sum(nil)
	r, s, err := ecdsa.Sign(rand.Reader, ecKey, digest)
	require.NoError(t, err)

	rb := r.Bytes()
	sb := s.Bytes()
	sig := make([]byte, 2*keyLen)
	copy(sig[keyLen-len(rb):keyLen], rb)
	copy(sig[2*keyLen-len(sb):], sb)
	jwt := sigInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "cli"})
	require.NoError(t, err)
	claims, err := v.ValidateToken(jwt)
	require.NoError(t, err)
	assert.Equal(t, "u@x.com", claims.TeamName)
}

func TestAudienceContains_Array(t *testing.T) {
	raw := json.RawMessage(`["client1","client2"]`)
	assert.True(t, audienceContains(raw, "client1"))
	assert.True(t, audienceContains(raw, "client2"))
	assert.False(t, audienceContains(raw, "other"))
}

func TestAudienceContains_String(t *testing.T) {
	raw := json.RawMessage(`"single-client"`)
	assert.True(t, audienceContains(raw, "single-client"))
	assert.False(t, audienceContains(raw, "other"))
}

func TestAuthValidateToken_OIDCIntegration(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	// Create a standard Auth with HMAC secret.
	a, err := New(Config{Secret: []byte("my-secret-key-32chars-xxxxxxxxxxxxxxxx")})
	require.NoError(t, err)

	// Attach OIDC validator.
	oidcV, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "cli"})
	require.NoError(t, err)
	a.SetOIDCValidator(oidcV)

	jwt := testBuildJWT(t, key, srv.URL, "cli", "user@example.com", map[string]interface{}{
		claimEmail: "user@example.com",
	}, time.Now().Add(1*time.Hour).Unix())

	claims, err := a.ValidateToken(jwt)
	require.NoError(t, err)
	assert.Equal(t, "user@example.com", claims.TeamName)
}

func TestOIDCValidator_MissingExpRejected(t *testing.T) {
	key := testGenRSAKey(t)
	srv := testFakeOIDCServer(t, key)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "my-client"})
	require.NoError(t, err)

	jwt := testBuildJWT(t, key, srv.URL, "my-client", "user@example.com", map[string]interface{}{
		claimEmail: "user@example.com",
	}, 0)

	_, err = v.ValidateToken(jwt)
	require.ErrorIs(t, err, ErrInvalidToken)
	assert.Contains(t, err.Error(), "missing exp")
}

func TestOIDCValidator_EmptyJWKSRetainsExistingKeys(t *testing.T) {
	key := testGenRSAKey(t)
	var serveEmpty atomic.Bool

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   srv.URL,
			"jwks_uri": srv.URL + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if serveEmpty.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
			return
		}
		pub := &key.PublicKey
		nB64 := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{"kty": jwkKeyTypeRSA, "kid": "key-1", "alg": jwtAlgRS256, "use": "sig", "n": nB64, "e": eB64},
			},
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	v, err := NewOIDCValidator(OIDCConfig{Issuer: srv.URL, ClientID: "cli"})
	require.NoError(t, err)
	require.NoError(t, v.refreshKeys())

	serveEmpty.Store(true)
	err = v.refreshKeys()
	require.Error(t, err)

	v.mu.RLock()
	_, stillCached := v.keyCache["key-1"]
	v.mu.RUnlock()
	assert.True(t, stillCached)
}

func TestParseECJWKCoordinates(t *testing.T) {
	// The P-521 base point has a leading zero in its fixed-width X field.
	p := elliptic.P521().Params()
	encode := base64.RawURLEncoding.EncodeToString
	x, y := p.Gx.FillBytes(make([]byte, 66)), p.Gy.FillBytes(make([]byte, 66))
	require.Zero(t, x[0])
	for _, raw := range [][]byte{x, x[1:]} {
		pub, err := parseECJWK(jwkKey{Crv: p.Name, X: encode(raw), Y: encode(y)})
		require.NoError(t, err)
		gotX, gotY := testECFields(t, pub)
		assert.Equal(t, encode(x), gotX)
		assert.Equal(t, encode(y), gotY)
	}
	high := func(coord []byte) string { return encode(append([]byte{2}, coord[1:]...)) }
	for _, tc := range []struct{ name, curve, x, y string }{
		{"empty X", p.Name, "", encode(y)},
		{"empty Y", p.Name, encode(x), ""},
		{"invalid X", p.Name, "!", encode(y)},
		{"invalid Y", p.Name, encode(x), "!"},
		{"newline", p.Name, encode(x) + "\n", encode(y)},
		{"long X", p.Name, encode(append([]byte{0}, x...)), encode(y)},
		{"long Y", p.Name, encode(x), encode(append([]byte{0}, y...))},
		{"high X", p.Name, high(x), encode(y)},
		{"high Y", p.Name, encode(x), high(y)},
		{"unsupported", "P-224", encode(x), encode(y)},
		{"off curve", p.Name, "AQ", "AQ"},
		{"infinity", p.Name, "AA", "AA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := parseECJWK(jwkKey{Crv: tc.curve, X: tc.x, Y: tc.y})
			require.Error(t, err)
			assert.Nil(t, pub)
		})
	}
}

func TestOIDCValidator_InvalidECDuplicate(t *testing.T) {
	key := testGenECKey(t)
	x, y := testECFields(t, &key.PublicKey)
	good := jwkKey{Kty: "EC", Kid: "shared", Crv: key.Params().Name, X: x, Y: y}
	bad := good
	bad.X, bad.Y = "AA", "AA"
	var keys atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys.Load()})
	}))
	defer srv.Close()
	v := &OIDCValidator{client: srv.Client(), jwksURL: srv.URL}
	for _, set := range [][]jwkKey{{good, bad}, {bad, good}} {
		keys.Store(set)
		require.NoError(t, v.refreshKeys())
		got, err := v.getKey(good.Kid)
		require.NoError(t, err)
		require.True(t, key.PublicKey.Equal(got))
	}
	keys.Store([]jwkKey{bad})
	before := v.cacheExp
	require.Error(t, v.refreshKeys())
	assert.Equal(t, before, v.cacheExp)
	got, err := v.getKey(good.Kid)
	require.NoError(t, err)
	assert.True(t, key.PublicKey.Equal(got))
	cold := &OIDCValidator{client: srv.Client(), jwksURL: srv.URL}
	_, err = cold.getKey(good.Kid)
	require.Error(t, err)
}

func TestOIDCValidator_ECSignatureErrors(t *testing.T) {
	key := testGenECKey(t)
	jwt := testBuildES256JWT(t, key, "kid", "issuer", "aud", "subject", time.Now().Add(time.Hour).Unix())
	_, _, sig, input, alg, _, err := decodeJWTParts(jwt)
	require.NoError(t, err)
	require.NoError(t, verifyJWTSignature(alg, &key.PublicKey, []byte(input), sig))
	other := testGenECKey(t)
	assert.Error(t, verifyJWTSignature(alg, &other.PublicKey, []byte(input), sig))
	assert.Error(t, verifyJWTSignature(jwtAlgES384, &key.PublicKey, []byte(input), sig))
	assert.Error(t, verifyJWTSignature(jwtAlgRS256, &key.PublicKey, []byte(input), sig))
	for _, bad := range [][]byte{sig[:63], append(sig, 0), make([]byte, 96)} {
		assert.Error(t, verifyJWTSignature(alg, &key.PublicKey, []byte(input), bad))
	}
}
