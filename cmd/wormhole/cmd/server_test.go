package cmd

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/lucientong/wormhole/pkg/server"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTLSTestCmd returns a bare *cobra.Command carrying the TLS
// flags that buildServerConfig() inspects via Flags().Changed(). This
// lets tests control whether the flag was "explicitly set" by the operator
// without going through full CLI argument parsing.
func newTLSTestCmd() *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().BoolVar(&serverTLSEnabled, "tls", serverTLSEnabled, "")
	cmd.Flags().StringVar(&serverTLSEmail, "tls-email", serverTLSEmail, "")
	var throwaway bool
	cmd.Flags().BoolVar(&throwaway, "tunnel-tls", false, "")
	return cmd
}

// withServerGlobals sets the package-level CLI flag variables consulted by
// buildServerConfig for the duration of the test, restoring their previous
// values on cleanup. These variables are normally populated by cobra flag
// parsing, but buildServerConfig reads them directly as package globals.
// serverTunnelTLS itself is set separately by each test via the returned
// setter, since its effective value depends on whether "tunnel-tls" was
// marked Changed on the *cobra.Command passed to buildServerConfig.
func withServerGlobals(t *testing.T, tlsEnabled, requireAuth bool, domain, certFile, keyFile string) {
	t.Helper()

	for _, name := range []string{"WORMHOLE_DOMAIN", "WORMHOLE_TLS", "WORMHOLE_TLS_ENABLED", "WORMHOLE_TLS_EMAIL", "WORMHOLE_AUTH_SECRET", "WORMHOLE_ADMIN_TOKEN"} {
		t.Setenv(name, "")
	}
	origEmail := serverTLSEmail
	serverTLSEmail = ""
	t.Cleanup(func() { serverTLSEmail = origEmail })
	origTLS, origAuth, origTunnelTLS := serverTLSEnabled, serverRequireAuth, serverTunnelTLS
	origDomain, origCert, origKey := serverDomain, serverTLSCert, serverTLSKey
	t.Cleanup(func() {
		serverTLSEnabled, serverRequireAuth, serverTunnelTLS = origTLS, origAuth, origTunnelTLS
		serverDomain, serverTLSCert, serverTLSKey = origDomain, origCert, origKey
	})

	serverTLSEnabled = tlsEnabled
	serverRequireAuth = requireAuth
	serverTunnelTLS = false
	serverDomain = domain
	serverTLSCert = certFile
	serverTLSKey = keyFile
}

// TestBuildServerConfig_TunnelTLSDefault_RequireAuthWithDomain verifies that
// when --require-auth is set and a real domain is configured, the tunnel
// control channel defaults to TLS even if --tls itself was never passed,
// since auth tokens travel over that channel.
func TestBuildServerConfig_TunnelTLSDefault_RequireAuthWithDomain(t *testing.T) {
	withServerGlobals(t, false, true, "tunnel.example.com", "", "")
	cmd := newTLSTestCmd() // "tunnel-tls" not marked Changed.

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.True(t, config.TunnelTLSEnabled, "tunnel TLS should default on when require-auth + real domain")
	assert.True(t, config.AutoTLS, "auto-TLS should be enabled to serve the tunnel TLS default")
	assert.False(t, config.TLSEnabled, "the HTTP listener's TLS setting must be untouched")
}

// TestBuildServerConfig_TunnelTLSDefault_RequireAuthNoDomain verifies that
// without a usable domain, the default cannot silently turn on tunnel TLS (there's no
// certificate source), and instead the plaintext-control-channel warning
// path is taken (verified indirectly: TunnelTLSEnabled stays false).
func TestBuildServerConfig_TunnelTLSDefault_RequireAuthNoDomain(t *testing.T) {
	withServerGlobals(t, false, true, "", "", "")
	cmd := newTLSTestCmd()

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.False(t, config.TunnelTLSEnabled)
	assert.False(t, config.AutoTLS)
}

// TestBuildServerConfig_TunnelTLSDefault_FollowsTLSEnabled verifies the
// pre-existing default still holds: with no --require-auth,
// --tunnel-tls still mirrors --tls.
func TestBuildServerConfig_TunnelTLSDefault_FollowsTLSEnabled(t *testing.T) {
	withServerGlobals(t, true, false, "tunnel.example.com", "", "")
	cmd := newTLSTestCmd()

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.True(t, config.TunnelTLSEnabled)
}

// TestBuildServerConfig_TunnelTLSExplicitOverride verifies that an operator
// explicitly passing --tunnel-tls=false is respected even when
// --require-auth + a real domain would otherwise default it to true.
func TestBuildServerConfig_TunnelTLSExplicitOverride(t *testing.T) {
	withServerGlobals(t, false, true, "tunnel.example.com", "", "")
	cmd := newTLSTestCmd()
	require.NoError(t, cmd.Flags().Set("tunnel-tls", "false"))

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.False(t, config.TunnelTLSEnabled)
}

// TestBuildServerConfig_TunnelTLSDefault_ManualCertsNoDomainNeeded verifies
// that when manual cert/key files are supplied, AutoTLS is not forced on
// even though TunnelTLSEnabled defaults to true under require-auth.
func TestBuildServerConfig_TunnelTLSDefault_ManualCertsNoDomainNeeded(t *testing.T) {
	withServerGlobals(t, false, true, "tunnel.example.com", "/path/to/cert.pem", "/path/to/key.pem")
	cmd := newTLSTestCmd()

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.True(t, config.TunnelTLSEnabled)
	assert.False(t, config.AutoTLS, "manual certs provided, no need for auto-TLS")
}

// TestBuildServerConfig_ClusterFlags verifies the cluster/auth-Redis
// CLI flags (--cluster-secret, --auth-redis-*, --persistence redis) are
// correctly wired into server.Config.
func TestBuildServerConfig_ClusterFlags(t *testing.T) {
	withServerGlobals(t, false, false, "", "", "")
	cmd := newTLSTestCmd()

	origSecret := serverClusterSecret
	origAddr, origPass, origDB := serverAuthRedisAddr, serverAuthRedisPassword, serverAuthRedisDB
	origPersistence := serverPersistence
	t.Cleanup(func() {
		serverClusterSecret = origSecret
		serverAuthRedisAddr, serverAuthRedisPassword, serverAuthRedisDB = origAddr, origPass, origDB
		serverPersistence = origPersistence
	})

	serverClusterSecret = "shared-secret"
	serverAuthRedisAddr = "redis.internal:6379"
	serverAuthRedisPassword = "hunter2"
	serverAuthRedisDB = 3
	serverPersistence = "redis"

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.Equal(t, "shared-secret", config.ClusterSecret)
	assert.Equal(t, "redis.internal:6379", config.AuthRedisAddr)
	assert.Equal(t, "hunter2", config.AuthRedisPassword)
	assert.Equal(t, 3, config.AuthRedisDB)
	assert.Equal(t, server.PersistenceRedis, config.Persistence)
}

// TestBuildServerConfig_ResourceLimitFlags verifies the
// resource-limit flags and the graceful-shutdown timeout
// are wired from their CLI globals into server.Config.
func TestBuildServerConfig_ResourceLimitFlags(t *testing.T) {
	withServerGlobals(t, false, false, "", "", "")
	cmd := newTLSTestCmd()

	origStreams, origPerClient, origShutdown := serverMaxConcurrentStrms, serverMaxStreamsPerCli, serverShutdownTimeout
	t.Cleanup(func() {
		serverMaxConcurrentStrms, serverMaxStreamsPerCli, serverShutdownTimeout = origStreams, origPerClient, origShutdown
	})

	serverMaxConcurrentStrms = 42
	serverMaxStreamsPerCli = 7
	serverShutdownTimeout = 30 * time.Second

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.Equal(t, 42, config.MaxConcurrentStreams)
	assert.Equal(t, 7, config.MaxStreamsPerClient)
	assert.Equal(t, 30*time.Second, config.ShutdownTimeout)
}

// TestApplyTunnelTLSDefaultsExplicit_MatchesFlagBehavior verifies
// applyTunnelTLSDefaultsExplicit (factored out of
// applyTunnelTLSDefaults) preserves the exact same defaulting rule so
// the YAML config-file path (which has no cobra flags to check
// Changed() on) gets identical behavior to the --tunnel-tls flag path.
func TestApplyTunnelTLSDefaultsExplicit_MatchesFlagBehavior(t *testing.T) {
	// Not explicit + require-auth + real domain → defaults on.
	cfg := server.DefaultConfig()
	cfg.RequireAuth = true
	cfg.Domain = "tunnel.example.com"
	applyTunnelTLSDefaultsExplicit(&cfg, false, false)
	assert.True(t, cfg.TunnelTLSEnabled)
	assert.True(t, cfg.AutoTLS)

	// Explicit false overrides the would-be default.
	cfg2 := server.DefaultConfig()
	cfg2.RequireAuth = true
	cfg2.Domain = "tunnel.example.com"
	applyTunnelTLSDefaultsExplicit(&cfg2, true, false)
	assert.False(t, cfg2.TunnelTLSEnabled)

	// Explicit true is honored even without require-auth/domain.
	cfg3 := server.DefaultConfig()
	applyTunnelTLSDefaultsExplicit(&cfg3, true, true)
	assert.True(t, cfg3.TunnelTLSEnabled)
}

// TestRunServer_ConfigFileTunnelTLSDefault_EndToEnd exercises the
// config-file loading path (LoadServerFileConfig → ToServerConfig →
// applyTunnelTLSDefaultsExplicit) the same way runServer wires them
// together, verifying a config file that enables --require-auth with a
// real domain but never mentions tls.tunnel_tls_enabled still gets the
// same auto-default as the equivalent CLI flags would.
func TestRunServer_ConfigFileTunnelTLSDefault_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/server.yml"
	require.NoError(t, os.WriteFile(path, []byte("domain: tunnel.example.com\nrequire_auth: true\nauth_secret: my-secret-key-at-least-16-chars\n"), 0o600))

	fc, err := server.LoadServerFileConfig(path)
	require.NoError(t, err)

	config := fc.ToServerConfig(server.DefaultConfig())
	applyTunnelTLSDefaultsExplicit(&config, fc.TLS.TunnelTLSEnabled != nil, config.TunnelTLSEnabled)

	assert.True(t, config.RequireAuth)
	assert.True(t, config.TunnelTLSEnabled, "should auto-default on, matching CLI --require-auth + --domain behavior")
	assert.True(t, config.AutoTLS)
}

// TestNormalizeReservedSubdomains covers pflag's StringSliceVar quirk
// this function exists to work around: `--reserved-subdomains=""`
// parses to []string{""} (one empty element), not an empty slice, which
// must become nil so server.Config sees "disabled" rather than a
// reserved list containing only the empty string.
func TestNormalizeReservedSubdomains(t *testing.T) {
	assert.Nil(t, normalizeReservedSubdomains([]string{""}), "a single empty element must normalize to nil (disabled)")
	assert.Nil(t, normalizeReservedSubdomains(nil))
	assert.Equal(t, []string{"admin", "api"}, normalizeReservedSubdomains([]string{"admin", "api"}))
	// A genuinely empty (but non-nil) slice is passed through unchanged.
	assert.Equal(t, []string{}, normalizeReservedSubdomains([]string{}))
}

// TestBuildServerConfig_MinClientVersion verifies the
// --min-client-version flag is wired into server.Config.
func TestBuildServerConfig_MinClientVersion(t *testing.T) {
	withServerGlobals(t, false, false, "", "", "")
	cmd := newTLSTestCmd()

	origVersion := serverMinClientVersion
	t.Cleanup(func() { serverMinClientVersion = origVersion })

	serverMinClientVersion = "0.6.4"

	config, err := buildServerConfig(cmd)
	require.NoError(t, err)

	assert.Equal(t, "0.6.4", config.MinClientVersion)
}

func TestServerTLSPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, primary, legacy, flag string
		want                        bool
		invalid                     string
	}{
		{name: "unset"},
		{name: "legacy", legacy: "true", want: true},
		{name: "primary", primary: "1", legacy: "false", want: true},
		{name: "primary false", primary: "false", legacy: "true"},
		{name: "explicit false", primary: "true", legacy: "true", flag: "false"},
		{name: "explicit true", primary: "false", flag: "true", want: true},
		{name: "flag overrides invalid env", primary: "invalid", flag: "true", want: true},
		{name: "primary overrides invalid legacy", primary: "true", legacy: "invalid", want: true},
		{name: "invalid primary", primary: "invalid", legacy: "true", invalid: "WORMHOLE_TLS"},
		{name: "invalid legacy", legacy: "invalid", invalid: "WORMHOLE_TLS_ENABLED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withServerGlobals(t, false, false, "example.test", "", "")
			t.Setenv("WORMHOLE_TLS", tc.primary)
			t.Setenv("WORMHOLE_TLS_ENABLED", tc.legacy)
			cmd := newTLSTestCmd()
			if tc.flag != "" {
				require.NoError(t, cmd.Flags().Set("tls", tc.flag))
			}
			cfg, err := buildServerConfig(cmd)
			if tc.invalid != "" {
				require.ErrorContains(t, err, tc.invalid)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.TLSEnabled)
			assert.Equal(t, tc.want, cfg.TunnelTLSEnabled)
			assert.Equal(t, tc.want, cfg.AutoTLS)
		})
	}
}

func TestServerTLSEmailAndTunnelDefaults(t *testing.T) {
	withServerGlobals(t, false, true, "", "", "")
	t.Setenv("WORMHOLE_DOMAIN", "one.example.test")
	t.Setenv("WORMHOLE_TLS", "true")
	t.Setenv("WORMHOLE_TLS_EMAIL", "env@example.test")
	cmd := newTLSTestCmd()
	require.NoError(t, cmd.Flags().Set("tls", "false"))
	cfg, err := buildServerConfig(cmd)
	require.NoError(t, err)
	assert.False(t, cfg.TLSEnabled)
	assert.True(t, cfg.TunnelTLSEnabled)
	assert.True(t, cfg.AutoTLS)
	assert.Equal(t, "env@example.test", cfg.AutoTLSEmail)
	t.Setenv("WORMHOLE_DOMAIN", "two.example.test")
	for _, email := range []string{"flag@example.test", ""} {
		require.NoError(t, cmd.Flags().Set("tls-email", email))
		cfg, err = buildServerConfig(cmd)
		require.NoError(t, err)
		assert.Equal(t, email, cfg.AutoTLSEmail)
		assert.Equal(t, "two.example.test", cfg.Domain)
	}
}

func TestServerConfigFileIsolatedFromTLSFlagsAndEnv(t *testing.T) {
	withServerGlobals(t, true, false, "", "", "")
	t.Setenv("WORMHOLE_TLS", "invalid")
	t.Setenv("WORMHOLE_TLS_EMAIL", "ignored@example.test")
	orig := serverConfigFile
	t.Cleanup(func() { serverConfigFile = orig })
	serverConfigFile = t.TempDir() + "/server.yml"
	require.NoError(t, os.WriteFile(serverConfigFile, []byte("domain: localhost\ntls:\n  enabled: false\n  auto_tls_email: file@example.test\n"), 0600))
	cfg, err := resolveServerConfig(newTLSTestCmd())
	require.NoError(t, err)
	assert.False(t, cfg.TLSEnabled)
	assert.False(t, cfg.TunnelTLSEnabled)
	assert.Equal(t, "file@example.test", cfg.AutoTLSEmail)
}

// Exercise the fatal CLI path in a child with no credentials or user config.
func TestServerTLSStartupExit(t *testing.T) {
	if mode := os.Getenv("WORMHOLE_TEST_TLS_EXIT"); mode != "" {
		rootCmd.SetArgs([]string{
			"server", "--host", "127.0.0.1", "--port", "0", "--http-port", "0", "--admin-port", "0",
			"--domain", "localhost", "--tunnel-tls=false", "--" + mode + "=true",
		})
		require.NoError(t, Execute())
		return
	}
	for _, mode := range []string{"tls", "tunnel-tls"} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServerTLSStartupExit$")
		child.Env = []string{"HOME=" + t.TempDir(), "WORMHOLE_TEST_TLS_EXIT=" + mode}
		output, err := child.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		require.Equal(t, 1, exit.ExitCode(), string(output))
		require.Contains(t, string(output), "Invalid server TLS configuration")
		require.NotContains(t, string(output), "Server started successfully")
	}
}
