package client

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/stretchr/testify/require"
)

func TestVisitorPolicy(t *testing.T) {
	const env = "WH_TEST_VISITOR"
	secret := strings.Repeat("v", 40)
	t.Setenv(env, secret)
	cfg := DefaultConfig()
	d := TunnelDef{Name: "hook", VisitorEnv: env, Protocol: "wss", LocalPort: 8888}
	cfg.Tunnels = []TunnelDef{d}
	require.NoError(t, cfg.PrepareVisitors())
	require.False(t, cfg.P2PEnabled)
	r := &relayClient{config: cfg}
	msg := proto.NewRegisterRequest(8888, proto.ProtocolHTTPS, "hook", "", "")
	require.NoError(t, r.protect(msg, d))
	require.Equal(t, proto.MessageTypeVisitorRegister, msg.Type)
	payload, err := msg.Encode()
	require.NoError(t, err)
	require.NotContains(t, string(payload), secret)
	info, err := json.Marshal(activeTunnelToInfo(&ActiveTunnel{Def: d}))
	require.NoError(t, err)
	require.NotContains(t, string(info), env)
	public := d
	public.VisitorEnv = ""
	require.False(t, tunnelDefEqual(public, d))
	r.ReloadTunnels(t.Context(), []TunnelDef{public})
	require.Equal(t, d, r.config.Tunnels[0])
	_, err = r.CreateTunnel(t.Context(), public)
	require.ErrorContains(t, err, "protected")
	cfg.Token = secret
	require.Error(t, cfg.PrepareVisitors())
	cfg.Token = ""
	cfg.ServerAddr = "relay.invalid:7000"
	require.Error(t, cfg.PrepareVisitors())
	cfg.TLSEnabled = true
	require.NoError(t, cfg.PrepareVisitors())
	cfg.TLSInsecure = true
	require.Error(t, cfg.PrepareVisitors())
	cfg.TLSInsecure = false
	t.Setenv(env, "")
	require.Error(t, cfg.PrepareVisitors())
}

func TestVisitorFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.yml")
	write := func(s string) { require.NoError(t, os.WriteFile(path, []byte(s), 0600)) }
	const protected = "protected_tunnels:\n  demo: {local_port: 8080, visitor_env: WH_TEST_VISITOR}\n"
	write(protected)
	f, err := LoadFileConfig(path)
	require.NoError(t, err)
	require.Equal(t, "WH_TEST_VISITOR", f.ToClientConfig(DefaultConfig()).Tunnels[0].VisitorEnv)
	for _, s := range []string{strings.TrimPrefix(protected, "protected_"), "protected_tunnels:\n  demo: {local_port: 8080}", protected + "tunnels:\n  demo: {local_port: 9090}"} {
		write(s)
		_, err = LoadFileConfig(path)
		require.Error(t, err)
	}
}
