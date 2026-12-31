package client

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileConfig is the YAML schema for a wormhole configuration file.
//
// Example:
//
//	server: tunnel.example.com:7000
//	tls: true
//	token: my-team-token
//
//	tunnels:
//	  web:
//	    local_port: 8080
//	    protocol: http
//	    subdomain: myapp
//	  api:
//	    local_port: 3000
//	    hostname: api.example.com
//	  db:
//	    local_port: 5432
//	    protocol: tcp
type FileConfig struct {
	// Server is the wormhole server address (host:port).
	Server string `yaml:"server"`

	// TLS enables TLS for the control connection.
	TLS bool `yaml:"tls"`

	// TLSInsecure skips certificate verification (dev only).
	TLSInsecure bool `yaml:"tls_insecure"`

	// TLSCACert is the path to a custom CA certificate.
	TLSCACert string `yaml:"tls_ca"`

	// Token is the authentication token.
	Token string `yaml:"token"`

	// P2P enables P2P connections (default true).
	P2P *bool `yaml:"p2p"`

	// CtrlPort is the local control server port (0 = disabled).
	CtrlPort int `yaml:"ctrl_port"`

	// CtrlHost is the local control server host (default: 127.0.0.1).
	CtrlHost string `yaml:"ctrl_host"`

	// Tunnels maps tunnel names to their definitions.
	Tunnels map[string]FileTunnelDef `yaml:"tunnels"`
	// Separate map so older clients cannot publish these entries as public tunnels.
	Protected map[string]FileTunnelDef `yaml:"protected_tunnels"`
}

// FileTunnelDef is the YAML schema for a single tunnel definition.
type FileTunnelDef struct {
	VisitorEnv string `yaml:"visitor_env"`
	// LocalPort is the local port to expose.
	LocalPort int `yaml:"local_port"`

	// LocalHost is the local host to forward to (default: 127.0.0.1).
	LocalHost string `yaml:"local_host"`

	// Protocol is the tunnel protocol (default: http).
	Protocol string `yaml:"protocol"`

	// Subdomain requests a specific subdomain.
	Subdomain string `yaml:"subdomain"`

	// Hostname is a custom hostname for routing.
	Hostname string `yaml:"hostname"`

	// PathPrefix is a path-based routing prefix.
	PathPrefix string `yaml:"path_prefix"`
}

// DefaultTunnelConfigPath returns the conventional location for a
// multi-tunnel YAML config file (~/.wormhole/wormhole.yml), mirroring the
// default-config-discovery convention used by tools like ngrok/frp. Returns
// "" if the home directory can't be determined.
func DefaultTunnelConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ConfigDirName, "wormhole.yml")
}

// LoadFileConfig reads and parses a YAML configuration file.
func LoadFileConfig(path string) (*FileConfig, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path from CLI flag
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	var fc FileConfig
	if err := yaml.Unmarshal(data, &fc); err != nil {
		return nil, fmt.Errorf("parse config file: %w", err)
	}

	if err := fc.mergeProtected(); err != nil {
		return nil, err
	}
	if err := fc.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &fc, nil
}

// validate checks the config for required fields.
func (fc *FileConfig) validate() error {
	if fc.CtrlPort < 0 || fc.CtrlPort > 65535 {
		return fmt.Errorf("ctrl_port must be in 0–65535, got %d", fc.CtrlPort)
	}
	if len(fc.Tunnels) == 0 {
		return fmt.Errorf("config file must define at least one tunnel under 'tunnels'")
	}
	seenSubdomains := make(map[string]string, len(fc.Tunnels))
	for name, t := range fc.Tunnels {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("tunnel name must not be empty")
		}
		if t.LocalPort <= 0 || t.LocalPort > 65535 {
			return fmt.Errorf("tunnel %q: local_port must be in 1–65535, got %d", name, t.LocalPort)
		}
		if err := ValidateProtocolString(t.Protocol); err != nil {
			return fmt.Errorf("tunnel %q: %w", name, err)
		}
		if t.Subdomain != "" {
			key := strings.ToLower(t.Subdomain)
			if prev, dup := seenSubdomains[key]; dup {
				return fmt.Errorf("tunnel %q: duplicate subdomain %q (already used by %q)", name, t.Subdomain, prev)
			}
			seenSubdomains[key] = name
		}
	}
	return nil
}

// ToClientConfig converts a FileConfig into a client.Config.
// All tunnels are placed in Config.Tunnels (sorted alphabetically by name)
// and Config.LocalPort is cleared to avoid double registration.
func (fc *FileConfig) ToClientConfig(base Config) Config {
	cfg := base

	if fc.Server != "" {
		cfg.ServerAddr = fc.Server
	}
	if fc.TLS {
		cfg.TLSEnabled = true
	}
	if fc.TLSInsecure {
		cfg.TLSInsecure = true
	}
	if fc.TLSCACert != "" {
		cfg.TLSCACert = fc.TLSCACert
	}
	if fc.Token != "" {
		cfg.Token = fc.Token
	}
	if fc.P2P != nil {
		cfg.P2PEnabled = *fc.P2P
	}
	if fc.CtrlPort != 0 {
		cfg.CtrlPort = fc.CtrlPort
	}
	if fc.CtrlHost != "" {
		cfg.CtrlHost = fc.CtrlHost
	}

	// Convert each FileTunnelDef to a TunnelDef in deterministic alphabetical order.
	names := make([]string, 0, len(fc.Tunnels))
	for name := range fc.Tunnels {
		names = append(names, name)
	}
	slices.Sort(names)

	defs := make([]TunnelDef, 0, len(names))
	for _, name := range names {
		t := fc.Tunnels[name]
		localHost := t.LocalHost
		if localHost == "" {
			localHost = defaultLocalHost
		}
		protocol := t.Protocol
		if protocol == "" {
			protocol = protocolHTTP
		}
		defs = append(defs, TunnelDef{
			Name:       name,
			VisitorEnv: t.VisitorEnv,
			LocalPort:  t.LocalPort,
			LocalHost:  localHost,
			Protocol:   protocol,
			Subdomain:  t.Subdomain,
			Hostname:   t.Hostname,
			PathPrefix: t.PathPrefix,
		})
	}

	cfg.Tunnels = defs
	// Clear the single-tunnel fields to avoid double registration.
	cfg.LocalPort = 0

	return cfg
}
