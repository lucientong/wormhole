package client

import (
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"strings"

	"github.com/lucientong/wormhole/pkg/proto"
)

var errVisitorRegistration = errors.New("protected registration failed, check server support")

func (fc *FileConfig) mergeProtected() error {
	if fc.Tunnels == nil {
		fc.Tunnels = make(map[string]FileTunnelDef)
	}
	for _, d := range fc.Tunnels {
		if d.VisitorEnv != "" {
			return errors.New("visitor_env requires protected_tunnels")
		}
	}
	for name, d := range fc.Protected {
		if _, used := fc.Tunnels[name]; used || d.VisitorEnv == "" {
			return errors.New("protected tunnels need distinct names and visitor_env")
		}
		fc.Tunnels[name] = d
	}
	return nil
}

func visitorDigest(def TunnelDef, cfg *Config) ([]byte, error) {
	if err := ValidateProtocolString(def.Protocol); err != nil {
		return nil, err
	}
	switch parseProtocol(def.Protocol) {
	case proto.ProtocolHTTP, proto.ProtocolHTTPS, proto.ProtocolWebSocket:
	default:
		return nil, errors.New("visitor protection requires HTTP or WebSocket")
	}
	host, _, _ := net.SplitHostPort(cfg.ServerAddr)
	if cfg.TLSInsecure || (!cfg.TLSEnabled && !net.ParseIP(host).IsLoopback() && host != "localhost") {
		return nil, errors.New("visitor protection requires verified relay TLS outside loopback")
	}
	if cfg.P2PEnabled {
		return nil, errors.New("visitor protection requires relay mode")
	}
	value := os.Getenv(def.VisitorEnv)
	if len(value) < 32 || len(value) > 256 || strings.IndexFunc(value, func(r rune) bool { return r < 33 || r > 126 }) >= 0 || value == cfg.Token {
		return nil, errors.New("visitor secret must be a separate 32–256 byte printable ASCII value without spaces")
	}
	sum := sha256.Sum256([]byte(value))
	return sum[:], nil
}

func (r *relayClient) protect(msg *proto.ControlMessage, d TunnelDef) error {
	digest, err := visitorDigest(d, &r.config)
	if err != nil {
		return err
	}
	msg.Type = proto.MessageTypeVisitorRegister
	msg.RegisterRequest.VisitorDigest = digest
	return nil
}

func conflictsWithVisitor(def TunnelDef, active []TunnelDef) bool {
	for _, old := range active {
		if old.VisitorEnv != "" && def.VisitorEnv == "" && (old.Name == def.Name || old.LocalPort == def.LocalPort ||
			(old.Subdomain != "" && strings.EqualFold(old.Subdomain, def.Subdomain)) ||
			(old.Hostname != "" && strings.EqualFold(old.Hostname, def.Hostname)) ||
			(old.PathPrefix != "" && old.PathPrefix == def.PathPrefix)) {
			return true
		}
	}
	return false
}

func (r *relayClient) checkReload(defs []TunnelDef) error {
	for _, d := range defs {
		if d.VisitorEnv != "" {
			if _, err := visitorDigest(d, &r.config); err != nil {
				return err
			}
			continue
		}
		if conflictsWithVisitor(d, r.config.Tunnels) || conflictsWithVisitor(d, defs) {
			return errors.New("reload cannot remove visitor protection")
		}
	}
	return nil
}

// PrepareVisitors validates secrets before any publisher handshake. Visitor
// policy is enforced at the relay and cannot apply to a direct P2P stream.
func (cfg *Config) PrepareVisitors() error {
	for _, d := range cfg.Tunnels {
		if d.VisitorEnv == "" {
			continue
		}
		cfg.P2PEnabled = false
		if _, err := visitorDigest(d, cfg); err != nil {
			return err
		}
		for _, other := range cfg.Tunnels {
			if other.LocalPort == d.LocalPort && other.VisitorEnv == "" {
				return errors.New("cannot also publish a protected port without protection")
			}
		}
	}
	return nil
}
