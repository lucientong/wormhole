package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"

	"github.com/lucientong/wormhole/pkg/proto"
)

const visitorHeader = "X-Wormhole-Visitor"

func validVisitorRegistration(cfg Config, kind proto.MessageType, req *proto.RegisterRequest) bool {
	if req == nil {
		return false
	}
	if kind == proto.MessageTypeRegisterRequest {
		return len(req.VisitorDigest) == 0
	}
	if kind != proto.MessageTypeVisitorRegister || len(req.VisitorDigest) != sha256.Size {
		return false
	}
	switch req.Protocol {
	case proto.ProtocolHTTP, proto.ProtocolHTTPS, proto.ProtocolWebSocket:
		// A shared cluster may forward over plaintext or through older peers.
		return cfg.ClusterStateBackend != ClusterBackendRedis && secureListener(cfg.ListenAddr, cfg.TunnelTLSEnabled) && secureListener(cfg.HTTPAddr, cfg.TLSEnabled)
	default:
		return false
	}
}

func secureListener(addr string, enabled bool) bool {
	host, _, err := net.SplitHostPort(addr)
	return enabled || (err == nil && net.ParseIP(host).IsLoopback())
}

func authorizeVisitor(w http.ResponseWriter, c *ClientSession, id string, values []string) bool {
	c.mu.Lock()
	var selected *TunnelInfo
	for _, t := range c.Tunnels {
		if t.ID == id && id != "" {
			selected = t
			break
		}
	}
	c.mu.Unlock()
	if selected == nil {
		http.Error(w, "tunnel unavailable", http.StatusNotFound)
		return false
	}
	if selected.visitorDigest == nil {
		return true
	}
	if len(values) == 1 {
		sum := sha256.Sum256([]byte(values[0]))
		if subtle.ConstantTimeCompare(sum[:], selected.visitorDigest) == 1 {
			return true
		}
	}
	w.Header().Set("WWW-Authenticate", `Wormhole realm="tunnel"`)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "visitor credential required", http.StatusUnauthorized)
	return false
}
