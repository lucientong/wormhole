package p2p

import (
	"context"
	"fmt"
	"net"
)

func udpEndpoint(a *net.UDPAddr) Endpoint {
	ip := a.IP.String()
	if a.Zone != "" {
		ip += "%" + a.Zone
	}
	return Endpoint{IP: ip, Port: a.Port}
}

// Ask the kernel which source it would use for this exact destination.
// UDP connect sends no probe. Pin the numeric destination too, so a name
// cannot resolve differently between route selection and punching.
func udpRoute(ctx context.Context, ep Endpoint) (Endpoint, Endpoint, error) {
	if ip := net.ParseIP(ep.IP); ep.IP == "" || ep.Port < 1 || ep.Port > 65535 || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return Endpoint{}, Endpoint{}, fmt.Errorf("invalid UDP peer")
	}
	d := net.Dialer{}
	c, err := d.DialContext(ctx, "udp", ep.String())
	if err != nil {
		return Endpoint{}, Endpoint{}, err
	}
	defer c.Close()
	local := c.LocalAddr().(*net.UDPAddr)
	remote := c.RemoteAddr().(*net.UDPAddr)
	if local.IP.IsUnspecified() || remote.IP.IsUnspecified() || remote.IP.IsMulticast() || remote.IP.Equal(net.IPv4bcast) {
		return Endpoint{}, Endpoint{}, fmt.Errorf("no concrete UDP route")
	}
	src := udpEndpoint(local)
	src.Port = 0
	return src, udpEndpoint(remote), nil
}

type punchResult struct {
	conn net.PacketConn
	peer *net.UDPAddr
	err  error
}

// Keep the legacy single socket for all ports on the same route. Candidates
// on a different interface or IP family need a separately scoped listener.
// Each destination belongs to exactly one group, with no extra probe targets.
func (m *Manager) punchRoutes(ctx context.Context, primary Endpoint, candidates []Endpoint, cipher *SessionCipher) (net.PacketConn, *net.UDPAddr, error) {
	groups, err := groupRoutes(ctx, primary, candidates, udpRoute)
	if err != nil {
		return nil, nil, err
	}
	var lastErr error
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan punchResult, len(groups))
	for src, peers := range groups {
		go func() {
			lc := net.ListenConfig{}
			conn, err := lc.ListenPacket(ctx, "udp", src.String())
			if err != nil {
				results <- punchResult{err: err}
				return
			}
			// Session keys cannot be overwritten by a concurrent attempt.
			puncher := NewHolePuncher(m.config.HolePunchConfig)
			puncher.SetCipher(cipher)
			addr, err := puncher.PunchMulti(ctx, conn, peers[0], peers[1:])
			results <- punchResult{conn, addr, err}
		}()
	}
	var winner punchResult
	for range len(groups) {
		r := <-results
		if r.err == nil && winner.conn == nil && ctx.Err() == nil {
			winner = r
			cancel()
			continue
		}
		if r.conn != nil {
			_ = r.conn.Close()
		}
		lastErr = r.err
	}
	if winner.conn != nil {
		return winner.conn, winner.peer, nil
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	return nil, nil, fmt.Errorf("no usable P2P route: %w", lastErr)
}

func groupRoutes(ctx context.Context, primary Endpoint, candidates []Endpoint, lookup func(context.Context, Endpoint) (Endpoint, Endpoint, error)) (map[Endpoint][]Endpoint, error) {
	groups := make(map[Endpoint][]Endpoint)
	var lastErr error
	for _, ep := range append([]Endpoint{primary}, candidates...) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		src, dst, err := lookup(ctx, ep)
		if err != nil {
			lastErr = err
			continue
		}
		groups[src] = append(groups[src], dst)
	}

	if len(groups) == 0 {
		return nil, lastErr
	}
	return groups, nil
}
