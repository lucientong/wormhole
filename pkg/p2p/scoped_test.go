package p2p

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func loopSocket(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil && ip == "::1" {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	return c
}
func TestScopedSTUN(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			a, b, other := loopSocket(t, ip), loopSocket(t, ip), loopSocket(t, ip)
			seen := make(chan string, 2)
			for _, socket := range []*net.UDPConn{a, b} {
				go func() {
					var buf [64]byte
					n, from, err := socket.ReadFromUDP(buf[:])
					if err != nil || n != stunHeaderSize {
						return
					}
					seen <- from.String()
					addr := from.IP.To4()
					family := byte(stunIPv4)
					if addr == nil {
						addr = from.IP.To16()
						family = stunIPv6
					}
					binary.BigEndian.PutUint16(buf[:2], stunBindingResp)
					binary.BigEndian.PutUint16(buf[2:4], uint16(8+len(addr)))
					binary.BigEndian.PutUint16(buf[20:22], stunAttrMappedAddress)
					binary.BigEndian.PutUint16(buf[22:24], uint16(4+len(addr)))
					buf[25] = family
					copy(buf[28:], addr)
					// A reply from another source with a matching transaction must not win.
					binary.BigEndian.PutUint16(buf[26:28], 1)
					_, _ = other.WriteToUDP(buf[:28+len(addr)], from)
					binary.BigEndian.PutUint16(buf[26:28], uint16(from.Port))
					_, _ = socket.WriteToUDP(buf[:28+len(addr)], from)
				}()
			}
			cl := NewSTUNClient(STUNConfig{Servers: []string{a.LocalAddr().String(), b.LocalAddr().String()}, Timeout: 250 * time.Millisecond, Retries: 1})
			info, err := cl.Discover(t.Context())
			require.NoError(t, err)
			require.Equal(t, ip, info.LocalAddr.IP)
			require.Equal(t, info.LocalAddr, info.PublicAddr)
			require.Equal(t, NATPortRestricted, info.Type)
			require.Len(t, seen, 2)
			require.Equal(t, <-seen, <-seen)
		})
	}
}

func TestScopedPunch(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			peer := loopSocket(t, ip)
			addr := peer.LocalAddr().(*net.UDPAddr)
			ca := signedResponder(t, peer)
			m := NewManager(DefaultManagerConfig())
			m.natInfo = &NATInfo{Type: NATPortRestricted}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, got, e := m.AttemptP2P(ctx, Endpoint{IP: ip, Port: addr.Port}, ca)
			require.NoError(t, e)
			defer conn.Close()
			require.Equal(t, peer.LocalAddr().String(), got.String())
			require.Equal(t, ip, conn.LocalAddr().(*net.UDPAddr).IP.String())
		})
	}
}

func TestScopedRouteGroups(t *testing.T) {
	// Simulate split routing without consulting real interfaces or sending probes.
	a, b, c := Endpoint{IP: "192.0.2.1", Port: 1}, Endpoint{IP: "192.0.2.1", Port: 2}, Endpoint{IP: "2001:db8::1", Port: 3}
	left, right, v6 := Endpoint{IP: "192.0.2.4"}, Endpoint{IP: "192.0.2.5"}, Endpoint{IP: "2001:db8::4"}
	groups, err := groupRoutes(t.Context(), a, []Endpoint{b, c}, func(_ context.Context, ep Endpoint) (Endpoint, Endpoint, error) {
		return map[Endpoint]Endpoint{a: left, b: right, c: v6}[ep], ep, nil
	})
	require.NoError(t, err)
	require.Equal(t, map[Endpoint][]Endpoint{left: {a}, right: {b}, v6: {c}}, groups)
	for _, ip := range []string{"", "::", "0.0.0.0", "255.255.255.255"} {
		_, _, e := udpRoute(t.Context(), Endpoint{IP: ip, Port: 80})
		require.Error(t, e)
	}
}

func TestScopedMixedCandidates(t *testing.T) {
	silent := loopSocket(t, "127.0.0.1")
	peer := loopSocket(t, "::1")
	ca := signedResponder(t, peer)
	m := NewManager(DefaultManagerConfig())
	m.natInfo = &NATInfo{Type: NATPortRestricted}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, got, e := m.AttemptP2PWithCandidates(ctx, udpEndpoint(silent.LocalAddr().(*net.UDPAddr)), []Endpoint{udpEndpoint(peer.LocalAddr().(*net.UDPAddr))}, ca)
	require.NoError(t, e)
	defer conn.Close()
	require.Equal(t, peer.LocalAddr().String(), got.String())
	require.Equal(t, "::1", conn.LocalAddr().(*net.UDPAddr).IP.String())
}

func signedResponder(t *testing.T, peer *net.UDPConn) *SessionCipher {
	t.Helper()
	a, e := GenerateKeyPair()
	require.NoError(t, e)
	b, e := GenerateKeyPair()
	require.NoError(t, e)
	ca, e := DeriveSession(a.Private, b.Public)
	require.NoError(t, e)
	cb, e := DeriveSession(b.Private, a.Public)
	require.NoError(t, e)
	go func() {
		var buf [256]byte
		n, from, err := peer.ReadFromUDP(buf[:])
		if err == nil && n == 41 && cb.VerifyProbe(buf[:9], buf[9:n]) {
			ack := append([]byte("WHPPack"), cb.SignProbe([]byte("WHPPack"))...)
			_, _ = peer.WriteToUDP(ack, from)
		}
	}()
	return ca
}
