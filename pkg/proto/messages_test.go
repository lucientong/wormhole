package proto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	pbpkg "github.com/lucientong/wormhole/pkg/proto/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// --- Protocol.String() tests ---

func TestProtocol_String(t *testing.T) {
	tests := []struct {
		proto    Protocol
		expected string
	}{
		{ProtocolUnknown, protocolUnknownName},
		{ProtocolHTTP, "HTTP"},
		{ProtocolHTTPS, "HTTPS"},
		{ProtocolTCP, "TCP"},
		{ProtocolUDP, "UDP"},
		{ProtocolWebSocket, "WebSocket"},
		{ProtocolGRPC, "gRPC"},
		{Protocol(99), protocolUnknownName},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.proto.String())
		})
	}
}

// --- Encode / Decode round-trip ---

func TestControlMessage_EncodeDecode(t *testing.T) {
	original := NewAuthRequest("token123", "v1.0.0", "myapp")
	original.Sequence = 42

	data, err := original.Encode()
	require.NoError(t, err)
	require.NotEmpty(t, data)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)

	assert.Equal(t, MessageTypeAuthRequest, decoded.Type)
	assert.Equal(t, uint64(42), decoded.Sequence)
	require.NotNil(t, decoded.AuthRequest)
	assert.Equal(t, "token123", decoded.AuthRequest.Token)
	assert.Equal(t, "v1.0.0", decoded.AuthRequest.Version)
	assert.Equal(t, "myapp", decoded.AuthRequest.Subdomain)
}

func TestDecodeControlMessage_InvalidJSON(t *testing.T) {
	_, err := DecodeControlMessage([]byte("not json"))
	require.Error(t, err)
}

func TestDecodeControlMessage_EmptyPayload(t *testing.T) {
	msg, err := DecodeControlMessage([]byte(`{"type":1,"sequence":0}`))
	require.NoError(t, err)
	assert.Equal(t, MessageTypeAuthRequest, msg.Type)
	assert.Nil(t, msg.AuthRequest) // No payload set.
}

// --- Factory function tests ---

func TestNewAuthRequest(t *testing.T) {
	msg := NewAuthRequest("tok", "v2", "sub")
	assert.Equal(t, MessageTypeAuthRequest, msg.Type)
	require.NotNil(t, msg.AuthRequest)
	assert.Equal(t, "tok", msg.AuthRequest.Token)
	assert.Equal(t, "v2", msg.AuthRequest.Version)
	assert.Equal(t, "sub", msg.AuthRequest.Subdomain)
}

func TestNewAuthResponse(t *testing.T) {
	msg := NewAuthResponse(true, "", "sub", "https://sub.example.com", "sess-1")
	assert.Equal(t, MessageTypeAuthResponse, msg.Type)
	require.NotNil(t, msg.AuthResponse)
	assert.True(t, msg.AuthResponse.Success)
	assert.Empty(t, msg.AuthResponse.Error)
	assert.Equal(t, "sub", msg.AuthResponse.Subdomain)
	assert.Equal(t, "https://sub.example.com", msg.AuthResponse.PublicURL)
	assert.Equal(t, "sess-1", msg.AuthResponse.SessionID)
}

func TestNewAuthResponse_Error(t *testing.T) {
	msg := NewAuthResponse(false, "invalid token", "", "", "")
	require.NotNil(t, msg.AuthResponse)
	assert.False(t, msg.AuthResponse.Success)
	assert.Equal(t, "invalid token", msg.AuthResponse.Error)
}

func TestNewRegisterRequest(t *testing.T) {
	msg := NewRegisterRequest(8080, ProtocolHTTP, "myapp", "", "")
	assert.Equal(t, MessageTypeRegisterRequest, msg.Type)
	require.NotNil(t, msg.RegisterRequest)
	assert.Equal(t, uint32(8080), msg.RegisterRequest.LocalPort)
	assert.Equal(t, ProtocolHTTP, msg.RegisterRequest.Protocol)
	assert.Equal(t, "myapp", msg.RegisterRequest.Subdomain)
}

func TestNewRegisterResponse(t *testing.T) {
	msg := NewRegisterResponse(true, "", "tunnel-1", "https://myapp.example.com", 0)
	assert.Equal(t, MessageTypeRegisterResponse, msg.Type)
	require.NotNil(t, msg.RegisterResponse)
	assert.True(t, msg.RegisterResponse.Success)
	assert.Equal(t, "tunnel-1", msg.RegisterResponse.TunnelID)
	assert.Equal(t, "https://myapp.example.com", msg.RegisterResponse.PublicURL)
}

func TestNewRegisterResponse_WithTCPPort(t *testing.T) {
	msg := NewRegisterResponse(true, "", "tcp-1", "", 15000)
	require.NotNil(t, msg.RegisterResponse)
	assert.Equal(t, uint32(15000), msg.RegisterResponse.TCPPort)
}

func TestNewRegisterResponse_Error(t *testing.T) {
	msg := NewRegisterResponse(false, "subdomain taken", "", "", 0)
	require.NotNil(t, msg.RegisterResponse)
	assert.False(t, msg.RegisterResponse.Success)
	assert.Equal(t, "subdomain taken", msg.RegisterResponse.Error)
}

func TestNewPingRequest(t *testing.T) {
	msg := NewPingRequest(123)
	assert.Equal(t, MessageTypePingRequest, msg.Type)
	require.NotNil(t, msg.PingRequest)
	assert.Equal(t, uint64(123), msg.PingRequest.PingID)
	assert.NotZero(t, msg.PingRequest.Timestamp)
}

func TestNewPingResponse(t *testing.T) {
	msg := NewPingResponse(456)
	assert.Equal(t, MessageTypePingResponse, msg.Type)
	require.NotNil(t, msg.PingResponse)
	assert.Equal(t, uint64(456), msg.PingResponse.PingID)
	assert.NotZero(t, msg.PingResponse.Timestamp)
}

func TestNewStreamRequest(t *testing.T) {
	msg := NewStreamRequest("tunnel-1", "req-abc", "192.168.1.1:5000", ProtocolHTTP)
	assert.Equal(t, MessageTypeStreamRequest, msg.Type)
	require.NotNil(t, msg.StreamRequest)
	assert.Equal(t, "tunnel-1", msg.StreamRequest.TunnelID)
	assert.Equal(t, "req-abc", msg.StreamRequest.RequestID)
	assert.Equal(t, "192.168.1.1:5000", msg.StreamRequest.RemoteAddr)
	assert.Equal(t, ProtocolHTTP, msg.StreamRequest.Protocol)
}

func TestNewStreamResponse(t *testing.T) {
	msg := NewStreamResponse("req-abc", true, "")
	assert.Equal(t, MessageTypeStreamResponse, msg.Type)
	require.NotNil(t, msg.StreamResponse)
	assert.Equal(t, "req-abc", msg.StreamResponse.RequestID)
	assert.True(t, msg.StreamResponse.Accepted)
	assert.Empty(t, msg.StreamResponse.Error)
}

func TestNewStreamResponse_Rejected(t *testing.T) {
	msg := NewStreamResponse("req-abc", false, "connection refused")
	require.NotNil(t, msg.StreamResponse)
	assert.False(t, msg.StreamResponse.Accepted)
	assert.Equal(t, "connection refused", msg.StreamResponse.Error)
}

func TestNewCloseRequest(t *testing.T) {
	msg := NewCloseRequest("tunnel-1", "shutdown")
	assert.Equal(t, MessageTypeCloseRequest, msg.Type)
	require.NotNil(t, msg.CloseRequest)
	assert.Equal(t, "tunnel-1", msg.CloseRequest.TunnelID)
	assert.Equal(t, "shutdown", msg.CloseRequest.Reason)
}

func TestNewCloseResponse(t *testing.T) {
	msg := NewCloseResponse(true)
	assert.Equal(t, MessageTypeCloseResponse, msg.Type)
	require.NotNil(t, msg.CloseResponse)
	assert.True(t, msg.CloseResponse.Success)
}

func TestNewCloseResponse_Failure(t *testing.T) {
	msg := NewCloseResponse(false)
	require.NotNil(t, msg.CloseResponse)
	assert.False(t, msg.CloseResponse.Success)
}

func TestNewP2POfferRequest(t *testing.T) {
	msg := NewP2POfferRequest("tunnel-1", "Full Cone", "1.2.3.4:5000", "192.168.1.1:5000", "cHViS2V5", "myapp")
	assert.Equal(t, MessageTypeP2POfferRequest, msg.Type)
	require.NotNil(t, msg.P2POfferRequest)
	assert.Equal(t, "tunnel-1", msg.P2POfferRequest.TunnelID)
	assert.Equal(t, "Full Cone", msg.P2POfferRequest.NATType)
	assert.Equal(t, "1.2.3.4:5000", msg.P2POfferRequest.PublicAddr)
	assert.Equal(t, "192.168.1.1:5000", msg.P2POfferRequest.LocalAddr)
	assert.Equal(t, "cHViS2V5", msg.P2POfferRequest.PublicKey)
	assert.Equal(t, "myapp", msg.P2POfferRequest.TargetSubdomain)
}

func TestNewP2POfferResponse(t *testing.T) {
	msg := NewP2POfferResponse(true, "", "5.6.7.8:6000", "Restricted Cone", "cGVlcktleQ==", "tunnel-2")
	assert.Equal(t, MessageTypeP2POfferResponse, msg.Type)
	require.NotNil(t, msg.P2POfferResponse)
	assert.True(t, msg.P2POfferResponse.Success)
	assert.Empty(t, msg.P2POfferResponse.Error)
	assert.Equal(t, "5.6.7.8:6000", msg.P2POfferResponse.PeerAddr)
	assert.Equal(t, "Restricted Cone", msg.P2POfferResponse.PeerNATType)
	assert.Equal(t, "cGVlcktleQ==", msg.P2POfferResponse.PeerPublicKey)
	assert.Equal(t, "tunnel-2", msg.P2POfferResponse.PeerTunnelID)
}

func TestNewP2POfferResponse_Error(t *testing.T) {
	msg := NewP2POfferResponse(false, "no peer found", "", "", "", "")
	require.NotNil(t, msg.P2POfferResponse)
	assert.False(t, msg.P2POfferResponse.Success)
	assert.Equal(t, "no peer found", msg.P2POfferResponse.Error)
}

func TestNewP2PCandidates(t *testing.T) {
	candidates := []string{"1.2.3.4:5000", "5.6.7.8:6000"}
	msg := NewP2PCandidates("tunnel-1", candidates)
	assert.Equal(t, MessageTypeP2PCandidates, msg.Type)
	require.NotNil(t, msg.P2PCandidates)
	assert.Equal(t, "tunnel-1", msg.P2PCandidates.TunnelID)
	assert.Equal(t, candidates, msg.P2PCandidates.Candidates)
}

func TestNewP2PCandidates_Empty(t *testing.T) {
	msg := NewP2PCandidates("tunnel-1", nil)
	require.NotNil(t, msg.P2PCandidates)
	assert.Nil(t, msg.P2PCandidates.Candidates)
}

func TestNewP2PResult(t *testing.T) {
	msg := NewP2PResult("tunnel-1", true, "1.2.3.4:5000", "")
	assert.Equal(t, MessageTypeP2PResult, msg.Type)
	require.NotNil(t, msg.P2PResult)
	assert.Equal(t, "tunnel-1", msg.P2PResult.TunnelID)
	assert.True(t, msg.P2PResult.Success)
	assert.Equal(t, "1.2.3.4:5000", msg.P2PResult.PeerAddr)
	assert.Empty(t, msg.P2PResult.Error)
}

func TestNewP2PResult_Failure(t *testing.T) {
	msg := NewP2PResult("tunnel-1", false, "", "timeout")
	require.NotNil(t, msg.P2PResult)
	assert.False(t, msg.P2PResult.Success)
	assert.Equal(t, "timeout", msg.P2PResult.Error)
}

// --- Round-trip tests for all message types ---

func TestRoundTrip_AuthResponse(t *testing.T) {
	original := NewAuthResponse(true, "", "app", "https://app.worm.io", "s-1")
	data, err := original.Encode()
	require.NoError(t, err)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)
	assert.Equal(t, MessageTypeAuthResponse, decoded.Type)
	require.NotNil(t, decoded.AuthResponse)
	assert.True(t, decoded.AuthResponse.Success)
	assert.Equal(t, "app", decoded.AuthResponse.Subdomain)
}

func TestRoundTrip_RegisterRequest(t *testing.T) {
	original := NewRegisterRequest(3000, ProtocolTCP, "tcp-tunnel", "", "")
	data, err := original.Encode()
	require.NoError(t, err)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)
	assert.Equal(t, MessageTypeRegisterRequest, decoded.Type)
	require.NotNil(t, decoded.RegisterRequest)
	assert.Equal(t, uint32(3000), decoded.RegisterRequest.LocalPort)
	assert.Equal(t, ProtocolTCP, decoded.RegisterRequest.Protocol)
}

func TestRoundTrip_PingRequest(t *testing.T) {
	original := NewPingRequest(999)
	data, err := original.Encode()
	require.NoError(t, err)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)
	assert.Equal(t, MessageTypePingRequest, decoded.Type)
	require.NotNil(t, decoded.PingRequest)
	assert.Equal(t, uint64(999), decoded.PingRequest.PingID)
}

func TestRoundTrip_StreamRequest(t *testing.T) {
	original := NewStreamRequest("t-1", "r-1", "10.0.0.1:80", ProtocolWebSocket)
	data, err := original.Encode()
	require.NoError(t, err)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)
	assert.Equal(t, MessageTypeStreamRequest, decoded.Type)
	require.NotNil(t, decoded.StreamRequest)
	assert.Equal(t, "t-1", decoded.StreamRequest.TunnelID)
	assert.Equal(t, ProtocolWebSocket, decoded.StreamRequest.Protocol)
}

func TestRoundTrip_CloseRequest(t *testing.T) {
	original := NewCloseRequest("t-1", "user disconnect")
	data, err := original.Encode()
	require.NoError(t, err)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)
	assert.Equal(t, MessageTypeCloseRequest, decoded.Type)
	require.NotNil(t, decoded.CloseRequest)
	assert.Equal(t, "t-1", decoded.CloseRequest.TunnelID)
	assert.Equal(t, "user disconnect", decoded.CloseRequest.Reason)
}

func TestRoundTrip_P2POfferRequest(t *testing.T) {
	original := NewP2POfferRequest("t-1", "Full Cone", "1.2.3.4:5000", "192.168.1.1:5000", "key123", "myapp")
	data, err := original.Encode()
	require.NoError(t, err)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)
	assert.Equal(t, MessageTypeP2POfferRequest, decoded.Type)
	require.NotNil(t, decoded.P2POfferRequest)
	assert.Equal(t, "Full Cone", decoded.P2POfferRequest.NATType)
	assert.Equal(t, "key123", decoded.P2POfferRequest.PublicKey)
	assert.Equal(t, "myapp", decoded.P2POfferRequest.TargetSubdomain)
}

func TestRoundTrip_P2PResult(t *testing.T) {
	original := NewP2PResult("t-1", true, "1.2.3.4:5000", "")
	data, err := original.Encode()
	require.NoError(t, err)

	decoded, err := DecodeControlMessage(data)
	require.NoError(t, err)
	assert.Equal(t, MessageTypeP2PResult, decoded.Type)
	require.NotNil(t, decoded.P2PResult)
	assert.True(t, decoded.P2PResult.Success)
	assert.Equal(t, "1.2.3.4:5000", decoded.P2PResult.PeerAddr)
}

// --- Protobuf encoding verification ---

// TestControlMessage_EncodesAsProtobuf verifies that Encode() produces valid
// protobuf binary (not JSON) by checking the output is not valid JSON and can
// be unmarshalled with the protobuf library.
func TestControlMessage_EncodesAsProtobuf(t *testing.T) {
	msg := NewAuthRequest("token123", "v1.0.0", "myapp")
	data, err := msg.Encode()
	require.NoError(t, err)
	require.NotEmpty(t, data)

	// Output must NOT be valid JSON.
	var jsonCheck map[string]any
	assert.Error(t, json.Unmarshal(data, &jsonCheck), "Encode() should produce protobuf, not JSON")

	// Output must be valid protobuf: re-decode using raw proto library.
	pbMsg := &pbpkg.ControlMessage{}
	require.NoError(t, proto.Unmarshal(data, pbMsg), "Encode() output should be parseable as protobuf")
}

// TestControlMessage_EncodeJSON verifies that EncodeJSON() produces valid JSON.
func TestControlMessage_EncodeJSON(t *testing.T) {
	msg := NewPingRequest(42)
	data, err := msg.EncodeJSON()
	require.NoError(t, err)

	// Must be valid JSON.
	var jsonCheck map[string]any
	require.NoError(t, json.Unmarshal(data, &jsonCheck))
}

// --- JSON backward-compatibility (fallback) ---

// TestDecodeControlMessage_JSONFallback verifies that a JSON-encoded message
// (as sent by old v1 clients) is correctly decoded when protobuf parse fails.
func TestDecodeControlMessage_JSONFallback(t *testing.T) {
	// Simulate a v1 client sending a JSON-encoded AuthRequest.
	jsonPayload := `{"type":1,"auth_request":{"token":"old-token","version":"v0.3.0","subdomain":"legacy"}}`

	decoded, err := DecodeControlMessage([]byte(" \r\n\t" + jsonPayload))
	require.NoError(t, err)
	require.NotNil(t, decoded.AuthRequest)
	assert.Equal(t, "old-token", decoded.AuthRequest.Token)
	assert.Equal(t, "v0.3.0", decoded.AuthRequest.Version)
	assert.Equal(t, "legacy", decoded.AuthRequest.Subdomain)
}

// TestDecodeControlMessage_JSONFallback_P2PResult verifies JSON fallback for P2P messages.
func TestDecodeControlMessage_JSONFallback_P2PResult(t *testing.T) {
	jsonPayload := `{"type":16,"p2p_result":{"tunnel_id":"t-1","success":true,"peer_addr":"1.2.3.4:5000"}}`

	decoded, err := DecodeControlMessage([]byte(jsonPayload))
	require.NoError(t, err)
	require.NotNil(t, decoded.P2PResult)
	assert.True(t, decoded.P2PResult.Success)
	assert.Equal(t, "1.2.3.4:5000", decoded.P2PResult.PeerAddr)
}

// TestDecodeControlMessage_BothFormats verifies that protobuf-encoded and
// JSON-encoded messages produce equivalent results for the same content.
func TestDecodeControlMessage_BothFormats(t *testing.T) {
	original := NewRegisterRequest(8080, ProtocolHTTP, "testapp", "myhost.example.com", "/api")

	// Decode from protobuf.
	pbData, err := original.Encode()
	require.NoError(t, err)
	fromPB, err := DecodeControlMessage(pbData)
	require.NoError(t, err)

	// Decode from JSON.
	jsonData, err := original.EncodeJSON()
	require.NoError(t, err)
	fromJSON, err := DecodeControlMessage(jsonData)
	require.NoError(t, err)

	// Both should yield the same result.
	require.NotNil(t, fromPB.RegisterRequest)
	require.NotNil(t, fromJSON.RegisterRequest)
	assert.Equal(t, fromPB.RegisterRequest.LocalPort, fromJSON.RegisterRequest.LocalPort)
	assert.Equal(t, fromPB.RegisterRequest.Subdomain, fromJSON.RegisterRequest.Subdomain)
	assert.Equal(t, fromPB.RegisterRequest.Hostname, fromJSON.RegisterRequest.Hostname)
	assert.Equal(t, fromPB.RegisterRequest.PathPrefix, fromJSON.RegisterRequest.PathPrefix)
}

// --- DecodeControlMessage must reject fully-empty UNKNOWN messages ---

// TestDecodeControlMessage_RejectsEmptyProtobuf verifies that bytes which
// protobuf-unmarshal "successfully" into an all-zero message (Type ==
// UNKNOWN, no payload) are rejected rather than silently treated as a
// valid decode — this is exactly the shape that malformed/garbage input
// collapses into under protobuf's permissive wire format.
func TestDecodeControlMessage_RejectsEmptyProtobuf(t *testing.T) {
	msg := &ControlMessage{} // Type defaults to MessageTypeUnknown, no payload.
	data, err := msg.Encode()
	require.NoError(t, err)

	_, decErr := DecodeControlMessage(data)
	assert.Error(t, decErr)
}

// TestDecodeControlMessage_RejectsGarbageBytes covers this more directly:
// arbitrary bytes that aren't a valid control
// message at all must return an error, not an empty-but-"successful"
// ControlMessage.
func TestDecodeControlMessage_RejectsGarbageBytes(t *testing.T) {
	garbageInputs := [][]byte{
		{},                      // Empty input: protobuf unmarshals this to a zero message trivially.
		{0x00, 0x00, 0x00},      // Looks like padding/zeros.
		[]byte("not a message"), // Plain text, not protobuf or JSON.
	}
	for _, data := range garbageInputs {
		_, decErr := DecodeControlMessage(data)
		assert.Error(t, decErr, "garbage input %q should not decode successfully", data)
	}
}

// TestDecodeControlMessage_AllowsUnrecognizedButNonEmptyType verifies
// that a deliberate, forward-compatible message using a MessageType this
// build doesn't recognize (but that isn't the zero UNKNOWN sentinel) is
// still accepted — the rejection logic only targets the fully-empty
// garbage shape, not legitimate protocol evolution.
func TestDecodeControlMessage_AllowsUnrecognizedButNonEmptyType(t *testing.T) {
	msg := &ControlMessage{Type: MessageType(255)}
	data, err := msg.Encode()
	require.NoError(t, err)

	decoded, decErr := DecodeControlMessage(data)
	require.NoError(t, decErr)
	assert.Equal(t, MessageType(255), decoded.Type)
}

// TestDecodeControlMessage_RejectsEmptyJSON mirrors the protobuf case for
// the JSON fallback path: `{}` parses to a valid-looking-but-empty
// ControlMessage and should be rejected the same way.
func TestDecodeControlMessage_RejectsEmptyJSON(t *testing.T) {
	_, decErr := DecodeControlMessage([]byte("{}"))
	assert.Error(t, decErr)
}

// --- WriteControlMessage / ReadControlMessage framing ---

// TestWriteReadControlMessage_RoundTrip verifies the length-prefix framing works
// for all common message types.
func TestWriteReadControlMessage_RoundTrip(t *testing.T) {
	msgs := []*ControlMessage{
		NewAuthRequest("tok", "v1", "sub"),
		NewAuthResponse(true, "", "sub", "https://sub.example.com", "sess"),
		NewRegisterRequest(9000, ProtocolTCP, "app", "", ""),
		NewRegisterResponse(true, "", "tid", "https://app.worm.io", 9001),
		NewPingRequest(77),
		NewPingResponse(77),
		NewStreamRequest("t-1", "r-1", "10.0.0.1:80", ProtocolHTTP),
		NewStreamResponse("r-1", true, ""),
		NewCloseRequest("t-1", "shutdown"),
		NewCloseResponse(true),
		NewP2POfferRequest("t-1", "Full Cone", "1.2.3.4:5000", "192.168.1.1:5000", "pubkey", "myapp"),
		NewP2POfferResponse(true, "", "5.6.7.8:6000", "Restricted", "peerkey", "t-2"),
		NewP2PCandidates("t-1", []string{"1.1.1.1:100", "2.2.2.2:200"}),
		NewP2PResult("t-1", true, "1.2.3.4:5000", ""),
	}

	for _, original := range msgs {
		t.Run(fmt.Sprintf("type_%d", original.Type), func(t *testing.T) {
			var buf bytes.Buffer
			err := WriteControlMessage(&buf, original)
			require.NoError(t, err)

			decoded, err := ReadControlMessage(&buf)
			require.NoError(t, err)
			assert.Equal(t, original.Type, decoded.Type)
		})
	}
}

// TestReadControlMessage_TooLarge verifies that oversized messages are rejected.
func TestReadControlMessage_TooLarge(t *testing.T) {
	var buf bytes.Buffer
	// Write a 4-byte length header indicating 2MB (> maxControlMessageSize).
	buf.Write([]byte{0x00, 0x20, 0x00, 0x01}) // 2097153 bytes
	_, err := ReadControlMessage(&buf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too large")
}

// TestReadControlMessage_ZeroLength verifies that 0-length control frames are rejected.
func TestReadControlMessage_ZeroLength(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x00, 0x00, 0x00})
	_, err := ReadControlMessage(&buf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty")
}

type shortControlWriter struct{}

func (shortControlWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
func TestWriteControlMessageRejectsShortWrite(t *testing.T) {
	require.ErrorIs(t, WriteControlMessage(shortControlWriter{}, NewAuthRequest("token", "v1", "app")), io.ErrShortWrite)
}

type writeCountWriter struct {
	bytes.Buffer
	writes int
}

func (w *writeCountWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p)
}

// TestWriteControlMessage_SingleWrite verifies the length prefix and payload
// are written in a single Write call.
func TestWriteControlMessage_SingleWrite(t *testing.T) {
	var w writeCountWriter
	msg := NewAuthRequest("token", "v1", "app")
	require.NoError(t, WriteControlMessage(&w, msg))
	assert.Equal(t, 1, w.writes, "WriteControlMessage must coalesce header and payload into one Write")

	decoded, err := ReadControlMessage(&w.Buffer)
	require.NoError(t, err)
	assert.Equal(t, MessageTypeAuthRequest, decoded.Type)
}

// TestWriteControlMessage_TooLarge verifies oversized messages are rejected on write.
func TestWriteControlMessage_TooLarge(t *testing.T) {
	big := make([]byte, maxControlMessageSize+1)
	msg := NewAuthRequest(string(big), "v1", "app")
	var buf bytes.Buffer
	err := WriteControlMessage(&buf, msg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too large")
	assert.Zero(t, buf.Len())
}

// TestWriteReadControlMessage_Sequential verifies that multiple messages can
// be written and read sequentially from the same stream.
func TestWriteReadControlMessage_Sequential(t *testing.T) {
	var buf bytes.Buffer

	msgs := []*ControlMessage{
		NewPingRequest(1),
		NewPingRequest(2),
		NewPingRequest(3),
	}

	for _, m := range msgs {
		require.NoError(t, WriteControlMessage(&buf, m))
	}

	for i := range msgs {
		decoded, err := ReadControlMessage(&buf)
		require.NoError(t, err)
		require.NotNil(t, decoded.PingRequest)
		assert.Equal(t, uint64(i+1), decoded.PingRequest.PingID)
	}
}

// --- Benchmark ---

// BenchmarkEncode_Protobuf measures Protobuf encoding performance.
func BenchmarkEncode_Protobuf(b *testing.B) {
	msg := NewStreamRequest("tunnel-1", "req-bench", "10.0.0.1:8080", ProtocolHTTP)
	b.ResetTimer()
	for range b.N {
		_, _ = msg.Encode()
	}
}

// BenchmarkEncode_JSON measures JSON encoding performance for comparison.
func BenchmarkEncode_JSON(b *testing.B) {
	msg := NewStreamRequest("tunnel-1", "req-bench", "10.0.0.1:8080", ProtocolHTTP)
	b.ResetTimer()
	for range b.N {
		_, _ = msg.EncodeJSON()
	}
}

// BenchmarkDecode_Protobuf measures Protobuf decoding performance.
func BenchmarkDecode_Protobuf(b *testing.B) {
	msg := NewStreamRequest("tunnel-1", "req-bench", "10.0.0.1:8080", ProtocolHTTP)
	data, _ := msg.Encode()
	b.ResetTimer()
	for range b.N {
		_, _ = DecodeControlMessage(data)
	}
}

// BenchmarkDecode_JSON measures JSON decoding performance for comparison.
func BenchmarkDecode_JSON(b *testing.B) {
	msg := NewStreamRequest("tunnel-1", "req-bench", "10.0.0.1:8080", ProtocolHTTP)
	data, _ := msg.EncodeJSON()
	b.ResetTimer()
	for range b.N {
		_, _ = DecodeControlMessage(data)
	}
}

// BenchmarkWriteReadControlMessage measures the full length-prefix frame cycle.
func BenchmarkWriteReadControlMessage(b *testing.B) {
	msg := NewStreamRequest("tunnel-1", "req-bench", "10.0.0.1:8080", ProtocolHTTP)
	b.ResetTimer()
	for range b.N {
		var buf bytes.Buffer
		_ = WriteControlMessage(&buf, msg)
		_, _ = ReadControlMessage(&buf)
	}
}

// --- MessageType constants ---

func TestMessageTypeConstants(t *testing.T) {
	// Verify message type constant values are distinct and sequential.
	types := []MessageType{
		MessageTypeUnknown,
		MessageTypeAuthRequest,
		MessageTypeAuthResponse,
		MessageTypeRegisterRequest,
		MessageTypeRegisterResponse,
		MessageTypePingRequest,
		MessageTypePingResponse,
		MessageTypeStreamRequest,
		MessageTypeStreamResponse,
		MessageTypeStatsRequest,
		MessageTypeStatsResponse,
		MessageTypeCloseRequest,
		MessageTypeCloseResponse,
		MessageTypeP2POfferRequest,
		MessageTypeP2POfferResponse,
		MessageTypeP2PCandidates,
		MessageTypeP2PResult,
	}

	seen := make(map[MessageType]bool)
	for _, mt := range types {
		assert.False(t, seen[mt], "duplicate MessageType value: %d", mt)
		seen[mt] = true
	}
}

// --- ProtocolConstants ---

func TestProtocolConstants(t *testing.T) {
	protocols := []Protocol{
		ProtocolUnknown,
		ProtocolHTTP,
		ProtocolHTTPS,
		ProtocolTCP,
		ProtocolUDP,
		ProtocolWebSocket,
		ProtocolGRPC,
	}

	seen := make(map[Protocol]bool)
	for _, p := range protocols {
		assert.False(t, seen[p], "duplicate Protocol value: %d", p)
		seen[p] = true
	}
}

func TestRegistrationCapabilities(t *testing.T) {
	req := NewRegisterRequest(8443, ProtocolHTTPS, "shop", "", "")
	for _, caps := range [][]string{nil, {HTTPStreaming, VerifiedHTTPS}} {
		req.RegisterRequest.Capabilities = caps
		for _, encode := range []func() ([]byte, error){req.Encode, req.EncodeJSON} {
			raw, err := encode()
			require.NoError(t, err)
			got, err := DecodeControlMessage(raw)
			require.NoError(t, err)
			require.Equal(t, req.RegisterRequest, got.RegisterRequest)
		}
	}
}
