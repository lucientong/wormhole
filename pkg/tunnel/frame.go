package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Frame protocol constants.
const (
	// FrameVersion is the current protocol version.
	FrameVersion uint8 = 1

	// FrameHeaderSize is the size of the frame header in bytes:
	// [Version:1][Type:1][StreamID:4][Length:4] = 10 bytes.
	FrameHeaderSize = 10

	// MaxFramePayloadSize is the maximum payload size (16MB).
	MaxFramePayloadSize = 16 * 1024 * 1024

	// DefaultFramePayloadSize is the default payload size (32KB).
	DefaultFramePayloadSize = 32 * 1024
)

// FrameType represents the type of a frame.
type FrameType uint8

// Frame types.
const (
	// FrameData carries stream data.
	FrameData FrameType = 0x01

	// FrameWindowUpdate updates the flow control window.
	FrameWindowUpdate FrameType = 0x02

	// FramePing is used for keep-alive.
	FramePing FrameType = 0x03

	// FramePong is the response to a ping frame.
	FramePong FrameType = 0x04

	// FrameClose signals stream closure.
	FrameClose FrameType = 0x05

	// FrameHandshake is used for initial handshake.
	FrameHandshake FrameType = 0x06

	// FrameError signals an error condition.
	FrameError FrameType = 0x07
)

// String returns the string representation of the frame type.
func (t FrameType) String() string {
	switch t {
	case FrameData:
		return "DATA"
	case FrameWindowUpdate:
		return "WINDOW_UPDATE"
	case FramePing:
		return "PING"
	case FramePong:
		return "PONG"
	case FrameClose:
		return "CLOSE"
	case FrameHandshake:
		return "HANDSHAKE"
	case FrameError:
		return "ERROR"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

// IsValid returns whether the frame type is valid.
func (t FrameType) IsValid() bool {
	return t >= FrameData && t <= FrameError // FrameError is 0x07
}

// timeoutError implements net.Error so callers checking net.Error.Timeout()
// recognize stream read/write deadline expirations cleanly.
type timeoutError struct {
	msg string
}

func (e *timeoutError) Error() string   { return e.msg }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

// Frame errors.
var (
	ErrInvalidVersion     = errors.New("tunnel: invalid frame version")
	ErrInvalidFrameType   = errors.New("tunnel: invalid frame type")
	ErrPayloadTooLarge    = errors.New("tunnel: payload too large")
	ErrInvalidStreamID    = errors.New("tunnel: invalid stream ID")
	ErrUnexpectedEOF      = errors.New("tunnel: unexpected EOF")
	ErrStreamClosed       = errors.New("tunnel: stream closed")
	ErrStreamAlreadyExist = errors.New("tunnel: stream already exists")
	ErrTimeout            = error(&timeoutError{msg: "tunnel: operation timeout"})
	ErrMuxClosed          = errors.New("tunnel: mux closed")
)

// Frame represents a single protocol frame.
//
// Frame format:
//
//	+----------+----------+------------+----------+------------------+
//	| Version  |   Type   |  StreamID  |  Length  |     Payload      |
//	|  1 byte  |  1 byte  |  4 bytes   |  4 bytes |    N bytes       |
//	+----------+----------+------------+----------+------------------+
type Frame struct {
	// Version is the protocol version (always 1 for now).
	Version uint8

	// Type indicates the frame type.
	Type FrameType

	// StreamID identifies the stream this frame belongs to.
	// StreamID 0 is reserved for connection-level frames.
	StreamID uint32

	// Payload contains the frame data.
	// The length is stored in the header but derived from len(Payload).
	Payload []byte

	// pooledBuf holds the sync.Pool pointer when Payload was borrowed from
	// Mux.dataBufPool (send) or Mux.recvBufPool (recv). Storing the pointer
	// directly avoids the `&full` heap escape when returning buffers to the
	// pool. Frames constructed via New* helpers or Clone leave this nil.
	pooledBuf *[]byte

	// pooledFrame marks this Frame struct itself as borrowed from
	// Mux.framePool so sendLoop/writeFrame/recvLoop knows to return it.
	pooledFrame bool

	// inline stores small fixed-size control payloads (WINDOW_UPDATE, PING,
	// PONG) when decoding pooled frames, avoiding a 4-byte heap allocation.
	inline [4]byte
}

// NewFrame creates a new frame with the given parameters.
func NewFrame(frameType FrameType, streamID uint32, payload []byte) *Frame {
	return &Frame{
		Version:  FrameVersion,
		Type:     frameType,
		StreamID: streamID,
		Payload:  payload,
	}
}

// NewDataFrame creates a new data frame.
func NewDataFrame(streamID uint32, payload []byte) *Frame {
	return NewFrame(FrameData, streamID, payload)
}

// NewWindowUpdateFrame creates a new window update frame.
func NewWindowUpdateFrame(streamID uint32, increment uint32) *Frame {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, increment)
	return NewFrame(FrameWindowUpdate, streamID, payload)
}

// NewPingFrame creates a new ping frame.
func NewPingFrame(pingID uint32) *Frame {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, pingID)
	return NewFrame(FramePing, 0, payload)
}

// NewPongFrame creates a new pong (ping response) frame.
func NewPongFrame(pingID uint32) *Frame {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, pingID)
	return NewFrame(FramePong, 0, payload)
}

// NewCloseFrame creates a new close frame.
func NewCloseFrame(streamID uint32) *Frame {
	return NewFrame(FrameClose, streamID, nil)
}

// NewHandshakeFrame creates a new handshake frame.
func NewHandshakeFrame(payload []byte) *Frame {
	return NewFrame(FrameHandshake, 0, payload)
}

// NewErrorFrame creates a new error frame.
func NewErrorFrame(streamID uint32, code uint32, message string) *Frame {
	payload := make([]byte, 4+len(message))
	binary.BigEndian.PutUint32(payload[:4], code)
	copy(payload[4:], message)
	return NewFrame(FrameError, streamID, payload)
}

// Length returns the payload length.
func (f *Frame) Length() uint32 {
	return uint32(len(f.Payload)) // #nosec G115 - len() is always non-negative and bounded by MaxFramePayloadSize (16MB)
}

// TotalSize returns the total frame size including header.
func (f *Frame) TotalSize() int {
	return FrameHeaderSize + len(f.Payload)
}

// IsConnectionLevel returns true if this is a connection-level frame.
func (f *Frame) IsConnectionLevel() bool {
	return f.StreamID == 0
}

// Validate checks if the frame is valid.
func (f *Frame) Validate() error {
	if f.Version != FrameVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidVersion, f.Version, FrameVersion)
	}
	if !f.Type.IsValid() {
		return fmt.Errorf("%w: %d", ErrInvalidFrameType, f.Type)
	}
	if len(f.Payload) > MaxFramePayloadSize {
		return fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(f.Payload), MaxFramePayloadSize)
	}
	return nil
}

// String returns a string representation of the frame.
func (f *Frame) String() string {
	return fmt.Sprintf("Frame{Version:%d, Type:%s, StreamID:%d, Length:%d}",
		f.Version, f.Type, f.StreamID, f.Length())
}

// Clone creates a deep copy of the frame.
func (f *Frame) Clone() *Frame {
	clone := &Frame{
		Version:  f.Version,
		Type:     f.Type,
		StreamID: f.StreamID,
	}
	if len(f.Payload) > 0 {
		clone.Payload = make([]byte, len(f.Payload))
		copy(clone.Payload, f.Payload)
	}
	return clone
}

// FrameCodec handles encoding and decoding of frames.
// It is safe for concurrent use.
type FrameCodec struct {
	maxPayloadSize uint32
}

// FrameCodecOption is a function that configures a FrameCodec.
type FrameCodecOption func(*FrameCodec)

// WithMaxPayloadSize sets the maximum payload size.
func WithMaxPayloadSize(size uint32) FrameCodecOption {
	return func(c *FrameCodec) {
		c.maxPayloadSize = size
	}
}

// NewFrameCodec creates a new frame codec with the given options.
func NewFrameCodec(opts ...FrameCodecOption) *FrameCodec {
	c := &FrameCodec{
		maxPayloadSize: MaxFramePayloadSize,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// DefaultCodec is the default frame codec.
var DefaultCodec = NewFrameCodec()

// Encode writes the frame to the writer.
func (c *FrameCodec) Encode(w io.Writer, f *Frame) error {
	var header [FrameHeaderSize]byte
	return c.encodeWithHeader(w, f, &header)
}

// encodeWithHeader writes f to w using caller-provided header scratch space so
// hot paths (Mux.sendLoop/writeFrame) avoid heap-escaping a 10-byte header
// array on every frame.
func (c *FrameCodec) encodeWithHeader(w io.Writer, f *Frame, header *[FrameHeaderSize]byte) error {
	if err := f.Validate(); err != nil {
		return err
	}
	if uint32(len(f.Payload)) > c.maxPayloadSize { // #nosec G115 - validated by f.Validate() above
		return fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(f.Payload), c.maxPayloadSize)
	}

	header[0] = f.Version
	header[1] = byte(f.Type)
	binary.BigEndian.PutUint32(header[2:6], f.StreamID)
	binary.BigEndian.PutUint32(header[6:10], uint32(len(f.Payload))) // #nosec G115 - validated above

	// Write header
	if _, err := w.Write(header[:]); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	// Write payload
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); err != nil {
			return fmt.Errorf("write payload: %w", err)
		}
	}

	return nil
}

// Decode reads a frame from the reader.
func (c *FrameCodec) Decode(r io.Reader) (*Frame, error) {
	var header [FrameHeaderSize]byte
	return c.decodePooled(r, &header, nil, nil, 0)
}

// decodePooled reads a frame from r using caller-provided header scratch space.
// When framePool and recvPool are non-nil, FrameData payloads of size <=
// maxPooledSize are read directly into a pooled buffer and Frame structs are
// borrowed from framePool; fixed 4-byte control payloads (WINDOW_UPDATE, PING,
// PONG) are read directly into Frame.inline. Callers own returned
// pooledBuf/pooledFrame and must return them to the respective pools once
// finished (or transfer pooledBuf ownership to Stream).
func (c *FrameCodec) decodePooled(r io.Reader, header *[FrameHeaderSize]byte, framePool, recvPool *sync.Pool, maxPooledSize int) (*Frame, error) {
	if err := readFrameHeader(r, header); err != nil {
		return nil, err
	}

	// Parse header
	version := header[0]
	frameType := FrameType(header[1])
	streamID := binary.BigEndian.Uint32(header[2:6])
	length := binary.BigEndian.Uint32(header[6:10])

	if err := c.validateWireHeader(version, frameType, length); err != nil {
		return nil, err
	}

	var f *Frame
	if framePool != nil {
		f = framePool.Get().(*Frame)
		f.pooledFrame = true
	} else {
		f = &Frame{}
	}
	f.Version = version
	f.Type = frameType
	f.StreamID = streamID
	f.Payload = nil
	f.pooledBuf = nil

	// Read payload
	if length > 0 {
		switch {
		case framePool != nil && frameType.fixedPayload():
			f.Payload = f.inline[:4]
		case recvPool != nil && frameType == FrameData && int(length) <= maxPooledSize:
			bufPtr := recvPool.Get().(*[]byte)
			f.pooledBuf = bufPtr
			f.Payload = (*bufPtr)[:length]
		default:
			f.Payload = make([]byte, length)
		}

		if _, err := io.ReadFull(r, f.Payload); err != nil {
			if f.pooledBuf != nil {
				recvPool.Put(f.pooledBuf)
				f.pooledBuf = nil
			}
			if f.pooledFrame {
				f.Payload = nil
				f.pooledFrame = false
				framePool.Put(f)
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("read payload: %w", err)
		}
	}

	return f, nil
}

func (t FrameType) fixedPayload() bool {
	return t == FrameWindowUpdate || t == FramePing || t == FramePong
}

func readFrameHeader(r io.Reader, header *[FrameHeaderSize]byte) error {
	_, err := io.ReadFull(r, header[:])
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, io.ErrUnexpectedEOF):
		return ErrUnexpectedEOF
	default:
		return fmt.Errorf("read header: %w", err)
	}
}

func (c *FrameCodec) validateWireHeader(version byte, frameType FrameType, length uint32) error {
	// Validate version
	if version != FrameVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidVersion, version, FrameVersion)
	}

	// Validate frame type
	if !frameType.IsValid() {
		return fmt.Errorf("%w: %d", ErrInvalidFrameType, frameType)
	}

	// Validate payload length
	if length > c.maxPayloadSize {
		return fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, length, c.maxPayloadSize)
	}

	// Enforce exact payload length for fixed-size control frames.
	if frameType.fixedPayload() {
		if length > 4 {
			return fmt.Errorf("%w: %s payload must be 4 bytes, got %d", ErrPayloadTooLarge, frameType, length)
		}
		if length < 4 {
			return fmt.Errorf("tunnel: %s payload must be 4 bytes, got %d", frameType, length)
		}
	}

	return nil
}

// EncodeFrame is a convenience function that uses the default codec.
func EncodeFrame(w io.Writer, f *Frame) error {
	return DefaultCodec.Encode(w, f)
}

// DecodeFrame is a convenience function that uses the default codec.
func DecodeFrame(r io.Reader) (*Frame, error) {
	return DefaultCodec.Decode(r)
}

// ParseWindowUpdate extracts the increment from a window update frame.
func ParseWindowUpdate(f *Frame) (uint32, error) {
	if f.Type != FrameWindowUpdate {
		return 0, fmt.Errorf("expected WINDOW_UPDATE frame, got %s", f.Type)
	}
	if len(f.Payload) < 4 {
		return 0, fmt.Errorf("WINDOW_UPDATE payload too short: %d", len(f.Payload))
	}
	return binary.BigEndian.Uint32(f.Payload), nil
}

// ParsePing extracts the ping ID from a ping frame.
func ParsePing(f *Frame) (uint32, error) {
	if f.Type != FramePing {
		return 0, fmt.Errorf("expected PING frame, got %s", f.Type)
	}
	if len(f.Payload) < 4 {
		return 0, fmt.Errorf("PING payload too short: %d", len(f.Payload))
	}
	return binary.BigEndian.Uint32(f.Payload), nil
}

// ParsePong extracts the ping ID from a pong frame.
func ParsePong(f *Frame) (uint32, error) {
	if f.Type != FramePong {
		return 0, fmt.Errorf("expected PONG frame, got %s", f.Type)
	}
	if len(f.Payload) < 4 {
		return 0, fmt.Errorf("PONG payload too short: %d", len(f.Payload))
	}
	return binary.BigEndian.Uint32(f.Payload), nil
}

// ParseError extracts the error code and message from an error frame.
func ParseError(f *Frame) (code uint32, message string, err error) {
	if f.Type != FrameError {
		return 0, "", fmt.Errorf("expected ERROR frame, got %s", f.Type)
	}
	if len(f.Payload) < 4 {
		return 0, "", fmt.Errorf("ERROR payload too short: %d", len(f.Payload))
	}
	code = binary.BigEndian.Uint32(f.Payload[:4])
	message = string(f.Payload[4:])
	return code, message, nil
}
