package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ioBufSize                  = 256 * 1024
	tcpSocketBufSize           = 4 << 20
	maxCtrlBatchFrames         = 16
	maxDataBatchFrames         = 64
	defaultSendChSize          = 512
	defaultCtrlChSize          = 256
	maxPooledFrameBufSize      = 256 * 1024
	controlFrameEnqueueTimeout = 100 * time.Millisecond
)

// MuxConfig contains configuration for a multiplexer.
type MuxConfig struct {
	// AcceptBacklog is the maximum number of pending streams.
	AcceptBacklog int

	// StreamConfig is the configuration for new streams.
	StreamConfig StreamConfig

	// KeepAliveInterval is the interval between keep-alive pings.
	// Set to 0 to disable keep-alive.
	KeepAliveInterval time.Duration

	// KeepAliveTimeout is the timeout for keep-alive pings.
	KeepAliveTimeout time.Duration

	// MaxFrameSize is the maximum frame size.
	MaxFrameSize uint32
}

// DefaultMuxConfig returns the default multiplexer configuration.
func DefaultMuxConfig() MuxConfig {
	return MuxConfig{
		AcceptBacklog:     256,
		StreamConfig:      DefaultStreamConfig(),
		KeepAliveInterval: 30 * time.Second,
		KeepAliveTimeout:  10 * time.Second,
		MaxFrameSize:      DefaultFramePayloadSize,
	}
}

// Mux is a multiplexer that manages multiple streams over a single connection.
type Mux struct {
	conn   net.Conn
	br     *bufio.Reader
	bw     *bufio.Writer
	config MuxConfig
	codec  *FrameCodec

	// Stream management (lock-free read path via sync.Map)
	streams      sync.Map
	numStreams   atomic.Int64
	streamIDMu   sync.Mutex
	nextStreamID uint32
	acceptCh     chan *Stream
	isClient     bool

	// State
	closed   uint32
	closeCh  chan struct{}
	closeErr error
	closeMu  sync.Mutex

	// Send queues. DATA frames (bulk, potentially large volume) and
	// control frames (WINDOW_UPDATE/PING/PONG/HANDSHAKE/ERROR, small and
	// latency-sensitive) are kept in a separate channel — see sendLoop for
	// why sharing one queue between them is a deadlock risk. CLOSE stays on
	// sendCh (with DATA) because it must never overtake a stream's own
	// still-queued data frames — see sendClose.
	sendCh            chan *Frame // DATA and CLOSE frames, per-stream order matters
	ctrlCh            chan *Frame // WINDOW_UPDATE/PING/PONG/HANDSHAKE/ERROR
	pendingHandshakes atomic.Int32
	sendLock          sync.Mutex

	// Keep-alive
	pingID   uint32
	pingLock sync.Mutex
	pongCh   chan uint32

	// Pre-allocated header scratch buffers avoid heap-escaping a 10-byte
	// header slice on every frame encode/decode. sendHeader is protected by
	// sendLock; recvHeader is exclusively owned by recvLoop.
	sendHeader [FrameHeaderSize]byte
	recvHeader [FrameHeaderSize]byte

	// Buffer & frame pools for zero-alloc send and zero-copy pooled recv.
	bufPoolSize  int
	dataBufPool  sync.Pool
	recvBufPool  sync.Pool
	recvReserved atomic.Int64 // live receive buffers across all streams
	framePool    sync.Pool

	// Shutdown
	shutdownOnce sync.Once

	// ctrlFrameDrops counts failed control enqueues. A deferred window
	// update counts once when it enters retry, not on every retry tick.
	ctrlFrameDrops uint64
}

// CtrlFrameDrops reports failed control enqueues, including deferred credits.
func (m *Mux) CtrlFrameDrops() uint64 {
	return atomic.LoadUint64(&m.ctrlFrameDrops)
}

// Server creates a new server-side multiplexer.
func Server(conn net.Conn, config MuxConfig) (*Mux, error) {
	return newMux(conn, config, false)
}

// Client creates a new client-side multiplexer.
func Client(conn net.Conn, config MuxConfig) (*Mux, error) {
	return newMux(conn, config, true)
}

// sanitizeMuxConfig fills in defaults for zero or negative config values.
func sanitizeMuxConfig(config MuxConfig) MuxConfig {
	def := DefaultMuxConfig()
	if config.AcceptBacklog <= 0 {
		config.AcceptBacklog = def.AcceptBacklog
	}
	if config.KeepAliveInterval < 0 {
		config.KeepAliveInterval = 0
	}
	if config.KeepAliveTimeout < 0 {
		config.KeepAliveTimeout = 0
	}
	if config.MaxFrameSize == 0 {
		config.MaxFrameSize = def.MaxFrameSize
	} else if config.MaxFrameSize > MaxFramePayloadSize {
		config.MaxFrameSize = MaxFramePayloadSize
	}
	if config.StreamConfig.WindowSize == 0 {
		config.StreamConfig.WindowSize = def.StreamConfig.WindowSize
	}
	if config.StreamConfig.MaxWindowSize == 0 {
		config.StreamConfig.MaxWindowSize = def.StreamConfig.MaxWindowSize
	}
	if config.StreamConfig.MaxWindowSize < config.StreamConfig.WindowSize {
		config.StreamConfig.MaxWindowSize = config.StreamConfig.WindowSize
	}
	if config.StreamConfig.ReadBufferSize <= 0 {
		config.StreamConfig.ReadBufferSize = def.StreamConfig.ReadBufferSize
	}
	return config
}

// newMux creates a new multiplexer.
func newMux(conn net.Conn, config MuxConfig, isClient bool) (*Mux, error) {
	if conn == nil {
		return nil, errors.New("conn cannot be nil")
	}

	config = sanitizeMuxConfig(config)

	// Best-effort TCP socket tuning.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(tcpSocketBufSize)
		_ = tc.SetWriteBuffer(tcpSocketBufSize)
	}

	bufPoolSize := int(config.MaxFrameSize)
	if bufPoolSize < DefaultFramePayloadSize {
		bufPoolSize = DefaultFramePayloadSize
	}
	if bufPoolSize > maxPooledFrameBufSize {
		bufPoolSize = maxPooledFrameBufSize
	}

	m := &Mux{
		conn:        conn,
		br:          bufio.NewReaderSize(conn, ioBufSize),
		bw:          bufio.NewWriterSize(conn, ioBufSize),
		config:      config,
		codec:       NewFrameCodec(WithMaxPayloadSize(config.MaxFrameSize)),
		acceptCh:    make(chan *Stream, config.AcceptBacklog),
		isClient:    isClient,
		closeCh:     make(chan struct{}),
		sendCh:      make(chan *Frame, defaultSendChSize),
		ctrlCh:      make(chan *Frame, defaultCtrlChSize),
		pongCh:      make(chan uint32, 4),
		bufPoolSize: bufPoolSize,
	}
	m.dataBufPool.New = func() any {
		buf := make([]byte, bufPoolSize)
		return &buf
	}
	m.recvBufPool.New = func() any {
		buf := make([]byte, bufPoolSize)
		return &buf
	}
	m.framePool.New = func() any {
		return &Frame{}
	}

	// Stream IDs: client uses odd, server uses even
	if isClient {
		m.nextStreamID = 1
	} else {
		m.nextStreamID = 2
	}

	// Start background goroutines
	go m.recvLoop()
	go m.sendLoop()

	if config.KeepAliveInterval > 0 {
		go m.keepAliveLoop()
	}

	return m, nil
}

// AcceptStream waits for and returns the next incoming stream.
func (m *Mux) AcceptStream() (*Stream, error) {
	select {
	case stream := <-m.acceptCh:
		return stream, nil
	case <-m.closeCh:
		return nil, m.getCloseErr()
	}
}

// AcceptStreamContext waits for the next incoming stream with context.
func (m *Mux) AcceptStreamContext(ctx context.Context) (*Stream, error) {
	select {
	case stream := <-m.acceptCh:
		return stream, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.closeCh:
		return nil, m.getCloseErr()
	}
}

// OpenStream opens a new stream.
func (m *Mux) OpenStream() (*Stream, error) {
	return m.OpenStreamContext(context.Background())
}

// nextStreamIDLocked returns the next stream ID while skipping reserved ID 0
// on uint32 wraparound. Caller must hold m.streamIDMu.
func (m *Mux) nextStreamIDLocked() uint32 {
	id := m.nextStreamID
	if id == 0 {
		if m.isClient {
			id = 1
		} else {
			id = 2
		}
	}
	next := id + 2
	if next == 0 {
		if m.isClient {
			next = 1
		} else {
			next = 2
		}
	}
	m.nextStreamID = next
	return id
}

// OpenStreamContext opens a new stream with context.
func (m *Mux) OpenStreamContext(ctx context.Context) (*Stream, error) {
	if m.IsClosed() {
		return nil, m.getCloseErr()
	}

	// Check context before proceeding
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	// Allocate stream ID
	m.streamIDMu.Lock()
	id := m.nextStreamIDLocked()
	m.streamIDMu.Unlock()

	// Create and register stream
	stream := newStream(id, m.config.StreamConfig, m)
	if _, loaded := m.streams.LoadOrStore(id, stream); !loaded {
		m.numStreams.Add(1)
	}

	// Send handshake frame to notify remote
	if err := m.sendHandshake(id); err != nil {
		m.removeStream(id)
		return nil, fmt.Errorf("send handshake: %w", err)
	}

	return stream, nil
}

// NumStreams returns the number of active streams.
func (m *Mux) NumStreams() int {
	return int(m.numStreams.Load())
}

// Close closes the multiplexer and all streams.
func (m *Mux) Close() error {
	return m.closeWithError(nil)
}

// closeWithError closes the multiplexer with the given error.
func (m *Mux) closeWithError(err error) error {
	var closeErr error
	m.shutdownOnce.Do(func() {
		atomic.StoreUint32(&m.closed, 1)

		m.closeMu.Lock()
		if err != nil {
			m.closeErr = err
		} else {
			m.closeErr = ErrMuxClosed
		}
		m.closeMu.Unlock()

		close(m.closeCh)

		// Collect and delete all streams before closing them.
		var streams []*Stream
		m.streams.Range(func(k, v any) bool {
			if s, ok := v.(*Stream); ok && s != nil {
				streams = append(streams, s)
			}
			m.streams.Delete(k)
			return true
		})
		m.numStreams.Store(0)

		for _, stream := range streams {
			stream.forceClose()
		}

		// Close the connection
		closeErr = m.conn.Close()
	})
	return closeErr
}

// IsClosed returns whether the multiplexer is closed.
func (m *Mux) IsClosed() bool {
	return atomic.LoadUint32(&m.closed) == 1
}

// CloseNotify returns a channel that is closed when the multiplexer is
// closed, either explicitly via Close() or because the underlying
// connection died. Callers can select on this channel to detect connection
// loss without polling IsClosed(). The channel is closed exactly once and
// never sends a value.
func (m *Mux) CloseNotify() <-chan struct{} {
	return m.closeCh
}

// LocalAddr returns the local network address.
func (m *Mux) LocalAddr() net.Addr {
	return m.conn.LocalAddr()
}

// RemoteAddr returns the remote network address.
func (m *Mux) RemoteAddr() net.Addr {
	return m.conn.RemoteAddr()
}

// getCloseErr returns the close error.
func (m *Mux) getCloseErr() error {
	m.closeMu.Lock()
	defer m.closeMu.Unlock()
	if m.closeErr != nil {
		return m.closeErr
	}
	return ErrMuxClosed
}

// recvLoop handles incoming frames.
func (m *Mux) recvLoop() {
	defer func() { _ = m.closeWithError(nil) }()

	for {
		frame, err := m.codec.decodePooled(m.br, &m.recvHeader, &m.framePool, &m.recvBufPool, m.bufPoolSize)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return
			}
			if m.IsClosed() {
				return
			}
			_ = m.closeWithError(fmt.Errorf("decode frame: %w", err))
			return
		}

		err = m.handleFrame(frame)
		// If handleData did not transfer ownership to a stream, return the
		// pooled payload buffer now. Always return the pooled Frame struct.
		if frame.pooledBuf != nil {
			m.putRecvBuf(frame.pooledBuf)
			frame.pooledBuf = nil
		}
		if frame.pooledFrame {
			frame.Payload = nil
			frame.pooledFrame = false
			m.framePool.Put(frame)
		}

		if err != nil {
			if m.IsClosed() {
				return
			}
			_ = m.closeWithError(fmt.Errorf("handle frame: %w", err))
			return
		}
	}
}

// handleFrame processes an incoming frame.
func (m *Mux) handleFrame(f *Frame) error {
	switch f.Type {
	case FrameData:
		return m.handleData(f)
	case FrameWindowUpdate:
		return m.handleWindowUpdate(f)
	case FramePing:
		return m.handlePing(f)
	case FramePong:
		return m.handlePong(f)
	case FrameClose:
		return m.handleClose(f)
	case FrameHandshake:
		return m.handleHandshake(f)
	case FrameError:
		return m.handleError(f)
	default:
		return fmt.Errorf("unknown frame type: %d", f.Type)
	}
}

// handleData handles a data frame.
func (m *Mux) handleData(f *Frame) error {
	stream := m.getStream(f.StreamID)
	if stream == nil || len(f.Payload) == 0 {
		return nil
	}
	err := stream.receiveDataOwned(f.Payload, f.pooledBuf)
	if err == nil {
		// Ownership of pooledBuf transferred to stream.
		f.pooledBuf = nil
		return nil
	}
	if errors.Is(err, ErrStreamClosed) {
		// Late DATA frame on a locally-closed stream: drop gracefully instead
		// of tearing down the entire mux. recvLoop returns f.pooledBuf.
		return nil
	}
	return err
}

// handleWindowUpdate handles a window update frame.
func (m *Mux) handleWindowUpdate(f *Frame) error {
	stream := m.getStream(f.StreamID)
	if stream == nil {
		return nil
	}

	increment, err := ParseWindowUpdate(f)
	if err != nil {
		return err
	}

	stream.receiveWindowUpdate(increment)
	return nil
}

// handlePing handles a ping frame.
func (m *Mux) handlePing(f *Frame) error {
	pingID, err := ParsePing(f)
	if err != nil {
		return err
	}

	// Send pong (ping response with same ID)
	return m.sendPong(pingID)
}

// handlePong handles a pong (ping response) frame.
func (m *Mux) handlePong(f *Frame) error {
	pongID, err := ParsePong(f)
	if err != nil {
		return err
	}

	// Notify keep-alive loop that pong was received
	select {
	case m.pongCh <- pongID:
	default:
		// pongCh is full, discard (non-blocking)
	}
	return nil
}

// handleClose handles a close frame.
func (m *Mux) handleClose(f *Frame) error {
	stream := m.getStream(f.StreamID)
	if stream == nil {
		return nil
	}

	stream.receiveClose()
	return nil
}

// handleHandshake handles a handshake frame (new stream request).
func (m *Mux) handleHandshake(f *Frame) error {
	if f.StreamID == 0 {
		return fmt.Errorf("%w: stream ID 0 is reserved", ErrInvalidStreamID)
	}
	// Client opens odd IDs, server opens even IDs.
	if m.isClient && f.StreamID%2 != 0 {
		return fmt.Errorf("%w: client received odd stream ID %d", ErrInvalidStreamID, f.StreamID)
	}
	if !m.isClient && f.StreamID%2 == 0 {
		return fmt.Errorf("%w: server received even stream ID %d", ErrInvalidStreamID, f.StreamID)
	}

	// Create new stream for the remote's request
	stream := newStream(f.StreamID, m.config.StreamConfig, m)

	if _, loaded := m.streams.LoadOrStore(f.StreamID, stream); loaded {
		return ErrStreamAlreadyExist
	}
	m.numStreams.Add(1)

	// Put in accept queue
	select {
	case m.acceptCh <- stream:
	default:
		// Accept queue full, reject stream
		m.removeStream(f.StreamID)
		return m.sendError(f.StreamID, 503, "accept queue full")
	}

	return nil
}

// handleError handles an error frame.
func (m *Mux) handleError(f *Frame) error {
	stream := m.getStream(f.StreamID)
	if stream == nil {
		return nil
	}

	code, message, err := ParseError(f)
	if err != nil {
		return err
	}

	stream.receiveError(code, message)
	return nil
}

// sendLoop handles outgoing frames with batch coalescing over m.bw.
//
// Control frames (ctrlCh) are prioritized ahead of data frames (sendCh),
// capped at maxCtrlBatchFrames consecutive control frames per batch so a
// flood of PINGs cannot starve bulk data frames.
func (m *Mux) sendLoop() {
	for {
		first, firstWasCtrl := m.nextOutboundFrame()
		if first == nil {
			return
		}

		m.sendLock.Lock()
		var err error
		ctrlCount := 0
		if firstWasCtrl {
			err = m.encodeAndRelease(first)
			ctrlCount = 1
		}
		// Always drain ctrlCh before emitting a DATA/CLOSE frame dequeued from
		// sendCh so DATA can never overtake a stream's HANDSHAKE. Cap control
		// frames at maxCtrlBatchFrames unless a HANDSHAKE is queued, preventing
		// PING-flood starvation while preserving strict open-before-data order.
		for err == nil && (ctrlCount < maxCtrlBatchFrames || m.pendingHandshakes.Load() > 0) {
			select {
			case f := <-m.ctrlCh:
				err = m.encodeAndRelease(f)
				ctrlCount++
			default:
				goto ctrlDrained
			}
		}
	ctrlDrained:

		if err == nil {
			err = m.drainBatch(first, firstWasCtrl)
		}

		if err == nil {
			err = m.bw.Flush()
		}
		m.sendLock.Unlock()

		if err != nil {
			if !m.IsClosed() {
				_ = m.closeWithError(fmt.Errorf("write frame: %w", err))
			}
			return
		}
	}
}

func (m *Mux) drainBatch(first *Frame, firstWasCtrl bool) error {
	count := 0
	if !firstWasCtrl {
		if err := m.encodeAndRelease(first); err != nil {
			return err
		}
		count++
	}
	for count < maxDataBatchFrames && m.bw.Buffered() < ioBufSize {
		select {
		case f := <-m.sendCh:
			if err := m.encodeQueuedData(f); err != nil {
				return err
			}
			count++
		default:
			return nil
		}
	}
	return nil
}

// The sender can open a new stream while an older batch is being drained.
func (m *Mux) encodeQueuedData(data *Frame) error {
	for m.pendingHandshakes.Load() > 0 {
		select {
		case f := <-m.ctrlCh:
			if err := m.encodeAndRelease(f); err != nil {
				m.releaseSendFrame(data)
				return err
			}
		default:
			return m.encodeAndRelease(data)
		}
	}
	return m.encodeAndRelease(data)
}

func (m *Mux) nextOutboundFrame() (*Frame, bool) {
	select {
	case f := <-m.ctrlCh:
		return f, true
	default:
	}
	select {
	case f := <-m.ctrlCh:
		return f, true
	case f := <-m.sendCh:
		return f, false
	case <-m.closeCh:
		return nil, false
	}
}

// encodeAndRelease encodes f into m.bw and returns any pooled send buffer and
// Frame struct back to their pools. Caller must hold m.sendLock.
func (m *Mux) encodeAndRelease(f *Frame) error {
	isHandshake := f.Type == FrameHandshake
	err := m.codec.encodeWithHeader(m.bw, f, &m.sendHeader)
	m.releaseSendFrame(f)
	if isHandshake {
		m.pendingHandshakes.Add(-1)
	}
	return err
}

// writeFrame writes a single frame to the connection and flushes immediately.
// Safe to call concurrently with sendLoop (used by tests).
func (m *Mux) writeFrame(f *Frame) error {
	m.sendLock.Lock()
	var err error
	if m.bw != nil {
		err = m.codec.encodeWithHeader(m.bw, f, &m.sendHeader)
		if err == nil {
			err = m.bw.Flush()
		}
	} else {
		err = m.codec.encodeWithHeader(m.conn, f, &m.sendHeader)
	}
	m.sendLock.Unlock()

	m.releaseSendFrame(f)
	return err
}

// getFrame borrows a Frame struct from framePool when available.
func (m *Mux) getFrame(frameType FrameType, streamID uint32, payload []byte, poolPtr *[]byte) *Frame {
	var f *Frame
	if m.framePool.New != nil {
		f = m.framePool.Get().(*Frame)
		f.pooledFrame = true
	} else {
		f = &Frame{}
	}
	f.Version = FrameVersion
	f.Type = frameType
	f.StreamID = streamID
	f.Payload = payload
	f.pooledBuf = poolPtr
	return f
}

// releaseSendFrame returns a send-side frame's pooled buffer (to dataBufPool)
// and pooled Frame struct (to framePool).
func (m *Mux) releaseSendFrame(f *Frame) {
	if f.pooledBuf != nil {
		m.dataBufPool.Put(f.pooledBuf)
		f.pooledBuf = nil
	}
	if f.pooledFrame {
		f.Payload = nil
		f.pooledFrame = false
		m.framePool.Put(f)
	}
}

// getDataBuf returns a pooled buffer able to hold n bytes, or (nil, nil) if n
// exceeds the pool size or the pool is uninitialized.
func (m *Mux) getDataBuf(n int) ([]byte, *[]byte) {
	if m.bufPoolSize == 0 || n > m.bufPoolSize {
		return nil, nil
	}
	bufPtr := m.dataBufPool.Get().(*[]byte)
	return (*bufPtr)[:n], bufPtr
}

// getRecvBuf returns a pooled receive buffer able to hold n bytes, or
// (nil, nil) if n exceeds the pool size or the pool is uninitialized.
func (m *Mux) getRecvBuf(n int) ([]byte, *[]byte) {
	if m.bufPoolSize == 0 || n > m.bufPoolSize {
		return nil, nil
	}
	bufPtr := m.recvBufPool.Get().(*[]byte)
	return (*bufPtr)[:n], bufPtr
}

// putRecvBuf returns a receive buffer obtained from getRecvBuf/decodePooled.
func (m *Mux) putRecvBuf(bufPtr *[]byte) {
	if bufPtr == nil || m.bufPoolSize == 0 {
		return
	}
	m.recvBufPool.Put(bufPtr)
}

// keepAliveLoop sends periodic keep-alive pings and checks for pong responses.
func (m *Mux) keepAliveLoop() {
	ticker := time.NewTicker(m.config.KeepAliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := m.sendPing(); err != nil {
				if !m.IsClosed() {
					_ = m.closeWithError(fmt.Errorf("keep-alive failed: %w", err))
				}
				return
			}

			if m.config.KeepAliveTimeout > 0 {
				m.pingLock.Lock()
				expectedID := m.pingID
				m.pingLock.Unlock()

				if !m.waitForPong(expectedID) {
					return
				}
			}
		case <-m.closeCh:
			return
		}
	}
}

// waitForPong waits until a pong matching expectedID arrives, the mux closes,
// or KeepAliveTimeout elapses. Stale pongs are discarded while continuing to
// wait on the original timer.
func (m *Mux) waitForPong(expectedID uint32) bool {
	timeout := time.NewTimer(m.config.KeepAliveTimeout)
	defer timeout.Stop()

	for {
		select {
		case pongID := <-m.pongCh:
			if pongID == expectedID {
				return true
			}
			// Stale pong from an earlier ping — keep waiting for expectedID.
		case <-timeout.C:
			if !m.IsClosed() {
				_ = m.closeWithError(fmt.Errorf("keep-alive timeout: no pong received within %v", m.config.KeepAliveTimeout))
			}
			return false
		case <-m.closeCh:
			return false
		}
	}
}

// sendData sends a data frame using pooled buffer and pooled Frame struct.
func (m *Mux) sendData(streamID uint32, data []byte) error {
	return m.sendDataContext(context.Background(), streamID, data)
}

func (m *Mux) sendDataContext(ctx context.Context, streamID uint32, data []byte) error {
	if m.IsClosed() {
		return ErrMuxClosed
	}

	payload, poolPtr := m.getDataBuf(len(data))
	if poolPtr == nil {
		payload = make([]byte, len(data))
	}
	copy(payload, data)

	frame := m.getFrame(FrameData, streamID, payload, poolPtr)
	select {
	case m.sendCh <- frame:
		return nil
	case <-ctx.Done():
		m.releaseSendFrame(frame)
		return ctx.Err()
	case <-m.closeCh:
		m.releaseSendFrame(frame)
		return m.getCloseErr()
	}
}

// enqueueCtrlFast tries to enqueue a control frame without allocating a timer,
// falling back to a bounded wait with time.NewTimer (always stopped).
// Returns (sent, closed).
func (m *Mux) enqueueCtrlFast(frame *Frame) (sent bool, closed bool) {
	select {
	case m.ctrlCh <- frame:
		return true, false
	default:
	}

	timer := time.NewTimer(controlFrameEnqueueTimeout)
	defer timer.Stop()

	select {
	case m.ctrlCh <- frame:
		return true, false
	case <-m.closeCh:
		return false, true
	case <-timer.C:
		atomic.AddUint64(&m.ctrlFrameDrops, 1)
		return false, false
	}
}

// trySendWindowUpdate sends a window update frame and reports whether it was
// actually enqueued so Stream can restore credits on transient ctrlCh saturation.
func (m *Mux) trySendWindowUpdate(streamID uint32, increment uint32) (bool, error) {
	if m.IsClosed() {
		return false, ErrMuxClosed
	}

	frame := NewWindowUpdateFrame(streamID, increment)
	sent, closed := m.enqueueCtrlFast(frame)
	if closed {
		return false, m.getCloseErr()
	}
	return sent, nil
}

// sendWindowUpdate sends a window update frame. Routed through ctrlCh so it's
// never stuck behind bulk DATA frames.
func (m *Mux) sendWindowUpdate(streamID uint32, increment uint32) error {
	_, err := m.trySendWindowUpdate(streamID, increment)
	return err
}

// sendClose sends a close frame on sendCh so it preserves ordering behind any
// DATA frames already queued for this stream.
func (m *Mux) sendClose(streamID uint32) error {
	if m.IsClosed() {
		return nil
	}

	frame := NewCloseFrame(streamID)
	select {
	case m.sendCh <- frame:
		return nil
	case <-m.closeCh:
		return nil
	default:
	}

	timer := time.NewTimer(controlFrameEnqueueTimeout)
	defer timer.Stop()

	select {
	case m.sendCh <- frame:
		return nil
	case <-m.closeCh:
		return nil
	case <-timer.C:
		return nil
	}
}

// sendHandshake sends a handshake frame bounded by controlFrameEnqueueTimeout.
func (m *Mux) sendHandshake(streamID uint32) error {
	if m.IsClosed() {
		return ErrMuxClosed
	}

	m.pendingHandshakes.Add(1)
	frame := NewFrame(FrameHandshake, streamID, nil)
	sent, closed := m.enqueueCtrlFast(frame)
	if !sent {
		m.pendingHandshakes.Add(-1)
	}
	if closed {
		return m.getCloseErr()
	}
	if !sent {
		return fmt.Errorf("mux: timed out enqueuing handshake frame")
	}
	return nil
}

// sendPing sends a ping frame bounded by controlFrameEnqueueTimeout.
func (m *Mux) sendPing() error {
	m.pingLock.Lock()
	m.pingID++
	pingID := m.pingID
	m.pingLock.Unlock()

	frame := NewPingFrame(pingID)
	sent, closed := m.enqueueCtrlFast(frame)
	if closed {
		return m.getCloseErr()
	}
	if !sent {
		return fmt.Errorf("mux: timed out enqueuing ping frame")
	}
	return nil
}

// sendPong sends a pong (ping response) frame bounded by
// controlFrameEnqueueTimeout so recvLoop never stalls indefinitely.
func (m *Mux) sendPong(pingID uint32) error {
	if m.IsClosed() {
		return nil
	}

	frame := NewPongFrame(pingID)
	m.enqueueCtrlFast(frame)
	return nil
}

// sendError sends an error frame bounded by controlFrameEnqueueTimeout.
func (m *Mux) sendError(streamID uint32, code uint32, message string) error {
	if m.IsClosed() {
		return nil
	}

	frame := NewErrorFrame(streamID, code, message)
	m.enqueueCtrlFast(frame)
	return nil
}

// getStream returns the stream with the given ID.
func (m *Mux) getStream(id uint32) *Stream {
	v, ok := m.streams.Load(id)
	if !ok || v == nil {
		return nil
	}
	return v.(*Stream)
}

// removeStream removes a stream from the multiplexer.
func (m *Mux) removeStream(id uint32) {
	if _, loaded := m.streams.LoadAndDelete(id); loaded {
		m.numStreams.Add(-1)
	}
}
