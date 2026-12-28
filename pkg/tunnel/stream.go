package tunnel

import (
	"context"
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// windowAutoTuneInterval is the threshold elapsed time between consecutive
// WINDOW_UPDATE frames below which Stream doubles its receive window up to
// MaxWindowSize.
const windowAutoTuneInterval = 200 * time.Millisecond

// Stream state constants.
const (
	streamStateOpen uint32 = iota
	streamStateLocalClose
	streamStateRemoteClose
	streamStateClosed
)

// recvChunk holds a slice of received data waiting to be read by the stream
// consumer. When poolPtr is non-nil, it owns a buffer borrowed from
// Mux.recvBufPool and must be returned once consumed or when the stream closes.
type recvChunk struct {
	buf     []byte
	off     int
	poolPtr *[]byte
}

// StreamConfig contains configuration for a stream.
type StreamConfig struct {
	// WindowSize is the initial flow control window size.
	WindowSize uint32

	// MaxWindowSize is the maximum window size.
	MaxWindowSize uint32

	// ReadBufferSize is the size of the read buffer.
	ReadBufferSize int
}

// DefaultStreamConfig returns the default stream configuration.
func DefaultStreamConfig() StreamConfig {
	return StreamConfig{
		WindowSize:     256 * 1024,       // 256KB
		MaxWindowSize:  16 * 1024 * 1024, // 16MB
		ReadBufferSize: 64 * 1024,        // 64KB
	}
}

// Stream represents a virtual stream within a multiplexed connection.
// It implements io.ReadWriteCloser and provides flow control.
type Stream struct {
	id     uint32
	config StreamConfig
	mux    *Mux

	// State management
	state       uint32
	stateLock   sync.Mutex
	closeOnce   sync.Once
	closeChOnce sync.Once

	// Read side: lightweight FIFO queue of pooled byte slices (avoids eager
	// 64KB ringBuffer allocation per stream).
	recvQueue   []recvChunk
	recvHead    int
	recvBytes   int
	readCond    *sync.Cond
	readTimeout time.Time
	readLock    sync.Mutex

	// Write side
	sendWindow   int64
	sendCond     *sync.Cond
	writeTimeout time.Time
	writeLock    sync.Mutex

	// readLock serializes credit admission, updates and retries. recvCredit
	// excludes consumed bytes until their update actually enters ctrlCh.
	recvCredit    int64
	recvReserved  int64
	retryPending  bool
	recvWindow    atomic.Int64
	curRecvWindow atomic.Uint32
	lastWinUpdate atomic.Int64

	// Close notification
	closeCh chan struct{}

	// Error from remote (protected by readLock)
	remoteErr error
}

// newStream creates a new stream with the given ID and configuration.
func newStream(id uint32, config StreamConfig, mux *Mux) *Stream {
	if config.ReadBufferSize < 0 {
		config.ReadBufferSize = DefaultStreamConfig().ReadBufferSize
	}
	s := &Stream{
		id:         id,
		config:     config,
		mux:        mux,
		state:      streamStateOpen,
		sendWindow: int64(config.WindowSize),
		recvCredit: int64(config.WindowSize),
		closeCh:    make(chan struct{}),
	}
	s.curRecvWindow.Store(config.WindowSize)
	s.readCond = sync.NewCond(&s.readLock)
	s.sendCond = sync.NewCond(&s.writeLock)
	return s
}

// ID returns the stream ID.
func (s *Stream) ID() uint32 {
	return s.id
}

// Read reads data from the stream.
// It blocks until data is available, the stream is closed, or the deadline expires.
func (s *Stream) Read(p []byte) (int, error) {
	return s.ReadContext(context.Background(), p)
}

// ReadContext reads data from the stream like Read, but additionally
// unblocks with ctx.Err() as soon as ctx is canceled. Uses context.AfterFunc
// so no watcher goroutine is spawned for context.Background() or cancelable
// contexts until cancellation actually fires.
func (s *Stream) ReadContext(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			s.readLock.Lock()
			s.readCond.Broadcast()
			s.readLock.Unlock()
		})
		defer stop()
	}

	s.readLock.Lock()

	for {
		if err := ctx.Err(); err != nil {
			s.readLock.Unlock()
			return 0, err
		}

		// Try to read from queue before returning EOF/error so buffered data
		// is always drained completely.
		if s.recvBytes > 0 {
			n := s.drainChunks(p)
			s.readLock.Unlock()
			s.updateRecvWindow(n)
			return n, nil
		}

		// Check if stream is closed
		state := atomic.LoadUint32(&s.state)
		if state == streamStateClosed || state == streamStateRemoteClose {
			remoteErr := s.remoteErr
			s.readLock.Unlock()
			if remoteErr != nil {
				return 0, remoteErr
			}
			return 0, io.EOF
		}

		// Check timeout
		if !s.readTimeout.IsZero() {
			timeout := time.Until(s.readTimeout)
			if timeout <= 0 {
				s.readLock.Unlock()
				return 0, ErrTimeout
			}
			timer := time.AfterFunc(timeout, func() {
				s.readLock.Lock()
				s.readCond.Broadcast()
				s.readLock.Unlock()
			})
			s.readCond.Wait()
			timer.Stop()
		} else {
			s.readCond.Wait()
		}
	}
}

// drainChunks copies queued data into p and returns completed pooled buffers
// to Mux.recvBufPool. Caller must hold s.readLock.
func (s *Stream) drainChunks(p []byte) int {
	n := 0
	for n < len(p) && s.recvHead < len(s.recvQueue) {
		c := &s.recvQueue[s.recvHead]
		copied := copy(p[n:], c.buf[c.off:])
		n += copied
		c.off += copied
		s.recvBytes -= copied
		if c.off >= len(c.buf) {
			s.releaseCapacity(c.buf)
			if c.poolPtr != nil && s.mux != nil {
				s.mux.putRecvBuf(c.poolPtr)
			}
			c.buf = nil
			c.poolPtr = nil
			c.off = 0
			s.recvHead++
		}
	}

	if s.recvHead == len(s.recvQueue) {
		s.recvQueue = s.recvQueue[:0]
		s.recvHead = 0
	} else if s.recvHead > 0 && s.recvHead >= cap(s.recvQueue)/2 {
		remaining := copy(s.recvQueue, s.recvQueue[s.recvHead:])
		for i := remaining; i < len(s.recvQueue); i++ {
			s.recvQueue[i] = recvChunk{}
		}
		s.recvQueue = s.recvQueue[:remaining]
		s.recvHead = 0
	}
	return n
}

// releaseRecvQueue frees all remaining pooled chunks in the receive queue.
// Caller must hold s.readLock.
func (s *Stream) releaseRecvQueue() {
	for i := s.recvHead; i < len(s.recvQueue); i++ {
		s.releaseCapacity(s.recvQueue[i].buf)
		if s.recvQueue[i].poolPtr != nil && s.mux != nil {
			s.mux.putRecvBuf(s.recvQueue[i].poolPtr)
		}
		s.recvQueue[i] = recvChunk{}
	}
	s.recvQueue = nil
	s.recvHead = 0
	s.recvBytes = 0
}

// Write writes data to the stream.
// It blocks until all data is written, the stream is closed, or the deadline expires.
func (s *Stream) Write(p []byte) (int, error) {
	return s.WriteContext(context.Background(), p)
}

// waitForSendWindow blocks until the send window has space, the stream
// closes, ctx is canceled, or the write deadline expires. Callers must
// hold s.writeLock.
func (s *Stream) waitForSendWindow(ctx context.Context) error {
	for atomic.LoadInt64(&s.sendWindow) <= 0 {
		if err := ctx.Err(); err != nil {
			return err
		}

		state := atomic.LoadUint32(&s.state)
		if state == streamStateClosed || state == streamStateLocalClose {
			return ErrStreamClosed
		}

		if s.writeTimeout.IsZero() {
			s.sendCond.Wait()
			continue
		}
		timeout := time.Until(s.writeTimeout)
		if timeout <= 0 {
			return ErrTimeout
		}
		timer := time.AfterFunc(timeout, func() {
			s.writeLock.Lock()
			s.sendCond.Broadcast()
			s.writeLock.Unlock()
		})
		s.sendCond.Wait()
		timer.Stop()
	}
	return nil
}

// WriteContext writes data to the stream like Write, but additionally
// unblocks with ctx.Err() as soon as ctx is canceled, while
// waiting for send-window space.
func (s *Stream) WriteContext(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			s.writeLock.Lock()
			s.sendCond.Broadcast()
			s.writeLock.Unlock()
		})
		defer stop()
	}

	maxFrame := int(DefaultFramePayloadSize)
	if s.mux != nil && s.mux.config.MaxFrameSize > 0 {
		maxFrame = int(s.mux.config.MaxFrameSize)
	}

	s.writeLock.Lock()
	defer s.writeLock.Unlock()

	// Check if stream is closed
	state := atomic.LoadUint32(&s.state)
	if state == streamStateClosed || state == streamStateLocalClose {
		return 0, ErrStreamClosed
	}

	written := 0
	for written < len(p) {
		if err := ctx.Err(); err != nil {
			return written, err
		}

		if err := s.waitForSendWindow(ctx); err != nil {
			return written, err
		}

		// Calculate how much we can send
		window := atomic.LoadInt64(&s.sendWindow)
		remaining := len(p) - written
		toSend := remaining
		if int64(toSend) > window {
			toSend = int(window)
		}
		if toSend > maxFrame {
			toSend = maxFrame
		}

		// Send the data
		if err := s.mux.sendDataContext(ctx, s.id, p[written:written+toSend]); err != nil {
			return written, err
		}

		// Update window and written count
		atomic.AddInt64(&s.sendWindow, -int64(toSend))
		written += toSend
	}

	return written, nil
}

// closeDone closes s.closeCh exactly once.
func (s *Stream) closeDone() {
	s.closeChOnce.Do(func() {
		close(s.closeCh)
	})
}

// CloseWrite closes the write side of the stream (half-close) while keeping
// the read side open until the remote side closes.
func (s *Stream) CloseWrite() error {
	s.stateLock.Lock()
	state := atomic.LoadUint32(&s.state)
	switch state {
	case streamStateClosed, streamStateLocalClose:
		s.stateLock.Unlock()
		return nil
	case streamStateRemoteClose:
		atomic.StoreUint32(&s.state, streamStateClosed)
		s.stateLock.Unlock()

		var closeErr error
		if s.mux != nil && !s.mux.IsClosed() {
			closeErr = s.mux.sendClose(s.id)
		}

		s.closeDone()
		s.readLock.Lock()
		s.readCond.Broadcast()
		s.readLock.Unlock()
		s.writeLock.Lock()
		s.sendCond.Broadcast()
		s.writeLock.Unlock()

		if s.mux != nil {
			s.mux.removeStream(s.id)
		}
		return closeErr
	default:
		atomic.StoreUint32(&s.state, streamStateLocalClose)
		s.stateLock.Unlock()

		var closeErr error
		if s.mux != nil && !s.mux.IsClosed() {
			closeErr = s.mux.sendClose(s.id)
		}

		s.writeLock.Lock()
		s.sendCond.Broadcast()
		s.writeLock.Unlock()
		return closeErr
	}
}

// Close closes the stream.
func (s *Stream) Close() error {
	return s.closeWithError(nil)
}

// forceClose closes the stream without sending close frame or removing from mux.
// This is used when the mux itself is closing to avoid deadlocks.
func (s *Stream) forceClose() {
	s.closeOnce.Do(func() {
		s.stateLock.Lock()
		atomic.StoreUint32(&s.state, streamStateClosed)
		s.stateLock.Unlock()

		s.closeDone()

		// Wake up any waiting readers/writers while holding their locks to
		// prevent lost wakeups.
		s.readLock.Lock()
		s.releaseRecvQueue()
		s.readCond.Broadcast()
		s.readLock.Unlock()

		s.writeLock.Lock()
		s.sendCond.Broadcast()
		s.writeLock.Unlock()
	})
}

// closeWithError closes the stream with the given error.
func (s *Stream) closeWithError(err error) error {
	var closeErr error
	s.closeOnce.Do(func() {
		sendCloseFrame := false

		s.stateLock.Lock()
		state := atomic.LoadUint32(&s.state)
		switch state {
		case streamStateClosed:
			// Both halves may have finished with unread data. Only a full
			// Close relinquishes the caller's right to drain those replies.
			s.stateLock.Unlock()
		case streamStateRemoteClose:
			atomic.StoreUint32(&s.state, streamStateClosed)
			s.stateLock.Unlock()
		case streamStateLocalClose:
			// CloseWrite already sent the CLOSE frame.
			atomic.StoreUint32(&s.state, streamStateClosed)
			s.stateLock.Unlock()
		default:
			atomic.StoreUint32(&s.state, streamStateLocalClose)
			sendCloseFrame = true
			s.stateLock.Unlock()
		}

		if sendCloseFrame && s.mux != nil && !s.mux.IsClosed() {
			closeErr = s.mux.sendClose(s.id)
		}

		if sendCloseFrame {
			s.stateLock.Lock()
			s.readLock.Lock()
			hasRemoteErr := s.remoteErr != nil
			s.readLock.Unlock()
			if err == nil && !hasRemoteErr {
				atomic.StoreUint32(&s.state, streamStateClosed)
			}
			s.stateLock.Unlock()
		}

		s.closeDone()

		// Release unread pooled chunks and wake readers/writers under their
		// locks to prevent lost wakeups.
		s.readLock.Lock()
		s.releaseRecvQueue()
		s.readCond.Broadcast()
		s.readLock.Unlock()

		s.writeLock.Lock()
		s.sendCond.Broadcast()
		s.writeLock.Unlock()

		// Remove from mux
		if s.mux != nil {
			s.mux.removeStream(s.id)
		}
	})
	return closeErr
}

// SetDeadline sets the read and write deadlines.
func (s *Stream) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

// SetReadDeadline sets the deadline for future Read calls.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.readLock.Lock()
	s.readTimeout = t
	s.readCond.Broadcast()
	s.readLock.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for future Write calls.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.writeLock.Lock()
	s.writeTimeout = t
	s.sendCond.Broadcast()
	s.writeLock.Unlock()
	return nil
}

// IsClosed returns whether the stream is closed.
func (s *Stream) IsClosed() bool {
	state := atomic.LoadUint32(&s.state)
	return state == streamStateClosed
}

// Done returns a channel that is closed when the stream is closed.
func (s *Stream) Done() <-chan struct{} {
	return s.closeCh
}

// receiveData copies data into the stream's receive queue.
func (s *Stream) receiveData(data []byte) error {
	if len(data) == 0 {
		return nil
	}

	var buf []byte
	var poolPtr *[]byte
	if s.mux != nil {
		buf, poolPtr = s.mux.getRecvBuf(len(data))
	}
	if poolPtr == nil {
		buf = make([]byte, len(data))
	}
	copy(buf, data)

	err := s.receiveDataOwned(buf, poolPtr)
	if err != nil && poolPtr != nil && s.mux != nil {
		s.mux.putRecvBuf(poolPtr)
	}
	return err
}

// receiveDataOwned enqueues buf directly without copying. When it returns nil,
// Stream takes ownership of poolPtr and will return it to Mux.recvBufPool when
// consumed or closed. When it returns a non-nil error, the caller retains
// ownership of poolPtr.
func (s *Stream) receiveDataOwned(data []byte, poolPtr *[]byte) error {
	if len(data) == 0 {
		return nil
	}

	s.readLock.Lock()

	// Check if stream is closed
	state := atomic.LoadUint32(&s.state)
	// CloseWrite only ends the outbound direction. The peer can still reply.
	if state == streamStateClosed || state == streamStateRemoteClose {
		s.readLock.Unlock()
		return ErrStreamClosed
	}

	if int64(len(data)) > s.recvCredit {
		s.readLock.Unlock()
		return errors.New("stream receive credit exceeded")
	}
	if !s.appendChunk(data, poolPtr) {
		s.readLock.Unlock()
		return errors.New("receive buffer budget exceeded")
	}
	s.recvCredit -= int64(len(data))
	s.recvBytes += len(data)
	s.readCond.Signal()
	s.readLock.Unlock()
	return nil
}

// Charge backing capacity, not just payload bytes. Allow a partially read
// head and tail and bounded fragmentation. Tiny writes share the tail buffer.
const muxReceiveBudget = 128 << 20

func (s *Stream) appendChunk(data []byte, poolPtr *[]byte) bool {
	if len(s.recvQueue) > s.recvHead {
		tail := &s.recvQueue[len(s.recvQueue)-1]
		if tail.poolPtr != nil && cap(tail.buf)-len(tail.buf) >= len(data) {
			tail.buf = append(tail.buf, data...)
			s.mux.putRecvBuf(poolPtr)
			return true
		}
	}
	size := int64(cap(data))
	if s.mux != nil {
		if s.recvReserved+size > 2*(int64(s.curRecvWindow.Load())+int64(s.mux.bufPoolSize)) {
			return false
		}
		if s.mux.recvReserved.Add(size) > muxReceiveBudget {
			s.mux.recvReserved.Add(-size)
			return false
		}
	}
	s.recvReserved += size
	s.recvQueue = append(s.recvQueue, recvChunk{buf: data, poolPtr: poolPtr})
	return true
}

func (s *Stream) releaseCapacity(data []byte) {
	size := int64(cap(data))
	s.recvReserved -= size
	if s.mux != nil {
		s.mux.recvReserved.Add(-size)
	}
}

// receiveWindowUpdate is called when a window update is received.
func (s *Stream) receiveWindowUpdate(increment uint32) {
	s.writeLock.Lock()
	atomic.AddInt64(&s.sendWindow, int64(increment))
	s.sendCond.Broadcast()
	s.writeLock.Unlock()
}

// receiveClose is called when a close frame is received.
func (s *Stream) receiveClose() {
	s.stateLock.Lock()
	state := atomic.LoadUint32(&s.state)

	switch state {
	case streamStateClosed:
		s.stateLock.Unlock()
		return
	case streamStateLocalClose:
		atomic.StoreUint32(&s.state, streamStateClosed)
	default:
		atomic.StoreUint32(&s.state, streamStateRemoteClose)
	}
	s.stateLock.Unlock()

	if state == streamStateLocalClose {
		s.closeDone()
		if s.mux != nil {
			s.mux.removeStream(s.id)
		}
	}
	s.readLock.Lock()
	s.readCond.Broadcast()
	s.readLock.Unlock()
}

// receiveError is called when an error frame is received.
func (s *Stream) receiveError(code uint32, message string) {
	s.readLock.Lock()
	s.remoteErr = &RemoteError{Code: code, Message: message}
	s.readLock.Unlock()
	s.receiveClose()
}

// updateRecvWindow batches consumed bytes. Never block the receive loop on a
// control enqueue while holding readLock. A saturated queue gets one retry
// worker per affected stream, even when the last available byte was read.
func (s *Stream) updateRecvWindow(bytesRead int) {
	if bytesRead <= 0 || s.mux == nil {
		return
	}
	s.readLock.Lock()
	defer s.readLock.Unlock()
	s.recvWindow.Add(int64(bytesRead))
	if !s.publishCredit() && !s.retryPending {
		s.retryPending = true
		atomic.AddUint64(&s.mux.ctrlFrameDrops, 1)
		go s.retryCredit()
	}
}

// publishCredit requires readLock. Only commit growth if the update is queued.
func (s *Stream) publishCredit() bool {
	cur := s.curRecvWindow.Load()
	consumed := s.recvWindow.Load()
	state := atomic.LoadUint32(&s.state)
	if consumed < max(1, int64(cur/2)) || state == streamStateClosed || state == streamStateRemoteClose || s.mux.IsClosed() {
		return true
	}
	next := cur
	now := time.Now().UnixNano()
	if prev := s.lastWinUpdate.Load(); prev != 0 && now-prev < windowAutoTuneInterval.Nanoseconds() && cur < s.config.MaxWindowSize {
		next = uint32(min(uint64(cur)*2, uint64(s.config.MaxWindowSize)))
	}
	inc := min(int64(math.MaxUint32), consumed+int64(next-cur))
	select {
	case s.mux.ctrlCh <- NewWindowUpdateFrame(s.id, uint32(inc)):
		s.recvWindow.Add(int64(next-cur) - inc)
		s.curRecvWindow.Store(next)
		s.lastWinUpdate.Store(now)
		s.recvCredit += inc
		return true
	default:
		return false
	}
}

func (s *Stream) retryCredit() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for {
		select {
		case <-s.closeCh:
			return
		case <-s.mux.closeCh:
			return
		case <-ticker.C:
			s.readLock.Lock()
			ok := s.publishCredit()
			if ok {
				s.retryPending = false
			}
			s.readLock.Unlock()
			if ok {
				return
			}
			if time.Now().After(deadline) {
				// A permanently wedged control channel cannot even deliver
				// a stream reset. Unblock both peers via transport teardown.
				_ = s.mux.closeWithError(errors.New("window update queue stalled"))
				return
			}
		}
	}
}

// RemoteError represents an error received from the remote end.
type RemoteError struct {
	Code    uint32
	Message string
}

func (e *RemoteError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "remote error"
}

// ringBuffer is a simple ring buffer for stream read buffering.
// It supports auto-growing when the buffer is full to handle large data transfers.
type ringBuffer struct {
	buf     []byte
	r       int // read position
	w       int // write position
	size    int // current data size
	initCap int // initial capacity for growth limit
}

func newRingBuffer(capacity int) *ringBuffer {
	return &ringBuffer{
		buf:     make([]byte, capacity),
		initCap: capacity,
	}
}

func (rb *ringBuffer) Len() int {
	return rb.size
}

func (rb *ringBuffer) Cap() int {
	return len(rb.buf)
}

func (rb *ringBuffer) Available() int {
	return len(rb.buf) - rb.size
}

// grow doubles the buffer capacity, preserving existing data.
// Maximum growth is 16x the initial capacity.
func (rb *ringBuffer) grow() bool {
	maxCap := rb.initCap * 16
	if len(rb.buf) >= maxCap {
		return false
	}
	newCap := min(len(rb.buf)*2, maxCap)
	newBuf := make([]byte, newCap)

	// Linearize existing data into the new buffer
	if rb.size > 0 {
		if rb.r < rb.w {
			copy(newBuf, rb.buf[rb.r:rb.w])
		} else {
			n := copy(newBuf, rb.buf[rb.r:])
			copy(newBuf[n:], rb.buf[:rb.w])
		}
	}
	rb.buf = newBuf
	rb.r = 0
	rb.w = rb.size
	return true
}

func (rb *ringBuffer) Write(p []byte) int {
	if len(p) == 0 {
		return 0
	}

	// Auto-grow if not enough space
	for rb.Available() < len(p) {
		if !rb.grow() {
			break
		}
	}

	if rb.Available() == 0 {
		return 0
	}

	toWrite := min(len(p), rb.Available())

	// Two-phase copy to handle wrap-around
	// write from rb.w to end of buffer
	end := min(len(rb.buf)-rb.w, toWrite)
	copy(rb.buf[rb.w:rb.w+end], p[:end])

	// write remaining from beginning of buffer (wrap-around)
	remaining := toWrite - end
	if remaining > 0 {
		copy(rb.buf[0:remaining], p[end:toWrite])
	}

	rb.w = (rb.w + toWrite) % len(rb.buf)
	rb.size += toWrite
	return toWrite
}

func (rb *ringBuffer) Read(p []byte) int {
	if len(p) == 0 || rb.size == 0 {
		return 0
	}

	toRead := min(len(p), rb.size)

	// Two-phase copy to handle wrap-around
	// Phase 1: read from rb.r to end of buffer
	end := min(len(rb.buf)-rb.r, toRead)
	copy(p[:end], rb.buf[rb.r:rb.r+end])

	// Phase 2: read remaining from beginning of buffer (wrap-around)
	remaining := toRead - end
	if remaining > 0 {
		copy(p[end:toRead], rb.buf[0:remaining])
	}

	rb.r = (rb.r + toRead) % len(rb.buf)
	rb.size -= toRead
	return toRead
}

func (rb *ringBuffer) Reset() {
	rb.r = 0
	rb.w = 0
	rb.size = 0
}
