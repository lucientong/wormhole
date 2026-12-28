package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newBareTestMux builds a minimal, unstarted Mux for stream-level unit
// tests that talk to it directly (no real conn, no recvLoop/sendLoop
// goroutines). It must initialize every channel a Stream method might
// send on — ctrlCh in particular, since sendWindowUpdate/sendPing/
// sendPong/sendHandshake/sendClose/sendError all target it (see mux.go's
// sendLoop doc comment) — otherwise a send on a nil channel blocks
// forever with nothing draining it in these unstarted-mux tests.
func newBareTestMux() *Mux {
	m := &Mux{
		closeCh:     make(chan struct{}),
		sendCh:      make(chan *Frame, 64),
		ctrlCh:      make(chan *Frame, 64),
		config:      DefaultMuxConfig(),
		codec:       NewFrameCodec(),
		bufPoolSize: DefaultFramePayloadSize,
	}
	m.dataBufPool.New = func() any {
		buf := make([]byte, DefaultFramePayloadSize)
		return &buf
	}
	m.recvBufPool.New = func() any {
		buf := make([]byte, DefaultFramePayloadSize)
		return &buf
	}
	m.framePool.New = func() any {
		return &Frame{}
	}
	return m
}

func TestRingBuffer_Basic(t *testing.T) {
	rb := newRingBuffer(10)

	assert.Equal(t, 0, rb.Len())
	assert.Equal(t, 10, rb.Cap())
	assert.Equal(t, 10, rb.Available())
}

func TestRingBuffer_WriteRead(t *testing.T) {
	rb := newRingBuffer(10)

	// Write some data
	n := rb.Write([]byte("hello"))
	assert.Equal(t, 5, n)
	assert.Equal(t, 5, rb.Len())

	// Read it back
	buf := make([]byte, 10)
	n = rb.Read(buf)
	assert.Equal(t, 5, n)
	assert.Equal(t, "hello", string(buf[:n]))
	assert.Equal(t, 0, rb.Len())
}

func TestRingBuffer_WrapAround(t *testing.T) {
	rb := newRingBuffer(10)

	// Fill partially
	rb.Write([]byte("12345"))
	// Read some
	buf := make([]byte, 3)
	rb.Read(buf)
	assert.Equal(t, "123", string(buf))

	// Write more (should wrap)
	rb.Write([]byte("67890123"))
	assert.Equal(t, 10, rb.Len())

	// Read all
	result := make([]byte, 10)
	n := rb.Read(result)
	assert.Equal(t, 10, n)
	assert.Equal(t, "4567890123", string(result[:n]))
}

func TestRingBuffer_Full(t *testing.T) {
	rb := newRingBuffer(5)

	// Fill completely
	n := rb.Write([]byte("12345"))
	assert.Equal(t, 5, n)
	assert.Equal(t, 5, rb.Len())
	assert.Equal(t, 0, rb.Available())

	// Write more - buffer should auto-grow
	n = rb.Write([]byte("678"))
	assert.Equal(t, 3, n)
	assert.Equal(t, 8, rb.Len())
	assert.True(t, rb.Cap() > 5, "Buffer should have grown")

	// Read all
	buf := make([]byte, 8)
	n = rb.Read(buf)
	assert.Equal(t, 8, n)
	assert.Equal(t, "12345678", string(buf[:n]))
}

func TestRingBuffer_GrowLimit(t *testing.T) {
	// initCap=4, maxCap=4*16=64
	rb := newRingBuffer(4)

	// Keep writing until buffer can't grow anymore
	totalWritten := 0
	for range 100 {
		n := rb.Write([]byte("ABCD"))
		if n == 0 {
			break
		}
		totalWritten += n
	}

	// Buffer should have grown to maxCap (4 * 16 = 64)
	assert.Equal(t, 64, rb.Cap(), "Buffer should have grown to max capacity")
	assert.Equal(t, 64, rb.Len(), "Buffer should be full")
	assert.Equal(t, 0, rb.Available())

	// Now writing should fail (no more room and can't grow)
	n := rb.Write([]byte("X"))
	assert.Equal(t, 0, n, "Write should fail when buffer is at max capacity and full")

	// Read everything back and verify data integrity
	buf := make([]byte, 64)
	n = rb.Read(buf)
	assert.Equal(t, 64, n)
	// All data should be "ABCD" repeated
	for i := 0; i < 64; i += 4 {
		assert.Equal(t, "ABCD", string(buf[i:i+4]))
	}
}

func TestRingBuffer_GrowPreservesData(t *testing.T) {
	rb := newRingBuffer(8)

	// Write and partially read to create wrap-around state
	rb.Write([]byte("ABCDEF")) // w=6, r=0
	buf := make([]byte, 4)
	rb.Read(buf) // w=6, r=4
	assert.Equal(t, "ABCD", string(buf))

	rb.Write([]byte("GHIJ"))     // w=2, r=4 (wrapped)
	assert.Equal(t, 6, rb.Len()) // "EF" + "GHIJ"

	// Now write more than available space to trigger grow
	// Available = 8-6 = 2, writing 4 bytes should trigger grow
	n := rb.Write([]byte("KLMN"))
	assert.Equal(t, 4, n)
	assert.True(t, rb.Cap() > 8, "Buffer should have grown")
	assert.Equal(t, 10, rb.Len())

	// Read all data and verify order
	result := make([]byte, 10)
	n = rb.Read(result)
	assert.Equal(t, 10, n)
	assert.Equal(t, "EFGHIJKLMN", string(result[:n]))
}

func TestRingBuffer_Reset(t *testing.T) {
	rb := newRingBuffer(10)
	rb.Write([]byte("hello"))
	rb.Reset()

	assert.Equal(t, 0, rb.Len())
	assert.Equal(t, 10, rb.Available())
}

func TestRemoteError(t *testing.T) {
	err := &RemoteError{Code: 500, Message: "internal error"}
	assert.Equal(t, "internal error", err.Error())

	err2 := &RemoteError{Code: 404}
	assert.Equal(t, "remote error", err2.Error())
}

func TestStream_ID(t *testing.T) {
	// Create a mock mux
	mux := newBareTestMux()

	s := newStream(42, DefaultStreamConfig(), mux)
	assert.Equal(t, uint32(42), s.ID())
}

func TestStream_IsClosed(t *testing.T) {
	mux := newBareTestMux()
	mux.streams.Store(uint32(1), (*Stream)(nil)) // Prevent nil pointer

	s := newStream(1, DefaultStreamConfig(), mux)
	assert.False(t, s.IsClosed())

	// Simulate close
	s.state = streamStateClosed
	assert.True(t, s.IsClosed())
}

func TestStream_SetDeadline(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)
	deadline := time.Now().Add(1 * time.Second)

	err := s.SetDeadline(deadline)
	require.NoError(t, err)

	assert.Equal(t, deadline, s.readTimeout)
	assert.Equal(t, deadline, s.writeTimeout)
}

func TestStream_ReceiveData(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)

	// Receive some data
	err := s.receiveData([]byte("hello"))
	require.NoError(t, err)

	// Read it back (non-blocking since data is in buffer)
	buf := make([]byte, 10)
	done := make(chan int)
	go func() {
		n, _ := s.Read(buf)
		done <- n
	}()

	select {
	case n := <-done:
		assert.Equal(t, 5, n)
		assert.Equal(t, "hello", string(buf[:n]))
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Read timed out")
	}
}

func TestStream_ReceiveClose(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)

	// Start a read that will block
	readDone := make(chan error)
	go func() {
		buf := make([]byte, 10)
		_, err := s.Read(buf)
		readDone <- err
	}()

	// Small delay to ensure read is waiting
	time.Sleep(10 * time.Millisecond)

	// Receive close
	s.receiveClose()

	// Read should return EOF
	select {
	case err := <-readDone:
		assert.Equal(t, io.EOF, err)
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Read did not unblock after close")
	}
}

func TestStream_ReceiveError(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)

	// Start a read
	readDone := make(chan error)
	go func() {
		buf := make([]byte, 10)
		_, err := s.Read(buf)
		readDone <- err
	}()

	time.Sleep(10 * time.Millisecond)

	// Receive error
	s.receiveError(500, "internal error")

	select {
	case err := <-readDone:
		require.Error(t, err)
		remoteErr, ok := err.(*RemoteError)
		require.True(t, ok)
		assert.Equal(t, uint32(500), remoteErr.Code)
		assert.Equal(t, "internal error", remoteErr.Message)
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Read did not unblock after error")
	}
}

func TestStream_ReceiveWindowUpdate(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)
	initialWindow := s.sendWindow

	s.receiveWindowUpdate(1000)
	assert.Equal(t, initialWindow+1000, s.sendWindow)
}

func TestStream_Done(t *testing.T) {
	mux := newBareTestMux()
	mux.streams.Store(uint32(1), (*Stream)(nil))

	s := newStream(1, DefaultStreamConfig(), mux)

	// Channel should not be closed initially
	select {
	case <-s.Done():
		t.Fatal("Done channel should not be closed")
	default:
		// Expected
	}

	// Close the stream
	s.closeWithError(nil)

	// Now it should be closed
	select {
	case <-s.Done():
		// Expected
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Done channel should be closed")
	}
}

func TestStream_ReadEmptyBuffer(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)

	// Read with empty buffer should return 0
	n, err := s.Read(nil)
	assert.Equal(t, 0, n)
	assert.NoError(t, err)

	n, err = s.Read([]byte{})
	assert.Equal(t, 0, n)
	assert.NoError(t, err)
}

func TestStream_WriteEmptyBuffer(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)

	// Write with empty buffer should return 0
	n, err := s.Write(nil)
	assert.Equal(t, 0, n)
	assert.NoError(t, err)

	n, err = s.Write([]byte{})
	assert.Equal(t, 0, n)
	assert.NoError(t, err)
}

func TestStream_ReadTimeout(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)
	s.SetReadDeadline(time.Now().Add(50 * time.Millisecond))

	buf := make([]byte, 10)
	start := time.Now()
	_, err := s.Read(buf)
	elapsed := time.Since(start)

	assert.ErrorIs(t, err, ErrTimeout)
	assert.True(t, elapsed >= 40*time.Millisecond, "Should have waited for timeout")
	assert.True(t, elapsed < 200*time.Millisecond, "Should not wait too long")
}

// TestStream_ReadContext_CancelUnblocks verifies that ReadContext
// returns ctx.Err() promptly when ctx is canceled while blocked waiting
// for data, instead of only being interruptible via SetReadDeadline or
// closing the stream/mux.
func TestStream_ReadContext_CancelUnblocks(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)
	ctx, cancel := context.WithCancel(context.Background())

	buf := make([]byte, 10)
	errCh := make(chan error, 1)
	go func() {
		_, err := s.ReadContext(ctx, buf)
		errCh <- err
	}()

	// Give the goroutine a moment to block in Cond.Wait before canceling.
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case err := <-errCh:
		assert.ErrorIs(t, err, context.Canceled)
		assert.Less(t, time.Since(start), 500*time.Millisecond, "ReadContext should unblock promptly on cancel")
	case <-time.After(1 * time.Second):
		t.Fatal("ReadContext did not unblock after ctx cancellation")
	}
}

// TestStream_ReadContext_AlreadyCanceled verifies that ReadContext returns
// immediately without blocking when ctx is canceled up front.
func TestStream_ReadContext_AlreadyCanceled(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	buf := make([]byte, 10)
	n, err := s.ReadContext(ctx, buf)
	assert.Equal(t, 0, n)
	assert.ErrorIs(t, err, context.Canceled)
}

// TestStream_ReadContext_BackgroundStillWorks verifies Read (which
// delegates to ReadContext with context.Background()) is unaffected:
// no watcher goroutine is spawned (Done() is nil) and
// data already in the buffer is returned normally.
func TestStream_ReadContext_BackgroundStillWorks(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)
	require.NoError(t, s.receiveData([]byte("hello")))

	buf := make([]byte, 10)
	n, err := s.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(buf[:n]))
}

// TestStream_WriteContext_CancelUnblocks verifies that WriteContext
// returns ctx.Err() promptly when ctx is canceled while blocked
// waiting for send-window space to free up.
func TestStream_WriteContext_CancelUnblocks(t *testing.T) {
	mux := newBareTestMux()

	// Zero-size window: Write blocks immediately waiting for space, and
	// nothing here ever grants any, so mux.sendData is never invoked.
	cfg := StreamConfig{WindowSize: 0, MaxWindowSize: 0, ReadBufferSize: 1024}
	s := newStream(1, cfg, mux)
	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		_, err := s.WriteContext(ctx, []byte("hello"))
		errCh <- err
	}()

	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case err := <-errCh:
		assert.ErrorIs(t, err, context.Canceled)
		assert.Less(t, time.Since(start), 500*time.Millisecond, "WriteContext should unblock promptly on cancel")
	case <-time.After(1 * time.Second):
		t.Fatal("WriteContext did not unblock after ctx cancellation")
	}
}

// TestStream_WriteTimeout verifies that Write returns ErrTimeout when
// the send window is exhausted and the write deadline expires.
func TestStream_WriteTimeout(t *testing.T) {
	clientConn, serverConn := testConn()

	cfg := DefaultMuxConfig()
	cfg.KeepAliveInterval = 0
	// Use a very small window so it drains quickly.
	cfg.StreamConfig.WindowSize = 64

	serverMux, err := Server(serverConn, cfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := Client(clientConn, cfg)
	require.NoError(t, err)
	defer clientMux.Close()

	clientStream, err := clientMux.OpenStream()
	require.NoError(t, err)

	// Accept on server side but do NOT read — this prevents window updates
	// from being sent back, so the client's sendWindow will drain.
	_, err = serverMux.AcceptStream()
	require.NoError(t, err)

	// Set a tight write deadline.
	_ = clientStream.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))

	// Write enough data to exhaust the 64-byte send window, then block.
	// The first writes will succeed (up to 64 bytes), the rest will block
	// until the deadline fires.
	largeData := make([]byte, 1024) // Much larger than 64-byte window.
	_, writeErr := clientStream.Write(largeData)
	require.Error(t, writeErr)
	assert.ErrorIs(t, writeErr, ErrTimeout)
}

// TestStream_WriteClosed verifies that Write returns ErrStreamClosed
// when the stream is closed (locally) while writing.
func TestStream_WriteClosed(t *testing.T) {
	clientConn, serverConn := testConn()

	cfg := DefaultMuxConfig()
	cfg.KeepAliveInterval = 0

	serverMux, err := Server(serverConn, cfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := Client(clientConn, cfg)
	require.NoError(t, err)
	defer clientMux.Close()

	clientStream, err := clientMux.OpenStream()
	require.NoError(t, err)

	_, err = serverMux.AcceptStream()
	require.NoError(t, err)

	// Close the stream then attempt to write.
	_ = clientStream.Close()

	_, writeErr := clientStream.Write([]byte("should fail"))
	require.Error(t, writeErr)
	assert.ErrorIs(t, writeErr, ErrStreamClosed)
}

// TestStream_WriteAfterMuxClose verifies that Write returns an error
// when the underlying mux is closed mid-write.
func TestStream_WriteAfterMuxClose(t *testing.T) {
	clientConn, serverConn := testConn()

	cfg := DefaultMuxConfig()
	cfg.KeepAliveInterval = 0
	cfg.StreamConfig.WindowSize = 64 // Small window.

	serverMux, err := Server(serverConn, cfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := Client(clientConn, cfg)
	require.NoError(t, err)

	clientStream, err := clientMux.OpenStream()
	require.NoError(t, err)

	// Accept on server but don't read (exhaust window).
	_, err = serverMux.AcceptStream()
	require.NoError(t, err)

	// Close mux while write is blocked.
	writeDone := make(chan error, 1)
	go func() {
		data := make([]byte, 1024)
		_, writeErr := clientStream.Write(data)
		writeDone <- writeErr
	}()

	// Give write goroutine time to start and block on sendWindow.
	time.Sleep(50 * time.Millisecond)

	// Close the mux — this should unblock the write.
	_ = clientMux.Close()

	select {
	case writeErr := <-writeDone:
		require.Error(t, writeErr)
	case <-time.After(2 * time.Second):
		t.Fatal("Write did not unblock after mux close")
	}
}

// TestStream_ReceiveClose_AlreadyClosed verifies that receiveClose
// is a no-op when the stream is already in streamStateClosed.
func TestStream_ReceiveClose_AlreadyClosed(t *testing.T) {
	mux := newBareTestMux()
	mux.streams.Store(uint32(1), (*Stream)(nil))

	s := newStream(1, DefaultStreamConfig(), mux)

	// Manually set state to Closed.
	s.state = streamStateClosed

	// receiveClose should be a no-op (not panic).
	s.receiveClose()
	assert.True(t, s.IsClosed())
}

// TestStream_ReceiveClose_FromLocalClose verifies that receiveClose
// transitions from streamStateLocalClose to streamStateClosed.
func TestStream_ReceiveClose_FromLocalClose(t *testing.T) {
	mux := newBareTestMux()
	mux.streams.Store(uint32(1), (*Stream)(nil))

	s := newStream(1, DefaultStreamConfig(), mux)

	// Manually set state to LocalClose (as if we already called Close).
	s.state = streamStateLocalClose

	// receiveClose from remote should transition to Closed.
	s.receiveClose()
	assert.True(t, s.IsClosed())
}

// TestStream_ReceiveData_ClosedStream verifies that receiveData returns
// ErrStreamClosed when the stream is already closed.
func TestStream_ReceiveData_ClosedStream(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)
	s.state = streamStateClosed

	err := s.receiveData([]byte("should fail"))
	assert.ErrorIs(t, err, ErrStreamClosed)
}

// TestStream_ReceiveData_Empty verifies that empty data is a no-op.
func TestStream_ReceiveData_Empty(t *testing.T) {
	mux := newBareTestMux()

	s := newStream(1, DefaultStreamConfig(), mux)

	err := s.receiveData(nil)
	assert.NoError(t, err)

	err = s.receiveData([]byte{})
	assert.NoError(t, err)
}

func TestDefaultStreamConfig(t *testing.T) {
	config := DefaultStreamConfig()

	assert.Equal(t, uint32(256*1024), config.WindowSize)
	assert.Equal(t, uint32(16*1024*1024), config.MaxWindowSize)
	assert.Equal(t, 64*1024, config.ReadBufferSize)
}

func TestStream_CloseWrite_HalfClose(t *testing.T) {
	clientConn, serverConn := testConn()

	cfg := DefaultMuxConfig()
	cfg.KeepAliveInterval = 0

	serverMux, err := Server(serverConn, cfg)
	require.NoError(t, err)
	defer serverMux.Close()

	clientMux, err := Client(clientConn, cfg)
	require.NoError(t, err)
	defer clientMux.Close()

	cs, err := clientMux.OpenStream()
	require.NoError(t, err)
	defer cs.Close()

	ss, err := serverMux.AcceptStream()
	require.NoError(t, err)
	defer ss.Close()

	// Client sends request and half-closes write side.
	_, err = cs.Write([]byte("request"))
	require.NoError(t, err)
	require.NoError(t, cs.CloseWrite())

	// Further writes on client must fail with ErrStreamClosed.
	_, err = cs.Write([]byte("after-half-close"))
	assert.ErrorIs(t, err, ErrStreamClosed)

	// Server reads request, then EOF.
	buf := make([]byte, 64)
	n, err := ss.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "request", string(buf[:n]))
	_, err = ss.Read(buf)
	assert.ErrorIs(t, err, io.EOF)

	// A response may arrive only after the peer has observed EOF.
	_, err = ss.Write([]byte("reply"))
	require.NoError(t, err)
	require.NoError(t, ss.CloseWrite())
	require.NoError(t, cs.SetReadDeadline(time.Now().Add(time.Second)))
	got, err := io.ReadAll(cs)
	require.NoError(t, err)
	require.Equal(t, "reply", string(got))
	require.Eventually(t, func() bool { return clientMux.NumStreams() == 0 }, time.Second, time.Millisecond)
}

func TestStream_UpdateRecvWindow_RestoresCreditsOnFullCtrlCh(t *testing.T) {
	mux := newBareTestMux()
	for range cap(mux.ctrlCh) {
		mux.ctrlCh <- NewPingFrame(1)
	}

	cfg := DefaultStreamConfig()
	cfg.WindowSize = 1024
	cfg.MaxWindowSize = 1024
	s := newStream(1, cfg, mux)

	// Consume threshold bytes while ctrlCh is saturated.
	s.updateRecvWindow(600)
	assert.Equal(t, uint64(1), mux.CtrlFrameDrops())
	assert.Equal(t, int64(600), s.recvWindow.Load(), "un-acked credits must be restored on drop")

	// Drain ctrlCh and verify next read retries all accumulated credits.
	<-mux.ctrlCh
	s.updateRecvWindow(100)
	assert.Equal(t, int64(0), s.recvWindow.Load())
}

func TestStream_DynamicWindowAutoTuning(t *testing.T) {
	mux := newBareTestMux()

	cfg := DefaultStreamConfig()
	cfg.WindowSize = 1024
	cfg.MaxWindowSize = 4096
	s := newStream(1, cfg, mux)

	// First update establishes baseline timestamp.
	s.updateRecvWindow(512)
	assert.Equal(t, uint32(1024), s.curRecvWindow.Load())

	// Immediate second update should double window from 1024 -> 2048.
	s.updateRecvWindow(512)
	assert.Equal(t, uint32(2048), s.curRecvWindow.Load())

	// Immediate third update should double window from 2048 -> 4096 (cap).
	s.updateRecvWindow(1024)
	assert.Equal(t, uint32(4096), s.curRecvWindow.Load())

	// Further updates must not exceed MaxWindowSize.
	s.updateRecvWindow(2048)
	assert.Equal(t, uint32(4096), s.curRecvWindow.Load())
}

func TestStream_ErrTimeoutIsNetError(t *testing.T) {
	var netErr interface {
		Error() string
		Timeout() bool
		Temporary() bool
	}
	assert.ErrorAs(t, ErrTimeout, &netErr)
	assert.True(t, netErr.Timeout())
	assert.True(t, netErr.Temporary())
}

// Integration test with actual mux would go here once mux is implemented

func BenchmarkRingBuffer_Write(b *testing.B) {
	rb := newRingBuffer(64 * 1024)
	data := make([]byte, 1024)

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		rb.Write(data)
		if rb.Available() < 1024 {
			rb.Reset()
		}
	}
}

func BenchmarkRingBuffer_Read(b *testing.B) {
	rb := newRingBuffer(64 * 1024)
	data := make([]byte, 1024)
	buf := make([]byte, 1024)

	// Pre-fill
	rb.Write(bytes.Repeat(data, 60))

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		if rb.Len() < 1024 {
			rb.Write(data)
		}
		rb.Read(buf)
	}
}

func TestLastCreditRetryAndBound(t *testing.T) {
	m := newBareTestMux()
	cfg := DefaultStreamConfig()
	cfg.WindowSize = 8
	s := newStream(1, cfg, m)
	defer s.Close()
	for range cap(m.ctrlCh) {
		m.ctrlCh <- NewPingFrame(1)
	}
	require.NoError(t, s.receiveData([]byte("12345678")))
	_, err := s.Read(make([]byte, 8))
	require.NoError(t, err)
	assert.Error(t, s.receiveData([]byte("x")), "no new credit yet")
	for range cap(m.ctrlCh) {
		<-m.ctrlCh
	}
	select {
	case f := <-m.ctrlCh:
		inc, e := ParseWindowUpdate(f)
		require.NoError(t, e)
		require.Equal(t, uint32(8), inc)
	case <-time.After(time.Second):
		t.Fatal("last credit lost without another read")
	}
	require.NoError(t, s.receiveData([]byte("12345678")))
	require.Error(t, s.receiveData([]byte("x")))
}
func TestUnreadAfterBothHalfCloses(t *testing.T) {
	m := newBareTestMux()
	s := newStream(1, DefaultStreamConfig(), m)
	require.NoError(t, s.receiveData([]byte("reply")))
	require.NoError(t, s.CloseWrite())
	s.receiveClose()
	b := make([]byte, 2)
	_, err := io.ReadFull(s, b)
	require.NoError(t, err)
	require.Equal(t, "re", string(b))
	require.NoError(t, s.Close())
	require.NoError(t, s.Close())
	require.Zero(t, s.recvBytes)
	require.Empty(t, s.recvQueue)
}

func TestReceiveBudgetAndTinyFrames(t *testing.T) {
	m := newBareTestMux()
	a := newStream(1, DefaultStreamConfig(), m)
	b := newStream(3, DefaultStreamConfig(), m)
	defer a.Close()
	defer b.Close()
	m.recvReserved.Store(muxReceiveBudget - int64(m.bufPoolSize))
	for range 256 {
		require.NoError(t, a.receiveData([]byte("a")))
	}
	require.Len(t, a.recvQueue, 1)
	require.Error(t, b.receiveData([]byte("b")))
	require.NoError(t, a.Close())
	require.NoError(t, b.receiveData([]byte("c")))
	require.NoError(t, b.Close())
	require.Equal(t, int64(muxReceiveBudget-m.bufPoolSize), m.recvReserved.Load())
}

func TestCreditStallCancelsMux(t *testing.T) {
	m := newBareTestMux()
	l, r := net.Pipe()
	defer r.Close()
	m.conn = l
	defer m.Close()
	for range cap(m.ctrlCh) {
		m.ctrlCh <- NewPingFrame(1)
	}
	cfg := DefaultStreamConfig()
	cfg.WindowSize = 1
	s := newStream(1, cfg, m)
	m.streams.Store(s.id, s)
	require.NoError(t, s.receiveData([]byte{1}))
	_, err := s.Read(make([]byte, 1))
	require.NoError(t, err)
	select {
	case <-s.Done():
		require.ErrorContains(t, m.getCloseErr(), "window update queue stalled")
	case <-time.After(4 * time.Second):
		t.Fatal("permanent saturation left the stream waiting")
	}
	require.Zero(t, m.recvReserved.Load())
}

func TestBlockedDataEnqueueHonorsContext(t *testing.T) {
	m := newBareTestMux()
	for range cap(m.sendCh) {
		m.sendCh <- NewCloseFrame(3)
	}
	s := newStream(1, DefaultStreamConfig(), m)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	_, err := s.WriteContext(ctx, []byte("reject"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
