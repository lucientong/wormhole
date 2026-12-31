package inspector

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// Config holds the inspector configuration.
type Config struct {
	MaxRecords    int   // Maximum number of records to keep.
	MaxBodySize   int64 // Maximum body size to capture (per request/response).
	EnableCapture bool  // Whether to capture traffic.
}

// DefaultConfig returns the default inspector configuration.
func DefaultConfig() Config {
	return Config{
		MaxRecords: 1000,
		// Deliberately modest — the inspector is a debugging aid for
		// request/response shape, not a full traffic recorder, and a
		// smaller default cap reduces how much (potentially sensitive)
		// body content sits in memory/the local dashboard by default.
		// Callers that need to inspect large payloads can still raise
		// this via Config.MaxBodySize.
		MaxBodySize:   256 * 1024, // 256KB
		EnableCapture: true,
	}
}

// Inspector captures and stores HTTP traffic.
type Inspector struct {
	config      Config
	storage     *Storage
	subscribers []chan *Record
	mu          sync.RWMutex
	closed      bool
}

// New creates a new inspector with the given configuration.
func New(config Config) *Inspector {
	if config.MaxRecords <= 0 {
		config.MaxRecords = 1000
	}
	if config.MaxBodySize <= 0 {
		config.MaxBodySize = 256 * 1024
	}

	return &Inspector{
		config:  config,
		storage: NewStorage(config.MaxRecords),
	}
}

// Capture records a request/response pair.
func (i *Inspector) Capture(req *http.Request, reqBody []byte, resp *http.Response, respBody []byte, duration time.Duration, err error) *Record {
	return i.CaptureWithSizes(req, reqBody, int64(len(reqBody)), resp, respBody, int64(len(respBody)), duration, err)
}

// CaptureWithSizes records bounded body previews and the byte counts observed while forwarding.
func (i *Inspector) CaptureWithSizes(req *http.Request, reqBody []byte, reqTotalSize int64, resp *http.Response, respBody []byte, respTotalSize int64, duration time.Duration, err error) *Record {
	if !i.IsEnabled() {
		return nil
	}

	record := NewRecord(generateID(), req)
	record.setRequestBodyWithSize(reqBody, reqTotalSize, i.config.MaxBodySize)

	if resp != nil {
		record.setResponseWithSize(resp, respBody, respTotalSize, i.config.MaxBodySize)
	}

	if err != nil {
		record.SetError(err)
	}

	record.Complete(duration)

	i.storage.Add(record)
	i.notify(record)

	return record
}

// Subscribe returns a channel that receives new records.
func (i *Inspector) Subscribe() <-chan *Record {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.closed {
		ch := make(chan *Record)
		close(ch)
		return ch
	}

	ch := make(chan *Record, 100)
	i.subscribers = append(i.subscribers, ch)
	return ch
}

// Unsubscribe removes a subscriber channel.
func (i *Inspector) Unsubscribe(ch <-chan *Record) {
	i.mu.Lock()
	defer i.mu.Unlock()

	for idx, sub := range i.subscribers {
		if sub == ch {
			close(sub)
			i.subscribers = append(i.subscribers[:idx], i.subscribers[idx+1:]...)
			return
		}
	}
}

// notify sends a record to all subscribers.
func (i *Inspector) notify(r *Record) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	for _, ch := range i.subscribers {
		select {
		case ch <- r:
		default:
			// Channel full, skip.
		}
	}
}

// Records returns paginated records.
func (i *Inspector) Records(limit, offset int) []*Record {
	return i.storage.List(limit, offset)
}

// RecordSummaries returns paginated record summaries.
func (i *Inspector) RecordSummaries(limit, offset int) []*RecordSummary {
	return i.storage.ListSummaries(limit, offset)
}

// RecordsFiltered returns paginated records matching filter (newest first).
func (i *Inspector) RecordsFiltered(limit, offset int, filter func(*Record) bool) []*Record {
	return i.storage.ListFiltered(limit, offset, filter)
}

// RecordSummariesFiltered returns paginated record summaries matching filter (newest first).
func (i *Inspector) RecordSummariesFiltered(limit, offset int, filter func(*Record) bool) []*RecordSummary {
	return i.storage.ListSummariesFiltered(limit, offset, filter)
}

// Get retrieves a single record by ID.
func (i *Inspector) Get(id string) *Record {
	return i.storage.Get(id)
}

// Clear removes all records.
func (i *Inspector) Clear() {
	i.storage.Clear()
}

// Count returns the number of stored records.
func (i *Inspector) Count() int {
	return i.storage.Count()
}

// Capacity returns the maximum number of records that can be stored.
func (i *Inspector) Capacity() int {
	return i.storage.Capacity()
}

// SetEnabled enables or disables traffic capture.
func (i *Inspector) SetEnabled(enabled bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.config.EnableCapture = enabled
}

// MaxBodySize returns the configured per-request/response body capture
// limit, so callers reading a body ahead of Capture (e.g. to also forward
// it) can bound their own read with an equivalent io.LimitReader instead
// of buffering an unbounded body in memory.
func (i *Inspector) MaxBodySize() int64 {
	return i.config.MaxBodySize
}

// IsEnabled returns whether traffic capture is enabled.
func (i *Inspector) IsEnabled() bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.config.EnableCapture
}

// Close closes the inspector and all subscriber channels.
func (i *Inspector) Close() {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.closed {
		return
	}
	i.closed = true

	for _, ch := range i.subscribers {
		close(ch)
	}
	i.subscribers = nil
}

// Wrap wraps an HTTP handler to capture traffic without truncating request or
// response bodies on the wire.
func (i *Inspector) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !i.IsEnabled() {
			next.ServeHTTP(w, r)
			return
		}

		start := time.Now()

		// Stream the request body through a capped tee reader so downstream
		// handlers receive 100% of bytes on the wire while we capture up to
		// MaxBodySize and record the true total wire size.
		var tc *cappedTeeReadCloser
		if r.Body != nil {
			tc = &cappedTeeReadCloser{
				rc:      r.Body,
				maxSize: i.config.MaxBodySize,
			}
			r.Body = tc
		}

		// Wrap response writer to capture response.
		rw := &responseCapture{
			ResponseWriter: w,
			maxBodySize:    i.config.MaxBodySize,
		}

		// Serve the request.
		next.ServeHTTP(rw, r)

		duration := time.Since(start)

		var reqBody []byte
		var reqTotalSize int64
		if tc != nil {
			reqBody, reqTotalSize = tc.captured()
		}

		statusCode := rw.statusCode
		if statusCode == 0 && !rw.hijacked {
			statusCode = http.StatusOK
		}

		resp := &http.Response{
			StatusCode: statusCode,
			Status:     http.StatusText(statusCode),
			Header:     rw.Header(),
		}

		i.CaptureWithSizes(r, reqBody, reqTotalSize, resp, rw.body.Bytes(), rw.bodySize, duration, nil)
	})
}

// cappedTeeReadCloser forwards 100% of bytes from rc to the caller while
// capturing up to maxSize bytes into an internal buffer and tracking total
// bytes read.
type cappedTeeReadCloser struct {
	rc      io.ReadCloser
	maxSize int64

	mu    sync.Mutex
	buf   bytes.Buffer
	total int64
}

func (c *cappedTeeReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.total += int64(n)
		if int64(c.buf.Len()) < c.maxSize {
			remaining := c.maxSize - int64(c.buf.Len())
			if int64(n) <= remaining {
				c.buf.Write(p[:n])
			} else {
				c.buf.Write(p[:remaining])
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *cappedTeeReadCloser) Close() error {
	return c.rc.Close()
}

func (c *cappedTeeReadCloser) captured() ([]byte, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf.Len() == 0 {
		return nil, c.total
	}
	cp := make([]byte, c.buf.Len())
	copy(cp, c.buf.Bytes())
	return cp, c.total
}

// responseCapture captures response data while preserving http.Flusher,
// http.Hijacker, and Unwrap() support for SSE, WebSockets, and
// http.ResponseController.
type responseCapture struct {
	http.ResponseWriter
	statusCode  int
	body        bytes.Buffer
	bodySize    int64
	wroteHeader bool
	hijacked    bool
	maxBodySize int64
}

func (rc *responseCapture) WriteHeader(statusCode int) {
	if !rc.wroteHeader {
		rc.statusCode = statusCode
		rc.wroteHeader = true
	}
	rc.ResponseWriter.WriteHeader(statusCode)
}

func (rc *responseCapture) Write(b []byte) (int, error) {
	if !rc.wroteHeader {
		rc.statusCode = http.StatusOK
		rc.wroteHeader = true
	}

	n, err := rc.ResponseWriter.Write(b)
	if n > 0 {
		rc.bodySize += int64(n)
		if int64(rc.body.Len()) < rc.maxBodySize {
			remaining := rc.maxBodySize - int64(rc.body.Len())
			if int64(n) <= remaining {
				rc.body.Write(b[:n])
			} else {
				rc.body.Write(b[:remaining])
			}
		}
	}

	return n, err
}

// Flush implements http.Flusher so streaming responses (e.g. SSE) work when wrapped.
func (rc *responseCapture) Flush() {
	if flusher, ok := rc.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Hijack implements http.Hijacker so WebSocket upgrades work when wrapped.
func (rc *responseCapture) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := rc.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not implement http.Hijacker")
	}
	conn, rw, err := hj.Hijack()
	if err == nil {
		rc.hijacked = true
		if !rc.wroteHeader {
			rc.statusCode = http.StatusSwitchingProtocols
			rc.wroteHeader = true
		}
	}
	return conn, rw, err
}

// Unwrap returns the underlying http.ResponseWriter for http.ResponseController.
func (rc *responseCapture) Unwrap() http.ResponseWriter {
	return rc.ResponseWriter
}

// generateID generates a unique ID for a record.
func generateID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
