package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lucientong/wormhole/pkg/inspector"
	"github.com/lucientong/wormhole/pkg/p2p"
	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/web"
	"github.com/rs/zerolog/log"
)

// defaultLocalHost is the default host for local service binding and inspector UI.
const defaultLocalHost = "127.0.0.1"

// protocolHTTP is the canonical string for HTTP tunnel protocol.
const protocolHTTP = "http"

// protocolTCP is the canonical string for TCP dialing and the TCP tunnel protocol.
const protocolTCP = "tcp"

// protocolHTTPS, protocolWebSocket, and protocolGRPC are the canonical
// strings for the remaining supported tunnel protocols (see parseProtocol
// and validProtocolStrings).
const (
	protocolHTTPS     = "https"
	protocolWebSocket = "websocket"
	protocolGRPC      = "grpc"
)

// protocolUDP is the (rejected) tunnel protocol string checked by
// ValidateProtocolString — see validProtocolStrings' doc for why it's not
// in that list: the server has no UDP dataplane.
const protocolUDP = "udp"

// copyBufSize is the pooled buffer size for bidirectional proxying and HTTP
// body copying, reducing syscall overhead on high-throughput streams.
const copyBufSize = 64 * 1024

// bufioBufSize is the pooled buffer size for HTTP/1.1 stream readers/writers.
const bufioBufSize = 32 * 1024

// copyBufPool recycles the buffers used for bidirectional proxying and body
// streaming, reducing steady-state allocations under many concurrent streams.
var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufSize)
		return &buf
	},
}

var bufioReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, bufioBufSize)
	},
}

var bufioWriterPool = sync.Pool{
	New: func() any {
		return bufio.NewWriterSize(nil, bufioBufSize)
	},
}

func getBufReader(r io.Reader) *bufio.Reader {
	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putBufReader(br *bufio.Reader) {
	br.Reset(nil)
	bufioReaderPool.Put(br)
}

func getBufWriter(w io.Writer) *bufio.Writer {
	bw := bufioWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func putBufWriter(bw *bufio.Writer) {
	bw.Reset(nil)
	bufioWriterPool.Put(bw)
}

// copyWithPooledBuffer is a drop-in replacement for io.Copy that borrows
// its scratch buffer from copyBufPool instead of letting io.Copy allocate
// its own default 32KB buffer on every call.
func copyWithPooledBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

// peekedReadCloser combines buffered peeked bytes with the remaining stream
// while preserving Close() delegation to the underlying stream.
type peekedReadCloser struct {
	io.Reader
	closer io.Closer
}

func (p *peekedReadCloser) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

// cappedTeeReadCloser wraps an io.ReadCloser, passing 100% of bytes untouched
// to the caller while capturing up to maxSize bytes for inspector display and
// tracking the true total wire byte count.
type cappedTeeReadCloser struct {
	rc      io.ReadCloser
	maxSize int64

	mu    sync.Mutex
	buf   bytes.Buffer
	total int64
	eof   atomic.Bool
}

func (c *cappedTeeReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.total += int64(n)
		if c.maxSize > 0 && int64(c.buf.Len()) < c.maxSize {
			rem := c.maxSize - int64(c.buf.Len())
			if int64(n) <= rem {
				c.buf.Write(p[:n])
			} else {
				c.buf.Write(p[:rem])
			}
		}
		c.mu.Unlock()
	}
	if errors.Is(err, io.EOF) {
		c.eof.Store(true)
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

// flushingWriter wraps a *bufio.Writer and flushes after every Write so
// streaming/SSE responses deliver chunks promptly across the tunnel stream.
type flushingWriter struct {
	bw *bufio.Writer
}

func (f *flushingWriter) Write(p []byte) (int, error) {
	n, err := f.bw.Write(p)
	if err != nil {
		return n, err
	}
	if flushErr := f.bw.Flush(); flushErr != nil {
		return n, flushErr
	}
	return n, nil
}

// ActiveTunnel holds runtime state for a registered tunnel.
type ActiveTunnel struct {
	Def       TunnelDef
	TunnelID  string
	PublicURL string
	TCPPort   uint32
}

// Client is the wormhole client.
//
// It is a composition root: the actual control-plane
// connection lifecycle (dial/auth/register/heartbeat/reconnect) lives in
// RelayClient, and the `wormhole connect` P2P hole-punching lifecycle
// lives in P2PSession. Client wires the two together — relay's inbound
// P2P notifications are routed to the session, and the session's offers
// are sent over relay's control connection (see RelayChannel) — and owns
// the cross-cutting concerns that don't belong to either: aggregate
// Stats, the inspector, and the optional local control/inspector HTTP
// servers.
type Client struct {
	config Config

	relay *relayClient
	p2p   *p2pSession

	// Shared outbound HTTP transport and TCP dialer for local service forwarding.
	localDialer   *net.Dialer
	httpTransport *http.Transport
	localTLSError error

	// Statistics, aggregated across both the relay and P2P data paths.
	stats   Stats
	statsMu sync.Mutex

	// Control server (optional; exposes /tunnels for `wormhole tunnels list`).
	ctrlServer *http.Server

	// Inspector
	inspector        *inspector.Inspector
	inspectorHandler *inspector.Handler
	inspectorServer  *http.Server

	// Shutdown
	closed  uint32
	closeCh chan struct{}
	closeWg sync.WaitGroup
	mu      sync.Mutex
}

// Stats contains client statistics.
type Stats struct {
	BytesIn        uint64
	BytesOut       uint64
	Requests       uint64
	Reconnects     uint64
	ConnectionTime time.Time
}

// NewClient creates a new client instance.
func NewClient(config Config) *Client {
	inspCfg := inspector.DefaultConfig()
	inspCfg.EnableCapture = config.InspectorPort > 0
	insp := inspector.New(inspCfg)

	localDialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	localTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	var localErr error
	if config.LocalCAFile != "" {
		localTLS.RootCAs, localErr = readCAPool(config.LocalCAFile)
	}
	httpTransport := &http.Transport{
		TLSClientConfig:       localTLS,
		TLSHandshakeTimeout:   5 * time.Second,
		DialContext:           localDialer.DialContext,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
		ResponseHeaderTimeout: 60 * time.Second,
	}

	c := &Client{
		config:        config,
		localDialer:   localDialer,
		httpTransport: httpTransport,
		localTLSError: localErr,
		inspector:     insp,
		closeCh:       make(chan struct{}),
	}

	p2pSess := newP2PSession(config, c, c, c.closeCh)
	relay := newRelayClient(config, c, c, p2pSess.manager, c.closeCh, &c.closeWg)
	// Wire the two components together without either depending on the
	// other's concrete type (see RelayClient/P2PSession doc comments).
	relay.setAfterConnect(func(ctx context.Context) {
		p2pSess.MaybeSendOffer(ctx, relay)
	})
	relay.setNotificationHandler(func(ctx context.Context, rc RelayChannel, resp *proto.P2POfferResponse, candidates []string) {
		p2pSess.HandleNotification(ctx, rc, resp, candidates)
	})

	c.relay = relay
	c.p2p = p2pSess
	return c
}

// Start starts the client.
func (c *Client) Start(ctx context.Context) error {
	if c.localTLSError != nil {
		return fmt.Errorf("local CA: %w", c.localTLSError)
	}
	log.Info().
		Str("server", c.config.ServerAddr).
		Int("local_port", c.config.LocalPort).
		Str("local_host", c.config.LocalHost).
		Bool("p2p", c.config.P2PEnabled).
		Msg("Starting Wormhole client")

	// Initialize P2P (non-blocking — failure is acceptable).
	if c.config.P2PEnabled {
		if err := c.p2p.Init(ctx); err != nil {
			log.Warn().Err(err).Msg("P2P initialization failed, will use relay mode")
		}
	}

	// Connect with reconnection.
	return c.relay.Run(ctx)
}

// localForwarder is the interface RelayClient and P2PSession use to hand
// off an accepted stream carrying a StreamRequest to be proxied to the
// local service. It's implemented by *Client and injected at
// construction time so neither component needs to know about the
// inspector, multi-tunnel routing, or aggregate Stats — all of which are
// identical regardless of whether the stream arrived over the relay or a
// direct P2P connection.
type localForwarder interface {
	forwardToLocal(ctx context.Context, conn streamConn, req *proto.StreamRequest)
}

// streamConn is implemented by both *tunnel.Stream and *p2p.UDPStream,
// allowing forwardToLocal to handle both relay and P2P data paths.
type streamConn = io.ReadWriteCloser

func (c *Client) forwardToLocal(ctx context.Context, conn streamConn, req *proto.StreamRequest) {
	// Use HTTP-aware keep-alive forwarding for all HTTP streams (both with
	// and without inspector capture).
	if req.Protocol == proto.ProtocolHTTP {
		c.forwardHTTPStream(ctx, conn, req)
		return
	}

	// Raw TCP bidirectional proxy for non-HTTP protocols.
	c.forwardRawTCP(ctx, conn, req)
}

func (d TunnelDef) address() string {
	host := d.LocalHost
	if host == "" {
		host = defaultLocalHost
	}
	return net.JoinHostPort(host, fmt.Sprint(d.LocalPort))
}

func (d TunnelDef) scheme() string {
	if parseProtocol(d.Protocol) == proto.ProtocolHTTPS {
		return protocolHTTPS
	}
	return protocolHTTP
}

func (c *Client) dialUpgrade(ctx context.Context, target TunnelDef) (net.Conn, error) {
	if target.scheme() == protocolHTTPS {
		if c.localTLSError != nil {
			return nil, c.localTLSError
		}
		dialer := tls.Dialer{NetDialer: c.localDialer, Config: c.httpTransport.TLSClientConfig}
		return dialer.DialContext(ctx, protocolTCP, target.address())
	}
	return c.localDialer.DialContext(ctx, protocolTCP, target.address())
}

// forwardRawTCP forwards a stream to the local service using raw TCP proxy.
func (c *Client) forwardRawTCP(ctx context.Context, conn streamConn, req *proto.StreamRequest) {
	c.dialAndProxy(ctx, conn, conn, req)
}

// forwardRawTCPWithReader is like forwardRawTCP but uses a custom reader
// for the stream->local direction (used when we've partially consumed the stream).
func (c *Client) forwardRawTCPWithReader(ctx context.Context, reader io.Reader, conn streamConn, sreq *proto.StreamRequest) {
	c.dialAndProxy(ctx, reader, conn, sreq)
}

// dialAndProxy connects to the local service and proxies data bidirectionally
// between the given reader/writer pair and the local connection.
func (c *Client) dialAndProxy(ctx context.Context, inReader io.Reader, outWriter io.Writer, sreq *proto.StreamRequest) {
	localHost, localPort := c.relay.ResolveLocalAddr(sreq.TunnelID)
	localAddr := net.JoinHostPort(localHost, fmt.Sprintf("%d", localPort))
	localConn, err := c.localDialer.DialContext(ctx, protocolTCP, localAddr)
	if err != nil {
		log.Error().Err(err).Str("addr", localAddr).Msg("Connect to local failed")
		return
	}
	c.proxyBidirectional(ctx, localConn, inReader, outWriter)
}

// proxyBidirectional copies between localConn and (inReader, outWriter),
// running the local->tunnel direction on the caller goroutine to halve
// goroutine spawn overhead per TCP/WS stream.
func (c *Client) proxyBidirectional(ctx context.Context, localConn net.Conn, inReader io.Reader, outWriter io.Writer) {
	defer localConn.Close()

	stopCancelClose := context.AfterFunc(ctx, func() {
		_ = localConn.Close()
		if rc, ok := inReader.(io.Closer); ok {
			_ = rc.Close()
		}
	})
	defer stopCancelClose()

	done := make(chan struct{})
	// InReader -> Local. Half-close localConn's write side on EOF/error so
	// the local service sees EOF and can finish responding.
	go func() {
		defer close(done)
		n, copyErr := copyWithPooledBuffer(localConn, inReader)
		if n > 0 {
			c.addBytesIn(uint64(n))
		}
		if copyErr != nil {
			log.Debug().Err(copyErr).Msg("Copy tunnel->local failed")
		}
		if cw, ok := localConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = localConn.Close()
		}
	}()

	// Local -> OutWriter on caller goroutine.
	n, copyErr := copyWithPooledBuffer(outWriter, localConn)
	if n > 0 {
		c.addBytesOut(uint64(n)) // #nosec G115
	}
	if copyErr != nil {
		log.Debug().Err(copyErr).Msg("Copy local->tunnel failed")
	}
	_ = localConn.Close()

	<-done
}

// isUpgradeRequest reports whether r requests an HTTP connection upgrade
// (e.g. WebSocket).
func isUpgradeRequest(r *http.Request) bool {
	if r.Header.Get("Upgrade") == "" {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// forwardHTTPWithInspect is kept as an alias for forwardHTTPStream so
// existing callers and tests continue to work seamlessly.
func (c *Client) forwardHTTPWithInspect(ctx context.Context, stream streamConn, sreq *proto.StreamRequest) {
	c.forwardHTTPStream(ctx, stream, sreq)
}

// forwardHTTPStream forwards one or more HTTP/1.1 requests over a persistent
// tunnel stream using the shared pooled *http.Transport. Request and response
// bodies are streamed end-to-end without truncation; when inspector capture is
// enabled, bodies are tee-captured up to MaxBodySize with true wire sizes.
func (c *Client) forwardHTTPStream(ctx context.Context, stream streamConn, sreq *proto.StreamRequest) {
	target := c.relay.localTarget(sreq.TunnelID)
	localAddr := target.address()

	br := getBufReader(stream)
	bw := getBufWriter(stream)
	brReleased := false
	bwReleased := false
	releaseBufs := func() {
		if !brReleased {
			putBufReader(br)
			brReleased = true
		}
		if !bwReleased {
			putBufWriter(bw)
			bwReleased = true
		}
	}
	defer releaseBufs()

	for reqCount := 0; ; reqCount++ {
		httpReq, err := http.ReadRequest(br)
		if err != nil {
			if reqCount > 0 || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return
			}
			if target.scheme() == protocolHTTPS {
				writeErrorResponse(bw, err)
				return
			}
			// Parse error on first request: fall back to raw TCP with any
			// already-buffered bytes preserved and Close() still delegated
			// to stream.
			log.Debug().Err(err).Msg("HTTP parse failed, falling back to raw TCP")
			raw, _ := br.Peek(br.Buffered())
			peeked := bytes.Clone(raw)
			releaseBufs()
			if len(peeked) > 0 {
				combined := &peekedReadCloser{
					Reader: io.MultiReader(bytes.NewReader(peeked), stream),
					closer: stream,
				}
				c.forwardRawTCPWithReader(ctx, combined, stream, sreq)
			} else {
				c.forwardRawTCP(ctx, stream, sreq)
			}
			return
		}

		httpReq.Header.Del("X-Wormhole-Visitor")

		// handleStream already counted the first request on the stream; count
		// every subsequent keep-alive request here.
		if reqCount > 0 {
			c.addRequest()
		}

		// WebSocket / Upgrade passthrough: dial local TCP directly, forward
		// the upgrade request, and hand off to raw bidirectional proxy
		// without setting X-Wormhole-Stream-Keepalive.
		if isUpgradeRequest(httpReq) {
			if httpReq.Body != http.NoBody {
				writeErrorResponse(bw, errors.New("upgrade request body not supported"))
				return
			}
			raw, _ := br.Peek(br.Buffered())
			peeked := bytes.Clone(raw)
			releaseBufs()
			c.forwardUpgradeRequest(ctx, httpReq, peeked, stream, target)
			return
		}

		reusable := c.roundTripAndWrite(ctx, httpReq, bw, localAddr, target.scheme())
		_ = httpReq.Body.Close()
		if !reusable {
			return
		}
	}
}

// forwardUpgradeRequest dials the local service directly, writes the HTTP
// upgrade request (plus any already-buffered bytes from the tunnel stream),
// and hands off to raw bidirectional proxying.
func (c *Client) forwardUpgradeRequest(ctx context.Context, httpReq *http.Request, peeked []byte, stream streamConn, target TunnelDef) {
	localAddr := target.address()
	httpReq.Header.Del("X-Wormhole-Stream-Keepalive")
	defer httpReq.Body.Close()

	localConn, err := c.dialUpgrade(ctx, target)
	if err != nil {
		log.Error().Err(err).Str("addr", localAddr).Msg("Connect to local failed for upgrade request")
		writeErrorResponse(bufio.NewWriter(stream), err)
		return
	}

	if err := httpReq.Write(localConn); err != nil {
		writeErrorResponse(bufio.NewWriter(stream), err)
		log.Debug().Err(err).Str("addr", localAddr).Msg("Write upgrade request to local failed")
		_ = localConn.Close()
		return
	}

	var inReader io.Reader = stream
	if len(peeked) > 0 {
		inReader = &peekedReadCloser{
			Reader: io.MultiReader(bytes.NewReader(peeked), stream),
			closer: stream,
		}
	}
	c.proxyBidirectional(ctx, localConn, inReader, stream)
}

// roundTripAndWrite executes a single HTTP/1.1 request against localAddr via
// the shared pooled transport and writes the response to bw. It returns true
// when the tunnel stream is safe to reuse for the next HTTP/1.1 request.
func (c *Client) roundTripAndWrite(ctx context.Context, httpReq *http.Request, bw *bufio.Writer, localAddr, scheme string) bool {
	httpReq.Header.Del("X-Wormhole-Stream-Keepalive")
	if scheme == protocolHTTPS && c.localTLSError != nil {
		writeErrorResponse(bw, c.localTLSError)
		return false
	}
	httpReq.URL.Scheme = scheme
	httpReq.URL.Host = localAddr
	httpReq.RequestURI = "" // Must clear for http.Transport.
	httpReq = httpReq.WithContext(ctx)

	if c.inspector.IsEnabled() {
		return c.roundTripWithInspect(httpReq, bw, localAddr)
	}
	return c.roundTripDirect(httpReq, bw, localAddr)
}

// isStreamReusable reports whether the tunnel stream is cleanly framed and
// safe to keep alive for a subsequent HTTP/1.1 request.
func isStreamReusable(req *http.Request, resp *http.Response) bool {
	return !req.Close && !resp.Close &&
		resp.StatusCode != http.StatusSwitchingProtocols &&
		(resp.ContentLength >= 0 || len(resp.TransferEncoding) > 0 ||
			resp.StatusCode == http.StatusNoContent ||
			resp.StatusCode == http.StatusNotModified ||
			req.Method == http.MethodHead)
}

// writeErrorResponse writes a 504 (timeout) or 502 (upstream error) HTTP/1.1
// response to bw and flushes it.
func writeErrorResponse(bw *bufio.Writer, roundTripErr error) {
	status := http.StatusBadGateway
	statusText := "502 Bad Gateway"
	errBody := "Local service unavailable"
	if errors.Is(roundTripErr, context.DeadlineExceeded) || os.IsTimeout(roundTripErr) {
		status = http.StatusGatewayTimeout
		statusText = "504 Gateway Timeout"
		errBody = "Local service timed out"
	}

	errResp := &http.Response{
		StatusCode:    status,
		Status:        statusText,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(errBody)),
		ContentLength: int64(len(errBody)),
		Close:         true,
	}
	errResp.Header.Set("Content-Type", "text/plain")
	_ = errResp.Write(bw)
	_ = bw.Flush()
}

// roundTripDirect executes httpReq and streams the response directly to bw
// without inspector capture overhead.
func (c *Client) roundTripDirect(httpReq *http.Request, bw *bufio.Writer, localAddr string) bool {
	var reqCounter *cappedTeeReadCloser
	if httpReq.Body != nil {
		reqCounter = &cappedTeeReadCloser{rc: httpReq.Body, maxSize: 0}
		httpReq.Body = reqCounter
	}

	resp, roundTripErr := c.httpTransport.RoundTrip(httpReq)
	if reqCounter != nil {
		if _, total := reqCounter.captured(); total > 0 {
			c.addBytesIn(uint64(total)) // #nosec G115
		}
	}
	if roundTripErr != nil {
		log.Error().Err(roundTripErr).Str("addr", localAddr).Msg("Local service request failed")
		writeErrorResponse(bw, roundTripErr)
		return false
	}
	defer resp.Body.Close()

	resp.Header.Del("X-Wormhole-Stream-Keepalive")
	reusable := c.relay.supportsHTTPReuse() && isStreamReusable(httpReq, resp)
	if reusable {
		resp.Header.Set("X-Wormhole-Stream-Keepalive", "1")
	}

	var respCounter *cappedTeeReadCloser
	hasBody := !responseHasNoBody(httpReq.Method, resp.StatusCode)
	if hasBody && resp.Body != nil {
		respCounter = &cappedTeeReadCloser{rc: resp.Body, maxSize: 0}
		resp.Body = respCounter
	}

	var dst io.Writer = bw
	if resp.ContentLength == -1 && hasBody {
		dst = &flushingWriter{bw: bw}
	}

	if writeErr := resp.Write(dst); writeErr != nil {
		log.Debug().Err(writeErr).Msg("Failed to write response to stream")
		reusable = false
	}
	if flushErr := bw.Flush(); flushErr != nil {
		log.Debug().Err(flushErr).Msg("Failed to flush response to stream")
		reusable = false
	}

	if respCounter != nil {
		if _, total := respCounter.captured(); total > 0 {
			c.addBytesOut(uint64(total)) // #nosec G115
		}
	}

	return reusable
}

// roundTripWithInspect executes httpReq and streams 100% of request and
// response bytes untouched through pooled transport and bw while capturing up
// to MaxBodySize bytes in the inspector.
func (c *Client) roundTripWithInspect(httpReq *http.Request, bw *bufio.Writer, localAddr string) bool {
	start := time.Now()
	maxBody := c.inspector.MaxBodySize()

	var reqCapture *cappedTeeReadCloser
	if httpReq.Body != nil {
		reqCapture = &cappedTeeReadCloser{rc: httpReq.Body, maxSize: maxBody}
		httpReq.Body = reqCapture
	}

	resp, roundTripErr := c.httpTransport.RoundTrip(httpReq)
	if roundTripErr != nil {
		log.Error().Err(roundTripErr).Str("addr", localAddr).Msg("Local service request failed")
		writeErrorResponse(bw, roundTripErr)
		c.captureExchange(httpReq, reqCapture, nil, nil, 0, start, roundTripErr)
		return false
	}
	defer resp.Body.Close()

	resp.Header.Del("X-Wormhole-Stream-Keepalive")
	reusable := c.relay.supportsHTTPReuse() && isStreamReusable(httpReq, resp)
	hasBody := !responseHasNoBody(httpReq.Method, resp.StatusCode)
	isChunked := hasBody && resp.ContentLength < 0

	// Set keep-alive marker before writing response so the server knows this
	// tunnel stream can be pooled and reused.
	if reusable {
		resp.Header.Set("X-Wormhole-Stream-Keepalive", "1")
	}

	var respCapture *cappedTeeReadCloser
	if hasBody && resp.Body != nil {
		respCapture = &cappedTeeReadCloser{rc: resp.Body, maxSize: maxBody}
		resp.Body = respCapture
	}

	var dst io.Writer = bw
	if isChunked {
		dst = &flushingWriter{bw: bw}
	}

	writeErr := resp.Write(dst)
	if writeErr != nil {
		log.Debug().Err(writeErr).Msg("Failed to write response to stream")
		reusable = false
	}
	flushErr := bw.Flush()
	if flushErr != nil {
		log.Debug().Err(flushErr).Msg("Failed to flush response to stream")
		reusable = false
	}

	var respBody []byte
	var respTotal int64
	if respCapture != nil {
		respBody, respTotal = respCapture.captured()
		if respTotal > 0 {
			c.addBytesOut(uint64(respTotal)) // #nosec G115
		}
	}

	// The negotiated marker belongs to the tunnel wire only.
	resp.Header.Del("X-Wormhole-Stream-Keepalive")
	c.captureExchange(httpReq, reqCapture, resp, respBody, respTotal, start, errors.Join(writeErr, flushErr))
	return reusable
}

// RoundTrip can return headers while the upload is still in progress.
// Snapshot the request only after forwarding the response.
func (c *Client) captureExchange(req *http.Request, reqCapture *cappedTeeReadCloser, resp *http.Response, body []byte, total int64, start time.Time, err error) {
	var reqBody []byte
	var reqTotal int64
	var complete bool
	if reqCapture != nil {
		complete = reqCapture.eof.Load()
		reqBody, reqTotal = reqCapture.captured()
		if reqTotal > 0 {
			c.addBytesIn(uint64(reqTotal)) // #nosec G115
		}
	}

	if req.ContentLength > reqTotal || (req.ContentLength < 0 && !complete) {
		err = errors.Join(err, errors.New("incomplete request body"))
	}
	c.inspector.CaptureWithSizes(req, reqBody, reqTotal, resp, body, total, time.Since(start), err)
}

func responseHasNoBody(method string, statusCode int) bool {
	return method == http.MethodHead ||
		(statusCode >= 100 && statusCode < 200) ||
		statusCode == http.StatusNoContent ||
		statusCode == http.StatusNotModified
}

// addBytesIn, addBytesOut, addRequest, addReconnect, and setConnectionTime
// implement statsRecorder, letting RelayClient/P2PSession record traffic
// into Client's aggregate Stats without owning it themselves.
func (c *Client) addBytesIn(n uint64)  { atomic.AddUint64(&c.stats.BytesIn, n) }
func (c *Client) addBytesOut(n uint64) { atomic.AddUint64(&c.stats.BytesOut, n) }
func (c *Client) addRequest()          { atomic.AddUint64(&c.stats.Requests, 1) }
func (c *Client) addReconnect()        { atomic.AddUint64(&c.stats.Reconnects, 1) }

func (c *Client) setConnectionTime(t time.Time) {
	c.statsMu.Lock()
	c.stats.ConnectionTime = t
	c.statsMu.Unlock()
}

// IsP2PMode returns whether the client is using P2P mode.
func (c *Client) IsP2PMode() bool {
	return c.p2p.IsP2PMode()
}

// GetP2PManager returns the P2P manager instance.
func (c *Client) GetP2PManager() *p2p.Manager {
	return c.p2p.Manager()
}

// IsConnected returns whether the client is connected.
func (c *Client) IsConnected() bool {
	return c.relay.IsConnected()
}

// GetStats returns client statistics.
func (c *Client) GetStats() Stats {
	c.statsMu.Lock()
	connTime := c.stats.ConnectionTime
	c.statsMu.Unlock()

	return Stats{
		BytesIn:        atomic.LoadUint64(&c.stats.BytesIn),
		BytesOut:       atomic.LoadUint64(&c.stats.BytesOut),
		Requests:       atomic.LoadUint64(&c.stats.Requests),
		Reconnects:     atomic.LoadUint64(&c.stats.Reconnects),
		ConnectionTime: connTime,
	}
}

// RequestStats sends a StatsRequest to the server and returns the session statistics.
func (c *Client) RequestStats(ctx context.Context) (*proto.StatsResponse, error) {
	return c.relay.RequestStats(ctx)
}

// CloseTunnel sends a CloseRequest to the server to gracefully close a tunnel.
func (c *Client) CloseTunnel(ctx context.Context, tunnelID, reason string) error {
	return c.relay.CloseTunnel(ctx, tunnelID, reason)
}

// ListActiveTunnels returns a copy of the currently active tunnels.
func (c *Client) ListActiveTunnels() []ActiveTunnel {
	return c.relay.ListActiveTunnels()
}

// ReloadTunnels updates the active tunnel set based on a new list of
// definitions. See RelayClient.ReloadTunnels.
func (c *Client) ReloadTunnels(ctx context.Context, newDefs []TunnelDef) {
	c.relay.ReloadTunnels(ctx, newDefs)
}

// CreateTunnel registers a single new tunnel on an already-connected
// client. See RelayClient.CreateTunnel.
func (c *Client) CreateTunnel(ctx context.Context, def TunnelDef) (*ActiveTunnel, error) {
	return c.relay.CreateTunnel(ctx, def)
}

// DeleteTunnel closes and removes a single active tunnel by name.
// See RelayClient.DeleteTunnel.
func (c *Client) DeleteTunnel(ctx context.Context, name string) error {
	return c.relay.DeleteTunnel(ctx, name)
}

// Close closes the client.
// It performs graceful shutdown by sending a CloseRequest to the server
// before tearing down the connection.
func (c *Client) Close() error {
	if !atomic.CompareAndSwapUint32(&c.closed, 0, 1) {
		return nil
	}

	// Graceful shutdown: close all active tunnels before tearing down
	// the connection (no-op if not currently connected).
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	c.relay.CloseAllTunnels(closeCtx, "client shutting down")
	cancel()

	// Stop control server.
	c.mu.Lock()
	ctrlSrv := c.ctrlServer
	c.mu.Unlock()
	if ctrlSrv != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = ctrlSrv.Shutdown(shutdownCtx)
		shutdownCancel()
	}

	close(c.closeCh)

	c.relay.Close()
	c.p2p.Close()

	// Stop inspector HTTP server first, then wait for all stream goroutines
	// to finish before closing the inspector and shared HTTP transport so no
	// in-flight stream can touch a closed inspector.
	c.mu.Lock()
	inspSrv := c.inspectorServer
	c.mu.Unlock()
	if inspSrv != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = inspSrv.Shutdown(shutdownCtx)
		shutdownCancel()
	}

	c.closeWg.Wait()

	c.mu.Lock()
	if c.inspectorHandler != nil {
		c.inspectorHandler.Close()
	}
	if c.inspector != nil {
		c.inspector.Close()
	}
	c.mu.Unlock()

	if c.httpTransport != nil {
		c.httpTransport.CloseIdleConnections()
	}
	return nil
}

// StartInspector starts the inspector UI server synchronously binding the
// listening socket so bind errors are returned immediately.
func (c *Client) StartInspector(port int) error {
	if port == 0 {
		return nil
	}

	host := c.config.InspectorHost
	if host == "" {
		host = defaultLocalHost
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	log.Info().Str("addr", addr).Msg("Starting inspector UI")

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), protocolTCP, addr)
	if err != nil {
		return fmt.Errorf("start inspector on %s: %w", addr, err)
	}

	c.inspector.SetEnabled(true)

	// Create inspector handler and wire request replay against local service.
	inspHandler := inspector.NewHandler(c.inspector)
	inspHandler.SetReplayer(c.replayInspectorRecord)

	// Create web server with API and static file serving.
	handler := web.NewServer(web.ServerConfig{
		APIHandler:      inspHandler,
		FallbackToIndex: true,
	})

	server := &http.Server{
		Addr:         addr,
		Handler:      localAPI(host, port, handler),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 0, // Disable for WebSocket long-lived connections.
		IdleTimeout:  60 * time.Second,
	}

	c.mu.Lock()
	c.inspectorHandler = inspHandler
	c.inspectorServer = server
	c.mu.Unlock()

	go func() {
		if serveErr := server.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed {
			log.Error().Err(serveErr).Msg("Inspector server error")
		}
	}()

	if c.config.OnReady == nil {
		fmt.Printf("  Inspector: http://%s\n", addr)
	}
	return nil
}

// replayInspectorRecord re-sends a captured HTTP request against the client's
// local service via the shared pooled *http.Transport.
func (c *Client) replayInspectorRecord(ctx context.Context, rec *inspector.Record) (int, error) {
	if rec == nil {
		return 0, fmt.Errorf("nil record")
	}

	if rec.Error != "" {
		return 0, errors.New("cannot replay an incomplete exchange")
	}
	if rec.BodySize != int64(len(rec.Body)) {
		return 0, errors.New("cannot replay a truncated request body")
	}
	target := c.resolveLocalTargetForHost(rec.Host)
	if c.localTLSError != nil {
		return 0, c.localTLSError
	}
	targetURL, err := replayURL(rec, target)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, rec.Method, targetURL, strings.NewReader(rec.Body))
	if err != nil {
		return 0, fmt.Errorf("build replay request: %w", err)
	}
	for k, v := range rec.Headers {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") ||
			strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		if v == "[redacted]" {
			continue
		}
		req.Header.Set(k, v)
	}
	if rec.Host != "" {
		req.Host = rec.Host
	}

	resp, err := c.httpTransport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, err
}

// Never let a captured URL choose a new origin or silently downgrade TLS
// after a tunnel is replaced.
func replayURL(rec *inspector.Record, target TunnelDef) (string, error) {
	u, err := url.Parse(rec.URL)
	if err != nil {
		return "", err
	}
	if u.IsAbs() && (u.Scheme != target.scheme() || u.Host != target.address()) {
		return "", errors.New("local replay target changed")
	}
	path := u.RequestURI()
	if rec.URL == "" && rec.Path != "" {
		path = rec.Path
	}
	if !strings.HasPrefix(path, "/") {
		return "", errors.New("invalid replay path")
	}
	return target.scheme() + "://" + target.address() + path, nil
}

func (c *Client) resolveLocalTargetForHost(host string) TunnelDef {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, at := range c.relay.ListActiveTunnels() {
		if strings.EqualFold(at.PublicURL, "http://"+host) || strings.EqualFold(at.PublicURL, "https://"+host) || at.Def.Hostname != "" && strings.EqualFold(at.Def.Hostname, host) ||
			at.Def.Subdomain != "" && strings.HasPrefix(strings.ToLower(host), strings.ToLower(at.Def.Subdomain)+".") {
			return at.Def
		}
	}
	return c.relay.localTarget("")
}

// GetInspector returns the inspector instance.
func (c *Client) GetInspector() *inspector.Inspector {
	return c.inspector
}

// parseProtocol converts a protocol string to a proto.Protocol value.
// Returns proto.ProtocolHTTP if the input is empty or unrecognized. Callers
// that need to surface a real error for an invalid --protocol/config value
// should call ValidateProtocolString first — this function is intentionally
// total (never errors) since it also backs runtime dispatch, which must
// have some deterministic fallback if validation is ever bypassed.
func parseProtocol(s string) proto.Protocol {
	switch strings.ToLower(s) {
	case protocolHTTP, "":
		return proto.ProtocolHTTP
	case protocolHTTPS, "wss":
		return proto.ProtocolHTTPS
	case protocolTCP:
		return proto.ProtocolTCP
	case "ws", protocolWebSocket:
		return proto.ProtocolWebSocket
	case protocolGRPC:
		return proto.ProtocolGRPC
	default:
		return proto.ProtocolHTTP
	}
}

// validProtocolStrings lists the tunnel protocol values accepted by
// --protocol / the YAML config file's protocol field. UDP is deliberately
// excluded: the server has no UDP dataplane handling at all — it would
// silently register the tunnel as if it were HTTP, which is broken and
// misleading rather than merely unsupported. Once the server implements a
// real UDP tunnel path, add it back here alongside the server-side work.
var validProtocolStrings = []string{protocolHTTP, protocolHTTPS, protocolTCP, "ws", "wss", protocolWebSocket, protocolGRPC}

// ValidateProtocolString returns an error if s isn't empty and isn't one of
// validProtocolStrings — in particular, it rejects "udp" with a specific,
// actionable message instead of the generic "invalid protocol" error, since
// that's the one value most likely to be tried based on stale docs/habit
// from other tunnel tools.
func ValidateProtocolString(s string) error {
	if s == "" {
		return nil
	}
	lower := strings.ToLower(s)
	if lower == protocolUDP {
		return fmt.Errorf("protocol %q is not supported: the server has no UDP dataplane implementation yet (tracked as a future enhancement); use tcp for a raw byte-stream tunnel instead", s)
	}
	if slices.Contains(validProtocolStrings, lower) {
		return nil
	}
	return fmt.Errorf("invalid protocol %q: must be one of %s", s, strings.Join(validProtocolStrings, ", "))
}
