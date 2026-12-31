package server

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/tunnel"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog/log"
)

// clusterSecretHeader carries the shared cluster secret on requests
// forwarded between nodes by ServeHTTP's cross-node proxy path, so a
// receiving node can tell a genuine peer hop apart from an external
// caller that happens to reach ClusterNodeAddr directly.
const clusterSecretHeader = "X-Wormhole-Cluster-Secret" // #nosec G101 -- header name, not a credential

// schemeHTTP is the scheme wormhole speaks internally: to tunnel clients
// (proxyToNode), between cluster peers, and for unencrypted public URLs.
// TLS termination (when Config.TLSEnabled) happens at the edge listener,
// not on these internal/public-URL-string call sites.
const schemeHTTP = "http"

// errStreamSlotSaturated is returned by tryAcquireStreamSlot when either
// the global or per-client data-plane stream cap is full.
var errStreamSlotSaturated = errors.New("server: concurrent stream limit reached")

// headerStreamKeepalive signals that the tunnel client supports reusing the
// underlying multiplexed stream for subsequent HTTP/1.1 requests.
const headerStreamKeepalive = "X-Wormhole-Stream-Keepalive"

const (
	// copyBufSize is the pooled scratch buffer size for proxying response
	// bodies, WebSocket frames, and raw TCP streams.
	copyBufSize = 64 * 1024

	// httpStreamBufSize is the size of pooled bufio.Reader/Writer instances
	// wrapping tunnel HTTP streams.
	httpStreamBufSize = 32 * 1024

	// maxPooledHTTPStreams bounds idle keep-alive streams per (client, tunnelID).
	maxPooledHTTPStreams = 64

	// pooledStreamMaxIdle evicts idle pooled HTTP tunnel streams older than this.
	pooledStreamMaxIdle = 30 * time.Second
)

// pooledHTTPStream wraps a reusable multiplexed stream and its pooled bufio
// buffers so consecutive HTTP/1.1 requests skip OpenStream + StreamRequest.
type pooledHTTPStream struct {
	stream    *tunnel.Stream
	br        *bufio.Reader
	bw        *bufio.Writer
	idleSince time.Time
}

// copyBufPool recycles 64KB buffers used by copyWithPooledBuffer, copyAndFlush,
// and handleTCPConnection.
var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufSize)
		return &buf
	},
}

var bufioReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, httpStreamBufSize)
	},
}

var bufioWriterPool = sync.Pool{
	New: func() any {
		return bufio.NewWriterSize(nil, httpStreamBufSize)
	},
}

func getBufioReader(r io.Reader) *bufio.Reader {
	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putBufioReader(br *bufio.Reader) {
	br.Reset(nil)
	bufioReaderPool.Put(br)
}

func getBufioWriter(w io.Writer) *bufio.Writer {
	bw := bufioWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func putBufioWriter(bw *bufio.Writer) {
	bw.Reset(nil)
	bufioWriterPool.Put(bw)
}

func closePooledHTTPStream(ps *pooledHTTPStream) {
	if ps == nil {
		return
	}
	if ps.stream != nil {
		_ = ps.stream.Close()
	}
	if ps.br != nil {
		putBufioReader(ps.br)
	}
	if ps.bw != nil {
		putBufioWriter(ps.bw)
	}
}

// copyWithPooledBuffer is a drop-in replacement for io.Copy that borrows its
// 64KB scratch buffer from copyBufPool.
func copyWithPooledBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

// copyAndFlush streams chunks from src to dst while flushing after every read
// so SSE (text/event-stream) and chunked responses arrive in real time.
func copyAndFlush(dst io.Writer, src io.Reader, flusher http.Flusher) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	flusher.Flush()

	var written int64
	for {
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			flusher.Flush()
			if wErr != nil {
				return written, wErr
			}
			if nr != nw {
				return written, io.ErrShortWrite
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return written, nil
			}
			return written, rErr
		}
	}
}

// ProxyService owns the data plane: forwarding HTTP requests, WebSocket
// connections and raw TCP tunnel connections through to the tunnel client
// that owns the target route, plus the concurrent-stream budget
// that bounds how many such forwards may be in flight at once.
//
// Extracted from the former HTTPHandler and several Server methods
// so the data-forwarding logic — the hottest, most
// performance-sensitive code in the server — has a single owner
// independent of client/route bookkeeping (TunnelRegistry) and P2P
// signaling (P2PBroker).
type ProxyService interface {
	http.Handler
	// ServeTCPTunnel accepts raw TCP connections on ln and proxies each
	// one through to client via the given tunnelID, until ln is closed.
	ServeTCPTunnel(ln net.Listener, client *ClientSession, tunnelID string)
}

// proxyService is ProxyService's concrete, unexported implementation.
type proxyService struct {
	// router is intentionally independent of registry's own router
	// reference (mirrors the pre-Batch-D design, where HTTPHandler held
	// its own *Router rather than reaching through Server): most callers
	// construct both from the same *Router, but tests may inject a
	// different one to exercise routing in isolation.
	router          *Router
	registry        TunnelRegistry
	cfg             Config
	domainLower     string
	subdomainSuffix string
	metrics         *Metrics
	stats           *Stats

	// Cached resolved Prometheus counters to avoid WithLabelValues lookups
	// on every HTTP/WebSocket/TCP request.
	reqHTTPSuccessCounter  prometheus.Counter
	reqHTTPErrorCounter    prometheus.Counter
	reqHTTPNotFoundCounter prometheus.Counter
	reqHTTPRejectedCounter prometheus.Counter
	reqWSSuccessCounter    prometheus.Counter
	reqWSErrorCounter      prometheus.Counter
	bytesInCounter         prometheus.Counter
	bytesOutCounter        prometheus.Counter

	// Cached cross-node reverse proxies backed by a shared keep-alive transport.
	proxyTransport *http.Transport
	nodeProxies    sync.Map // nodeAddr string -> *httputil.ReverseProxy

	// serverCtx returns the root lifecycle context to use for operations
	// that should be interrupted by server shutdown. Falls back
	// to context.Background() if nil (unit tests constructing a
	// proxyService directly, without a live Server).
	serverCtx func() context.Context

	// activeDataStreams counts data-plane streams currently proxying
	// (HTTP forward, WebSocket, TCP tunnel) across all clients, bounded
	// by cfg.MaxConcurrentStreams. Manipulated only via
	// tryAcquireStreamSlot/the release func it returns.
	activeDataStreams int64
}

// newProxyService constructs a ProxyService. ctxFn may be nil, in which
// case operations that would otherwise observe shutdown cancellation
// just use context.Background() instead.
func newProxyService(router *Router, registry TunnelRegistry, cfg Config, metrics *Metrics, stats *Stats, ctxFn func() context.Context) *proxyService {
	domainLower := strings.ToLower(cfg.Domain)
	ps := &proxyService{
		router:          router,
		registry:        registry,
		cfg:             cfg,
		domainLower:     domainLower,
		subdomainSuffix: "." + domainLower,
		metrics:         metrics,
		stats:           stats,
		serverCtx:       ctxFn,
		proxyTransport: &http.Transport{
			MaxIdleConns:        1024,
			MaxIdleConnsPerHost: 256,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	if metrics != nil {
		ps.reqHTTPSuccessCounter = metrics.RequestsTotal.WithLabelValues("http", "success")
		ps.reqHTTPErrorCounter = metrics.RequestsTotal.WithLabelValues("http", "error")
		ps.reqHTTPNotFoundCounter = metrics.RequestsTotal.WithLabelValues("http", "not_found")
		ps.reqHTTPRejectedCounter = metrics.RequestsTotal.WithLabelValues("http", "rejected_saturated")
		ps.reqWSSuccessCounter = metrics.RequestsTotal.WithLabelValues("websocket", "success")
		ps.reqWSErrorCounter = metrics.RequestsTotal.WithLabelValues("websocket", "error")
		ps.bytesInCounter = metrics.BytesTransferredTotal.WithLabelValues("in")
		ps.bytesOutCounter = metrics.BytesTransferredTotal.WithLabelValues("out")
	}
	return ps
}

// ctx returns ps.serverCtx() if set, else context.Background().
func (ps *proxyService) ctx() context.Context {
	if ps.serverCtx != nil {
		return ps.serverCtx()
	}
	return context.Background()
}

// ServeHTTP implements http.Handler.
func (ps *proxyService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	visitor := r.Header.Values(visitorHeader)
	r.Header.Del(visitorHeader)
	if _, ok := r.Trailer[visitorHeader]; ok {
		http.Error(w, "invalid visitor trailer", http.StatusBadRequest)
		return
	}

	// Reject requests forged with an invalid cluster-peer secret
	// before doing anything else with them.
	if !ps.verifyClusterSecret(w, r) {
		return
	}

	// Route request to client.
	client := ps.router.Route(r.Host, r.URL.Path)
	if client == nil {
		// Try cluster-wide lookup: maybe the client is on another node.
		// Checks hostname/subdomain/path routes, not just subdomain.
		if route := ps.registry.ResolveRemote(r.Host, r.URL.Path); route != nil {
			if !ps.registry.IsLocalNode(route.NodeID) && route.NodeAddr != "" {
				log.Debug().
					Str("node", route.NodeAddr).
					Msg("Cluster: proxying HTTP request to remote node")
				ps.proxyToNode(route.NodeAddr, w, r)
				return
			}
		}

		ps.notFound(w, r)
		// Record metrics for unrouted requests.
		if ps.metrics != nil {
			ps.reqHTTPNotFoundCounter.Inc()
			ps.metrics.RequestDurationSeconds.Observe(time.Since(start).Seconds())
		}
		return
	}

	// Pin authorization and forwarding to the same registration, even during reload.
	tunnelID := ps.resolveTunnelID(client, r.Host, r.URL.Path)
	if !authorizeVisitor(w, client, tunnelID, visitor) {
		return
	}

	ps.dispatch(w, r, client, tunnelID, start)
}

func (ps *proxyService) dispatch(w http.ResponseWriter, r *http.Request, client *ClientSession, tunnelID string, start time.Time) {
	// Bound concurrent data-plane streams (global and per-client)
	// before opening one for this request, so a saturated
	// server/client fails fast with 503 instead of spawning an unbounded
	// number of proxy goroutines.
	release, slotErr := ps.tryAcquireStreamSlot(client)
	if slotErr != nil {
		http.Error(w, "Server busy: too many concurrent streams", http.StatusServiceUnavailable)
		if ps.metrics != nil {
			ps.reqHTTPRejectedCounter.Inc()
		}
		return
	}
	defer release()

	// Check if this is a WebSocket upgrade request.
	if isWebSocketUpgrade(r) {
		wsErr := ps.handleWebSocket(client, w, r, tunnelID)
		if ps.metrics != nil {
			if wsErr != nil {
				ps.reqWSErrorCounter.Inc()
			} else {
				ps.reqWSSuccessCounter.Inc()
			}
			ps.metrics.RequestDurationSeconds.Observe(time.Since(start).Seconds())
		}
		atomic.AddUint64(&client.Requests, 1)
		if ps.stats != nil {
			atomic.AddUint64(&ps.stats.Requests, 1)
		}
		return
	}

	// Forward HTTP request.
	fwdErr := ps.forwardHTTP(client, w, r, start, tunnelID)
	if fwdErr != nil {
		log.Error().
			Err(fwdErr).
			Str("host", r.Host).
			Str("path", r.URL.Path).
			Str("method", r.Method).
			Msg("Forward HTTP failed")
		if errors.Is(fwdErr, errLegacyHTTP) {
			http.Error(w, errLegacyHTTP.Error(), http.StatusBadGateway)
		} else {
			http.Error(w, "Tunnel error", http.StatusBadGateway)
		}
	}

	ps.recordHTTPResult(client, start, fwdErr)
}

func (ps *proxyService) recordHTTPResult(client *ClientSession, start time.Time, fwdErr error) {
	// Record metrics.
	if ps.metrics != nil {
		if fwdErr != nil {
			ps.reqHTTPErrorCounter.Inc()
		} else {
			ps.reqHTTPSuccessCounter.Inc()
		}
		ps.metrics.RequestDurationSeconds.Observe(time.Since(start).Seconds())
	}

	atomic.AddUint64(&client.Requests, 1)
	if ps.stats != nil {
		atomic.AddUint64(&ps.stats.Requests, 1)
	}
}

// A lost response does not tell us whether the backend already acted.
func retryablePooledRequest(r *http.Request) bool {
	if r.Body != nil && r.Body != http.NoBody {
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// v0.8.1 rebuilds both bodies from the inspector prefix, including its
// extra truncation byte. Reject ambiguous sizes before forwarding a request
// or committing response headers. Never retry a potentially applied upload.
const legacyBodyLimit = 256 << 10

var errLegacyHTTP = errors.New("upgrade the tunnel client for large or streaming HTTP bodies and WebSocket upgrades")

func (c *ClientSession) supportsStreaming(tunnelID string) bool {
	// Pre-capability clients with HTTP reuse already stream complete bodies.
	if c.httpReuse {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range c.Tunnels {
		if t.ID == tunnelID {
			return t.streamingHTTP
		}
	}
	return false
}

func legacyUnsafeSize(size int64) bool { return size < 0 || size > legacyBodyLimit }

func unsafeLegacyResponse(resp *http.Response) bool {
	return resp.Body != http.NoBody && legacyUnsafeSize(resp.ContentLength)
}

// forwardHTTP forwards an HTTP request through the tunnel to the client,
// reusing persistent HTTP/1.1 keep-alive streams from client's pool whenever
// the client opts in with X-Wormhole-Stream-Keepalive: 1.
func (ps *proxyService) forwardHTTP(client *ClientSession, w http.ResponseWriter, r *http.Request, start time.Time, tunnelID string) error {
	legacy := !client.supportsStreaming(tunnelID)
	if legacy && legacyUnsafeSize(r.ContentLength) {
		return errLegacyHTTP
	}
	outReq := *r
	outReq.Close = false
	outReq.Header = cloneAndCleanRequestHeaders(r)

	psStream, resp, err := ps.roundTripStream(client, tunnelID, r, &outReq)
	if err != nil {
		return err
	}

	if legacy && unsafeLegacyResponse(resp) {
		_ = psStream.stream.Close()
		_ = resp.Body.Close()
		closePooledHTTPStream(psStream)
		return errLegacyHTTP
	}
	streamReusable := client.httpReuse && resp.Header.Get(headerStreamKeepalive) == "1"
	resp.Header.Del(headerStreamKeepalive)

	// Copy response headers (stripping hop-by-hop headers).
	copyHeaders(w.Header(), resp.Header)

	// Add tunnel headers.
	w.Header().Set("X-Wormhole-Tunnel", client.Subdomain)
	w.Header().Set("X-Wormhole-Duration", time.Since(start).String())

	written, copyErr := copyHTTPResponse(w, resp)
	if copyErr != nil {
		log.Debug().Err(copyErr).Str("host", r.Host).Msg("Copy response body to client failed")
		_ = psStream.stream.Close()
	}
	closeErr := resp.Body.Close()
	ps.recordHTTPBytes(client, written, r.ContentLength)
	if copyErr != nil {
		closePooledHTTPStream(psStream)
		ps.recordHTTPResult(client, start, copyErr)
		// After headers are sent, abort rather than completing a partial chunked response.
		panic(http.ErrAbortHandler)
	}

	if streamReusable && closeErr == nil && !resp.Close &&
		resp.StatusCode != http.StatusSwitchingProtocols && !psStream.stream.IsClosed() {
		psStream.idleSince = time.Now()
		if !client.putHTTPStream(tunnelID, psStream) {
			closePooledHTTPStream(psStream)
		}
	} else {
		closePooledHTTPStream(psStream)
	}

	return nil
}

func copyHTTPResponse(w http.ResponseWriter, resp *http.Response) (int64, error) {
	// Write status code and body.
	w.WriteHeader(resp.StatusCode)

	flusher, canFlush := w.(http.Flusher)
	isStreaming := resp.ContentLength == -1 || strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	if isStreaming && canFlush {
		return copyAndFlush(w, resp.Body, flusher)
	}
	return copyWithPooledBuffer(w, resp.Body)
}

func (ps *proxyService) recordHTTPBytes(client *ClientSession, written, contentLength int64) {
	// Update stats & metrics consistently with atomic operations.
	atomic.AddUint64(&client.BytesOut, uint64(written)) // #nosec G115 -- written is always non-negative
	if ps.stats != nil {
		atomic.AddUint64(&ps.stats.BytesOut, uint64(written)) // #nosec G115 -- written is always non-negative
	}
	if ps.bytesOutCounter != nil {
		ps.bytesOutCounter.Add(float64(written))
	}
	if contentLength > 0 {
		reqBytes := uint64(contentLength) // #nosec G115 -- checked > 0
		atomic.AddUint64(&client.BytesIn, reqBytes)
		if ps.stats != nil {
			atomic.AddUint64(&ps.stats.BytesIn, reqBytes)
		}
		if ps.bytesInCounter != nil {
			ps.bytesInCounter.Add(float64(reqBytes))
		}
	}
}

func (ps *proxyService) roundTripStream(client *ClientSession, tunnelID string, r, outReq *http.Request) (*pooledHTTPStream, *http.Response, error) {
	if pooled := client.popHTTPStream(tunnelID); pooled != nil {
		resp, err := pooled.exchange(outReq)
		if err == nil {
			return pooled, resp, nil
		}
		closePooledHTTPStream(pooled)
		if !retryablePooledRequest(r) {
			return nil, nil, err
		}
	}
	stream, err := client.Mux.OpenStreamContext(r.Context())
	if err != nil {
		return nil, nil, fmt.Errorf("open stream: %w", err)
	}
	fresh := &pooledHTTPStream{stream: stream, br: getBufioReader(stream), bw: getBufioWriter(stream)}
	if sendErr := ps.sendStreamRequestTo(fresh.bw, tunnelID, r); sendErr != nil {
		closePooledHTTPStream(fresh)
		return nil, nil, sendErr
	}
	resp, err := fresh.exchange(outReq)
	if err != nil {
		closePooledHTTPStream(fresh)
		return nil, nil, err
	}
	return fresh, resp, nil
}

func (s *pooledHTTPStream) exchange(req *http.Request) (*http.Response, error) {
	if err := req.Write(s.bw); err != nil {
		return nil, fmt.Errorf("write http request: %w", err)
	}
	if err := s.bw.Flush(); err != nil {
		return nil, fmt.Errorf("flush http request: %w", err)
	}
	return http.ReadResponse(s.br, req)
}

// handleWebSocket upgrades the connection to WebSocket and proxies bidirectionally.
func (ps *proxyService) handleWebSocket(client *ClientSession, w http.ResponseWriter, r *http.Request, tunnelID string) error {
	// Hijack the connection.
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "WebSocket not supported", http.StatusInternalServerError)
		return errors.New("websocket hijack not supported")
	}

	if !client.supportsStreaming(tunnelID) {
		http.Error(w, errLegacyHTTP.Error(), http.StatusBadGateway)
		return errLegacyHTTP
	}
	clientConn, buf, err := hijacker.Hijack()
	if err != nil {
		log.Error().Err(err).Msg("Hijack failed")
		return fmt.Errorf("hijack: %w", err)
	}
	defer clientConn.Close()

	// Open stream to tunnel client.
	stream, streamErr := client.Mux.OpenStreamContext(r.Context())
	if streamErr != nil {
		log.Error().Err(streamErr).Msg("Open stream for WebSocket failed")
		return fmt.Errorf("open websocket stream: %w", streamErr)
	}
	defer stream.Close()

	// Send stream request.
	if sendErr := ps.sendStreamRequestTo(stream, tunnelID, r); sendErr != nil {
		log.Error().Err(sendErr).Msg("Send stream request for WebSocket failed")
		return sendErr
	}

	// Write the original HTTP upgrade request to the tunnel stream.
	req := r.Clone(r.Context())
	setForwardingHeaders(r, req.Header)
	if writeErr := req.Write(stream); writeErr != nil {
		log.Error().Err(writeErr).Msg("Write WebSocket upgrade request failed")
		return fmt.Errorf("write websocket upgrade: %w", writeErr)
	}

	// Flush any buffered data.
	var bufferedIn uint64
	if buf.Reader.Buffered() > 0 {
		buffered := make([]byte, buf.Reader.Buffered())
		if n, readErr := buf.Read(buffered); readErr == nil && n > 0 {
			if wn, wErr := stream.WriteContext(r.Context(), buffered[:n]); wErr == nil {
				bufferedIn = uint64(wn) // #nosec G115 -- wn >= 0
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	var bytesOut, bytesIn int64
	go func() {
		defer wg.Done()
		n, copyErr := copyWithPooledBuffer(clientConn, stream)
		bytesOut = n
		if copyErr != nil {
			log.Debug().Err(copyErr).Msg("WebSocket copy stream->client failed")
			_ = clientConn.Close()
			_ = stream.Close()
			return
		}
		closeWriteOrClose(clientConn)
	}()

	go func() {
		defer wg.Done()
		n, copyErr := copyWithPooledBuffer(stream, clientConn)
		bytesIn = n
		if copyErr != nil {
			log.Debug().Err(copyErr).Msg("WebSocket copy client->stream failed")
			_ = stream.Close()
			_ = clientConn.Close()
			return
		}
		closeWriteOrClose(stream)
	}()

	wg.Wait()

	totalOut := uint64(bytesOut)            // #nosec G115 -- bytesOut >= 0
	totalIn := bufferedIn + uint64(bytesIn) // #nosec G115 -- bytesIn >= 0
	ps.recordBytes(client, totalIn, totalOut)
	return nil
}

// recordBytes updates per-client, global, and Prometheus byte counters.
func (ps *proxyService) recordBytes(client *ClientSession, bytesIn, bytesOut uint64) {
	if bytesIn > 0 {
		atomic.AddUint64(&client.BytesIn, bytesIn)
		if ps.stats != nil {
			atomic.AddUint64(&ps.stats.BytesIn, bytesIn)
		}
		if ps.bytesInCounter != nil {
			ps.bytesInCounter.Add(float64(bytesIn))
		}
	}
	if bytesOut > 0 {
		atomic.AddUint64(&client.BytesOut, bytesOut)
		if ps.stats != nil {
			atomic.AddUint64(&ps.stats.BytesOut, bytesOut)
		}
		if ps.bytesOutCounter != nil {
			ps.bytesOutCounter.Add(float64(bytesOut))
		}
	}
}

// closeWriteOrClose performs a TCP-style half-close when supported, falling
// back to a full Close on transports (such as net.Pipe) without CloseWrite.
func closeWriteOrClose(c io.Closer) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err == nil {
			return
		}
	}
	_ = c.Close()
}

// sendStreamRequest sends the stream metadata to the tunnel client.
func (ps *proxyService) sendStreamRequest(stream *tunnel.Stream, client *ClientSession, r *http.Request) error {
	tunnelID := ps.resolveTunnelID(client, r.Host, r.URL.Path)
	return ps.sendStreamRequestTo(stream, tunnelID, r)
}

func (ps *proxyService) sendStreamRequestTo(w io.Writer, tunnelID string, r *http.Request) error {
	streamReq := proto.NewStreamRequest(tunnelID, generateID(), r.RemoteAddr, proto.ProtocolHTTP)
	streamReq.StreamRequest.HTTPMetadata = &proto.HTTPMetadata{
		Method:        r.Method,
		URI:           r.RequestURI,
		Host:          r.Host,
		ContentType:   r.Header.Get("Content-Type"),
		ContentLength: r.ContentLength,
	}

	return proto.WriteControlMessage(w, streamReq)
}

// resolveTunnelID determines which of the client's registered tunnels a
// given request targets, with a zero-allocation fast path for 0 or 1 tunnels.
func (ps *proxyService) resolveTunnelID(client *ClientSession, host, path string) string {
	client.mu.Lock()
	switch len(client.Tunnels) {
	case 0:
		client.mu.Unlock()
		return ""
	case 1:
		if client.strictRoutes {
			break
		}
		id := client.Tunnels[0].ID
		client.mu.Unlock()
		return id
	}
	tunnels := make([]*TunnelInfo, len(client.Tunnels))
	copy(tunnels, client.Tunnels)
	client.mu.Unlock()

	host = strings.ToLower(stripPort(host))

	if id := matchTunnelByHostname(tunnels, host); id != "" {
		return id
	}
	if id := matchTunnelBySubdomainSuffix(tunnels, host, ps.subdomainSuffix); id != "" {
		return id
	}
	return matchTunnelByPathPrefix(tunnels, path)
}

// matchTunnelByHostname returns the ID of the tunnel whose custom Hostname
// exactly matches host, or "" if none match.
func matchTunnelByHostname(tunnels []*TunnelInfo, host string) string {
	for _, t := range tunnels {
		if t.Hostname != "" && strings.EqualFold(t.Hostname, host) {
			return t.ID
		}
	}
	return ""
}

func matchTunnelBySubdomainSuffix(tunnels []*TunnelInfo, host, suffix string) string {
	sub := extractSubdomainWithSuffix(host, suffix)
	if sub == "" {
		return ""
	}
	for _, t := range tunnels {
		if t.Subdomain != "" && strings.EqualFold(t.Subdomain, sub) {
			return t.ID
		}
	}
	return ""
}

// matchTunnelByPathPrefix returns the ID of the tunnel with the longest
// PathPrefix that prefixes path, or "" if no tunnel has a matching prefix.
func matchTunnelByPathPrefix(tunnels []*TunnelInfo, path string) string {
	normPath := normalizePath(path)
	var best *TunnelInfo
	bestLen := 0
	for _, t := range tunnels {
		if t.PathPrefix == "" {
			continue
		}
		p := normalizePath(t.PathPrefix)
		if strings.HasPrefix(normPath, p) && len(p) > bestLen {
			best = t
			bestLen = len(p)
		}
	}
	if best != nil {
		return best.ID
	}
	return ""
}

// notFound returns a JSON 404 when the client prefers application/json,
// or a styled HTML 404 page otherwise.
func (ps *proxyService) notFound(w http.ResponseWriter, r *http.Request) {
	if prefersJSON(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "tunnel not found",
			"host":  r.Host,
		})
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	safeHost := html.EscapeString(r.Host)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>Wormhole - Tunnel Not Found</title></head>
<body style="font-family:system-ui;text-align:center;padding:50px;background:#0d1117;color:#f0f6fc">
<h1>🕳️ Tunnel Not Found</h1>
<p>No tunnel is currently serving <strong>%s</strong></p>
<p style="color:#8b949e;font-size:14px">Make sure your Wormhole client is running.</p>
</body>
</html>`, safeHost)
}

func prefersJSON(accept string) bool {
	if accept == "" {
		return false
	}
	lower := strings.ToLower(accept)
	jsonIdx := strings.Index(lower, "application/json")
	if jsonIdx == -1 {
		return false
	}
	htmlIdx := strings.Index(lower, "text/html")
	return htmlIdx == -1 || jsonIdx < htmlIdx
}

// validateClusterNodeAddr rejects anything that isn't a bare "host:port"
// pair before it's used to build a proxy target. nodeAddr always
// originates from this cluster's own state store (Config.ClusterNodeAddr,
// announced by other nodes — the same trust boundary verifyClusterSecret
// authenticates) rather than from request content, but validating its
// shape here is cheap defense in depth: it rules out a corrupted or
// malicious state-store entry smuggling a scheme, userinfo, path, or query
// component into the outbound request (e.g. "trusted.internal@evil.com").
// The URL gosec's G704 rule cares about is subsequently rebuilt from the
// validated host/port only, never from the raw string.
func validateClusterNodeAddr(nodeAddr string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(nodeAddr)
	if err != nil {
		return "", "", fmt.Errorf("not a host:port pair: %w", err)
	}
	if host == "" {
		return "", "", errors.New("empty host")
	}
	if strings.ContainsAny(host, "/@?#") {
		return "", "", errors.New("host contains disallowed characters")
	}
	return host, port, nil
}

// proxyToNode forwards an HTTP request to the node that owns the route entry.
// It is used for cross-node routing when the target client is connected to a
// different cluster member. When Config.ClusterSecret is set, the forwarded
// request carries it in clusterSecretHeader so the receiving node can
// distinguish a genuine peer hop from an external caller that reaches
// ClusterNodeAddr directly.
func (ps *proxyService) proxyToNode(nodeAddr string, w http.ResponseWriter, r *http.Request) {
	host, port, err := validateClusterNodeAddr(nodeAddr)
	if err != nil {
		log.Error().Err(err).Str("node_addr", nodeAddr).Msg("Cluster: invalid node address for proxying")
		http.Error(w, "cluster routing error", http.StatusBadGateway)
		return
	}
	var proxy *httputil.ReverseProxy
	if v, ok := ps.nodeProxies.Load(nodeAddr); ok {
		proxy = v.(*httputil.ReverseProxy)
	} else {
		// nodeAddr is validated above to be a bare host:port pair announced by
		// a trusted cluster peer (see validateClusterNodeAddr); gosec's G704
		// taint rule has no concept of sanitizers for this check.
		target := &url.URL{Scheme: schemeHTTP, Host: net.JoinHostPort(host, port)} // #nosec G704 -- nodeAddr validated above
		rp := &httputil.ReverseProxy{
			Transport: ps.proxyTransport,
			// Rebuild the boundary headers after ReverseProxy strips hop headers.
			// In particular Connection must not be able to suppress the peer secret.
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.Host = pr.In.Host
				setForwardingHeaders(pr.In, pr.Out.Header)
				if ps.cfg.ClusterSecret != "" {
					pr.Out.Header.Set(clusterSecretHeader, ps.cfg.ClusterSecret)
				}
			},
			ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
				log.Error().Err(proxyErr).Str("node_addr", nodeAddr).Msg("Cluster: cross-node proxy error")
				http.Error(rw, "cluster proxy error", http.StatusBadGateway)
			},
		}
		actual, _ := ps.nodeProxies.LoadOrStore(nodeAddr, rp)
		proxy = actual.(*httputil.ReverseProxy)
	}

	proxy.ServeHTTP(w, r)
}

// verifyClusterSecret implements the receiving side of the cluster-peer
// trust check: when cfg.ClusterSecret is configured and an inbound request carries
// clusterSecretHeader, the value must match — a present-but-wrong secret
// means someone is trying to impersonate a cluster peer and the request is
// rejected outright. A request with no such header at all is ordinary
// external traffic and is unaffected (most requests never carry it).
// Returns false (having already written a response) if the request should
// be rejected.
//
// On every accepting path the header is stripped from r before returning
// true, so the cluster secret can never leak downstream: forwardHTTP writes
// the raw request into the tunnel with r.Write, which would otherwise hand
// the secret to the tunnel client's local service (and its logs). proxyToNode
// re-injects a fresh header on its own outbound clone, so cross-node
// forwarding is unaffected. An external attacker cannot smuggle the header
// in either, since it is always removed regardless of value.
func (ps *proxyService) verifyClusterSecret(w http.ResponseWriter, r *http.Request) bool {
	if ps.cfg.ClusterSecret == "" {
		// Even with the feature disabled, never forward an attacker-supplied
		// copy of this header on to the tunnel client.
		r.Header.Del(clusterSecretHeader)
		return true
	}
	values := r.Header.Values(clusterSecretHeader)
	r.Header.Del(clusterSecretHeader)
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte(ps.cfg.ClusterSecret)) != 1 {
		log.Warn().Str("remote", r.RemoteAddr).Msg("Cluster: rejected request with invalid cluster secret")
		http.Error(w, "invalid cluster credentials", http.StatusForbidden)
		return false
	}
	// This request-local decision cannot be supplied as an HTTP header.
	*r = *r.WithContext(context.WithValue(r.Context(), verifiedPeerKey{}, true))
	return true
}

type verifiedPeerKey struct{}

// tryAcquireStreamSlot reserves one concurrent data-plane stream slot for
// client, enforcing both cfg.MaxConcurrentStreams (global) and
// cfg.MaxStreamsPerClient (per-client). On success it returns a release
// func that MUST be called exactly once when the stream finishes. On
// failure it returns errStreamSlotSaturated and a nil release func; the
// caller should reject the request (503 for HTTP, drop for raw TCP)
// instead of queuing, so a saturated server fails fast rather than piling
// up unbounded goroutines/memory behind the limit.
func (ps *proxyService) tryAcquireStreamSlot(client *ClientSession) (release func(), err error) {
	if ps.cfg.MaxConcurrentStreams > 0 && !tryIncrementBounded64(&ps.activeDataStreams, int64(ps.cfg.MaxConcurrentStreams)) {
		return nil, errStreamSlotSaturated
	}
	if ps.cfg.MaxStreamsPerClient > 0 && !tryIncrementBounded32(&client.activeDataStreams, int32(ps.cfg.MaxStreamsPerClient)) {
		if ps.cfg.MaxConcurrentStreams > 0 {
			atomic.AddInt64(&ps.activeDataStreams, -1)
		}
		return nil, errStreamSlotSaturated
	}

	var released atomic.Bool
	return func() {
		if !released.CompareAndSwap(false, true) {
			return
		}
		if ps.cfg.MaxStreamsPerClient > 0 {
			atomic.AddInt32(&client.activeDataStreams, -1)
		}
		if ps.cfg.MaxConcurrentStreams > 0 {
			atomic.AddInt64(&ps.activeDataStreams, -1)
		}
	}, nil
}

// tryIncrementBounded64 atomically increments *counter and returns true,
// unless it is already >= limit, in which case it leaves *counter
// unchanged and returns false.
func tryIncrementBounded64(counter *int64, limit int64) bool {
	for {
		cur := atomic.LoadInt64(counter)
		if cur >= limit {
			return false
		}
		if atomic.CompareAndSwapInt64(counter, cur, cur+1) {
			return true
		}
	}
}

// tryIncrementBounded32 is tryIncrementBounded64 for int32 counters.
func tryIncrementBounded32(counter *int32, limit int32) bool {
	for {
		cur := atomic.LoadInt32(counter)
		if cur >= limit {
			return false
		}
		if atomic.CompareAndSwapInt32(counter, cur, cur+1) {
			return true
		}
	}
}

// ServeTCPTunnel handles raw TCP connections for a tunnel.
func (ps *proxyService) ServeTCPTunnel(ln net.Listener, client *ClientSession, tunnelID string) {
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Error().Err(err).Msg("Accept TCP tunnel connection failed")
			continue
		}

		// Acquire the stream slot BEFORE spawning a goroutine so a TCP flood
		// fails fast with zero goroutine allocation.
		release, slotErr := ps.tryAcquireStreamSlot(client)
		if slotErr != nil {
			log.Warn().Str("client", client.ID).Msg("TCP tunnel connection rejected: concurrent stream limit reached")
			_ = conn.Close()
			continue
		}

		go ps.handleTCPConnectionWithSlot(conn, client, tunnelID, release)
	}
}

// handleTCPConnection handles a single raw TCP connection by proxying it through the tunnel.
func (ps *proxyService) handleTCPConnection(conn net.Conn, client *ClientSession, tunnelID string) {
	release, slotErr := ps.tryAcquireStreamSlot(client)
	if slotErr != nil {
		log.Warn().Str("client", client.ID).Msg("TCP tunnel connection rejected: concurrent stream limit reached")
		_ = conn.Close()
		return
	}
	ps.handleTCPConnectionWithSlot(conn, client, tunnelID, release)
}

func (ps *proxyService) handleTCPConnectionWithSlot(conn net.Conn, client *ClientSession, tunnelID string, release func()) {
	defer conn.Close()
	defer release()

	// Open stream to client.
	stream, err := client.Mux.OpenStreamContext(ps.ctx())
	if err != nil {
		log.Error().Err(err).Msg("Open stream for TCP tunnel failed")
		return
	}
	defer stream.Close()

	// Send stream request. TunnelID lets the client dispatch to the
	// correct local port in multi-tunnel mode.
	streamReq := proto.NewStreamRequest(tunnelID, generateID(), conn.RemoteAddr().String(), proto.ProtocolTCP)
	if err := proto.WriteControlMessage(stream, streamReq); err != nil {
		return
	}

	var (
		wg       sync.WaitGroup
		bytesIn  int64
		bytesOut int64
	)
	wg.Add(2)

	go func() { defer wg.Done(); bytesIn = relayTCP(stream, conn) }()
	go func() { defer wg.Done(); bytesOut = relayTCP(conn, stream) }()

	wg.Wait()
	ps.recordBytes(client, uint64(bytesIn), uint64(bytesOut)) // #nosec G115 -- non-negative
}

// On EOF preserve the reverse direction until its response has drained.
func relayTCP(dst io.WriteCloser, src io.ReadCloser) int64 {
	n, err := copyWithPooledBuffer(dst, src)
	if err == nil {
		closeWriteOrClose(dst)
	} else {
		_ = dst.Close()
		_ = src.Close()
	}
	return n
}

// isWebSocketUpgrade checks if the request is a WebSocket upgrade across all
// Connection header values (handles multiple Connection lines and token lists).
func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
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

// connectionHeaderTokens extracts lowercased header names nominated as
// hop-by-hop via one or more Connection header values.
func connectionHeaderTokens(h http.Header) map[string]struct{} {
	connVals := h.Values("Connection")
	if len(connVals) == 0 {
		return nil
	}
	var tokens map[string]struct{}
	for _, v := range connVals {
		for _, part := range strings.Split(v, ",") {
			if tok := strings.ToLower(strings.TrimSpace(part)); tok != "" {
				if tokens == nil {
					tokens = make(map[string]struct{})
				}
				tokens[tok] = struct{}{}
			}
		}
	}
	return tokens
}

// cloneAndCleanRequestHeaders clones r.Header while stripping hop-by-hop
// headers (including headers listed in Connection) and injecting standard
// forwarding headers so Connection: close from public callers never tears down
// a pooled keep-alive tunnel stream.
func cloneAndCleanRequestHeaders(r *http.Request) http.Header {
	connTokens := connectionHeaderTokens(r.Header)
	out := make(http.Header, len(r.Header)+4)
	for k, vv := range r.Header {
		if isHopByHop(k) {
			continue
		}
		if connTokens != nil {
			if _, skip := connTokens[strings.ToLower(k)]; skip {
				continue
			}
		}
		cp := make([]string, len(vv))
		copy(cp, vv)
		out[k] = cp
	}

	setForwardingHeaders(r, out)
	return out
}

func setForwardingHeaders(r *http.Request, out http.Header) {
	trusted, _ := r.Context().Value(verifiedPeerKey{}).(bool)
	for k := range out {
		switch strings.ToLower(k) {
		case "x-wormhole-cluster-secret", "x-wormhole-stream-keepalive", "forwarded", "x-forwarded-for", "x-real-ip", "x-forwarded-proto", "x-forwarded-host":
			delete(out, k)
		}
	}
	if trusted {
		for _, name := range []string{"X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"} {
			if value := r.Header.Get(name); value != "" {
				out.Set(name, value)
			}
		}
	}
	if clientIP := extractIP(r.RemoteAddr); clientIP != "" {
		if prior := out.Get("X-Forwarded-For"); prior != "" {
			out.Set("X-Forwarded-For", prior+", "+clientIP)
		} else {
			out.Set("X-Forwarded-For", clientIP)
		}
		if out.Get("X-Real-IP") == "" {
			out.Set("X-Real-IP", clientIP)
		}
	}
	if out.Get("X-Forwarded-Proto") == "" {
		if r.TLS != nil {
			out.Set("X-Forwarded-Proto", "https")
		} else {
			out.Set("X-Forwarded-Proto", schemeHTTP)
		}
	}
	if r.Host != "" && out.Get("X-Forwarded-Host") == "" {
		out.Set("X-Forwarded-Host", r.Host)
	}
}

// copyHeaders copies HTTP headers from src to dst, skipping hop-by-hop headers
// and any header names nominated in src's Connection header.
func copyHeaders(dst, src http.Header) {
	connTokens := connectionHeaderTokens(src)
	for k, vv := range src {
		if isHopByHop(k) {
			continue
		}
		if connTokens != nil {
			if _, skip := connTokens[strings.ToLower(k)]; skip {
				continue
			}
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// isHopByHop checks if the header is a hop-by-hop header that should not be forwarded.
func isHopByHop(header string) bool {
	switch strings.ToLower(header) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailers", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}
