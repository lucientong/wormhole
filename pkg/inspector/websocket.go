package inspector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

// WebSocket message types.
const (
	MsgTypeRecord      = "record"
	MsgTypeRecordList  = "record_list"
	MsgTypeClear       = "clear"
	MsgTypeStats       = "stats"
	MsgTypePing        = "ping"
	MsgTypePong        = "pong"
	MsgTypeError       = "error"
	MsgTypeSubscribe   = "subscribe"
	MsgTypeUnsubscribe = "unsubscribe"
)

// WSMessage represents a WebSocket message.
type WSMessage struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload,omitempty"`
}

// WSHub manages WebSocket connections.
type WSHub struct {
	inspector   *Inspector
	upgrader    websocket.Upgrader
	checkOrigin func(*http.Request) bool
	clients     map[*WSClient]struct{}
	mu          sync.RWMutex
	closed      bool
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

// WSClient represents a connected WebSocket client.
type WSClient struct {
	hub  *WSHub
	conn *websocket.Conn
	send chan []byte
	done chan struct{}
}

// NewWSHub creates a new WebSocket hub.
func NewWSHub(inspector *Inspector) *WSHub {
	ctx, cancel := context.WithCancel(context.Background())
	hub := &WSHub{
		inspector:   inspector,
		checkOrigin: defaultWSCheckOrigin,
		clients:     make(map[*WSClient]struct{}),
		ctx:         ctx,
		cancel:      cancel,
	}
	hub.upgrader = websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin:     hub.verifyOrigin,
	}

	hub.wg.Add(1)
	go hub.run()
	return hub
}

// SetCheckOrigin overrides the WebSocket Origin validator.
// Passing nil restores the default localhost/same-host policy.
func (h *WSHub) SetCheckOrigin(fn func(*http.Request) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if fn == nil {
		h.checkOrigin = defaultWSCheckOrigin
		return
	}
	h.checkOrigin = fn
}

func (h *WSHub) verifyOrigin(r *http.Request) bool {
	h.mu.RLock()
	fn := h.checkOrigin
	h.mu.RUnlock()
	if fn == nil {
		return defaultWSCheckOrigin(r)
	}
	return fn(r)
}

func defaultWSCheckOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		// Non-browser clients (CLI, Go dialers) omit Origin.
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if r.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	return isLocalHostname(u.Hostname())
}

func isLocalHostname(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// run listens for new records and broadcasts to clients.
func (h *WSHub) run() {
	defer h.wg.Done()
	ch := h.inspector.Subscribe()
	defer h.inspector.Unsubscribe(ch)

	for {
		select {
		case record, ok := <-ch:
			if !ok {
				return
			}
			h.broadcast(WSMessage{
				Type:    MsgTypeRecord,
				Payload: record.Summary(),
			})
		case <-h.ctx.Done():
			return
		}
	}
}

// broadcast sends a message to all connected clients.
func (h *WSHub) broadcast(msg WSMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		log.Error().Err(err).Msg("Failed to marshal WebSocket message")
		return
	}

	h.mu.RLock()
	defer h.mu.RUnlock()

	for client := range h.clients {
		select {
		case client.send <- data:
		default:
			// Client buffer full, skip.
		}
	}
}

// HandleWebSocket handles WebSocket upgrade requests.
func (h *WSHub) HandleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Error().Err(err).Msg("WebSocket upgrade failed")
		return
	}

	client := &WSClient{
		hub:  h,
		conn: conn,
		send: make(chan []byte, 256),
		done: make(chan struct{}),
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = conn.Close()
		return
	}
	h.clients[client] = struct{}{}
	h.wg.Add(2)
	h.mu.Unlock()

	log.Debug().Str("addr", conn.RemoteAddr().String()).Msg("WebSocket client connected")

	// Send current stats.
	client.sendStats()

	go client.writePump()
	go client.readPump()
}

// removeClient removes a client from the hub.
func (h *WSHub) removeClient(client *WSClient) {
	h.mu.Lock()
	if _, ok := h.clients[client]; ok {
		delete(h.clients, client)
		close(client.send)
	}
	h.mu.Unlock()
}

// ClientCount returns the number of connected clients.
func (h *WSHub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// Close closes the hub, disconnects all clients, and waits for all background
// goroutines to exit.
func (h *WSHub) Close() {
	h.cancel()

	h.mu.Lock()
	h.closed = true
	clients := h.clients
	h.clients = make(map[*WSClient]struct{})
	h.mu.Unlock()

	// Close all clients after clearing the map, so removeClient won't double-close.
	for client := range clients {
		close(client.send)
		_ = client.conn.Close()
	}

	h.wg.Wait()
}

// readPump reads messages from the WebSocket connection.
func (c *WSClient) readPump() {
	defer func() {
		c.hub.removeClient(c)
		_ = c.conn.Close()
		close(c.done)
		c.hub.wg.Done()
	}()

	c.conn.SetReadLimit(4096)
	_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				log.Debug().Err(err).Msg("WebSocket read error")
			}
			return
		}

		c.handleMessage(message)
	}
}

// writePump writes messages to the WebSocket connection.
func (c *WSClient) writePump() {
	ticker := time.NewTicker(30 * time.Second)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
		c.hub.wg.Done()
	}()

	for {
		select {
		case message, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}

			if err := c.conn.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}

		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}

		case <-c.done:
			return
		}
	}
}

// handleMessage handles incoming WebSocket messages.
func (c *WSClient) handleMessage(data []byte) {
	var msg WSMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		c.sendError("invalid message format")
		return
	}

	switch msg.Type {
	case MsgTypePing:
		c.sendMessage(WSMessage{Type: MsgTypePong})

	case MsgTypeSubscribe:
		c.sendStats()
		c.sendRecordList()

	case MsgTypeClear:
		c.hub.inspector.Clear()
		c.hub.broadcast(WSMessage{Type: MsgTypeClear})

	default:
		c.sendError("unknown message type: " + msg.Type)
	}
}

// sendMessage sends a message to this client.
//
// It holds hub.mu (read) across the membership check and the channel send so
// that this can never race with WSHub.Close()/removeClient() closing
// c.send: both of those only close the channel while holding hub.mu for
// writing, and only after removing the client from hub.clients. Checking
// membership under the same RLock guarantees we never send on (or race
// with a close of) a channel that's being — or has already been — torn
// down.
func (c *WSClient) sendMessage(msg WSMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}

	c.hub.mu.RLock()
	defer c.hub.mu.RUnlock()

	if _, ok := c.hub.clients[c]; !ok {
		return
	}
	select {
	case c.send <- data:
	default:
	}
}

// sendError sends an error message to this client.
func (c *WSClient) sendError(errMsg string) {
	c.sendMessage(WSMessage{
		Type:    MsgTypeError,
		Payload: errMsg,
	})
}

// sendStats sends current stats to this client.
func (c *WSClient) sendStats() {
	stats := struct {
		Count    int  `json:"count"`
		Capacity int  `json:"capacity"`
		Enabled  bool `json:"enabled"`
	}{
		Count:    c.hub.inspector.Count(),
		Capacity: c.hub.inspector.Capacity(),
		Enabled:  c.hub.inspector.IsEnabled(),
	}
	c.sendMessage(WSMessage{
		Type:    MsgTypeStats,
		Payload: stats,
	})
}

// sendRecordList sends the current record list to this client.
func (c *WSClient) sendRecordList() {
	summaries := c.hub.inspector.RecordSummaries(100, 0)
	c.sendMessage(WSMessage{
		Type:    MsgTypeRecordList,
		Payload: summaries,
	})
}
