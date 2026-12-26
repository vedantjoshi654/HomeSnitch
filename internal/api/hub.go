package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/homesnitch/homesnitch/internal/model"
)

const (
	wsSendBuffer   = 64
	wsWriteTimeout = 10 * time.Second
)

// wsOverviewPeriod controls how often connected dashboards receive a fresh
// overview snapshot. It is a variable so tests can shorten it.
var wsOverviewPeriod = 10 * time.Second

type wsClient struct {
	send      chan []byte
	conn      *websocket.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func (c *wsClient) finish() {
	c.closeOnce.Do(func() {
		close(c.done)
		// CloseNow unblocks the reader immediately without waiting for a close
		// handshake, so shutdown never hangs on an unresponsive browser tab.
		_ = c.conn.CloseNow()
	})
}

// Hub fans alert and overview events out to connected dashboards.
type Hub struct {
	srv *Server

	mu      sync.Mutex
	clients map[*wsClient]struct{}
	closed  bool

	stop      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newHub(s *Server) *Hub {
	h := &Hub{
		srv:     s,
		clients: map[*wsClient]struct{}{},
		stop:    make(chan struct{}),
	}
	h.wg.Add(1)
	go h.broadcastLoop()
	return h
}

func (h *Hub) broadcastLoop() {
	defer h.wg.Done()
	ticker := time.NewTicker(wsOverviewPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-ticker.C:
			if !h.hasClients() {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ov, err := h.srv.defaultOverview(ctx)
			cancel()
			if err != nil {
				h.srv.log.Printf("api ws overview: %v", err)
				continue
			}
			h.publish(model.WSEvent{Type: "overview", Payload: ov, TS: h.srv.now().Unix()})
		}
	}
}

func (h *Hub) hasClients() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients) > 0
}

func (h *Hub) add(c *wsClient) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.clients[c] = struct{}{}
	return true
}

func (h *Hub) drop(c *wsClient) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
	c.finish()
}

// publish marshals ev and queues it to every connected client. Slow clients
// missing events catch up on their next poll or overview tick.
func (h *Hub) publish(ev model.WSEvent) {
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		select {
		case c.send <- data:
		default:
		}
	}
}

func (h *Hub) close() {
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		clients := make([]*wsClient, 0, len(h.clients))
		for c := range h.clients {
			clients = append(clients, c)
		}
		h.clients = map[*wsClient]struct{}{}
		h.mu.Unlock()
		close(h.stop)
		for _, c := range clients {
			c.finish()
		}
		h.wg.Wait()
	})
}

// handleWS upgrades an authenticated dashboard session or companion bearer token
// to a live WebSocket feed streaming overview, traffic_tick, and alert events.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if p == nil || (p.method != "session" && p.method != "token") {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in to open the live feed.")
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		// Accept already wrote an HTTP error for missing/invalid origins.
		return
	}
	conn.SetReadLimit(4096)
	client := &wsClient{send: make(chan []byte, wsSendBuffer), conn: conn, done: make(chan struct{})}
	if !s.hub.add(client) {
		_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
		return
	}
	s.hub.wg.Add(1)
	go func() {
		defer s.hub.wg.Done()
		for {
			select {
			case <-s.hub.stop:
				return
			case <-client.done:
				return
			case msg := <-client.send:
				ctx, cancel := context.WithTimeout(context.Background(), wsWriteTimeout)
				err := conn.Write(ctx, websocket.MessageText, msg)
				cancel()
				if err != nil {
					// Unblock the reader; the handler removes the client.
					client.finish()
					return
				}
			}
		}
	}()
	// Block reading until the client leaves or the hub closes the socket.
	for {
		if _, _, err := conn.Read(r.Context()); err != nil {
			break
		}
	}
	s.hub.drop(client)
}
