package mantisbase

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
)

type sseHandler func(event string, data any)

type realtimeState struct {
	mu       sync.Mutex
	handlers map[string][]sseHandler
	cancel   context.CancelFunc
	clientID string
	running  bool
}

func (c *Client) realtime() *realtimeState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rt == nil {
		c.rt = &realtimeState{handlers: map[string][]sseHandler{}}
	}
	return c.rt
}

// Subscribe opens a long-lived SSE session and registers a topic callback.
func (c *Client) Subscribe(topic string, cb sseHandler) func() {
	rt := c.realtime()
	rt.mu.Lock()
	rt.handlers[topic] = append(rt.handlers[topic], cb)
	rt.mu.Unlock()
	c.ensureSSE()
	_ = c.syncSSETopics(context.Background())
	return func() { c.Unsubscribe(topic) }
}

// Unsubscribe removes SSE callbacks for a topic and resyncs the subscription.
func (c *Client) Unsubscribe(topic string) {
	rt := c.realtime()
	rt.mu.Lock()
	delete(rt.handlers, topic)
	rt.mu.Unlock()
	_ = c.syncSSETopics(context.Background())
}

func (c *Client) ensureSSE() {
	rt := c.realtime()
	rt.mu.Lock()
	if rt.running {
		rt.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	rt.cancel = cancel
	rt.running = true
	rt.mu.Unlock()
	go c.sseLoop(ctx)
}

func (c *Client) sseLoop(ctx context.Context) {
	rt := c.realtime()
	u := c.apiURL("/realtime")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return
	}
	if tok := c.Token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
		q := req.URL.Query()
		q.Set("token", tok)
		req.URL.RawQuery = q.Encode()
	}
	httpClient := c.HTTPClient
	if httpClient == nil || httpClient.Timeout > 0 {
		httpClient = &http.Client{}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	event := "message"
	var dataLines []string
	flush := func() {
		if len(dataLines) == 0 && event == "message" {
			event = "message"
			return
		}
		raw := strings.Join(dataLines, "\n")
		var parsed any = raw
		if raw != "" {
			var js any
			if json.Unmarshal([]byte(raw), &js) == nil {
				parsed = js
			}
		} else {
			parsed = nil
		}
		c.dispatchSSE(event, parsed)
		event = "message"
		dataLines = nil
	}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "event:") {
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	rt.mu.Lock()
	rt.running = false
	rt.clientID = ""
	rt.mu.Unlock()
}

func (c *Client) dispatchSSE(event string, data any) {
	rt := c.realtime()
	rec, _ := data.(map[string]any)
	if event == "connected" && rec != nil {
		rt.mu.Lock()
		rt.clientID, _ = rec["client_id"].(string)
		rt.mu.Unlock()
		_ = c.syncSSETopics(context.Background())
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, cbs := range rt.handlers {
		for _, cb := range cbs {
			cb(event, data)
		}
	}
}

func (c *Client) syncSSETopics(ctx context.Context) error {
	rt := c.realtime()
	rt.mu.Lock()
	id := rt.clientID
	topics := make([]string, 0, len(rt.handlers))
	for topic := range rt.handlers {
		if topic != "*" {
			topics = append(topics, topic)
		}
	}
	rt.mu.Unlock()
	if id == "" {
		return nil
	}
	body := map[string]any{"client_id": id, "topics": topics}
	if tok := c.Token(); tok != "" {
		body["token"] = tok
	}
	return c.Send(ctx, http.MethodPost, "/realtime", nil, body, nil, false)
}

// CloseRealtime stops SSE and WebSocket sessions.
func (c *Client) CloseRealtime() {
	rt := c.realtime()
	rt.mu.Lock()
	if rt.cancel != nil {
		rt.cancel()
	}
	rt.running = false
	rt.clientID = ""
	rt.handlers = map[string][]sseHandler{}
	rt.mu.Unlock()
	c.closeWS()
}

// RealtimeChannel describes an in-memory channel. Publish and Subscribe are public, auth, or owner.
type RealtimeChannel struct {
	Name        string `json:"name"`
	Topic       string `json:"topic"`
	OwnerEntity string `json:"owner_entity"`
	OwnerID     string `json:"owner_id"`
	Publish     string `json:"publish"`
	Subscribe   string `json:"subscribe"`
	Subscribers int    `json:"subscribers"`
}

// ListChannels lists every in-memory realtime channel. Admin token required.
func (c *Client) ListChannels(ctx context.Context) ([]RealtimeChannel, error) {
	var out []RealtimeChannel
	err := c.Send(ctx, http.MethodGet, "/realtime/channels", nil, nil, &out, false)
	return out, err
}

// CreateChannel creates a custom realtime channel.
func (c *Client) CreateChannel(ctx context.Context, body any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/realtime/channels", nil, body, &out, false)
	return out, err
}

// PublishChannel publishes a message to a custom channel.
func (c *Client) PublishChannel(ctx context.Context, name string, data any) (any, error) {
	var out any
	err := c.Send(ctx, http.MethodPost, "/realtime/channels/"+name, nil, map[string]any{"data": data}, &out, false)
	return out, err
}

// DeleteChannel deletes a custom realtime channel.
func (c *Client) DeleteChannel(ctx context.Context, name string) error {
	return c.Send(ctx, http.MethodDelete, "/realtime/channels/"+name, nil, nil, nil, false)
}
