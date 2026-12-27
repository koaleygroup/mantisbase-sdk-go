package mantisbase

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type wsConn struct {
	conn net.Conn
	r    *bufio.Reader
	mu   sync.Mutex
}

func wsURL(base, token string) string {
	u := strings.TrimRight(base, "/")
	u = strings.Replace(u, "https://", "wss://", 1)
	u = strings.Replace(u, "http://", "ws://", 1)
	out := u + "/api/v1/realtime/ws"
	if token != "" {
		out += "?token=" + url.QueryEscape(token)
	}
	return out
}

func dialWS(rawURL, bearer string) (*wsConn, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := parsed.Host
	if !strings.Contains(host, ":") {
		if parsed.Scheme == "wss" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	var conn net.Conn
	if parsed.Scheme == "wss" {
		conn, err = tls.Dial("tcp", host, &tls.Config{ServerName: parsed.Hostname()})
	} else {
		conn, err = net.Dial("tcp", host)
	}
	if err != nil {
		return nil, err
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		conn.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := parsed.RequestURI()
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", path, parsed.Hostname(), key)
	if bearer != "" {
		req += "Authorization: Bearer " + bearer + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != 101 {
		conn.Close()
		return nil, fmt.Errorf("websocket upgrade failed: %s", resp.Status)
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		conn.Close()
		return nil, fmt.Errorf("websocket accept mismatch")
	}
	return &wsConn{conn: conn, r: reader}, nil
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	mask := make([]byte, 4)
	if _, err := rand.Read(mask); err != nil {
		return err
	}
	header := []byte{0x80 | opcode}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, 0x80|byte(n))
	case n < 65536:
		header = append(header, 0x80|126, 0, 0)
		binary.BigEndian.PutUint16(header[len(header)-2:], uint16(n))
	default:
		header = append(header, 0x80|127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(header[len(header)-8:], uint64(n))
	}
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.conn.Write(append(append(header, mask...), masked...)); err != nil {
		return err
	}
	return nil
}

func (w *wsConn) readFrame() (byte, []byte, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(w.r, hdr); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	n := int(hdr[1] & 0x7f)
	if n == 126 {
		ext := make([]byte, 2)
		if _, err := io.ReadFull(w.r, ext); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(ext))
	} else if n == 127 {
		ext := make([]byte, 8)
		if _, err := io.ReadFull(w.r, ext); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint64(ext))
	}
	var mask []byte
	if masked {
		mask = make([]byte, 4)
		if _, err := io.ReadFull(w.r, mask); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(w.r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := 0; i < n; i++ {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func (w *wsConn) sendText(text string) error {
	return w.writeFrame(0x1, []byte(text))
}

func (w *wsConn) recvText() (string, error) {
	for {
		op, payload, err := w.readFrame()
		if err != nil {
			return "", err
		}
		switch op {
		case 0x8:
			_ = w.writeFrame(0x8, payload)
			return "", io.EOF
		case 0x9:
			_ = w.writeFrame(0xA, payload)
		case 0xA:
		default:
			return string(payload), nil
		}
	}
}

func (w *wsConn) close() {
	_ = w.writeFrame(0x8, nil)
	_ = w.conn.Close()
}

type wsState struct {
	mu       sync.Mutex
	conn     *wsConn
	handlers map[string][]func(any)
}

// SubscribeWS opens /realtime/ws and registers a topic callback.
func (c *Client) SubscribeWS(topic string, cb func(any)) (func(), error) {
	if err := c.ensureWS(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.ws == nil {
		c.ws = &wsState{handlers: map[string][]func(any){}}
	}
	c.ws.handlers[topic] = append(c.ws.handlers[topic], cb)
	c.mu.Unlock()
	if err := c.syncWSTopics(); err != nil {
		return nil, err
	}
	return func() { c.UnsubscribeWS(topic) }, nil
}

// UnsubscribeWS removes WebSocket callbacks for a topic.
func (c *Client) UnsubscribeWS(topic string) {
	c.mu.Lock()
	if c.ws != nil {
		delete(c.ws.handlers, topic)
	}
	c.mu.Unlock()
	_ = c.syncWSTopics()
}

func (c *Client) ensureWS() error {
	c.mu.Lock()
	if c.ws != nil && c.ws.conn != nil {
		c.mu.Unlock()
		return nil
	}
	if c.ws == nil {
		c.ws = &wsState{handlers: map[string][]func(any){}}
	}
	c.mu.Unlock()
	conn, err := dialWS(wsURL(c.BaseURL, c.Token()), c.Token())
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.ws.conn = conn
	c.mu.Unlock()
	go c.wsLoop()
	return c.syncWSTopics()
}

func (c *Client) wsLoop() {
	c.mu.RLock()
	conn := c.ws.conn
	c.mu.RUnlock()
	for {
		raw, err := conn.recvText()
		if err != nil {
			return
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) != nil {
			parsed = raw
		}
		c.mu.RLock()
		handlers := c.ws.handlers
		c.mu.RUnlock()
		for _, cbs := range handlers {
			for _, cb := range cbs {
				cb(parsed)
			}
		}
	}
}

func (c *Client) syncWSTopics() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ws == nil || c.ws.conn == nil {
		return nil
	}
	topics := []string{}
	for topic := range c.ws.handlers {
		if topic != "*" {
			topics = append(topics, topic)
		}
	}
	msg := map[string]any{"type": "subscribe", "topics": topics}
	if tok := c.token; tok != "" {
		msg["token"] = tok
	}
	b, _ := json.Marshal(msg)
	return c.ws.conn.sendText(string(b))
}

// WSAuth sends a WebSocket auth message with a token.
func (c *Client) WSAuth(token string) error {
	return c.sendWS(map[string]any{"type": "auth", "token": token})
}

// WSCreateChannel creates a custom channel over WebSocket.
func (c *Client) WSCreateChannel(body map[string]any) error {
	msg := map[string]any{"type": "channel.create"}
	for k, v := range body {
		msg[k] = v
	}
	return c.sendWS(msg)
}

// WSPublish publishes a custom-channel message over WebSocket.
func (c *Client) WSPublish(name string, data any) error {
	topic := name
	if !strings.HasPrefix(topic, "ch:") {
		topic = "ch:" + name
	}
	return c.sendWS(map[string]any{"type": "channel.publish", "topic": topic, "data": data})
}

// WSDeleteChannel deletes a custom channel over WebSocket.
func (c *Client) WSDeleteChannel(name string) error {
	topic := name
	if !strings.HasPrefix(topic, "ch:") {
		topic = "ch:" + name
	}
	return c.sendWS(map[string]any{"type": "channel.delete", "topic": topic})
}

func (c *Client) sendWS(msg map[string]any) error {
	if err := c.ensureWS(); err != nil {
		return err
	}
	b, _ := json.Marshal(msg)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ws.conn.sendText(string(b))
}

func (c *Client) closeWS() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ws != nil && c.ws.conn != nil {
		c.ws.conn.close()
		c.ws.conn = nil
	}
}
