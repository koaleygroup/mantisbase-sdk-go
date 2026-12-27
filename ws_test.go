package mantisbase

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestStdlibWebSocketHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + wsGUID))
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+base64.StdEncoding.EncodeToString(sum[:])+"\r\n\r\n")
		// read one masked client frame
		hdr := make([]byte, 2)
		_, _ = io.ReadFull(conn, hdr)
		n := int(hdr[1] & 0x7f)
		mask := make([]byte, 4)
		_, _ = io.ReadFull(conn, mask)
		payload := make([]byte, n)
		_, _ = io.ReadFull(conn, payload)
		for i := 0; i < n; i++ {
			payload[i] ^= mask[i%4]
		}
		if !strings.Contains(string(payload), "subscribe") {
			return
		}
		msg, _ := json.Marshal(map[string]any{"type": "connected", "client_id": "rt_ws_1"})
		frame := append([]byte{0x81, byte(len(msg))}, msg...)
		_, _ = conn.Write(frame)
		time.Sleep(150 * time.Millisecond)
	}()
	c := New("http://" + ln.Addr().String())
	seen := make(chan any, 2)
	if _, err := c.SubscribeWS("posts", func(ev any) { seen <- ev }); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-seen:
		rec, _ := ev.(map[string]any)
		if rec["client_id"] != "rt_ws_1" {
			t.Fatalf("event %#v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
	c.CloseRealtime()
}
