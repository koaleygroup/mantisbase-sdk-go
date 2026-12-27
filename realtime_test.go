package mantisbase

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestSubscribeSSEAndChannels(t *testing.T) {
	var mu sync.Mutex
	posted := []map[string]any{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/realtime", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			posted = append(posted, body)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": body, "error": ""})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("event: connected\ndata: {\"client_id\":\"rt_sse_1\"}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(40 * time.Millisecond)
		_, _ = w.Write([]byte("event: change\ndata: {\"action\":\"insert\",\"entity\":\"posts\",\"topic\":\"posts\"}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(200 * time.Millisecond)
	})
	mux.HandleFunc("/api/v1/realtime/channels", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"name": "room"}, "error": ""})
	})
	mux.HandleFunc("/api/v1/realtime/channels/room", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"ok": true}, "error": ""})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL)
	seen := make(chan map[string]any, 4)
	c.Subscribe("posts", func(event string, data any) {
		if rec, ok := data.(map[string]any); ok {
			seen <- rec
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	gotInsert := false
	gotConnected := false
	for time.Now().Before(deadline) && !(gotInsert && gotConnected) {
		select {
		case rec := <-seen:
			if rec["client_id"] == "rt_sse_1" {
				gotConnected = true
			}
			if rec["action"] == "insert" {
				gotInsert = true
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !gotConnected || !gotInsert {
		t.Fatalf("sse events connected=%v insert=%v", gotConnected, gotInsert)
	}
	mu.Lock()
	if len(posted) == 0 {
		t.Fatal("expected topic POST after connected")
	}
	mu.Unlock()
	ctx := context.Background()
	if _, err := c.CreateChannel(ctx, map[string]any{"name": "room"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PublishChannel(ctx, "room", map[string]any{"text": "hi"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteChannel(ctx, "room"); err != nil {
		t.Fatal(err)
	}
	c.CloseRealtime()
}
