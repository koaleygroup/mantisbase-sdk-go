package mantisbase

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthAndEnvelope(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "OK"})
	})
	mux.HandleFunc("/api/v1/entities/posts", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 401, "data": map[string]any{}, "error": "unauthorized"})
			return
		}
		if r.URL.Query().Get("filter") == "" {
			t.Errorf("expected filter query")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": 200,
			"data":   map[string]any{"items": []any{}, "items_count": 0, "limit": 10, "has_more": false, "cursor": nil},
			"error":  "",
		})
	})
	mux.HandleFunc("/api/v1/sys/admins/login", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": 200,
			"data":   map[string]any{"token": "tok", "user": map[string]any{"id": "1"}},
			"error":  "",
		})
	})
	mux.HandleFunc("/api/v1/custom/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "source": "script"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	h, err := c.Health(context.Background())
	if err != nil || h["status"] != "OK" {
		t.Fatalf("health: %v %#v", err, h)
	}
	if _, err := c.LoginAdmin(context.Background(), "a@b.c", "pw"); err != nil {
		t.Fatal(err)
	}
	page, err := c.List(context.Background(), "posts", ListOptions{Limit: 10, Filter: map[string]any{"status": "published"}})
	if err != nil {
		t.Fatal(err)
	}
	if page.ItemsCount != 0 {
		t.Fatalf("items_count %d", page.ItemsCount)
	}
	var raw map[string]any
	if err := c.Send(context.Background(), http.MethodGet, "/api/v1/custom/health", nil, nil, &raw, true); err != nil {
		t.Fatal(err)
	}
	if raw["source"] != "script" {
		t.Fatalf("raw %#v", raw)
	}
}

func TestErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 404, "data": map[string]any{}, "error": "missing"})
	}))
	defer srv.Close()
	c := New(srv.URL)
	_, err := c.Get(context.Background(), "posts", "missing")
	api, ok := err.(*APIError)
	if !ok || api.Status != 404 {
		t.Fatalf("got %v", err)
	}
}
