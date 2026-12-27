package mantisbase

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

func jwtWithExp(exp int64) string {
	payload, _ := json.Marshal(map[string]any{"exp": exp})
	return "hdr." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestAuthHelpersAdminCRUDAndRefresh(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/users/methods", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"password": true}, "error": ""})
	})
	mux.HandleFunc("/api/v1/auth/users/otp/request", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"sent": true}, "error": ""})
	})
	mux.HandleFunc("/api/v1/auth/users/otp/login", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"token": "otp-tok", "user": map[string]any{"id": "1"}}, "error": ""})
	})
	mux.HandleFunc("/api/v1/auth/users/verify-email", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>ok</html>"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"verified": true}, "error": ""})
	})
	mux.HandleFunc("/api/v1/auth/users/login", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"token": jwtWithExp(time.Now().Unix() + 5), "user": map[string]any{"id": "1"}}, "error": ""})
	})
	mux.HandleFunc("/api/v1/auth/users/refresh", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"token": "fresh", "user": map[string]any{"id": "1"}}, "error": ""})
	})
	mux.HandleFunc("/api/v1/auth/users/logout", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{}, "error": ""})
	})
	mux.HandleFunc("/api/v1/entities/posts", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fresh" {
			t.Errorf("expected refreshed bearer, got %s", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"items": []any{}, "items_count": 0, "limit": 10, "has_more": false}, "error": ""})
	})
	mux.HandleFunc("/api/v1/sys/admins/refresh", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"token": "admin-fresh"}, "error": ""})
	})
	mux.HandleFunc("/api/v1/sys/admins/logout", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{}, "error": ""})
	})
	mux.HandleFunc("/api/v1/sys/admins/setup", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"id": "a1"}, "error": ""})
	})
	mux.HandleFunc("/api/v1/sys/admins", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 201, "data": map[string]any{"id": "a2", "email": "b@c.d"}, "error": ""})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": []any{map[string]any{"id": "a1"}}, "error": ""})
	})
	mux.HandleFunc("/api/v1/sys/admins/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/sys/admins/")
		if r.Method == http.MethodDelete {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{}, "error": ""})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"id": id, "email": "updated@example.com"}, "error": ""})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()
	if _, err := c.AuthMethods(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RequestOTP(ctx, "users", "a@b.c"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LoginOTP(ctx, "users", "a@b.c", "123456"); err != nil {
		t.Fatal(err)
	}
	if c.Token() != "otp-tok" {
		t.Fatalf("otp token %s", c.Token())
	}
	html, err := c.ConfirmVerificationGET(ctx, "users", "tok")
	if err != nil || !strings.Contains(html, "ok") {
		t.Fatalf("get confirm %v %s", err, html)
	}
	if !strings.Contains(c.OAuthAuthorizeURL("users", "google", "https://app.example/cb"), "redirect_uri=") {
		t.Fatal("oauth url")
	}
	if !strings.Contains(c.PasswordResetURL("users", "tok"), "token=tok") {
		t.Fatal("reset url")
	}
	if _, err := c.Login(ctx, "users", "a@b.c", "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(ctx, "posts", ListOptions{Limit: 10}); err != nil {
		t.Fatal(err)
	}
	if c.Token() != "fresh" {
		t.Fatalf("refreshed token %s", c.Token())
	}
	if err := c.Logout(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	if c.Token() != "" {
		t.Fatal("logout should clear token")
	}
	c.SetToken("admin")
	if _, err := c.RefreshAdmin(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetupAdmin(ctx, map[string]string{"email": "a@b.c", "password": "pw"}); err != nil {
		t.Fatal(err)
	}
	created, err := c.CreateAdmin(ctx, map[string]string{"email": "b@c.d", "password": "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if created["id"] != "a2" {
		t.Fatalf("create admin %#v", created)
	}
	if _, err := c.ListAdmins(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetAdmin(ctx, "a2")
	if err != nil || got["email"] != "updated@example.com" {
		t.Fatalf("get admin %v %#v", err, got)
	}
	if _, err := c.UpdateAdmin(ctx, "a2", map[string]string{"email": "updated@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteAdmin(ctx, "a2"); err != nil {
		t.Fatal(err)
	}
	if err := c.LogoutAdmin(ctx); err != nil {
		t.Fatal(err)
	}
	if c.Token() != "" {
		t.Fatal("admin logout should clear token")
	}
	_ = fmt.Sprintf("%v", c)
}
