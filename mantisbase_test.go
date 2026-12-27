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

func TestFullListBatchMultipartAndFiles(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/entities/posts", func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		if after == "" {
			cur := "c1"
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"items": []any{map[string]any{"id": "1"}}, "items_count": 1, "limit": 1, "has_more": true, "cursor": cur}, "error": ""})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"items": []any{map[string]any{"id": "2"}}, "items_count": 1, "limit": 1, "has_more": false, "cursor": nil}, "error": ""})
	})
	mux.HandleFunc("/api/v1/batch/entities/posts", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"ok": true, "method": r.Method}, "error": ""})
	})
	mux.HandleFunc("/api/v1/entities/docs/1", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Content-Type"), "multipart/form-data") {
			t.Errorf("expected multipart")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"id": "1", "attachment": "b.bin"}, "error": ""})
	})
	mux.HandleFunc("/api/v1/files/posts/a.bin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"ok": true}, "error": ""})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0x00, 0x01, 'p'})
	})
	mux.HandleFunc("/api/v1/files/posts/missing", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 404, "data": map[string]any{}, "error": "missing"})
	})
	mux.HandleFunc("/api/v1/files", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"files": []any{}}, "error": ""})
	})
	mux.HandleFunc("/api/v1/files/@scripts/note.bin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("note"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"ok": true}, "error": ""})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()
	items, err := c.GetFullList(ctx, "posts", ListOptions{Limit: 1})
	if err != nil || len(items) != 2 {
		t.Fatalf("full list %v %#v", err, items)
	}
	if _, err := c.BatchUpdate(ctx, "posts", []map[string]any{{"id": "1", "title": "u"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.BatchDelete(ctx, "posts", []string{"1"}); err != nil {
		t.Fatal(err)
	}
	updated, err := c.UpdateMultipart(ctx, "docs", "1", map[string]string{"title": "u"}, map[string][]byte{"attachment": []byte("x")})
	if err != nil || updated["attachment"] != "b.bin" {
		t.Fatalf("multipart update %v %#v", err, updated)
	}
	if c.FileURL("posts", "a.bin") != srv.URL+"/api/v1/files/posts/a.bin" {
		t.Fatalf("file url %s", c.FileURL("posts", "a.bin"))
	}
	body, err := c.GetFile(ctx, "posts", "a.bin")
	if err != nil || len(body) != 3 || body[0] != 0x00 {
		t.Fatalf("file get %v %#v", err, body)
	}
	if _, err := c.PatchFileRules(ctx, "posts", "a.bin", map[string]any{"get": map[string]string{"mode": "auth"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListCustomFiles(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UploadCustomFile(ctx, "note.bin", []byte("note")); err != nil {
		t.Fatal(err)
	}
	custom, err := c.GetCustomFile(ctx, "note.bin")
	if err != nil || string(custom) != "note" {
		t.Fatalf("custom get %v %s", err, custom)
	}
	if _, err := c.PatchCustomFile(ctx, "note.bin", map[string]any{"get": map[string]string{"mode": "public"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteCustomFile(ctx, "note.bin"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetFile(ctx, "posts", "missing"); err == nil {
		t.Fatal("expected 404")
	}
}

func TestSysWrappers(t *testing.T) {
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, data any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": data, "error": ""})
	}
	mux.HandleFunc("/api/v1/schemas/posts", func(w http.ResponseWriter, r *http.Request) { ok(w, map[string]any{"name": "posts"}) })
	mux.HandleFunc("/api/v1/metrics", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok 1")) })
	mux.HandleFunc("/api/v1/sys/backups", func(w http.ResponseWriter, r *http.Request) { ok(w, []any{}) })
	mux.HandleFunc("/api/v1/sys/backups/b1", func(w http.ResponseWriter, r *http.Request) { ok(w, map[string]any{"id": "b1"}) })
	mux.HandleFunc("/api/v1/sys/logs", func(w http.ResponseWriter, r *http.Request) { ok(w, []any{}) })
	mux.HandleFunc("/api/v1/sys/update", func(w http.ResponseWriter, r *http.Request) { ok(w, map[string]any{"available": false}) })
	mux.HandleFunc("/api/v1/sys/api-keys", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			ok(w, map[string]any{"id": "k1"})
			return
		}
		ok(w, []any{})
	})
	mux.HandleFunc("/api/v1/sys/api-keys/k1", func(w http.ResponseWriter, r *http.Request) { ok(w, map[string]any{}) })
	mux.HandleFunc("/api/v1/sys/oauth/providers", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			ok(w, map[string]any{"id": "p1"})
			return
		}
		ok(w, []any{})
	})
	mux.HandleFunc("/api/v1/sys/oauth/providers/p1", func(w http.ResponseWriter, r *http.Request) { ok(w, map[string]any{"id": "p1"}) })
	mux.HandleFunc("/api/v1/sys/oauth/entity-config", func(w http.ResponseWriter, r *http.Request) { ok(w, map[string]any{"ok": true}) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()
	if _, err := c.GetSchema(ctx, "posts"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateSchema(ctx, "posts", map[string]any{"has_api": true}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSchema(ctx, "posts"); err != nil {
		t.Fatal(err)
	}
	metrics, err := c.Metrics(ctx)
	if err != nil || metrics != "ok 1" {
		t.Fatalf("metrics %v %s", err, metrics)
	}
	if _, err := c.ListBackups(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateBackup(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetBackup(ctx, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Logs(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CheckUpdate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApplyUpdate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListAPIKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateAPIKey(ctx, map[string]string{"name": "k"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteAPIKey(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListOAuthProviders(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateOAuthProvider(ctx, map[string]string{"name": "google"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PatchOAuthProvider(ctx, "p1", map[string]string{"name": "google"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteOAuthProvider(ctx, "p1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.EnableEntityOAuth(ctx, map[string]string{"entity": "users"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DisableEntityOAuth(ctx, map[string]string{"entity": "users"}); err != nil {
		t.Fatal(err)
	}
}

func TestSettings(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sys/settings/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 401, "data": map[string]any{}, "error": "unauthorized"})
			return
		}
		if r.Header.Get("Authorization") == "Bearer user" {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 403, "data": map[string]any{}, "error": "forbidden"})
			return
		}
		if r.Method == http.MethodPatch {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"orgName": "Acme"}, "error": ""})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"orgName": "Old", "smtp": map[string]any{"password": "********"}}, "error": ""})
	})
	mux.HandleFunc("/api/v1/sys/settings/smtp/test", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"ok": true}, "error": ""})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()
	if _, err := c.GetSettings(ctx); err == nil {
		t.Fatal("expected 401")
	}
	c.SetToken("user")
	if _, err := c.GetSettings(ctx); err == nil {
		t.Fatal("expected 403")
	}
	c.SetToken("admin")
	cfg, err := c.GetSettings(ctx)
	if err != nil || cfg["orgName"] != "Old" {
		t.Fatalf("get settings %v %#v", err, cfg)
	}
	val, err := c.GetSetting(ctx, "orgName")
	if err != nil || val != "Old" {
		t.Fatalf("get setting %v %#v", err, val)
	}
	updated, err := c.SetSetting(ctx, "orgName", "Acme")
	if err != nil || updated["orgName"] != "Acme" {
		t.Fatalf("set setting %v %#v", err, updated)
	}
	if _, err := c.UpdateSettings(ctx, map[string]any{"orgName": "Acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SmtpTest(ctx, "you@example.com"); err != nil {
		t.Fatal(err)
	}
}
