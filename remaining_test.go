package mantisbase

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func remainingOK(w http.ResponseWriter, data any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": data, "error": ""})
}

func TestRemainingPublicMethods(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/api/v1/health" {
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "OK"})
			return
		}
		if path == "/api/v1/metrics" {
			_, _ = w.Write([]byte("ok 1"))
			return
		}
		if strings.Contains(path, "/verify-email") && r.Method == http.MethodGet {
			_, _ = w.Write([]byte("<html>ok</html>"))
			return
		}
		if strings.Contains(path, "/files/") && r.Method == http.MethodGet {
			_, _ = w.Write([]byte("file"))
			return
		}
		if strings.HasSuffix(path, "/login") || strings.HasSuffix(path, "/refresh") {
			remainingOK(w, map[string]any{"token": "tok", "user": map[string]any{"id": "1"}})
			return
		}
		if strings.Contains(path, "/entities/") && r.Method == http.MethodGet && !strings.Contains(path, "/entities/posts/") {
			remainingOK(w, map[string]any{"items": []any{}, "items_count": 0, "limit": 10, "has_more": false})
			return
		}
		remainingOK(w, map[string]any{"ok": true, "id": "1", "items": []any{}, "files": []any{}, "orgName": "Old"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()
	c.SetToken("tok")
	if c.Token() != "tok" {
		t.Fatal("token")
	}
	if _, err := c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RequestVerification(ctx, "users", "a@b.c"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConfirmVerification(ctx, "users", "tok"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RequestPasswordReset(ctx, "users", "a@b.c"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConfirmPasswordReset(ctx, "users", "tok", "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.OAuthProviders(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.OAuthAccounts(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.OAuthLink(ctx, "users", "google"); err != nil {
		t.Fatal(err)
	}
	if err := c.OAuthUnlink(ctx, "users", "google"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListEntityAPIKeys(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateEntityAPIKey(ctx, "users", map[string]any{"name": "cli"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteEntityAPIKey(ctx, "users", "k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Refresh(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListSchemas(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateSchema(ctx, map[string]any{"name": "posts"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Create(ctx, "posts", map[string]any{"title": "t"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Update(ctx, "posts", "1", map[string]any{"title": "u"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, "posts", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.BatchCreate(ctx, "posts", []any{map[string]any{"title": "a"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateMultipart(ctx, "docs", map[string]string{"title": "Spec"}, map[string][]byte{"attachment": []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	c.Unsubscribe("posts")
	if !TokenExpiresSoon(jwtWithExp(time.Now().Unix()+5), 30*time.Second) {
		t.Fatal("expected expiring token")
	}
	if TokenExpiresSoon("not-a-jwt", 30*time.Second) {
		t.Fatal("invalid token should not look expiring")
	}
}

func TestRuleCheckChannelsAndUserKeys(t *testing.T) {
	var gotURL, gotMethod, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotURL, gotMethod, gotBody = r.URL.RequestURI(), r.Method, string(raw)
		switch r.URL.Path {
		case "/api/v1/rules/check":
			remainingOK(w, map[string]any{
				"valid": false,
				"diagnostics": []any{
					map[string]any{"severity": "error", "message": "bad", "start": 3, "fix": nil},
					map[string]any{"severity": "hint", "message": "try", "fix": map[string]any{"title": "Use ==", "replacement": "=="}},
				},
				"catalog": []any{map[string]any{"name": "size", "method": true}},
				"schema":  map[string]any{"auth": map[string]any{}},
			})
		case "/api/v1/realtime/channels":
			remainingOK(w, []any{map[string]any{"name": "room", "topic": "ch:room", "owner_id": "u1", "publish": "owner", "subscribers": 2}})
		default:
			remainingOK(w, []any{})
		}
	}))
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()

	res, err := c.CheckRule(ctx, RuleCheckRequest{Expr: "@record.owner ==", Record: true, Fields: []RuleCheckField{{Name: "owner", Type: "string"}}})
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotURL != "/api/v1/rules/check" {
		t.Fatalf("request %s %s", gotMethod, gotURL)
	}
	if gotBody != `{"expr":"@record.owner ==","record":true,"fields":[{"name":"owner","type":"string"}]}` {
		t.Fatalf("body %s", gotBody)
	}
	if res.Valid || len(res.Diagnostics) != 2 || res.Diagnostics[0].Start != 3 || res.Diagnostics[0].Fix != nil {
		t.Fatalf("result %#v", res)
	}
	if res.Diagnostics[1].Fix == nil || res.Diagnostics[1].Fix.Replacement != "==" || !res.Catalog[0].Method {
		t.Fatalf("result %#v", res)
	}

	channels, err := c.ListChannels(ctx)
	if err != nil || gotMethod != http.MethodGet || gotURL != "/api/v1/realtime/channels" {
		t.Fatalf("channels %v %s %s", err, gotMethod, gotURL)
	}
	if len(channels) != 1 || channels[0].OwnerID != "u1" || channels[0].Subscribers != 2 {
		t.Fatalf("channels %#v", channels)
	}

	if _, err := c.ListEntityAPIKeys(ctx, "users"); err != nil || gotURL != "/api/v1/auth/users/api-keys" {
		t.Fatalf("keys %v %s", err, gotURL)
	}
	if _, err := c.ListEntityAPIKeysForUser(ctx, "users", "u 1"); err != nil || gotURL != "/api/v1/auth/users/api-keys?user_id=u+1" {
		t.Fatalf("user keys %v %s", err, gotURL)
	}
}

func TestRemainingPublicMethodsFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 401, "data": map[string]any{}, "error": "unauthorized"})
	}))
	defer srv.Close()
	c := New(srv.URL)
	c.SetToken("tok")
	ctx := context.Background()
	calls := []func() error{
		func() error { _, err := c.Health(ctx); return err },
		func() error { _, err := c.Metrics(ctx); return err },
		func() error { _, err := c.LoginAdmin(ctx, "a", "b"); return err },
		func() error { _, err := c.Login(ctx, "users", "a", "b"); return err },
		func() error { _, err := c.Refresh(ctx, "users"); return err },
		func() error { return c.Logout(ctx, "users") },
		func() error { _, err := c.Verify(ctx); return err },
		func() error { _, err := c.AuthMethods(ctx, "users"); return err },
		func() error { _, err := c.RequestOTP(ctx, "users", "a@b.c"); return err },
		func() error { _, err := c.LoginOTP(ctx, "users", "a@b.c", "000000"); return err },
		func() error { _, err := c.RequestVerification(ctx, "users", "a@b.c"); return err },
		func() error { _, err := c.ConfirmVerification(ctx, "users", "tok"); return err },
		func() error { _, err := c.ConfirmVerificationGET(ctx, "users", "tok"); return err },
		func() error { _, err := c.RequestPasswordReset(ctx, "users", "a@b.c"); return err },
		func() error { _, err := c.ConfirmPasswordReset(ctx, "users", "tok", "pw"); return err },
		func() error { _, err := c.OAuthProviders(ctx, "users"); return err },
		func() error { _, err := c.OAuthAccounts(ctx, "users"); return err },
		func() error { _, err := c.OAuthLink(ctx, "users", "google"); return err },
		func() error { return c.OAuthUnlink(ctx, "users", "google") },
		func() error { _, err := c.ListEntityAPIKeys(ctx, "users"); return err },
		func() error { _, err := c.CreateEntityAPIKey(ctx, "users", map[string]any{}); return err },
		func() error { return c.DeleteEntityAPIKey(ctx, "users", "k1") },
		func() error { _, err := c.RefreshAdmin(ctx); return err },
		func() error { return c.LogoutAdmin(ctx) },
		func() error { _, err := c.SetupAdmin(ctx, map[string]any{}); return err },
		func() error { _, err := c.ListAdmins(ctx); return err },
		func() error { _, err := c.GetAdmin(ctx, "1"); return err },
		func() error { _, err := c.CreateAdmin(ctx, map[string]any{}); return err },
		func() error { _, err := c.UpdateAdmin(ctx, "1", map[string]any{}); return err },
		func() error { return c.DeleteAdmin(ctx, "1") },
		func() error { _, err := c.List(ctx, "posts", ListOptions{}); return err },
		func() error { _, err := c.GetFullList(ctx, "posts", ListOptions{}); return err },
		func() error { _, err := c.Create(ctx, "posts", map[string]any{}); return err },
		func() error { _, err := c.Update(ctx, "posts", "1", map[string]any{}); return err },
		func() error { return c.Delete(ctx, "posts", "1") },
		func() error { _, err := c.BatchCreate(ctx, "posts", []any{}); return err },
		func() error { _, err := c.BatchUpdate(ctx, "posts", []any{}); return err },
		func() error { _, err := c.BatchDelete(ctx, "posts", []any{}); return err },
		func() error {
			_, err := c.CreateMultipart(ctx, "docs", map[string]string{"title": "t"}, map[string][]byte{"a": []byte("x")})
			return err
		},
		func() error {
			_, err := c.UpdateMultipart(ctx, "docs", "1", map[string]string{"title": "t"}, map[string][]byte{"a": []byte("x")})
			return err
		},
		func() error { _, err := c.GetFile(ctx, "posts", "a.bin"); return err },
		func() error { _, err := c.PatchFileRules(ctx, "posts", "a.bin", map[string]any{}); return err },
		func() error { _, err := c.ListCustomFiles(ctx); return err },
		func() error { _, err := c.UploadCustomFile(ctx, "n.bin", []byte("x")); return err },
		func() error { _, err := c.GetCustomFile(ctx, "n.bin"); return err },
		func() error { _, err := c.PatchCustomFile(ctx, "n.bin", map[string]any{}); return err },
		func() error { return c.DeleteCustomFile(ctx, "n.bin") },
		func() error { _, err := c.ListSchemas(ctx); return err },
		func() error { _, err := c.CreateSchema(ctx, map[string]any{}); return err },
		func() error { _, err := c.GetSchema(ctx, "posts"); return err },
		func() error { _, err := c.UpdateSchema(ctx, "posts", map[string]any{}); return err },
		func() error { return c.DeleteSchema(ctx, "posts") },
		func() error { _, err := c.CheckRule(ctx, RuleCheckRequest{Expr: "@auth.id != null"}); return err },
		func() error { _, err := c.ListChannels(ctx); return err },
		func() error { _, err := c.ListEntityAPIKeysForUser(ctx, "users", "u1"); return err },
		func() error { _, err := c.ListBackups(ctx); return err },
		func() error { _, err := c.CreateBackup(ctx, nil); return err },
		func() error { _, err := c.GetBackup(ctx, "b1"); return err },
		func() error { _, err := c.Logs(ctx, nil); return err },
		func() error { _, err := c.CheckUpdate(ctx); return err },
		func() error { _, err := c.ApplyUpdate(ctx); return err },
		func() error { _, err := c.ListAPIKeys(ctx); return err },
		func() error { _, err := c.CreateAPIKey(ctx, map[string]any{}); return err },
		func() error { return c.DeleteAPIKey(ctx, "k1") },
		func() error { _, err := c.ListOAuthProviders(ctx); return err },
		func() error { _, err := c.CreateOAuthProvider(ctx, map[string]any{}); return err },
		func() error { _, err := c.PatchOAuthProvider(ctx, "p1", map[string]any{}); return err },
		func() error { return c.DeleteOAuthProvider(ctx, "p1") },
		func() error { _, err := c.EnableEntityOAuth(ctx, map[string]any{}); return err },
		func() error { return c.DisableEntityOAuth(ctx, map[string]any{}) },
		func() error { _, err := c.GetSettings(ctx); return err },
		func() error { _, err := c.UpdateSettings(ctx, map[string]any{}); return err },
		func() error { _, err := c.GetSetting(ctx, "orgName"); return err },
		func() error { _, err := c.SetSetting(ctx, "orgName", "x"); return err },
		func() error { _, err := c.SmtpTest(ctx, "you@example.com"); return err },
		func() error { _, err := c.CreateChannel(ctx, map[string]any{}); return err },
		func() error { _, err := c.PublishChannel(ctx, "room", map[string]any{}); return err },
		func() error { return c.DeleteChannel(ctx, "room") },
		func() error {
			return c.Send(ctx, http.MethodGet, "/api/v1/custom/health", nil, nil, nil, true)
		},
		func() error {
			return c.SubscribeSSE(ctx, "posts", func(string, []byte) {})
		},
	}
	for i, call := range calls {
		if err := call(); err == nil {
			t.Fatalf("call %d expected error", i)
		}
	}
}

func TestSubscribeSSEFrames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: connected\ndata: {\"client_id\":\"rt_sse_1\"}\n\n"))
		_, _ = w.Write([]byte("event: change\ndata: {\"action\":\"insert\"}\n\n"))
	}))
	defer srv.Close()
	c := New(srv.URL)
	var events []string
	if err := c.SubscribeSSE(context.Background(), "posts", func(event string, data []byte) {
		events = append(events, event)
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 || events[0] != "connected" || events[1] != "change" {
		t.Fatalf("events %#v", events)
	}
}

func TestWSHelpersAndFailure(t *testing.T) {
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
		deadline := time.Now().Add(800 * time.Millisecond)
		sent := false
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			hdr := make([]byte, 2)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				continue
			}
			n := int(hdr[1] & 0x7f)
			mask := make([]byte, 4)
			_, _ = io.ReadFull(conn, mask)
			payload := make([]byte, n)
			_, _ = io.ReadFull(conn, payload)
			for i := 0; i < n; i++ {
				payload[i] ^= mask[i%4]
			}
			if !sent && strings.Contains(string(payload), "subscribe") {
				msg, _ := json.Marshal(map[string]any{"type": "connected", "client_id": "rt_ws_1"})
				frame := append([]byte{0x81, byte(len(msg))}, msg...)
				_, _ = conn.Write(frame)
				sent = true
			}
		}
	}()
	c := New("http://" + ln.Addr().String())
	seen := make(chan any, 2)
	if _, err := c.SubscribeWS("posts", func(ev any) { seen <- ev }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
	if err := c.WSAuth("tok"); err != nil {
		t.Fatal(err)
	}
	if err := c.WSCreateChannel(map[string]any{"name": "room"}); err != nil {
		t.Fatal(err)
	}
	if err := c.WSPublish("room", map[string]any{"text": "hi"}); err != nil {
		t.Fatal(err)
	}
	if err := c.WSDeleteChannel("room"); err != nil {
		t.Fatal(err)
	}
	c.UnsubscribeWS("posts")
	c.CloseRealtime()

	bad := New("http://127.0.0.1:1")
	if _, err := bad.SubscribeWS("posts", func(any) {}); err == nil {
		t.Fatal("expected websocket failure")
	}
}
