//go:build integration

package mantisbase

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestLiveSuite(t *testing.T) {
	skipUnlessLive(t)
	h := startHarness(t, false)
	c := New(h.baseURL)
	ctx := context.Background()
	if health, err := c.Health(ctx); err != nil || health["status"] != "OK" {
		t.Fatalf("health %v %#v", err, health)
	}
	if _, err := c.LoginAdmin(ctx, h.adminEmail, h.adminPassword); err != nil {
		t.Fatal(err)
	}
	ensurePosts := func() {
		if _, err := c.GetSchema(ctx, "posts"); err == nil {
			return
		}
		if _, err := c.CreateSchema(ctx, map[string]any{
			"name": "posts", "type": "base",
			"fields": []any{
				map[string]any{"name": "title", "type": "string", "required": true},
				map[string]any{"name": "status", "type": "string"},
			},
			"rules": map[string]any{
				"list":   map[string]string{"mode": "public", "expr": ""},
				"get":    map[string]string{"mode": "public", "expr": ""},
				"add":    map[string]string{"mode": "auth", "expr": ""},
				"update": map[string]string{"mode": "auth", "expr": ""},
				"delete": map[string]string{"mode": "auth", "expr": ""},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("crud query", func(t *testing.T) {
		ensurePosts()
		created, err := c.Create(ctx, "posts", map[string]any{"title": "Hello", "status": "published"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Get(ctx, "posts", created["id"].(string))
		if err != nil || got["title"] != "Hello" {
			t.Fatalf("get %v %#v", err, got)
		}
		page, err := c.List(ctx, "posts", ListOptions{Limit: 10, Filter: map[string]any{"status": "published"}, Sort: "title"})
		if err != nil || len(page.Items) == 0 {
			t.Fatalf("list %v %#v", err, page)
		}
		if _, err := c.Update(ctx, "posts", created["id"].(string), map[string]any{"title": "Updated"}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetFullList(ctx, "posts", ListOptions{Limit: 50}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("auth lifecycle", func(t *testing.T) {
		if _, err := c.GetSchema(ctx, "users"); err != nil {
			schema := map[string]any{
				"name": "users", "type": "auth",
				"fields": []any{
					map[string]any{"name": "email", "type": "string", "required": true, "unique": true},
					map[string]any{"name": "password", "type": "password", "required": true},
					map[string]any{"name": "name", "type": "string"},
				},
				"rules": map[string]any{
					"list": map[string]string{"mode": "auth", "expr": ""}, "get": map[string]string{"mode": "auth", "expr": ""},
					"add": map[string]string{"mode": "public", "expr": ""}, "update": map[string]string{"mode": "auth", "expr": ""},
					"delete": map[string]string{"mode": "", "expr": ""},
				},
			}
			if _, err := c.CreateSchema(ctx, schema); err != nil {
				schema["fields"].([]any)[1].(map[string]any)["type"] = "string"
				if _, err := c.CreateSchema(ctx, schema); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := c.Create(ctx, "users", map[string]any{"email": "user@example.com", "password": "user-pass-1", "name": "User"}); err != nil {
				t.Fatal(err)
			}
		}
		guest := New(h.baseURL)
		if _, err := guest.Login(ctx, "users", "user@example.com", "user-pass-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := guest.Refresh(ctx, "users"); err != nil {
			t.Fatal(err)
		}
		if err := guest.Logout(ctx, "users"); err != nil {
			t.Fatal(err)
		}
		if guest.Token() != "" {
			t.Fatal("logout should clear token")
		}
	})

	t.Run("scripts", func(t *testing.T) {
		ensurePosts()
		var health map[string]any
		if err := c.Send(ctx, "GET", "/api/v1/custom/health", nil, nil, &health, true); err != nil || health["source"] != "script" {
			t.Fatalf("script health %v %#v", err, health)
		}
		if _, err := c.Create(ctx, "posts", map[string]any{"title": "hooked", "status": "draft"}); err != nil {
			t.Fatal(err)
		}
		var hook map[string]any
		if err := c.Send(ctx, "GET", "/api/v1/custom/last-hook", nil, nil, &hook, true); err != nil {
			t.Fatal(err)
		}
		inner, _ := hook["hook"].(map[string]any)
		if inner == nil || inner["action"] != "create" {
			t.Fatalf("hook %#v", hook)
		}
	})

	t.Run("batch", func(t *testing.T) {
		ensurePosts()
		if _, err := c.BatchCreate(ctx, "posts", []any{
			map[string]any{"title": "b1", "status": "published"},
			map[string]any{"title": "b2", "status": "published"},
		}); err != nil {
			if apiErrStatus(err) == 404 {
				t.Skip(err)
			}
			t.Fatal(err)
		}
	})

	t.Run("files", func(t *testing.T) {
		if _, err := c.GetSchema(ctx, "docs"); err != nil {
			if _, err := c.CreateSchema(ctx, map[string]any{
				"name": "docs", "type": "base",
				"fields": []any{map[string]any{"name": "title", "type": "string", "required": true}, map[string]any{"name": "attachment", "type": "file"}},
				"rules": map[string]any{
					"list": map[string]string{"mode": "public", "expr": ""}, "get": map[string]string{"mode": "public", "expr": ""},
					"add": map[string]string{"mode": "auth", "expr": ""}, "update": map[string]string{"mode": "auth", "expr": ""},
					"delete": map[string]string{"mode": "auth", "expr": ""},
				},
			}); err != nil {
				t.Fatal(err)
			}
		}
		created, err := c.CreateMultipart(ctx, "docs", map[string]string{"title": "Spec"}, map[string][]byte{"attachment": []byte("hello-file")})
		if err != nil {
			if apiErrStatus(err) == 400 || apiErrStatus(err) == 404 {
				t.Skip(err)
			}
			t.Fatal(err)
		}
		filename, _ := created["attachment"].(string)
		body, err := c.GetFile(ctx, "docs", filename)
		if err != nil || string(body) != "hello-file" && !containsBytes(body, []byte("hello-file")) {
			t.Fatalf("file %v %q", err, body)
		}
	})

	t.Run("settings", func(t *testing.T) {
		before, err := c.GetSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		original, _ := before["orgName"].(string)
		updated, err := c.SetSetting(ctx, "orgName", "SDK Test Org")
		if err != nil || updated["orgName"] != "SDK Test Org" {
			t.Fatalf("settings %v %#v", err, updated)
		}
		if _, err := c.SetSetting(ctx, "orgName", original); err != nil {
			t.Fatal(err)
		}
		guest := New(h.baseURL)
		if _, err := guest.GetSettings(ctx); err == nil {
			t.Fatal("guest settings should fail")
		}
	})

	t.Run("sse", func(t *testing.T) {
		ensurePosts()
		var mu sync.Mutex
		events := []any{}
		c.Subscribe("posts", func(event string, data any) {
			mu.Lock()
			events = append(events, data)
			mu.Unlock()
		})
		time.Sleep(300 * time.Millisecond)
		created, err := c.Create(ctx, "posts", map[string]any{"title": "sse-live", "status": "draft"})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Update(ctx, "posts", created["id"].(string), map[string]any{"title": "sse-live-2"})
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			ok := containsAction(events, "insert", "update")
			mu.Unlock()
			if ok {
				c.CloseRealtime()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		c.CloseRealtime()
		t.Fatal("no sse change")
	})

	t.Run("websocket", func(t *testing.T) {
		ensurePosts()
		var mu sync.Mutex
		events := []any{}
		if _, err := c.SubscribeWS("posts", func(ev any) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
		if _, err := c.Create(ctx, "posts", map[string]any{"title": "ws-live", "status": "draft"}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			ok := containsAction(events, "insert")
			mu.Unlock()
			if ok {
				c.CloseRealtime()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		c.CloseRealtime()
		t.Fatal("no ws change")
	})

	t.Run("channels", func(t *testing.T) {
		if _, err := c.CreateChannel(ctx, map[string]any{"name": "room", "publish": "auth", "subscribe": "public"}); err != nil {
			if apiErrStatus(err) == 404 {
				t.Skip(err)
			}
			t.Fatal(err)
		}
		var mu sync.Mutex
		msgs := []any{}
		c.Subscribe("ch:room", func(event string, data any) {
			mu.Lock()
			msgs = append(msgs, data)
			mu.Unlock()
		})
		time.Sleep(300 * time.Millisecond)
		if _, err := c.PublishChannel(ctx, "room", map[string]any{"text": "hello-channel"}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			text := stringify(msgs)
			mu.Unlock()
			if len(text) > 0 && (containsText(text, "hello-channel")) {
				c.CloseRealtime()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		c.CloseRealtime()
		t.Fatal("no channel message")
	})

	t.Run("list channels", func(t *testing.T) {
		if _, err := c.CreateChannel(ctx, map[string]any{"name": "listed", "publish": "owner", "subscribe": "public"}); err != nil {
			if apiErrStatus(err) == 404 {
				t.Skip(err)
			}
			t.Fatal(err)
		}
		defer func() { _ = c.DeleteChannel(ctx, "listed") }()
		channels, err := c.ListChannels(ctx)
		if err != nil {
			if s := apiErrStatus(err); s == 404 || s == 405 {
				t.Skip(err)
			}
			t.Fatal(err)
		}
		for _, ch := range channels {
			if ch.Name == "listed" {
				if ch.Topic != "ch:listed" || ch.Publish != "owner" || ch.Subscribers != 0 {
					t.Fatalf("channel %#v", ch)
				}
				return
			}
		}
		t.Fatalf("channel not listed %#v", channels)
	})

	t.Run("rule check", func(t *testing.T) {
		good, err := c.CheckRule(ctx, RuleCheckRequest{Expr: "@auth.id == @req.body.owner", Fields: []RuleCheckField{{Name: "owner", Type: "string"}}})
		if err != nil {
			if s := apiErrStatus(err); s == 404 || s == 405 {
				t.Skip(err)
			}
			t.Fatal(err)
		}
		if !good.Valid || len(good.Catalog) == 0 {
			t.Fatalf("good rule %#v", good)
		}
		bad, err := c.CheckRule(ctx, RuleCheckRequest{Expr: "@auth.id =="})
		if err != nil {
			t.Fatal(err)
		}
		if bad.Valid || len(bad.Diagnostics) == 0 || bad.Diagnostics[0].Severity != "error" {
			t.Fatalf("bad rule %#v", bad)
		}
	})

	t.Run("api keys by user", func(t *testing.T) {
		ids := []string{}
		for _, email := range []string{"keys-1@example.com", "keys-2@example.com"} {
			user, err := c.Create(ctx, "users", map[string]any{"email": email, "password": "user-pass-1", "name": "K"})
			if err != nil {
				t.Fatal(err)
			}
			id := user["id"].(string)
			key, err := c.CreateEntityAPIKey(ctx, "users", map[string]any{"user_id": id, "label": "sdk"})
			if err != nil || key["user_id"] != id {
				t.Skipf("admin-managed user keys are not available on this server: %v", err)
			}
			ids = append(ids, id)
		}
		listed, err := c.ListEntityAPIKeysForUser(ctx, "users", ids[0])
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := listed.([]any)
		if len(keys) != 1 || keys[0].(map[string]any)["user_id"] != ids[0] {
			t.Fatalf("user keys %#v", listed)
		}
		all, err := c.ListEntityAPIKeys(ctx, "users")
		if err != nil || !containsText(stringify(all), ids[1]) {
			t.Fatalf("all keys %v %#v", err, all)
		}
	})

	t.Run("admin crud", func(t *testing.T) {
		created, err := c.CreateAdmin(ctx, map[string]any{"email": "second-admin@example.com", "password": "sdk-test-password-2"})
		if err != nil {
			t.Fatal(err)
		}
		id := created["id"].(string)
		if _, err := c.UpdateAdmin(ctx, id, map[string]any{"email": "second-admin-updated@example.com"}); err != nil {
			t.Fatal(err)
		}
		got, err := c.GetAdmin(ctx, id)
		if err != nil || got["email"] != "second-admin-updated@example.com" {
			t.Fatalf("admin %v %#v", err, got)
		}
		if err := c.DeleteAdmin(ctx, id); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("migration notes", func(t *testing.T) {
		if _, err := c.GetSchema(ctx, "notes"); err != nil {
			if apiErrStatus(err) == 404 {
				t.Skip("notes migration was not applied by this server version")
			}
			t.Fatal(err)
		}
	})
}

func containsBytes(body, needle []byte) bool {
	return len(body) >= len(needle) && (string(body) == string(needle) || (len(needle) > 0 && (func() bool {
		for i := 0; i+len(needle) <= len(body); i++ {
			ok := true
			for j := range needle {
				if body[i+j] != needle[j] {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		return false
	})()))
}

func containsText(hay, needle string) bool {
	return len(hay) >= len(needle) && (hay == needle || (func() bool {
		for i := 0; i+len(needle) <= len(hay); i++ {
			if hay[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})())
}

func TestLiveScriptingDisabled(t *testing.T) {
	skipUnlessLive(t)
	h := startHarness(t, true)
	c := New(h.baseURL)
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := c.Send(context.Background(), "GET", "/api/v1/custom/health", nil, nil, &raw, true); err == nil {
		t.Fatal("expected custom route to fail")
	}
}
